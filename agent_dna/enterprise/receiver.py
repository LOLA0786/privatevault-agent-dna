"""One receiver ledger for the entire agreement. No decision survives a failed commit."""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from nacl.signing import SigningKey

from agent_dna.authority_v01 import (
    canonicalize,
    encode_public_key,
    sign_document,
    strict_json_loads,
)
from agent_dna.checkpoint import build_checkpoint, consistency_proof_for
from agent_dna.key_custody import Ed25519Signer, as_signer
from agent_dna.pg_compat import connect_url, is_database_url
from agent_dna.signer_python import ReceiptSigner

from .audit import replay, verify_event
from .decide import Operation, decide, initial
from .protocol import Doc, Policy, digest

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS enterprise_state (singleton BIGINT PRIMARY KEY, domain TEXT NOT NULL, version BIGINT NOT NULL, snapshot TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS enterprise_events (number BIGINT PRIMARY KEY, document TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS enterprise_quota (scope TEXT PRIMARY KEY, bucket BIGINT NOT NULL, hits BIGINT NOT NULL)",
)


class Receiver:
    """Use an SQLite file for one host, or one PostgreSQL primary for all replicas."""

    def __init__(
        self,
        location: str,
        policy: Policy,
        signer: SigningKey | Ed25519Signer,
        *,
        clock: Callable[[], float] = time.time,
    ):
        if encode_public_key(signer) != policy.log_key or location in {"", ":memory:"}:
            raise ValueError("expected a durable store and pinned audit signer")
        self._location = location
        self._clock = clock
        self._signer = as_signer(signer)
        self._policy = Policy.model_validate(
            strict_json_loads(canonicalize(policy.model_dump()))
        )
        self._domain = digest(self._policy)
        self._pg = (
            connect_url(location, "enterprise_permits")
            if is_database_url(location)
            else None
        )
        try:
            with self._transaction() as conn:
                for sql in _SCHEMA:
                    conn.execute(sql)
                conn.execute(
                    "INSERT INTO enterprise_state VALUES (1, ?, 0, ?) ON CONFLICT (singleton) DO NOTHING",
                    (self._domain, canonicalize(initial()).decode()),
                )
                state, version, _, _ = self._read(conn)
                self._history(conn, state, version)
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        if self._pg is not None:
            self._pg.close()

    @contextmanager
    def _transaction(self) -> Iterator[Any]:
        # BEGIN IMMEDIATE acquires a transaction advisory lock with PgCompat.
        conn: Any = self._pg or sqlite3.connect(self._location, timeout=15)
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            if self._pg is None:
                conn.close()

    def _read(self, conn: Any) -> tuple[Doc, int, str, int]:
        domain, number, raw = conn.execute(
            "SELECT domain, version, snapshot FROM enterprise_state WHERE singleton=1"
        ).fetchone()
        if domain != self._domain or digest(self._policy) != domain:
            raise RuntimeError("receiver policy mismatch")
        state = strict_json_loads(raw)
        tail = conn.execute(
            "SELECT number,document FROM enterprise_events ORDER BY number DESC LIMIT 1"
        ).fetchone()
        if tail is None and number == 0 and digest(state) == digest(initial()):
            return state, 0, domain, 0
        if tail is None or tail[0] != number:
            raise RuntimeError("journal tail missing")
        row = strict_json_loads(tail[1])
        event = verify_event(self._policy, row, number)
        if digest(state) != event.state_hash:
            raise RuntimeError("receiver state mismatch")
        return state, number, digest(row), event.at

    def submit(self, operation: Operation, body: Doc) -> Doc:
        request = strict_json_loads(canonicalize(body))
        with self._transaction() as conn:
            state, version, previous, last = self._read(conn)
            now = int(self._clock())
            if now < last:
                raise RuntimeError("clock went backwards")
            result = decide(self._policy, state, operation, request, now)
            unsigned = {
                "spec": "pv-enterprise-event/1",
                "domain": self._domain,
                "number": version + 1,
                "previous": previous,
                "at": now,
                "operation": operation,
                "request": request,
                "result": result,
                "state_hash": digest(state),
            }
            event = sign_document(unsigned, self._signer, signature_field="signature")
            verify_event(self._policy, event, version + 1)
            conn.execute(
                "INSERT INTO enterprise_events VALUES (?,?)",
                (version + 1, canonicalize(event).decode()),
            )
            changed = conn.execute(
                "UPDATE enterprise_state SET version=?,snapshot=? WHERE singleton=1 AND version=?",
                (version + 1, canonicalize(state).decode(), version),
            )
            if changed.rowcount != 1:
                raise RuntimeError("concurrent change")
            finished = int(self._clock())
            if finished < now or (
                result.get("admitted") and finished >= result["valid_before"]
            ):
                raise RuntimeError(
                    "authority expired during reservation or clock rollback"
                )
        return result

    def take(self, scope: str, limit: int) -> bool:
        """Replica-wide authenticated quota. The scope comes from the router."""
        with self._transaction() as conn:
            minute = int(self._clock()) // 60
            row = conn.execute(
                "SELECT bucket,hits FROM enterprise_quota WHERE scope=?", (scope,)
            ).fetchone()
            if row and minute < row[0]:
                return False
            used = row[1] if row and row[0] == minute else 0
            if used >= limit:
                return False
            conn.execute(
                "INSERT INTO enterprise_quota VALUES (?,?,?) ON CONFLICT (scope) DO UPDATE SET bucket=excluded.bucket,hits=excluded.hits",
                (scope, minute, used + 1),
            )
        return True

    def _history(
        self, conn: Any, state: Doc, number: int
    ) -> tuple[list[Doc], list[str]]:
        events = [
            strict_json_loads(row[0])
            for row in conn.execute(
                "SELECT document FROM enterprise_events ORDER BY number"
            )
        ]
        checked, hashes = replay(self._policy, events)
        if len(events) != number or digest(checked) != digest(state):
            raise RuntimeError("journal failed replay")
        return events, hashes

    def export(self, *, since: int = 0) -> tuple[Doc, list[str]]:
        with self._transaction() as conn:
            state, number, _, _ = self._read(conn)
            events, hashes = self._history(conn, state, number)
        proof = consistency_proof_for(hashes, since, len(hashes))["proof"]
        checkpoint = build_checkpoint(
            (
                json.dumps({"record_hash": h, "agent_id": self._policy.receiver})
                for h in hashes
            ),
            signer=ReceiptSigner(signer=self._signer, pq_seed_hex=""),
            version=2,
            origin=self._policy.receiver,
            now=self._clock(),
        )
        return {
            "spec": "pv-enterprise-export/1",
            "events": events,
            "checkpoint_json": json.dumps(checkpoint, sort_keys=True, allow_nan=False),
        }, proof
