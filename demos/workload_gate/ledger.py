"""One fenced scheduler, one durable snapshot and one independent append witness."""

from __future__ import annotations

import fcntl
import secrets
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

from nacl.signing import SigningKey

from agent_dna.authority_v01 import canonicalize, encode_public_key, strict_json_loads
from agent_dna.enterprise.protocol import digest

from .protocol import ZERO, Doc, Policy, check, now_ms, require, seal, sha
from .witness import ZERO_HASH, Remote


def initial() -> Doc:
    return {
        "jobs": {},
        "spent": {"root": ZERO.model_dump()},
        "used": {},
        "datasets": {},
        "outbox": {},
    }


class Ledger:
    """Single owner. Reconcile an interrupted external append before re-opening."""

    def __init__(self, path: Path, policy: Policy, key: SigningKey, witness: Remote):
        self.domain = digest(policy)
        require(
            encode_public_key(key) == policy.broker
            and self.domain == digest(witness.policy),
            "pin",
        )
        self.key = key
        self.witness = witness
        self.policy = policy
        self._lock = path.with_suffix(path.suffix + ".lock").open("a+b")
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.conn.executescript("""
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS workload_state (id INTEGER PRIMARY KEY, domain TEXT NOT NULL, body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS workload_history (seq INTEGER PRIMARY KEY, record BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS workload_blobs (hash TEXT PRIMARY KEY, data BLOB NOT NULL);
            """)
            self.conn.execute(
                "INSERT OR IGNORE INTO workload_state VALUES (1,?,?)",
                (self.domain, canonicalize(initial())),
            )
            self.seq = 0
            self.head: Doc | None = None
            self.last = 0
            self._resume()
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        self.conn.close()
        self._lock.close()

    def history(self) -> list[Doc]:
        return [
            strict_json_loads(x[0])
            for x in self.conn.execute(
                "SELECT record FROM workload_history ORDER BY seq"
            )
        ]

    def _resume(self) -> None:
        for item in self.history():
            head = item["head"]
            check(head, self.policy.broker)
            check(item["anchor"], self.policy.witness)
            require(
                head["seq"] == self.seq + 1
                and head["prev"] == self.previous
                and head["domain"] == self.domain
                and head["event"] == digest(item["event"])
                and digest(item["anchor"]["head"]) == digest(head),
                "invalid_history",
            )
            require(item["event"]["at"] >= self.last, "clock_rollback")
            self.seq += 1
            self.head = head
            self.last = item["event"]["at"]
        self.witness.attest(self.head)
        self.read()

    @property
    def previous(self) -> str:
        return self.head["event"] if self.head else ZERO_HASH

    def read(self) -> Doc:
        domain, raw = self.conn.execute(
            "SELECT domain,body FROM workload_state WHERE id=1"
        ).fetchone()
        require(domain == self.domain == digest(self.policy), "policy_changed")
        tail = self.conn.execute(
            "SELECT seq,record FROM workload_history ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if tail is None:
            require(not self.seq and raw == canonicalize(initial()), "missing_history")
        else:
            rec = strict_json_loads(tail[1])
            require(
                tail[0] == self.seq
                and digest(rec["head"]) == digest(self.head)
                and digest(rec["event"]) == self.previous
                and rec["event"]["snapshot"] == sha(raw),
                "corrupt_snapshot",
            )
        require(now_ms() >= self.last, "clock_rollback")
        return strict_json_loads(raw)

    def blob(self, data: bytes) -> str:
        h = sha(data)
        self.conn.execute(
            "INSERT OR IGNORE INTO workload_blobs VALUES (?,?)", (h, data)
        )
        require(self.get(h) == data, "blob_conflict")
        return h

    def get(self, h: str) -> bytes:
        value: bytes = self.conn.execute(
            "SELECT data FROM workload_blobs WHERE hash=?", (h,)
        ).fetchone()[0]
        require(sha(value) == h, "corrupt_blob")
        return value

    def record(
        self,
        state: Doc,
        kind: str,
        reference: str,
        before_commit: Callable[[], None] | None = None,
        **fields: Any,
    ) -> None:
        at = now_ms()
        if (
            kind == "admitted"
            and fields["request"]["ticket"]["action"]["kind"] == "launch"
        ):
            state["jobs"][reference]["admitted"] = at
        raw = canonicalize(state)
        event = {
            "at": at,
            "receipt_id": secrets.token_hex(16),
            "kind": kind,
            "ref": reference,
            "snapshot": sha(raw),
            "used": state["spent"]["root"],
            **fields,
        }
        require(event["at"] >= self.last, "clock_rollback")
        if "request" in fields:
            ticket = fields["request"]["ticket"]
            require(
                ticket["issued"] <= event["at"] < ticket["expires"], "stale_request"
            )
        # Include the previous digest in the event as well as the signed header.
        event.update(previous=self.previous, domain=self.domain, seq=self.seq + 1)
        head = seal(
            self.key,
            dict(
                spec="pv-workload-head/1",
                domain=self.domain,
                seq=self.seq + 1,
                prev=self.previous,
                event=digest(event),
            ),
        )
        anchor = self.witness.attest(head, append=True)
        record = {"head": head, "event": event, "anchor": anchor}
        self.conn.execute(
            "INSERT INTO workload_history VALUES (?,?)",
            (self.seq + 1, canonicalize(record)),
        )
        self.conn.execute("UPDATE workload_state SET body=? WHERE id=1", (raw,))
        if before_commit:
            before_commit()
        self.conn.commit()
        self.head = head
        self.seq += 1
        self.last = event["at"]

    def export(self) -> Doc:
        self.read()
        return {
            "spec": "pv-workload-log/1",
            "domain": self.domain,
            "records": self.history(),
            "latest": self.witness.attest(self.head),
        }
