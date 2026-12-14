"""Decoy incidents: chained, signed events beside the decision store.

Every touch that matters is an event (``pv-decoy-event/0.1``), chained by
hash and signed with the runtime's receipt key, like channel events:

* ``decide``: a decide carried a decoy; it was blocked and its agent
  suspended. Links the sealed decision record.
* ``sighting``: a decoy was seen in use outside the decide path: the payout
  simulator received a decoy key, or the bank's mail, SMS or payment
  systems saw a decoy contact detail. Carries what was seen (for a payout:
  the beneficiary the attacker tried to pay) and any bank logins to lock,
  which wait for a person.
* ``skip``: a quiet agent's action on a decoy was stopped. Not an incident.

Events about the same planted value within a day join one incident, so a
leak used by several credentials, or a payout key tried many times, is one
incident with a timeline rather than many.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from agent_dna.decoys.registry import Hit
from agent_dna.pg_compat import PgCompatConnection

EVENT_SPEC = "pv-decoy-event/0.1"
GENESIS = "0" * 64
_DOMAIN = b"pv-decoy-event/0.1\x00"
JOIN_WINDOW_SECONDS = 86_400
MAX_DETAIL_BYTES = 16_384

_SCHEMA = """
CREATE TABLE IF NOT EXISTS decoy_events (
    seq             INTEGER PRIMARY KEY,
    event_hash      TEXT NOT NULL UNIQUE,
    prev_event_hash TEXT NOT NULL,
    kind            TEXT NOT NULL,
    incident_id     TEXT,
    event_json      TEXT NOT NULL,
    envelope_json   TEXT,
    occurred_at     REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS decoy_events_incident ON decoy_events (incident_id);
CREATE TABLE IF NOT EXISTS decoy_incidents (
    incident_id TEXT PRIMARY KEY,
    opened_at   REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS decoy_placements (
    placement   TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    opened_at   REAL NOT NULL,
    PRIMARY KEY (placement, incident_id)
);
"""


def canonical(event: Mapping[str, Any]) -> bytes:
    return json.dumps(
        event, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def event_hash(event: Mapping[str, Any]) -> str:
    return hashlib.sha256(_DOMAIN + canonical(event)).hexdigest()


def _rfc3339(moment: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment))


def _place(hit: Hit) -> str:
    return f"{hit.decoy.store}\x1f{hit.decoy.placement}"


def bounded_detail(detail: Any) -> dict[str, Any]:
    """What a sighting may carry: a JSON object, at most 16 KiB."""
    if detail is None:
        return {}
    if not isinstance(detail, Mapping):
        raise ValueError("detail must be a JSON object")
    if len(canonical(detail)) > MAX_DETAIL_BYTES:
        raise ValueError(f"detail is larger than {MAX_DETAIL_BYTES} bytes")
    return dict(detail)


class DecoyLedger:
    """Incident events, in the decision store's SQLite file or PostgreSQL."""

    def __init__(
        self, location: str | Path | PgCompatConnection, signer: Any = None
    ) -> None:
        self._pg = location if isinstance(location, PgCompatConnection) else None
        self.path = None if self._pg is not None else Path(str(location))
        self.signer = signer  # ReceiptSigner-compatible (sign_hash), or None
        self._local = threading.local()
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    @property
    def _conn(self) -> Any:  # sqlite3.Connection or PgCompatConnection
        if self._pg is not None:
            return self._pg
        conn = getattr(self._local, "conn", None)
        if conn is None:
            assert self.path is not None
            conn = sqlite3.connect(self.path, timeout=30)
            conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn = conn
        return conn

    def close(self) -> None:
        if self._pg is not None:  # the pool belongs to the decision store
            self._pg.rollback()
            return
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    # ---- writes ------------------------------------------------------------

    def open_incident(self, hits: Iterable[Hit], *, now: float | None = None) -> str:
        """The incident these hits belong to: one already open for any of
        their placements in the last day, else a new one."""
        moment = time.time() if now is None else now
        places = sorted({_place(h) for h in hits})
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            incident = None
            for place in places:
                row = conn.execute(
                    "SELECT incident_id FROM decoy_placements WHERE placement = ? "
                    "AND opened_at >= ? ORDER BY opened_at DESC LIMIT 1",
                    (place, moment - JOIN_WINDOW_SECONDS),
                ).fetchone()
                if row is not None:
                    incident = str(row[0])
                    break
            if incident is None:
                incident = f"inc-{secrets.token_hex(8)}"
                conn.execute(
                    "INSERT INTO decoy_incidents (incident_id, opened_at) VALUES (?, ?)",
                    (incident, moment),
                )
            for place in places:
                conn.execute(
                    "INSERT INTO decoy_placements (placement, incident_id, opened_at) "
                    "VALUES (?, ?, ?) ON CONFLICT (placement, incident_id) DO NOTHING",
                    (place, incident, moment),
                )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return incident

    def append(
        self, kind: str, body: Mapping[str, Any], *, now: float | None = None
    ) -> dict[str, Any]:
        """Chain and sign one event."""
        moment = time.time() if now is None else now
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            head = conn.execute(
                "SELECT seq, event_hash FROM decoy_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq = 1 if head is None else int(head[0]) + 1
            prev = GENESIS if head is None else str(head[1])
            event = {
                "spec": EVENT_SPEC,
                "seq": seq,
                "prev_event_hash": prev,
                "kind": kind,
                **body,
                "occurred_at": _rfc3339(moment),
            }
            digest = event_hash(event)
            envelope = (
                self.signer.sign_hash(digest).to_dict()
                if self.signer is not None
                else None
            )
            conn.execute(
                "INSERT INTO decoy_events (seq, event_hash, prev_event_hash, kind, "
                "incident_id, event_json, envelope_json, occurred_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    seq,
                    digest,
                    prev,
                    kind,
                    body.get("incident_id"),
                    canonical(event).decode("utf-8"),
                    json.dumps(envelope, sort_keys=True) if envelope else None,
                    moment,
                ),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return {**event, "event_hash": digest, "signed": envelope is not None}

    # ---- reads -------------------------------------------------------------

    def _rows(self, sql: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
        rows = self._conn.execute(sql, params).fetchall()
        out = []
        for row in rows:
            event = json.loads(row[0])
            event["event_hash"] = row[1]
            event["envelope"] = json.loads(row[2]) if row[2] else None
            out.append(event)
        return out

    def events(self, incident_id: str) -> list[dict[str, Any]]:
        return self._rows(
            "SELECT event_json, event_hash, envelope_json FROM decoy_events "
            "WHERE incident_id = ? ORDER BY seq",
            (incident_id,),
        )

    def incidents(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """Newest first: id, when it opened, and how many events it has."""
        rows = self._conn.execute(
            "SELECT i.incident_id, i.opened_at, COUNT(e.seq) FROM decoy_incidents i "
            "LEFT JOIN decoy_events e ON e.incident_id = i.incident_id "
            "GROUP BY i.incident_id, i.opened_at ORDER BY i.opened_at DESC LIMIT ?",
            (max(1, min(limit, 1000)),),
        ).fetchall()
        return [
            {"incident_id": r[0], "opened_at": _rfc3339(float(r[1])), "events": r[2]}
            for r in rows
        ]

    def opened_at(self, incident_id: str) -> float | None:
        row = self._conn.execute(
            "SELECT opened_at FROM decoy_incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
        return None if row is None else float(row[0])

    def verify(self) -> list[str]:
        """Problems with the chain, or an empty list."""
        problems: list[str] = []
        prev = GENESIS
        rows = self._conn.execute(
            "SELECT seq, event_hash, prev_event_hash, event_json FROM decoy_events "
            "ORDER BY seq"
        ).fetchall()
        for expected, (seq, digest, prev_hash, body) in enumerate(rows, start=1):
            event = json.loads(body)
            if int(seq) != expected or event.get("seq") != expected:
                problems.append(f"event {seq}: out of sequence")
            if prev_hash != prev or event.get("prev_event_hash") != prev:
                problems.append(f"event {seq}: does not follow the one before")
            if event_hash(event) != digest:
                problems.append(f"event {seq}: hash does not match its contents")
            prev = digest
        return problems
