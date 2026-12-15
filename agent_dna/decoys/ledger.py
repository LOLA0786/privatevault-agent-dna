"""Decoy incidents: chained, signed events beside the decision store.

Every touch that matters is an event (``pv-decoy-event/0.1``), chained by
hash, signed with the runtime's receipt key like channel events, and timed
to the microsecond:

* ``decide``: a decide carried a decoy; it was refused and its agent
  suspended. Written before the record is sealed, so an incident is never
  without its first event.
* ``sealed``: the record that refusal was sealed as.
* ``sighting``: a decoy was seen in use outside the decide path, where
  PrivateVault blocks nothing: the payout simulator received a decoy key, or
  the bank's mail, SMS or payment systems saw a decoy contact detail.
  Carries what was seen (for a payout: its destination account, whose holder
  is not verified), with any planted value in it redacted, and any bank
  logins to lock, which wait for a person.
* ``skip``: a quiet agent's action on a decoy was stopped. Not an incident.

Touches join one incident when they share any link seen in the last day: a
planted place, an agent, a credential, a client address, a destination
account or an execution. Each touch refreshes its links, so an attack that goes on for
days stays one incident with a timeline.

``verify`` checks the chain and, given the runtime's public keys, every
signature. Deleting the newest events leaves a valid shorter chain: keep
``head()`` somewhere else (the SIEM) to catch that.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time
from collections.abc import Collection, Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agent_dna.pg_compat import PgCompatConnection
from agent_dna.signer_python import verify_trusted_envelope

EVENT_SPEC = "pv-decoy-event/0.1"
GENESIS = "0" * 64
_DOMAIN = b"pv-decoy-event/0.1\x00"
JOIN_WINDOW_SECONDS = 86_400
QUIET_WINDOW_SECONDS = 3_600
SIGHTING_MEMORY_SECONDS = 7 * 86_400  # a sighting id is refused again for a week
SIGHTING_LEASE_SECONDS = 60  # a stored sighting being checked is not taken twice
MAX_DETAIL_BYTES = 16_384
RESERVED = frozenset({"spec", "seq", "prev_event_hash", "kind", "occurred_at"})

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
CREATE TABLE IF NOT EXISTS decoy_links (
    link        TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    last_seen   REAL NOT NULL,
    PRIMARY KEY (link, incident_id)
);
CREATE INDEX IF NOT EXISTS decoy_links_seen ON decoy_links (link, last_seen);
CREATE TABLE IF NOT EXISTS decoy_quiet (
    agent_id    TEXT NOT NULL,
    stopped_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS decoy_quiet_agent ON decoy_quiet (agent_id, stopped_at);
CREATE TABLE IF NOT EXISTS decoy_sightings (
    reporter    TEXT NOT NULL,
    sighting_id TEXT NOT NULL,
    received_at REAL NOT NULL,
    PRIMARY KEY (reporter, sighting_id)
);
CREATE INDEX IF NOT EXISTS decoy_sightings_age ON decoy_sightings (received_at);
CREATE TABLE IF NOT EXISTS decoy_sighting_outbox (
    reporter    TEXT NOT NULL,
    sighting_id TEXT NOT NULL,
    received_at REAL NOT NULL,
    body        TEXT NOT NULL,
    lease_until REAL NOT NULL DEFAULT 0,
    tries       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (reporter, sighting_id)
);
CREATE INDEX IF NOT EXISTS decoy_sighting_outbox_age
    ON decoy_sighting_outbox (received_at);
"""


def canonical(event: Mapping[str, Any]) -> bytes:
    return json.dumps(
        event, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def event_hash(event: Mapping[str, Any]) -> str:
    return hashlib.sha256(_DOMAIN + canonical(event)).hexdigest()


def _rfc3339(moment: float) -> str:
    """UTC to the microsecond: an incident is read as a timeline, and two
    events in one millisecond must still sort in the order they happened."""
    return datetime.fromtimestamp(moment, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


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

    def open_incident(self, links: Iterable[str], *, now: float | None = None) -> str:
        """The incident these links belong to: the most recent one that saw
        any of them in the last day, else a new one. Refreshes every link."""
        moment = time.time() if now is None else now
        keys = sorted({link for link in links if link})
        if not keys:
            raise ValueError("an incident needs at least one link")
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            incident = None
            newest = -1.0
            for key in keys:
                row = conn.execute(
                    "SELECT incident_id, last_seen FROM decoy_links WHERE link = ? "
                    "AND last_seen >= ? ORDER BY last_seen DESC LIMIT 1",
                    (key, moment - JOIN_WINDOW_SECONDS),
                ).fetchone()
                if row is not None and float(row[1]) > newest:
                    incident, newest = str(row[0]), float(row[1])
            if incident is None:
                incident = f"inc-{secrets.token_hex(8)}"
                conn.execute(
                    "INSERT INTO decoy_incidents (incident_id, opened_at) VALUES (?, ?)",
                    (incident, moment),
                )
            for key in keys:
                conn.execute(
                    "INSERT INTO decoy_links (link, incident_id, last_seen) "
                    "VALUES (?, ?, ?) ON CONFLICT (link, incident_id) "
                    "DO UPDATE SET last_seen = excluded.last_seen",
                    (key, incident, moment),
                )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return incident

    def append(
        self,
        kind: str,
        body: Mapping[str, Any],
        *,
        now: float | None = None,
        sighting: tuple[str, str] | None = None,
    ) -> dict[str, Any]:
        """Chain and sign one event. The chain's own fields are set last, so
        nothing in ``body`` can stand in for them. ``sighting`` (reporter,
        sighting id) lets that stored sighting go in the same write, so a
        sighting is recorded once even if its check is run again."""
        if RESERVED & set(body):
            raise ValueError(f"{sorted(RESERVED & set(body))} are set by the ledger")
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
                **body,
                "spec": EVENT_SPEC,
                "seq": seq,
                "prev_event_hash": prev,
                "kind": kind,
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
            if sighting is not None:
                conn.execute(
                    "DELETE FROM decoy_sighting_outbox WHERE reporter = ? "
                    "AND sighting_id = ?",
                    sighting,
                )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return {**event, "event_hash": digest, "signed": envelope is not None}

    def note_quiet(self, agent_id: str, *, now: float | None = None) -> int:
        """Record one quiet stop; how many this agent had in the last hour."""
        moment = time.time() if now is None else now
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "DELETE FROM decoy_quiet WHERE agent_id = ? AND stopped_at <= ?",
                (agent_id, moment - QUIET_WINDOW_SECONDS),
            )
            conn.execute(
                "INSERT INTO decoy_quiet (agent_id, stopped_at) VALUES (?, ?)",
                (agent_id, moment),
            )
            row = conn.execute(
                "SELECT COUNT(*) FROM decoy_quiet WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return int(row[0])

    def accept_sighting(
        self,
        reporter: str,
        sighting_id: str,
        body: Mapping[str, Any],
        *,
        now: float | None = None,
    ) -> bool:
        """Store a sighting before it is answered: its id, remembered for a
        week so a sighting sent twice is recorded once, and the sighting
        itself, kept until it has been checked (``lease_sightings``,
        ``finish_sighting``). Both or neither. False for an id already
        seen; an exception when nothing could be stored."""
        moment = time.time() if now is None else now
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "DELETE FROM decoy_sightings WHERE received_at < ?",
                (moment - SIGHTING_MEMORY_SECONDS,),
            )
            conn.execute(
                "INSERT INTO decoy_sightings (reporter, sighting_id, received_at) "
                "VALUES (?, ?, ?)",
                (reporter, sighting_id, moment),
            )
            conn.execute(
                "INSERT INTO decoy_sighting_outbox "
                "(reporter, sighting_id, received_at, body) VALUES (?, ?, ?, ?)",
                (reporter, sighting_id, moment, json.dumps(dict(body))),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()
            return False
        except Exception:
            conn.rollback()
            raise
        return True

    def lease_sightings(
        self, *, now: float | None = None, limit: int = 100
    ) -> list[tuple[str, str, dict[str, Any]]]:
        """Stored sightings not yet checked, oldest first, each taken for
        ``SIGHTING_LEASE_SECONDS``: one that is not finished in that time
        (its check failed, or the process died) is taken again later."""
        moment = time.time() if now is None else now
        conn = self._conn
        rows = conn.execute(
            "SELECT reporter, sighting_id, body FROM decoy_sighting_outbox "
            "WHERE lease_until <= ? ORDER BY received_at LIMIT ?",
            (moment, limit),
        ).fetchall()
        taken = []
        for reporter, sighting_id, body in rows:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = conn.execute(
                    "UPDATE decoy_sighting_outbox SET lease_until = ?, "
                    "tries = tries + 1 WHERE reporter = ? AND sighting_id = ? "
                    "AND lease_until <= ?",
                    (moment + SIGHTING_LEASE_SECONDS, reporter, sighting_id, moment),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            if cursor.rowcount == 1:
                taken.append((reporter, sighting_id, json.loads(body)))
        return taken

    def finish_sighting(self, reporter: str, sighting_id: str) -> None:
        """A stored sighting has been checked (and recorded if it held a
        planted value): it is no longer kept. Its id is still remembered."""
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "DELETE FROM decoy_sighting_outbox WHERE reporter = ? "
                "AND sighting_id = ?",
                (reporter, sighting_id),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    def waiting_sightings(self) -> int:
        """How many stored sightings have not been checked yet."""
        row = self._conn.execute(
            "SELECT COUNT(*) FROM decoy_sighting_outbox"
        ).fetchone()
        return int(row[0])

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

    def known(self, incident_id: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM decoy_incidents WHERE incident_id = ?", (incident_id,)
        ).fetchone()
        return row is not None

    def head(self) -> dict[str, Any] | None:
        """The newest event: keep it elsewhere to catch the newest events
        being deleted later."""
        row = self._conn.execute(
            "SELECT seq, event_hash, envelope_json FROM decoy_events "
            "ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        return {
            "seq": int(row[0]),
            "event_hash": row[1],
            "envelope": json.loads(row[2]) if row[2] else None,
        }

    def verify(self, trusted_keys: Collection[str] | None = None) -> list[str]:
        """Problems with the chain, or an empty list. With ``trusted_keys``
        (the runtime's public keys), every event must also carry a valid
        signature from one of them: recomputing the hashes after an edit
        is then not enough."""
        problems: list[str] = []
        prev = GENESIS
        rows = self._conn.execute(
            "SELECT seq, event_hash, prev_event_hash, event_json, envelope_json "
            "FROM decoy_events ORDER BY seq"
        ).fetchall()
        for expected, (seq, digest, prev_hash, body, envelope) in enumerate(rows, 1):
            event = json.loads(body)
            if int(seq) != expected or event.get("seq") != expected:
                problems.append(f"event {seq}: out of sequence")
            if prev_hash != prev or event.get("prev_event_hash") != prev:
                problems.append(f"event {seq}: does not follow the one before")
            if event_hash(event) != digest:
                problems.append(f"event {seq}: hash does not match its contents")
            if trusted_keys is not None and not (
                envelope
                and verify_trusted_envelope(
                    json.loads(envelope), digest, trusted_keys=trusted_keys
                )
            ):
                problems.append(f"event {seq}: no valid signature from a trusted key")
            prev = digest
        return problems
