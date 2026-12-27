"""What guards reported, and the signed log of it (ADR 0078).

A finding is one row while it is open: the same code about the same subject is counted on
that row, not added again. Nothing here ends a finding but ``clear``, which the server
calls for a person's signed approval.

A subject is kept as a hash and the end of its number. Every new finding and every
clearing is an event (``pv-guard-event/0.1``), chained by hash and signed with the
runtime's receipt key. Cutting off the newest events leaves a valid shorter chain: keep
``head`` elsewhere to see that.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agent_dna.pg_compat import PgCompatConnection
from agent_dna.signer_python import verify_trusted_envelope

EVENT_SPEC = "pv-guard-event/0.1"
GENESIS = "0" * 64
_DOMAIN = b"pv-guard-event/0.1\x00"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS guard_findings (
    finding_id    TEXT PRIMARY KEY,
    guard_id      TEXT NOT NULL,
    code          TEXT NOT NULL,
    kind          TEXT NOT NULL,
    parts         INTEGER NOT NULL,
    subject       TEXT NOT NULL,
    shown         TEXT NOT NULL,
    source_digest TEXT,
    first_seen    REAL NOT NULL,
    last_seen     REAL NOT NULL,
    reports       INTEGER NOT NULL,
    requests      INTEGER NOT NULL,
    cleared_at    REAL,
    cleared_as    TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS guard_findings_open
    ON guard_findings (guard_id, code, subject) WHERE cleared_at IS NULL;
CREATE INDEX IF NOT EXISTS guard_findings_subject
    ON guard_findings (subject) WHERE cleared_at IS NULL;
CREATE TABLE IF NOT EXISTS guard_reports (
    guard_id    TEXT PRIMARY KEY,
    last_report REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS guard_answers (
    guard_id TEXT NOT NULL,
    code     TEXT NOT NULL,
    requests INTEGER NOT NULL,
    last_at  REAL NOT NULL,
    PRIMARY KEY (guard_id, code)
);
CREATE TABLE IF NOT EXISTS guard_events (
    seq             INTEGER PRIMARY KEY,
    event_hash      TEXT NOT NULL UNIQUE,
    prev_event_hash TEXT NOT NULL,
    event_json      TEXT NOT NULL,
    envelope_json   TEXT
);
"""


@dataclass(frozen=True)
class Subject:
    """Whom a finding or a request is about."""

    kind: str
    value: str

    @property
    def parts(self) -> int:
        return self.value.count("|") + 1

    @property
    def key(self) -> str:
        material = json.dumps([self.kind, self.value])
        return "sha256:" + hashlib.sha256(material.encode()).hexdigest()

    @property
    def shown(self) -> str:
        """Enough to recognise an account by, not enough to pay it."""
        if self.kind == "agent":
            return f"agent {self.value}"
        parts = [p if len(p) <= 6 else f"...{p[-4:]}" for p in self.value.split("|")]
        return f"{self.kind} {'|'.join(parts)}"


@dataclass(frozen=True)
class Reported:
    code: str
    subject: Subject
    source_digest: str | None = None


@dataclass(frozen=True)
class OpenFinding:
    finding_id: str
    guard_id: str
    code: str
    first_seen: float


@dataclass(frozen=True)
class GuardState:
    last_report: float | None
    open_findings: int


def stamp(moment: float) -> str:
    return datetime.fromtimestamp(moment, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical(event: Mapping[str, Any]) -> bytes:
    return json.dumps(
        event, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def event_hash(event: Mapping[str, Any]) -> str:
    return hashlib.sha256(_DOMAIN + _canonical(event)).hexdigest()


def _marks(values: Collection[Any]) -> str:
    return ", ".join("?" * len(values))


class GuardLedger:
    """In the decision store's SQLite file or PostgreSQL, so that every server sees one
    set of findings."""

    def __init__(
        self, location: str | Path | PgCompatConnection, signer: Any = None
    ) -> None:
        self._pg = location if isinstance(location, PgCompatConnection) else None
        self.path = None if self._pg is not None else Path(str(location))
        self.signer = signer
        self._local = threading.local()
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    @property
    def _conn(self) -> Any:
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

    # ---- a guard's side ------------------------------------------------------

    def report(self, guard_id: str, findings: Sequence[Reported], now: float) -> None:
        """All of a report or none of it. An empty one says that the guard looked."""
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            for finding in findings:
                self._found(conn, guard_id, finding, now)
            conn.execute(
                "INSERT INTO guard_reports (guard_id, last_report) VALUES (?, ?) "
                "ON CONFLICT (guard_id) DO UPDATE SET last_report = excluded.last_report "
                "WHERE excluded.last_report > guard_reports.last_report",
                (guard_id, now),
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise

    def _found(self, conn: Any, guard_id: str, finding: Reported, now: float) -> None:
        subject = finding.subject
        again = conn.execute(
            "UPDATE guard_findings SET last_seen = ?, reports = reports + 1 "
            "WHERE guard_id = ? AND code = ? AND subject = ? AND cleared_at IS NULL",
            (now, guard_id, finding.code, subject.key),
        )
        if again.rowcount:
            return
        finding_id = f"gf-{secrets.token_hex(8)}"
        conn.execute(
            "INSERT INTO guard_findings (finding_id, guard_id, code, kind, parts, "
            "subject, shown, source_digest, first_seen, last_seen, reports, requests) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0)",
            (
                finding_id,
                guard_id,
                finding.code,
                subject.kind,
                subject.parts,
                subject.key,
                subject.shown,
                finding.source_digest,
                now,
                now,
            ),
        )
        self._append(
            conn,
            {
                "kind": "found",
                "finding_id": finding_id,
                "guard": guard_id,
                "code": finding.code,
                "subject": subject.key,
                "shown": subject.shown,
                "source_digest": finding.source_digest,
            },
            now,
        )

    def _append(self, conn: Any, body: Mapping[str, Any], now: float) -> None:
        head = conn.execute(
            "SELECT seq, event_hash FROM guard_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        event = {
            **body,
            "spec": EVENT_SPEC,
            "seq": 1 if head is None else int(head[0]) + 1,
            "prev_event_hash": GENESIS if head is None else str(head[1]),
            "occurred_at": stamp(now),
        }
        digest = event_hash(event)
        envelope = self.signer.sign_hash(digest).to_dict() if self.signer else None
        conn.execute(
            "INSERT INTO guard_events (seq, event_hash, prev_event_hash, event_json, "
            "envelope_json) VALUES (?, ?, ?, ?, ?)",
            (
                event["seq"],
                digest,
                event["prev_event_hash"],
                _canonical(event).decode(),
                json.dumps(envelope, sort_keys=True) if envelope else None,
            ),
        )

    # ---- the decision's side ---------------------------------------------------

    def about(self, subjects: Collection[Subject]) -> list[OpenFinding]:
        """Every open finding about any of these, oldest first."""
        rows = self._conn.execute(
            "SELECT finding_id, guard_id, code, first_seen FROM guard_findings "
            f"WHERE cleared_at IS NULL AND subject IN ({_marks(subjects)}) "
            "ORDER BY first_seen, finding_id",
            tuple(s.key for s in subjects),
        ).fetchall()
        return [OpenFinding(r[0], r[1], r[2], float(r[3])) for r in rows]

    def shapes(self) -> set[tuple[str, str, str, int]]:
        """Guard, code, kind and number of fields of the open findings."""
        rows = self._conn.execute(
            "SELECT DISTINCT guard_id, code, kind, parts FROM guard_findings "
            "WHERE cleared_at IS NULL"
        ).fetchall()
        return {(r[0], r[1], r[2], int(r[3])) for r in rows}

    def state_of(self, guard_id: str) -> GuardState:
        row = self._conn.execute(
            "SELECT (SELECT last_report FROM guard_reports WHERE guard_id = ?), "
            "(SELECT COUNT(*) FROM guard_findings WHERE guard_id = ? "
            "AND cleared_at IS NULL)",
            (guard_id, guard_id),
        ).fetchone()
        return GuardState(None if row[0] is None else float(row[0]), int(row[1]))

    def count_request(self, finding_ids: Collection[str]) -> None:
        """One more request met these findings: how a false alarm shows its price."""
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "UPDATE guard_findings SET requests = requests + 1 "
                f"WHERE finding_id IN ({_marks(finding_ids)})",
                tuple(finding_ids),
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise

    def count_answers(self, met: Collection[tuple[str, str]], now: float) -> None:
        """The same for guards that are asked: they have no findings to count on."""
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            for guard_id, code in met:
                conn.execute(
                    "INSERT INTO guard_answers (guard_id, code, requests, last_at) "
                    "VALUES (?, ?, 1, ?) ON CONFLICT (guard_id, code) DO UPDATE SET "
                    "requests = guard_answers.requests + 1, last_at = excluded.last_at",
                    (guard_id, code, now),
                )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise

    # ---- a person's side -------------------------------------------------------

    def open_among(
        self, guard_id: str, finding_ids: Collection[str]
    ) -> list[dict[str, Any]]:
        """Of these, the ones that are open: what and about whom."""
        rows = self._conn.execute(
            "SELECT finding_id, code, shown FROM guard_findings WHERE guard_id = ? "
            f"AND cleared_at IS NULL AND finding_id IN ({_marks(finding_ids)})",
            (guard_id, *finding_ids),
        ).fetchall()
        return [{"finding_id": r[0], "code": r[1], "about": r[2]} for r in rows]

    def clear(
        self,
        guard_id: str,
        finding_ids: Collection[str],
        *,
        because: str,
        approval: str,
        approvers: Sequence[str],
        now: float,
    ) -> bool:
        """End these findings, all or none. False when one of them is not open."""
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            done = conn.execute(
                "UPDATE guard_findings SET cleared_at = ?, cleared_as = ? "
                "WHERE guard_id = ? AND cleared_at IS NULL "
                f"AND finding_id IN ({_marks(finding_ids)})",
                (now, because, guard_id, *finding_ids),
            )
            if done.rowcount != len(finding_ids):
                conn.rollback()
                return False
            self._append(
                conn,
                {
                    "kind": "cleared",
                    "findings": sorted(finding_ids),
                    "guard": guard_id,
                    "because": because,
                    "approval": approval,
                    "approvers": list(approvers),
                },
                now,
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        return True

    def listed(self, *, limit: int) -> list[dict[str, Any]]:
        """Open findings, newest first, as a person sees them."""
        rows = self._conn.execute(
            "SELECT finding_id, guard_id, code, shown, source_digest, first_seen, "
            "last_seen, reports, requests FROM guard_findings WHERE cleared_at IS NULL "
            "ORDER BY first_seen DESC, finding_id LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            {
                "finding_id": r[0],
                "guard": r[1],
                "code": r[2],
                "about": r[3],
                "source_digest": r[4],
                "first_seen": stamp(float(r[5])),
                "last_seen": stamp(float(r[6])),
                "reports": r[7],
                "requests": r[8],
            }
            for r in rows
        ]

    def tally(self, guard_id: str) -> dict[str, int]:
        """How its findings ended: what an owner needs before "observe" ends."""
        rows = self._conn.execute(
            "SELECT COALESCE(cleared_as, 'open'), COUNT(*), SUM(requests) "
            "FROM guard_findings WHERE guard_id = ? GROUP BY COALESCE(cleared_as, 'open')",
            (guard_id,),
        ).fetchall()
        ended = {r[0]: int(r[1]) for r in rows}
        return {
            "open": ended.get("open", 0),
            "cleared_as_wrong": ended.get("wrong", 0),
            "cleared_as_settled": ended.get("settled", 0),
            "requests_met": sum(int(r[2]) for r in rows),
        }

    def answers(self, guard_id: str) -> dict[str, dict[str, Any]]:
        """How often a guard that is asked gave each code, or no answer."""
        rows = self._conn.execute(
            "SELECT code, requests, last_at FROM guard_answers WHERE guard_id = ? "
            "ORDER BY code",
            (guard_id,),
        ).fetchall()
        return {r[0]: {"requests": int(r[1]), "last": stamp(float(r[2]))} for r in rows}

    # ---- the log ---------------------------------------------------------------

    def head(self) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT seq, event_hash FROM guard_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return None if row is None else {"seq": int(row[0]), "event_hash": row[1]}

    def verify(self, trusted_keys: Collection[str] | None = None) -> list[str]:
        """What is wrong with the log, or an empty list. With ``trusted_keys`` every
        event also needs a valid signature by one of them."""
        problems: list[str] = []
        before = GENESIS
        rows = self._conn.execute(
            "SELECT seq, event_hash, prev_event_hash, event_json, envelope_json "
            "FROM guard_events ORDER BY seq"
        ).fetchall()
        for expected, (seq, digest, prev, body, envelope) in enumerate(rows, 1):
            event = json.loads(body)
            if int(seq) != expected or event.get("seq") != expected:
                problems.append(f"event {seq}: out of sequence")
            if prev != before or event.get("prev_event_hash") != before:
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
            before = digest
        return problems
