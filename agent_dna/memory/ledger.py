"""The texts agents keep, and the signed log that says what they are (ADR 0079).

The log is the truth: every write, deletion and erasure is an event
(``pv-memory-event/0.1``), chained by hash and signed with the runtime's receipt key. It
holds names and digests, never a text. A server checks the whole log when it starts and
then each event that comes after, and remembers the newest one of every entry. The texts
lie beside it in a table that has no say: a text whose digest is not the one in the log is
given to nobody.

Cutting off the newest events while no server runs leaves a valid shorter log: keep
``head`` elsewhere to see that.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agent_dna.memory.rules import EntryRule, rule_for
from agent_dna.pg_compat import PgCompatConnection
from agent_dna.signer_python import verify_trusted_envelope

EVENT_SPEC = "pv-memory-event/0.1"
GENESIS = "0" * 64
_EVENT_DOMAIN = b"pv-memory-event/0.1\x00"
_TEXT_DOMAIN = b"pv-memory-text/0.1\x00"
# Between the check of a write and its seal. A server that died does not block longer.
CLAIM_SECONDS = 30
_SECONDS_A_DAY = 86400

_SCHEMA = """
CREATE TABLE IF NOT EXISTS memory_events (
    seq             INTEGER PRIMARY KEY,
    event_hash      TEXT NOT NULL UNIQUE,
    prev_event_hash TEXT NOT NULL,
    event_json      TEXT NOT NULL,
    envelope_json   TEXT
);
CREATE TABLE IF NOT EXISTS memory_texts (
    channel TEXT NOT NULL,
    entry   TEXT NOT NULL,
    content TEXT NOT NULL,
    PRIMARY KEY (channel, entry)
);
CREATE TABLE IF NOT EXISTS memory_claims (
    channel    TEXT NOT NULL,
    entry      TEXT NOT NULL,
    holder     TEXT NOT NULL,
    good_until REAL NOT NULL,
    PRIMARY KEY (channel, entry)
);
"""


class MemoryTamperedError(Exception):
    """A text, or the log, is not what this runtime wrote."""


@dataclass(frozen=True)
class Head:
    """The newest event of one entry."""

    version: int
    digest: str | None  # None: deleted
    by: str
    at: str
    keep_until: str | None


@dataclass(frozen=True)
class Entry:
    """What is there now. ``text`` is None for nothing, also after a deletion."""

    version: int
    text: str | None
    head: Head | None

    def shown(self, name: str) -> dict[str, Any]:
        kept = self.head if self.text is not None else None
        return {
            "entry": name,
            "text": self.text,
            "version": self.version,
            "by": kept.by if kept else None,
            "at": kept.at if kept else None,
        }


def stamp(moment: float) -> str:
    return datetime.fromtimestamp(moment, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def text_digest(text: str) -> str:
    return hashlib.sha256(_TEXT_DOMAIN + text.encode("utf-8")).hexdigest()


def _canonical(event: Mapping[str, Any]) -> bytes:
    return json.dumps(
        event, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def event_hash(event: Mapping[str, Any]) -> str:
    return hashlib.sha256(_EVENT_DOMAIN + _canonical(event)).hexdigest()


def event_problem(
    item: Mapping[str, Any], seq: int, before: str, trusted_keys: Collection[str]
) -> str | None:
    """What is wrong with an event as the log's next one. Without ``trusted_keys`` its
    signature is not looked at: the runtime signs nothing then."""
    event, envelope = item["event"], item["envelope"]
    if event.get("seq") != seq:
        return f"event {seq} is missing"
    if event.get("prev_event_hash") != before:
        return f"event {seq} does not follow the one before"
    if event.get("spec") != EVENT_SPEC or event_hash(event) != item["event_hash"]:
        return f"event {seq} was changed"
    if trusted_keys and not (
        envelope
        and verify_trusted_envelope(
            envelope, item["event_hash"], trusted_keys=trusted_keys
        )
    ):
        return f"event {seq} is not signed by a key that this server trusts"
    return None


class MemoryLedger:
    """In the decision store's SQLite file or PostgreSQL, so that every server sees one
    memory."""

    def __init__(
        self,
        location: str | Path | PgCompatConnection,
        signer: Any = None,
        trusted_keys: Collection[str] = (),
    ) -> None:
        self._pg = location if isinstance(location, PgCompatConnection) else None
        self.path = None if self._pg is not None else Path(str(location))
        self.signer = signer
        own = {signer.public_key} if signer is not None else set()
        self.trusted_keys = frozenset(own | set(trusted_keys)) if own else frozenset()
        self._local = threading.local()
        self._lock = threading.RLock()
        self._heads: dict[tuple[str, str], Head] = {}
        self._seen = (0, GENESIS)
        self._broken: str | None = None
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

    # ---- the log, as this server knows it --------------------------------------

    def catch_up(self) -> None:
        """Take in the events since the last look. The last known one has to be there
        still. Never called between an event of ours and its commit."""
        with self._lock:
            seq, before = self._seen
        # Outside the lock: a thread with the lock must not wait for a connection.
        rows = self._conn.execute(
            "SELECT seq, event_hash, event_json, envelope_json FROM memory_events "
            "WHERE seq >= ? ORDER BY seq",
            (seq,),
        ).fetchall()
        with self._lock:
            if self._broken is None:
                if seq == 0 or [tuple(r[:2]) for r in rows[:1]] == [(seq, before)]:
                    self._broken = self._take_in(rows)
                else:
                    self._broken = f"event {seq} is gone, or another one"
            if self._broken is not None:
                raise MemoryTamperedError(f"the memory's log: {self._broken}")

    def _take_in(self, rows: Sequence[Sequence[Any]]) -> str | None:
        for row in rows:
            seq, before = self._seen
            if int(row[0]) <= seq:  # another thread was here first
                continue
            try:
                item = _exported(row)
                event = item["event"]
                if problem := event_problem(item, seq + 1, before, self.trusted_keys):
                    return problem
                self._heads[event["channel"], event["entry"]] = Head(
                    version=event["version"],
                    digest=event["text_digest"],
                    by=event["by"],
                    at=event["occurred_at"],
                    keep_until=event["keep_until"],
                )
            except (ValueError, KeyError, TypeError, AttributeError):
                return f"event {seq + 1} cannot be read"
            self._seen = (seq + 1, item["event_hash"])
        return None

    def head(self) -> dict[str, Any]:
        with self._lock:
            return {"seq": self._seen[0], "event_hash": self._seen[1]}

    def _head_of(self, channel: str, entry: str) -> Head | None:
        with self._lock:
            return self._heads.get((channel, entry))

    def _live(self, channel: str, now: float) -> dict[str, Head]:
        with self._lock:
            return {
                name: head
                for (where, name), head in self._heads.items()
                if where == channel and _is_live(head, now)
            }

    # ---- reading -----------------------------------------------------------------

    def current(self, channel: str, entry: str, now: float) -> Entry:
        """The text, if it is the one that the log names."""
        while True:
            self.catch_up()
            head = self._head_of(channel, entry)
            if head is None or not _is_live(head, now):
                return Entry(head.version if head else 0, None, head)
            row = self._conn.execute(
                "SELECT content FROM memory_texts WHERE channel = ? AND entry = ?",
                (channel, entry),
            ).fetchone()
            if row is not None and text_digest(row[0]) == head.digest:
                return Entry(head.version, row[0], head)
            self.catch_up()
            if self._head_of(channel, entry) == head:
                raise MemoryTamperedError(
                    f"{entry!r} is not what was written on {head.at}"
                )
            # Another server has written in between: look again.

    def listed(self, channel: str, prefix: str, now: float) -> list[dict[str, Any]]:
        self.catch_up()
        return [
            {"entry": name, "version": head.version, "by": head.by, "at": head.at}
            for name, head in sorted(self._live(channel, now).items())
            if name.startswith(prefix)
        ]

    def count(
        self, channel: str, rules: Mapping[str, EntryRule], rule: EntryRule, now: float
    ) -> int:
        """How many entries this line of the file has now."""
        return sum(rule_for(rules, name) is rule for name in self._live(channel, now))

    # ---- writing -----------------------------------------------------------------

    def claim(
        self, channel: str, entry: str, *, version: int, holder: str, now: float
    ) -> bool:
        """Before the seal: this write and no other may follow ``version``."""
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            self.catch_up()
            head = self._head_of(channel, entry)
            taken = conn.execute(
                "SELECT 1 FROM memory_claims WHERE channel = ? AND entry = ? "
                "AND good_until > ?",
                (channel, entry, now),
            ).fetchone()
            if taken is not None or (head.version if head else 0) != version:
                conn.rollback()
                return False
            conn.execute(
                "INSERT INTO memory_claims (channel, entry, holder, good_until) "
                "VALUES (?, ?, ?, ?) ON CONFLICT (channel, entry) DO UPDATE SET "
                "holder = excluded.holder, good_until = excluded.good_until",
                (channel, entry, holder, now + CLAIM_SECONDS),
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        return True

    def release(self, holder: str) -> None:
        conn = self._conn
        conn.execute("DELETE FROM memory_claims WHERE holder = ?", (holder,))
        conn.commit()

    def write(
        self,
        channel: str,
        entry: str,
        text: str | None,
        *,
        by: str,
        holder: str,
        record_hash: str,
        approvers: Sequence[str],
        keep_days: int | None,
        now: float,
    ) -> dict[str, Any]:
        """After the seal: the text and its event, both or neither."""
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            self.catch_up()
            claimed = conn.execute(
                "DELETE FROM memory_claims WHERE channel = ? AND entry = ? "
                "AND holder = ?",
                (channel, entry, holder),
            )
            if claimed.rowcount != 1:
                raise MemoryTamperedError(
                    f"{entry!r} was not written: this write took over {CLAIM_SECONDS} "
                    "seconds, and another one may have come first"
                )
            until = now + keep_days * _SECONDS_A_DAY if keep_days else None
            event = self._change(
                conn,
                channel,
                entry,
                text,
                kind="delete" if text is None else "write",
                by=by,
                now=now,
                keep_until=stamp(until) if until and text is not None else None,
                record_hash=record_hash,
                approvers=list(approvers),
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        self.catch_up()
        return {"entry": entry, "version": event["version"], "at": event["occurred_at"]}

    def erase(self, channel: str, entry: str, *, by: str, now: float) -> bool:
        """End an entry without its owner: for a request to delete personal data, or for
        a text that was changed in the database. The log keeps the digest."""
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            self.catch_up()
            head = self._head_of(channel, entry)
            if head is None or head.digest is None:
                conn.rollback()
                return False
            self._change(conn, channel, entry, None, kind="erase", by=by, now=now)
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        self.catch_up()
        return True

    def sweep(self, now: float | None = None) -> int:
        """Delete the texts whose time is over. Nobody could read them any more."""
        moment = time.time() if now is None else now
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            self.catch_up()
            with self._lock:
                over = [
                    key
                    for key, head in self._heads.items()
                    if head.digest is not None and not _is_live(head, moment)
                ]
            for channel, entry in over:
                self._change(
                    conn,
                    channel,
                    entry,
                    None,
                    kind="expire",
                    by="keep_days",
                    now=moment,
                )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        self.catch_up()
        return len(over)

    def _change(
        self,
        conn: Any,
        channel: str,
        entry: str,
        text: str | None,
        *,
        kind: str,
        by: str,
        now: float,
        **more: Any,
    ) -> dict[str, Any]:
        """One event at the end of the log and its text, inside the caller's
        transaction, which has just caught up."""
        last = conn.execute(
            "SELECT seq, event_hash FROM memory_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        head = self._head_of(channel, entry)
        version = (head.version if head else 0) + 1
        event = {
            "keep_until": None,
            "record_hash": None,
            "approvers": [],
            **more,
            "spec": EVENT_SPEC,
            "seq": 1 if last is None else int(last[0]) + 1,
            "prev_event_hash": GENESIS if last is None else str(last[1]),
            "kind": kind,
            "channel": channel,
            "entry": entry,
            "version": version,
            "text_digest": None if text is None else text_digest(text),
            "replaces": head.digest if head else None,
            "by": by,
            "occurred_at": stamp(now),
        }
        digest = event_hash(event)
        envelope = self.signer.sign_hash(digest).to_dict() if self.signer else None
        conn.execute(
            "INSERT INTO memory_events (seq, event_hash, prev_event_hash, event_json, "
            "envelope_json) VALUES (?, ?, ?, ?, ?)",
            (
                event["seq"],
                digest,
                event["prev_event_hash"],
                _canonical(event).decode(),
                json.dumps(envelope, sort_keys=True) if envelope else None,
            ),
        )
        conn.execute(
            "DELETE FROM memory_texts WHERE channel = ? AND entry = ?", (channel, entry)
        )
        if text is not None:
            conn.execute(
                "INSERT INTO memory_texts (channel, entry, content) VALUES (?, ?, ?)",
                (channel, entry, text),
            )
        return event

    # ---- the log, for others -------------------------------------------------------

    def export(self, *, after: int, limit: int) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT seq, event_hash, event_json, envelope_json FROM memory_events "
            "WHERE seq > ? ORDER BY seq LIMIT ?",
            (after, limit),
        ).fetchall()
        return [_exported(row) for row in rows]


def _is_live(head: Head, now: float) -> bool:
    return head.digest is not None and (
        head.keep_until is None or stamp(now) < head.keep_until
    )


def _exported(row: Sequence[Any]) -> dict[str, Any]:
    return {
        "event_hash": row[1],
        "event": json.loads(row[2]),
        "envelope": json.loads(row[3]) if row[3] else None,
    }
