"""The signed log of what went out, and the count that is made from it (ADR 0080).

The log is the count. There is no table of totals that somebody could lower: a gate reads
the whole log when it starts, then each new event, and adds up in its own memory. Events
(``pv-data-event/0.1``) are chained by digest and signed with the receiver's receipt key.
They name receivers, fields and keyed numbers of people, and no value.

Cutting off the newest events while no gate runs leaves a valid shorter log: keep ``head``
elsewhere to see that.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager, closing, nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey

from agent_dna.authority_v01 import (
    CANONICALIZATION,
    encode_public_key,
    sha256_digest,
    sign_document,
    strict_json_loads,
    verify_document_signature,
)
from agent_dna.key_custody import Ed25519Signer
from agent_dna.pg_compat import PgCompatConnection, connect_url, is_database_url

from .tally import OPENED, Tally

EVENT_SPEC = "pv-data-event/0.1"
GENESIS = "sha256:" + "0" * 64
_PAGE = 1000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS data_events (
    seq          INTEGER PRIMARY KEY,
    event_digest TEXT NOT NULL UNIQUE,
    event_json   TEXT NOT NULL
)
"""


class DataLogError(Exception):
    """The log is not what this gate wrote. Nothing goes out."""


@dataclass(frozen=True)
class Event:
    """What happened, before it has its place in the log."""

    kind: str
    ref: str | None = None
    receiver: str | None = None
    agent: str | None = None
    outside: bool = False
    model: str | None = None
    about: str | None = None
    person: str | None = None
    same_as: tuple[str, ...] = ()
    fields: tuple[str, ...] = ()
    why: str | None = None
    permit: str | None = None
    approval: str | None = None
    people: tuple[str, ...] = ()
    by: str | None = None
    rules: str | None = None
    person_key: str | None = None

    def body(self) -> dict[str, Any]:
        return {
            k: list(v) if isinstance(v, tuple) else v for k, v in vars(self).items()
        }


def stamp(moment: float) -> str:
    return datetime.fromtimestamp(moment, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def moment_of(event: Mapping[str, Any]) -> int:
    return int(datetime.fromisoformat(event["occurred_at"]).timestamp())


class DataLedger:
    """A SQLite file, or a PostgreSQL database shared by several gates."""

    def __init__(
        self,
        location: str | Path | PgCompatConnection,
        *,
        public_key: str,
        signing_key: SigningKey | Ed25519Signer | None = None,
        tally: Tally | None = None,
        timeout_s: float = 5.0,
    ) -> None:
        """Without ``signing_key`` it can only be read."""
        if signing_key is not None and encode_public_key(signing_key) != public_key:
            raise ValueError("the public key is not the one of the signing key")
        self._pg: PgCompatConnection | None = None
        if isinstance(location, PgCompatConnection):
            self._pg = location
        elif is_database_url(location):
            self._pg = connect_url(str(location), "data_gate")
        self._path = str(location)
        self._timeout_s = timeout_s
        self.public_key = public_key
        self._signing_key = signing_key
        self.tally = tally or Tally()
        self._lock = threading.RLock()
        self._seen = (0, GENESIS)
        self._latest = 0
        self._broken: str | None = None
        self.opened: Mapping[str, Any] | None = None
        with self._session() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(_SCHEMA)
            conn.commit()

    def _session(self) -> AbstractContextManager[Any]:
        if self._pg is not None:
            return nullcontext(self._pg)
        conn = sqlite3.connect(
            self._path, timeout=self._timeout_s, isolation_level=None
        )
        # Counted is counted, also when the power goes in the next moment.
        conn.execute("PRAGMA synchronous=FULL")
        return closing(conn)

    def close(self) -> None:
        if self._pg is not None:
            self._pg.close()

    # ---- reading -----------------------------------------------------------------

    def catch_up(self) -> None:
        with self._session() as conn:
            self._catch_up(conn)

    def _catch_up(self, conn: Any) -> None:
        """Take in the events since the last look. Never called between an event of ours
        and its commit."""
        while self._look(conn) == _PAGE:
            pass

    def _look(self, conn: Any) -> int:
        """One page. The last known event has to be there still."""
        with self._lock:
            seq, before = self._seen
        # Outside the lock: a thread with the lock must not wait for a connection.
        rows = conn.execute(
            "SELECT seq, event_digest, event_json FROM data_events WHERE seq >= ? "
            "ORDER BY seq LIMIT ?",
            (seq, _PAGE),
        ).fetchall()
        with self._lock:
            if self._broken is None:
                if seq == 0 or [tuple(r[:2]) for r in rows[:1]] == [(seq, before)]:
                    self._broken = self._take_in(rows)
                else:
                    self._broken = f"event {seq} is gone, or another one"
            if self._broken is not None:
                raise DataLogError(f"the log of the data gate: {self._broken}")
        return len(rows)

    def _take_in(self, rows: Sequence[Sequence[Any]]) -> str | None:
        """All of the new ones, or none of them and what is wrong."""
        seq, digest = self._seen  # another thread may have been here first
        new = [row for row in rows if int(row[0]) > seq]
        if not new:
            return None
        try:
            events = _chained(new, seq, digest)
            # The last signature covers the ones before it through the chain.
            verify_document_signature(
                events[-1], signature_field="signature", public_key=self.public_key
            )
            for event in events:
                self._latest = max(self._latest, moment_of(event))
                self.tally.take_in(event, self._latest)
                if event["kind"] == OPENED:
                    self.opened = event
        except BadSignatureError:
            return f"event {seq + len(new)} is not signed by this gate"
        except (KeyError, TypeError):
            return f"an event after {seq} cannot be read"
        except ValueError as exc:  # also AuthorityFormatError
            return str(exc)
        self._seen = (seq + len(new), str(new[-1][1]))
        return None

    def head(self) -> dict[str, Any]:
        with self._lock:
            return {"seq": self._seen[0], "event_digest": self._seen[1]}

    def events(self) -> list[dict[str, Any]]:
        """The whole log, checked."""
        self.catch_up()
        with self._session() as conn:
            rows = conn.execute(
                "SELECT event_json FROM data_events WHERE seq <= ? ORDER BY seq",
                (self._seen[0],),
            ).fetchall()
        return [json.loads(text) for (text,) in rows]

    # ---- writing -----------------------------------------------------------------

    def add(self, make: Callable[[Tally, int], Event], *, now: float) -> dict[str, Any]:
        """One event at the end. ``make`` is told the count as it is at that moment, with
        every other gate waiting, so two halves of a request cannot pass each other. The
        clock does not go back behind the last event."""
        if self._signing_key is None:
            raise DataLogError("this log was opened to be read")
        with self._session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                self._catch_up(conn)
                with self._lock:
                    at = max(int(now), self._latest)
                    seq, before = self._seen
                    body = make(self.tally, at).body()
                event = sign_document(
                    {
                        **body,
                        "spec": EVENT_SPEC,
                        "canonicalization": CANONICALIZATION,
                        "seq": seq + 1,
                        "previous": before,
                        "occurred_at": stamp(at),
                    },
                    self._signing_key,
                    signature_field="signature",
                )
                conn.execute(
                    "INSERT INTO data_events (seq, event_digest, event_json) "
                    "VALUES (?, ?, ?)",
                    (seq + 1, sha256_digest(event), json.dumps(event, sort_keys=True)),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            self._catch_up(conn)
        return event


def _chained(
    rows: Sequence[Sequence[Any]], seq: int, before: str
) -> list[dict[str, Any]]:
    """The events of these rows, each following the one before; ValueError if not."""
    events = []
    for number, digest, text in rows:
        seq += 1
        event = strict_json_loads(text)
        if int(number) != seq or event["seq"] != seq:
            raise ValueError(f"event {seq} is missing")
        if event["previous"] != before or event["spec"] != EVENT_SPEC:
            raise ValueError(f"event {seq} does not follow the one before")
        if sha256_digest(event) != digest:
            raise ValueError(f"event {seq} was changed")
        before = str(digest)
        events.append(event)
    return events
