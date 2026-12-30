"""The one attempt that each bill may have (ADR 0082, rule 3).

One row for each bill, next to the decision store, so that all servers and all routes see
the same one. An ALLOW takes the bill for as long as a permit can follow from it. The
permit makes it last: no time frees a bill whose permit was given, because nobody here can
see whether it was paid. What frees it then is the receiver's signed word, which is kept.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_dna.pg_compat import PgCompatConnection

_SCHEMA = """
CREATE TABLE IF NOT EXISTS bill_attempts (
    bill_digest  TEXT PRIMARY KEY,
    bill_id      TEXT NOT NULL,
    holder       TEXT NOT NULL,
    decision_id  TEXT,
    taken_at     REAL NOT NULL,
    held_until   REAL NOT NULL,
    permit_id    TEXT,
    permit_at    REAL
);
CREATE TABLE IF NOT EXISTS bill_words (
    permit_id    TEXT PRIMARY KEY,
    bill_digest  TEXT NOT NULL,
    bill_id      TEXT NOT NULL,
    decision_id  TEXT NOT NULL,
    word         TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    freed_at     REAL NOT NULL,
    brought_by   TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class Attempt:
    decision_id: str | None
    held_until: float
    permit_id: str | None
    permit_at: float | None


class BillAttempts:
    def __init__(self, path: str | Path | PgCompatConnection) -> None:
        self._pg = path if isinstance(path, PgCompatConnection) else None
        self.path = None if self._pg is not None else Path(str(path))
        self._local = threading.local()
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    @property
    def _conn(self) -> Any:  # sqlite3.Connection or PgCompatConnection
        if self._pg is not None:
            return self._pg
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(str(self.path), timeout=30)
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

    def live(self, digest: str, *, now: float) -> Attempt | None:
        """The attempt that has this bill now, if any."""
        row = self._conn.execute(
            "SELECT decision_id, held_until, permit_id, permit_at "
            "FROM bill_attempts WHERE bill_digest = ? "
            "AND (permit_id IS NOT NULL OR held_until > ?)",
            (digest, now),
        ).fetchone()
        return None if row is None else Attempt(*row)

    def take(
        self, digest: str, bill_id: str, *, holder: str, now: float, hold_seconds: float
    ) -> bool:
        """Take the bill for an ALLOW that is being sealed. One statement, so of two
        that come together one gets it."""
        taken: int = self._write(
            "INSERT INTO bill_attempts "
            "(bill_digest, bill_id, holder, taken_at, held_until) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT (bill_digest) DO UPDATE SET "
            "holder = excluded.holder, decision_id = NULL, "
            "taken_at = excluded.taken_at, held_until = excluded.held_until "
            "WHERE bill_attempts.permit_id IS NULL "
            "AND bill_attempts.held_until <= excluded.taken_at",
            (digest, bill_id, holder, now, now + hold_seconds),
        )
        return taken == 1

    def name(self, digest: str, *, holder: str, decision_id: str) -> None:
        """The ALLOW is sealed, and this is it."""
        self._write(
            "UPDATE bill_attempts SET decision_id = ? "
            "WHERE bill_digest = ? AND holder = ?",
            (decision_id, digest, holder),
        )

    def release(self, digest: str, *, holder: str) -> None:
        """The ALLOW was not sealed. A sealed one is never released."""
        self._write(
            "DELETE FROM bill_attempts "
            "WHERE bill_digest = ? AND holder = ? AND decision_id IS NULL",
            (digest, holder),
        )

    def permit_given(
        self,
        digest: str,
        *,
        decision_id: str,
        permit_id: str,
        permit_ends: float,
        clock: Callable[[], float] = time.time,
    ) -> bool:
        """The last step before a permit leaves the server. False when this decision does
        not have the bill any more, or when the permit has ended: then it must not leave.
        A dead permit would keep its bill for good, and nobody could use it."""
        conn = self._conn
        try:
            conn.execute("BEGIN IMMEDIATE")
            now = clock()  # when it is our turn to write, and not before the wait
            given: bool = (
                now < permit_ends
                and conn.execute(
                    "UPDATE bill_attempts SET permit_id = ?, "
                    "permit_at = COALESCE(permit_at, ?) "
                    "WHERE bill_digest = ? AND decision_id = ? "
                    "AND (permit_id = ? OR (permit_id IS NULL AND held_until > ?))",
                    (permit_id, now, digest, decision_id, permit_id, now),
                ).rowcount
                == 1
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return given

    def permits(self) -> list[tuple[str, dict[str, Any]]]:
        """Each bill that is taken by a permit, with that permit, oldest first."""
        rows = self._conn.execute(
            "SELECT a.bill_id, m.authorization_json FROM bill_attempts a "
            "JOIN execution_authorization_mint m "
            "ON m.execution_authorization_id = a.permit_id ORDER BY a.permit_at"
        ).fetchall()
        return [(str(bill_id), json.loads(permit)) for bill_id, permit in rows]

    def permit(self, permit_id: str) -> dict[str, Any] | None:
        """A permit that this server made."""
        row = self._conn.execute(
            "SELECT authorization_json FROM execution_authorization_mint "
            "WHERE execution_authorization_id = ?",
            (permit_id,),
        ).fetchone()
        return None if row is None else dict(json.loads(row[0]))

    def free(
        self,
        digest: str,
        *,
        permit_id: str,
        word: str,
        receipt: Mapping[str, Any],
        brought_by: str,
        now: float,
    ) -> tuple[str, bool] | None:
        """Free the bill that this permit has, and keep the word that did it. The bill's
        ID, and False when a word about this permit has freed it before: it may belong to
        another permit by now. None when the bill never was this permit's."""
        conn = self._conn
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT bill_id FROM bill_words WHERE permit_id = ?", (permit_id,)
            ).fetchone()
            before = row is not None
            if not before:
                row = conn.execute(
                    "SELECT bill_id, decision_id FROM bill_attempts "
                    "WHERE bill_digest = ? AND permit_id = ?",
                    (digest, permit_id),
                ).fetchone()
                if row is not None:
                    conn.execute(
                        "DELETE FROM bill_attempts WHERE bill_digest = ?", (digest,)
                    )
                    said = json.dumps(receipt, sort_keys=True)
                    conn.execute(
                        "INSERT INTO bill_words (permit_id, bill_digest, bill_id, "
                        "decision_id, word, receipt_json, freed_at, brought_by) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (permit_id, digest, *row, word, said, now, brought_by),
                    )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return None if row is None else (str(row[0]), not before)

    def _write(self, sql: str, params: tuple[Any, ...]) -> int:
        conn = self._conn
        try:
            count: int = conn.execute(sql, params).rowcount
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return count
