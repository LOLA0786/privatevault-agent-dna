"""Receiver-owned durable ledger: single-use consumption plus the receipt chain.

This ledger belongs to the receiving system's operator and is separate from
any ledger the agent-side sidecar keeps. Even if every agent-side control is
skipped, a permit can be admitted here at most once per receiver.

One SQLite transaction (``BEGIN IMMEDIATE``) does both things atomically:

1. optionally claims ``(organisation_id, execution_authorization_id)`` under a
   UNIQUE key, and
2. appends the next receipt, linked to the previous receipt digest.

A claim that loses the race produces a REFUSED receipt in the same
transaction. Receipt sequence and linkage are allocated inside the lock, so
concurrent workers and separate processes sharing the file cannot fork the
chain.

Given a PostgreSQL URL instead of a file path, the same code runs on one
database shared by every receiver host (ADR 0049). ``pg_compat`` takes a
transaction advisory lock named after this ledger where SQLite takes the
file's write lock, so the claims and the receipt linkage are allocated by
one writer at a time across all hosts. PostgreSQL aborts a transaction on
any failed statement, so the claims below never rely on catching one: a
permit already consumed is detected by ``ON CONFLICT DO NOTHING`` and the
row count, and the refusal receipt is written in the same transaction.

The same transaction also claims the decision and the approval the permit
was minted from (ADR 0039): ``(organisation_id, "decision",
decision_receipt_digest)`` and, when the permit carries one,
``(organisation_id, "approval", approval_artifact_digest)``. The agent side
mints at most one permit per decision (ADR 0016) and lets an approval be
used once (ADR 0020); this enforces both again here, in a ledger the agent
side cannot write. A second, different permit for a decision or approval
already admitted is refused without being consumed. These claims are never
released.

With business transaction keys (ADR 0030) the same transaction also claims
``(organisation_id, operation, transaction_key)``: a key held by an earlier
permit, in any state but NOT_EXECUTED, refuses the request without
consuming its permit. Outcomes and reconciliations update the claim and
append to ``receiver_transaction_events``. A bill (ADR 0082) is claimed there
too, over all operations.

The ledger of a gate with guests takes permits of several companies (ADR 0087). What may
happen once is then claimed for the house, and not for the company that brings it. In such a
claim the permit has its company in front, so no company can end or free the claim of another
with a permit ID that it made up.

``last_word`` says what became of a permit for good. A permit that ended
without getting in is entered as consumed, so no clock that is set back can
let it in after the receiver has said so.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, closing, nullcontext
from pathlib import Path
from typing import Any

from agent_dna.authority_v01 import sha256_digest, strict_json_loads
from agent_dna.pg_compat import PgCompatConnection, connect_url, is_database_url
from agent_dna.receiver.receipts import (
    GENESIS_DIGEST,
    RECEIVER_NEVER_ADMITTED,
    RECEIVER_NOT_EXECUTED,
)
from agent_dna.receiver.transactions import (
    BILL,
    CLAIMED,
    HOUSE,
    INDETERMINATE,
    NOT_EXECUTED,
    OPEN_STATES,
    RESOLUTIONS,
    STATES,
    classify_upstream,
)

_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS receiver_consume (
        organisation_id TEXT NOT NULL,
        execution_authorization_id TEXT NOT NULL,
        consumed_at TEXT NOT NULL,
        receipt_sequence INTEGER NOT NULL,
        PRIMARY KEY (organisation_id, execution_authorization_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS receiver_receipts (
        sequence INTEGER PRIMARY KEY,
        receipt_digest TEXT NOT NULL UNIQUE,
        receipt_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS receiver_transactions (
        organisation_id TEXT NOT NULL,
        operation TEXT NOT NULL,
        transaction_key TEXT NOT NULL,
        state TEXT NOT NULL,
        execution_authorization_id TEXT NOT NULL,
        claimed_at TEXT NOT NULL,
        receipt_sequence INTEGER NOT NULL,
        updated_at TEXT NOT NULL,
        upstream_status INTEGER,
        PRIMARY KEY (organisation_id, operation, transaction_key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS receiver_sources (
        organisation_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        digest TEXT NOT NULL,
        execution_authorization_id TEXT NOT NULL,
        claimed_at TEXT NOT NULL,
        receipt_sequence INTEGER NOT NULL,
        PRIMARY KEY (organisation_id, kind, digest)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_receiver_transactions_permit
        ON receiver_transactions (organisation_id, execution_authorization_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS receiver_transaction_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        organisation_id TEXT NOT NULL,
        operation TEXT NOT NULL,
        transaction_key TEXT NOT NULL,
        at TEXT NOT NULL,
        from_state TEXT,
        to_state TEXT NOT NULL,
        execution_authorization_id TEXT,
        upstream_status INTEGER,
        actor TEXT NOT NULL,
        note TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS receiver_statements (
        digest TEXT PRIMARY KEY,
        thing_digest TEXT NOT NULL,
        role TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        minor_units BIGINT NOT NULL,
        document TEXT NOT NULL,
        receipt_sequence INTEGER NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_receiver_statements_thing
        ON receiver_statements (thing_digest, role, issued_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS receiver_stated_payments (
        organisation_id TEXT NOT NULL,
        execution_authorization_id TEXT NOT NULL,
        thing_digest TEXT NOT NULL,
        minor_units BIGINT NOT NULL,
        currency TEXT NOT NULL,
        PRIMARY KEY (organisation_id, execution_authorization_id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_receiver_stated_payments_thing
        ON receiver_stated_payments (thing_digest)
    """,
    """
    CREATE TABLE IF NOT EXISTS receiver_last_words (
        organisation_id TEXT NOT NULL,
        execution_authorization_id TEXT NOT NULL,
        receipt_sequence INTEGER NOT NULL,
        PRIMARY KEY (organisation_id, execution_authorization_id)
    )
    """,
)

# Result of a claim request, passed to the receipt factory.
CLAIM_ADMITTED = True
CLAIM_PERMIT_CONSUMED = False
CLAIM_DUPLICATE_TRANSACTION = "duplicate_transaction"
CLAIM_BILL_TAKEN = "bill_taken"
CLAIM_DUPLICATE_DECISION = "duplicate_decision"
CLAIM_DUPLICATE_APPROVAL = "duplicate_approval"
_SOURCE_CLAIMS = {
    "decision": CLAIM_DUPLICATE_DECISION,
    "approval": CLAIM_DUPLICATE_APPROVAL,
}

# make_receipt(claimed, sequence, previous_digest) -> signed receipt.
# ``claimed`` is None when no claim was requested; True when the permit (and
# its transaction key, if any) was claimed; False when the permit was
# already consumed; CLAIM_DUPLICATE_TRANSACTION when another permit holds
# the transaction key; CLAIM_BILL_TAKEN when another permit has the bill;
# CLAIM_DUPLICATE_DECISION or CLAIM_DUPLICATE_APPROVAL
# when another permit was already admitted for the same decision or approval.
# In last_word ``claimed`` is the word: RECEIVER_NEVER_ADMITTED or RECEIVER_NOT_EXECUTED.
# It is whatever ``within`` returned when that had something to say.
ClaimResult = bool | str | None
ReceiptFactory = Callable[[ClaimResult, int, str], Mapping[str, Any]]
# within(connection, sequence) -> a reason_code, or None
Within = Callable[[Any, int], str | None]


class TransactionStateError(ValueError):
    """A reconciliation that the claim's current state does not allow."""


class ReceiverLedger:
    """Consume ledger and receipt chain: a SQLite file for one receiver host,
    or a PostgreSQL database shared by several (ADR 0049)."""

    def __init__(
        self,
        path: str | Path | PgCompatConnection,
        *,
        timeout_s: float = 5.0,
        several_companies: bool = False,
    ) -> None:
        self.timeout_s, self.several_companies = timeout_s, several_companies
        self._pg: PgCompatConnection | None = None
        if isinstance(path, PgCompatConnection):
            self._pg = path
        elif is_database_url(path):
            self._pg = connect_url(str(path), "receiver")
        self.path = "postgresql" if self._pg is not None else str(path)
        with self._session() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            for statement in _SCHEMA:
                conn.execute(statement)
            conn.commit()

    def close(self) -> None:
        """Release the shared database's connection pool (no-op for SQLite)."""
        if self._pg is not None:
            self._pg.close()

    @property
    def shared(self) -> bool:
        """True when every receiver host sharing the database shares this ledger."""
        return self._pg is not None

    def _claimant(self, organisation_id: str, ea_id: str) -> tuple[str, str]:
        """For whom a claim is held, and by which permit."""
        if not self.several_companies:
            return organisation_id, ea_id
        return HOUSE, f"{organisation_id}/{ea_id}"

    def _session(self) -> AbstractContextManager[Any]:
        """A connection for one operation: a fresh SQLite connection, closed
        afterwards, or the shared PostgreSQL one, which stays open."""
        if self._pg is not None:
            return nullcontext(self._pg)
        return closing(self._connect())

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=self.timeout_s, isolation_level=None)
        conn.execute(f"PRAGMA busy_timeout={int(self.timeout_s * 1000)}")
        return conn

    def record(  # noqa: C901 - one atomic claim, ordered refusals
        self,
        *,
        claim: tuple[str, str, str] | None,
        make_receipt: ReceiptFactory,
        transaction: tuple[str, str] | None = None,
        bill: str | None = None,
        sources: Sequence[tuple[str, str]] = (),
        within: Within | None = None,
    ) -> tuple[ClaimResult, dict[str, Any]]:
        """Atomically (claim?) and append one receipt.

        ``claim`` is ``(organisation_id, execution_authorization_id, consumed_at)``.
        ``transaction`` is ``(operation, transaction_key)``, claimed for the
        same organisation, or for the house, before the permit; a key already held refuses
        without consuming the permit. ``bill`` is the digest of a bill, claimed
        likewise over all operations. ``sources`` are ``(kind, digest)``
        pairs, kind "decision" or "approval": one held by a DIFFERENT permit
        refuses without consuming this one. ``within`` looks and writes in this same
        transaction (ADR 0085): the reason_code that it returns refuses without consuming
        the permit. Returns ``(claimed, receipt)``.
        Any exception rolls back everything.
        """
        for kind, digest in sources:
            if kind not in _SOURCE_CLAIMS or not isinstance(digest, str) or not digest:
                raise ValueError(f"invalid source claim {kind!r}")
        wanted: dict[tuple[str, str], str] = {}
        if bill is not None:
            wanted[(BILL, bill)] = CLAIM_BILL_TAKEN
        if transaction is not None:
            wanted[transaction] = CLAIM_DUPLICATE_TRANSACTION

        with self._session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                claimed: ClaimResult = None
                sequence, previous = self._next_link(conn)
                if claim is None and within is not None:
                    claimed = within(conn, sequence)
                if claim is not None:
                    organisation_id, ea_id, consumed_at = claim
                    holder, permit = self._claimant(organisation_id, ea_id)
                    before = {key: self._state(conn, holder, key) for key in wanted}
                    held = [
                        k for k, v in before.items() if v not in (None, NOT_EXECUTED)
                    ]
                    if held:
                        claimed = wanted[held[0]]
                    elif (
                        source := self._source_held(
                            conn, organisation_id, ea_id, sources
                        )
                    ) is not None:
                        claimed = source
                    elif within is not None and (word := within(conn, sequence)):
                        claimed = word
                    else:
                        inserted = conn.execute(
                            "INSERT INTO receiver_consume (organisation_id, "
                            "execution_authorization_id, consumed_at, "
                            "receipt_sequence) VALUES (?, ?, ?, ?) ON CONFLICT "
                            "(organisation_id, execution_authorization_id) DO NOTHING",
                            (organisation_id, ea_id, consumed_at, sequence),
                        )
                        claimed = inserted.rowcount == 1
                    if claimed is True:
                        for kind, digest in sources:
                            conn.execute(
                                "INSERT INTO receiver_sources (organisation_id, "
                                "kind, digest, execution_authorization_id, "
                                "claimed_at, receipt_sequence) "
                                "VALUES (?, ?, ?, ?, ?, ?)",
                                (
                                    organisation_id,
                                    kind,
                                    digest,
                                    ea_id,
                                    consumed_at,
                                    sequence,
                                ),
                            )
                    if claimed is True:
                        for key, state in before.items():
                            self._claim(
                                conn,
                                holder,
                                key,
                                state,
                                ea_id=permit,
                                at=consumed_at,
                                sequence=sequence,
                            )
                receipt = self._append(conn, make_receipt, claimed, sequence, previous)
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return claimed, receipt

    def last_word(
        self,
        organisation_id: str,
        execution_authorization_id: str,
        *,
        ended: bool,
        at: str,
        make_receipt: ReceiptFactory,
    ) -> tuple[str | None, dict[str, Any] | None]:
        """What became of a permit: ``(state, receipt)`` (ADR 0082).

        The receipt is there when the answer is final, and it is the same one whenever
        somebody asks again. ``ended``: the permit's time is over. Without a receipt the
        state is that of its claim, or None when it can still get in."""
        permit = (organisation_id, execution_authorization_id)
        with self._session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                said = conn.execute(
                    "SELECT r.receipt_json FROM receiver_last_words w "
                    "JOIN receiver_receipts r ON r.sequence = w.receipt_sequence "
                    "WHERE w.organisation_id = ? AND w.execution_authorization_id = ?",
                    permit,
                ).fetchone()
                if said is not None:
                    conn.commit()
                    receipt = json.loads(said[0])
                    return str(receipt["reason_code"]), receipt
                let_in = conn.execute(
                    "SELECT 1 FROM receiver_consume WHERE organisation_id = ? AND "
                    "execution_authorization_id = ?",
                    permit,
                ).fetchone()
                if let_in is None and not ended:
                    conn.commit()
                    return None, None
                word = RECEIVER_NEVER_ADMITTED
                if let_in is not None:
                    word = RECEIVER_NOT_EXECUTED
                    claims = self._claims(conn, *self._claimant(*permit), STATES)
                    states = {state for _, state in claims}
                    if states != {NOT_EXECUTED}:
                        conn.commit()
                        # Without a claim of its own nobody can say.
                        known = states.pop() if len(states) == 1 else INDETERMINATE
                        return known, None
                sequence, previous = self._next_link(conn)
                if let_in is None:
                    conn.execute(
                        "INSERT INTO receiver_consume (organisation_id, "
                        "execution_authorization_id, consumed_at, receipt_sequence) "
                        "VALUES (?, ?, ?, ?)",
                        (*permit, at, sequence),
                    )
                receipt = self._append(conn, make_receipt, word, sequence, previous)
                conn.execute(
                    "INSERT INTO receiver_last_words (organisation_id, "
                    "execution_authorization_id, receipt_sequence) VALUES (?, ?, ?)",
                    (*permit, sequence),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return word, receipt

    @staticmethod
    def _next_link(conn: Any) -> tuple[int, str]:
        """The next receipt's sequence, and the digest that it links to."""
        row = conn.execute(
            "SELECT sequence, receipt_digest FROM receiver_receipts "
            "ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        return (1, GENESIS_DIGEST) if row is None else (int(row[0]) + 1, str(row[1]))

    @staticmethod
    def _append(
        conn: Any,
        make_receipt: ReceiptFactory,
        claimed: ClaimResult,
        sequence: int,
        previous: str,
    ) -> dict[str, Any]:
        receipt = dict(make_receipt(claimed, sequence, previous))
        if (
            receipt.get("sequence") != sequence
            or receipt.get("previous_receipt_digest") != previous
        ):
            raise RuntimeError("receipt factory ignored allocated linkage")
        conn.execute(
            "INSERT INTO receiver_receipts (sequence, receipt_digest, "
            "receipt_json) VALUES (?, ?, ?)",
            (sequence, sha256_digest(receipt), json.dumps(receipt, sort_keys=True)),
        )
        return receipt

    @staticmethod
    def _state(
        conn: Any, organisation_id: str, transaction: tuple[str, str]
    ) -> str | None:
        row = conn.execute(
            "SELECT state FROM receiver_transactions WHERE "
            "organisation_id = ? AND operation = ? AND transaction_key = ?",
            (organisation_id, *transaction),
        ).fetchone()
        return None if row is None else str(row[0])

    def _claim(
        self,
        conn: Any,
        organisation_id: str,
        transaction: tuple[str, str],
        from_state: str | None,
        *,
        ea_id: str,
        at: str,
        sequence: int,
    ) -> None:
        conn.execute(
            "INSERT INTO receiver_transactions (organisation_id, "
            "operation, transaction_key, state, "
            "execution_authorization_id, claimed_at, "
            "receipt_sequence, updated_at, upstream_status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL) "
            "ON CONFLICT (organisation_id, operation, "
            "transaction_key) DO UPDATE SET state = excluded.state, "
            "execution_authorization_id = "
            "excluded.execution_authorization_id, "
            "claimed_at = excluded.claimed_at, "
            "receipt_sequence = excluded.receipt_sequence, "
            "updated_at = excluded.updated_at, upstream_status = NULL",
            (organisation_id, *transaction, CLAIMED, ea_id, at, sequence, at),
        )
        self._event(
            conn,
            organisation_id,
            transaction,
            at=at,
            from_state=from_state,
            to_state=CLAIMED,
            ea_id=ea_id,
            actor="gate",
        )

    @staticmethod
    def _event(
        conn: sqlite3.Connection,
        organisation_id: str,
        transaction: tuple[str, str],
        *,
        at: str,
        from_state: str | None,
        to_state: str,
        ea_id: str | None,
        actor: str,
        upstream_status: int | None = None,
        note: str | None = None,
    ) -> None:
        conn.execute(
            "INSERT INTO receiver_transaction_events (organisation_id, operation, "
            "transaction_key, at, from_state, to_state, execution_authorization_id, "
            "upstream_status, actor, note) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                organisation_id,
                *transaction,
                at,
                from_state,
                to_state,
                ea_id,
                upstream_status,
                actor,
                note,
            ),
        )

    @staticmethod
    def _source_held(
        conn: sqlite3.Connection,
        organisation_id: str,
        ea_id: str,
        sources: Sequence[tuple[str, str]],
    ) -> str | None:
        """The claim result if another permit already holds a source."""
        for kind, digest in sources:
            row = conn.execute(
                "SELECT execution_authorization_id FROM receiver_sources WHERE "
                "organisation_id = ? AND kind = ? AND digest = ?",
                (organisation_id, kind, digest),
            ).fetchone()
            if row is not None and str(row[0]) != ea_id:
                return _SOURCE_CLAIMS[kind]
        return None

    def source_holder(self, organisation_id: str, kind: str, digest: str) -> str | None:
        """The permit admitted for this decision or approval, if any."""
        with self._session() as conn:
            row = conn.execute(
                "SELECT execution_authorization_id FROM receiver_sources WHERE "
                "organisation_id = ? AND kind = ? AND digest = ?",
                (organisation_id, kind, digest),
            ).fetchone()
        return None if row is None else str(row[0])

    def record_outcome(
        self,
        organisation_id: str,
        execution_authorization_id: str,
        upstream_status: int | None,
        *,
        at: str,
        ends_later: bool = False,
    ) -> str | None:
        """Record the upstream's answer for the permit's claims.

        Moves a CLAIMED claim to EXECUTED, NOT_EXECUTED or INDETERMINATE
        (``classify_upstream``). Returns the new state, or None when the
        permit claimed nothing or its claims already left CLAIMED.
        """
        state = classify_upstream(upstream_status, ends_later=ends_later)
        holder, permit = self._claimant(organisation_id, execution_authorization_id)
        with self._session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                claims = self._claims(conn, holder, permit, {CLAIMED})
                for transaction, _ in claims:
                    conn.execute(
                        "UPDATE receiver_transactions SET state = ?, updated_at = ?, "
                        "upstream_status = ? WHERE organisation_id = ? AND "
                        "operation = ? AND transaction_key = ?",
                        (state, at, upstream_status, holder, *transaction),
                    )
                    self._event(
                        conn,
                        holder,
                        transaction,
                        at=at,
                        from_state=CLAIMED,
                        to_state=state,
                        ea_id=permit,
                        actor="upstream",
                        upstream_status=upstream_status,
                    )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return state if claims else None

    @staticmethod
    def _claims(
        conn: Any, organisation_id: str, ea_id: str, states: Collection[str]
    ) -> list[tuple[tuple[str, str], str]]:
        """The claims of one permit in these states, each with its state."""
        rows = conn.execute(
            "SELECT operation, transaction_key, state FROM receiver_transactions "
            "WHERE organisation_id = ? AND execution_authorization_id = ?",
            (organisation_id, ea_id),
        ).fetchall()
        return [((str(o), str(k)), str(s)) for o, k, s in rows if s in states]

    def resolve_transaction(
        self,
        organisation_id: str,
        operation: str,
        transaction_key: str,
        *,
        resolution: str,
        actor: str,
        note: str,
        at: str,
    ) -> str:
        """An operator's reconciliation of an open claim against the system
        of record: EXECUTED keeps the key refused for good, NOT_EXECUTED
        frees it for a new permit. The other claims of the same permit are about
        the same request, and end with it. Returns the previous state."""
        if resolution not in RESOLUTIONS:
            raise TransactionStateError(
                f"resolution must be one of {sorted(RESOLUTIONS)}"
            )
        if not actor.strip() or not note.strip():
            raise TransactionStateError("a reconciliation names who and why")
        transaction = (operation, transaction_key)
        with self._session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT state, execution_authorization_id FROM "
                    "receiver_transactions WHERE organisation_id = ? AND "
                    "operation = ? AND transaction_key = ?",
                    (organisation_id, *transaction),
                ).fetchone()
                if row is None:
                    raise TransactionStateError("no claim for that transaction")
                previous = str(row[0])
                if previous not in OPEN_STATES:
                    raise TransactionStateError(
                        f"claim is {previous}; only {sorted(OPEN_STATES)} are reconciled"
                    )
                ea_id = str(row[1])
                for claim, state in self._claims(
                    conn, organisation_id, ea_id, OPEN_STATES
                ):
                    conn.execute(
                        "UPDATE receiver_transactions SET state = ?, updated_at = ? "
                        "WHERE organisation_id = ? AND operation = ? AND "
                        "transaction_key = ?",
                        (resolution, at, organisation_id, *claim),
                    )
                    self._event(
                        conn,
                        organisation_id,
                        claim,
                        at=at,
                        from_state=state,
                        to_state=resolution,
                        ea_id=ea_id,
                        actor=actor,
                        note=note,
                    )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return previous

    def transactions(self, *, open_only: bool = False) -> list[dict[str, Any]]:
        """Transaction claims, oldest first; ``open_only``: CLAIMED and
        INDETERMINATE, the ones to reconcile. ``by_operator``: a person closed it. Only an
        operator's event has a note."""
        sql = (
            "SELECT t.organisation_id, t.operation, t.transaction_key, t.state, "
            "t.execution_authorization_id, t.claimed_at, t.receipt_sequence, "
            "t.updated_at, t.upstream_status, p.execution_authorization_id "
            "FROM receiver_transactions t LEFT JOIN (SELECT DISTINCT organisation_id, "
            "operation, transaction_key, execution_authorization_id "
            "FROM receiver_transaction_events WHERE note IS NOT NULL) p "
            "ON p.organisation_id = t.organisation_id AND p.operation = t.operation "
            "AND p.transaction_key = t.transaction_key "
            "AND p.execution_authorization_id = t.execution_authorization_id"
        )
        params: tuple[Any, ...] = ()
        if open_only:
            sql += " WHERE t.state IN (?, ?)"
            params = tuple(sorted(OPEN_STATES))
        sql += " ORDER BY t.claimed_at, t.receipt_sequence"
        names = (
            "organisation_id",
            "operation",
            "transaction_key",
            "state",
            "execution_authorization_id",
            "claimed_at",
            "receipt_sequence",
            "updated_at",
            "upstream_status",
        )
        with self._session() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [
            dict(zip(names, row[:-1], strict=True)) | {"by_operator": bool(row[-1])}
            for row in rows
        ]

    def transaction_events(
        self, organisation_id: str, operation: str, transaction_key: str
    ) -> list[dict[str, Any]]:
        names = (
            "at",
            "from_state",
            "to_state",
            "execution_authorization_id",
            "upstream_status",
            "actor",
            "note",
        )
        with self._session() as conn:
            rows = conn.execute(
                "SELECT at, from_state, to_state, execution_authorization_id, "
                "upstream_status, actor, note FROM receiver_transaction_events "
                "WHERE organisation_id = ? AND operation = ? AND transaction_key = ? "
                "ORDER BY id",
                (organisation_id, operation, transaction_key),
            ).fetchall()
        return [dict(zip(names, row, strict=True)) for row in rows]

    def is_consumed(
        self, organisation_id: str, execution_authorization_id: str
    ) -> bool:
        with self._session() as conn:
            row = conn.execute(
                "SELECT 1 FROM receiver_consume WHERE organisation_id = ? AND "
                "execution_authorization_id = ?",
                (organisation_id, execution_authorization_id),
            ).fetchone()
        return row is not None

    def iter_receipts(self) -> Iterator[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT receipt_json FROM receiver_receipts ORDER BY sequence ASC"
            ).fetchall()
        for (raw,) in rows:
            value = strict_json_loads(raw)
            if not isinstance(value, dict):
                raise RuntimeError("stored receipt is not a JSON object")
            yield value
