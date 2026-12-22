"""Two-phase budget reserve, commit, and release ledger.

Replaces single-step irreversible charging with explicit reservations:

- ``reserve`` atomically checks ``committed + reserved + amount <= budget`` and
  records a ``RESERVED`` entry keyed by ``decision_id``.
- ``commit`` (on ``EXECUTED`` receipt) moves ``amount`` from ``reserved`` to
  ``committed`` idempotently.
- ``release`` (on ``NOT_EXECUTED`` receipt or attested unused expiry) drops
  ``reserved`` back to available budget idempotently.
- ``mark_indeterminate`` (on ``CLAIMED`` / ``INDETERMINATE``) keeps the funds
  held in ``reserved`` so double-spend stays impossible while outcome is open.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS budget_consumed (
    token TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS budget_accounts (
    link_hash  TEXT PRIMARY KEY,
    budget     BIGINT NOT NULL,
    reserved   BIGINT NOT NULL DEFAULT 0,
    committed  BIGINT NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS budget_reservations (
    decision_id         TEXT PRIMARY KEY,
    link_hash           TEXT NOT NULL,
    amount              BIGINT NOT NULL,
    state               TEXT NOT NULL,
    outcome_receipt_id  TEXT NOT NULL DEFAULT ''
);
"""


def minor_units(amount: float) -> int:
    if type(amount) not in (int, float):
        raise ValueError("expected a positive numeric amount")
    value = Decimal(str(amount))
    if not value.is_finite() or value <= 0 or value > Decimal("90071992547409.91"):
        raise ValueError("amount outside range")
    units = value * 100
    if units != units.to_integral_value():
        raise ValueError("sub-minor-unit precision")
    return int(units)


@dataclass(frozen=True)
class ReservationResult:
    ok: bool
    state: str
    reason: str
    reserved: int
    committed: int


class TwoPhaseBudgetLedger:
    """SQLite/PostgreSQL-compatible reserve/commit/release ledger."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def _balances(self, link_hash: str) -> tuple[int, int]:
        row = self._conn.execute(
            "SELECT reserved, committed FROM budget_accounts WHERE link_hash = ?",
            (link_hash,),
        ).fetchone()
        return (0, 0) if row is None else (int(row[0]), int(row[1]))

    @contextmanager
    def _transaction(self) -> Iterator[Any]:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield self._conn
            self._conn.commit()
        except BaseException:
            self._conn.rollback()
            raise

    def reserve(
        self,
        *,
        decision_id: str,
        link_hash: str,
        budget: float,
        amount: float,
        once: tuple[str, ...] = (),
    ) -> ReservationResult:
        """An idempotent ledger lookup never grants a second admission."""
        units, cap = minor_units(amount), minor_units(budget)
        if not decision_id or not link_hash:
            raise ValueError("missing accounting identity")
        with self._transaction() as cur:
            res, com = self._balances(link_hash)
            account = cur.execute(
                "SELECT budget FROM budget_accounts WHERE link_hash=?", (link_hash,)
            ).fetchone()
            if account and account[0] != cap:
                return ReservationResult(False, "REJECTED", "budget_changed", res, com)
            existing = cur.execute(
                "SELECT state,link_hash,amount FROM budget_reservations WHERE decision_id=?",
                (decision_id,),
            ).fetchone()
            if existing:
                same = not once and existing[1] == link_hash and existing[2] == units
                return ReservationResult(
                    same,
                    existing[0],
                    "idempotent" if same else "decision_conflict",
                    res,
                    com,
                )
            if any(
                cur.execute(
                    "SELECT 1 FROM budget_consumed WHERE token=?", (token,)
                ).fetchone()
                for token in once
            ):
                return ReservationResult(False, "REJECTED", "permit_replayed", res, com)
            if res + com + units > cap:
                return ReservationResult(False, "REJECTED", "budget_exceeded", res, com)
            cur.execute(
                "INSERT INTO budget_accounts (link_hash,budget) VALUES (?,?) ON CONFLICT (link_hash) DO NOTHING",
                (link_hash, cap),
            )
            changed = cur.execute(
                "UPDATE budget_accounts SET reserved=reserved+? WHERE link_hash=? AND budget=? AND reserved+committed+?<=budget",
                (units, link_hash, cap, units),
            )
            if changed.rowcount != 1:
                raise RuntimeError("concurrent budget change")
            cur.execute(
                "INSERT INTO budget_reservations (decision_id,link_hash,amount,state) VALUES (?,?,?,'RESERVED')",
                (decision_id, link_hash, units),
            )
            for token in once:
                cur.execute("INSERT INTO budget_consumed (token) VALUES (?)", (token,))
            return ReservationResult(True, "RESERVED", "reserved", res + units, com)

    def commit(self, *, decision_id: str, receipt_id: str) -> ReservationResult:
        """Move a reservation to ``COMMITTED`` on an ``EXECUTED`` receipt."""
        return self._transition(
            decision_id=decision_id,
            receipt_id=receipt_id,
            target="COMMITTED",
            commit_delta=True,
        )

    def release(self, *, decision_id: str, receipt_id: str) -> ReservationResult:
        """Release a reservation on ``NOT_EXECUTED`` or attested unused expiry."""
        return self._transition(
            decision_id=decision_id,
            receipt_id=receipt_id,
            target="RELEASED",
            commit_delta=False,
        )

    def mark_indeterminate(
        self, *, decision_id: str, receipt_id: str
    ) -> ReservationResult:
        """Keep funds held in ``reserved`` when execution status is unknown."""
        return self._transition(
            decision_id=decision_id,
            receipt_id=receipt_id,
            target="INDETERMINATE",
            commit_delta=False,
        )

    def _transition(
        self, *, decision_id: str, receipt_id: str, target: str, commit_delta: bool
    ) -> ReservationResult:
        if not receipt_id:
            raise ValueError("receipt id required")
        with self._transaction() as cur:
            row = cur.execute(
                "SELECT link_hash, amount, state, outcome_receipt_id FROM budget_reservations WHERE decision_id=?",
                (decision_id,),
            ).fetchone()
            if row is None:
                return ReservationResult(
                    False, "MISSING", "reservation_not_found", 0, 0
                )
            link, units, state, receipt = row
            res, com = self._balances(link)
            if state == target and receipt_id == receipt:
                return ReservationResult(True, state, "idempotent", res, com)
            if state not in ("RESERVED", "INDETERMINATE") or receipt == receipt_id:
                return ReservationResult(
                    False, state, f"cannot_transition_from_{state}", res, com
                )
            if target != "INDETERMINATE":
                changed = cur.execute(
                    "UPDATE budget_accounts SET reserved=reserved-?,committed=committed+? WHERE link_hash=? AND reserved>=?",
                    (units, units if commit_delta else 0, link, units),
                )
                if changed.rowcount != 1:
                    raise RuntimeError("reservation accounting mismatch")
            cur.execute(
                "UPDATE budget_reservations SET state=?,outcome_receipt_id=? WHERE decision_id=?",
                (target, receipt_id, decision_id),
            )
            res, com = self._balances(link)
            return ReservationResult(True, target, target.lower(), res, com)
