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

from dataclasses import dataclass
from typing import Any

_SCHEMA = """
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
    return int(round(float(amount) * 100))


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

    def reserve(
        self,
        *,
        decision_id: str,
        link_hash: str,
        budget: float,
        amount: float,
    ) -> ReservationResult:
        """Atomically hold ``amount`` in ``reserved`` if within ``budget``."""
        units = minor_units(amount)
        cap = minor_units(budget)
        if units < 0:
            raise ValueError("amount must be >= 0")
        cur = self._conn
        try:
            existing = cur.execute(
                "SELECT state FROM budget_reservations WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            if existing is not None:
                res, com = self._balances(link_hash)
                return ReservationResult(True, str(existing[0]), "idempotent", res, com)
            cur.execute(
                "INSERT INTO budget_accounts (link_hash, budget, reserved, committed) "
                "VALUES (?, ?, 0, 0) ON CONFLICT (link_hash) DO NOTHING",
                (link_hash, cap),
            )
            upd = cur.execute(
                "UPDATE budget_accounts SET reserved = reserved + ? "
                "WHERE link_hash = ? AND committed + reserved + ? <= budget",
                (units, link_hash, units),
            )
            if upd.rowcount != 1:
                cur.rollback()
                res, com = self._balances(link_hash)
                return ReservationResult(False, "REJECTED", "budget_exceeded", res, com)
            cur.execute(
                "INSERT INTO budget_reservations "
                "(decision_id, link_hash, amount, state) VALUES (?, ?, ?, 'RESERVED')",
                (decision_id, link_hash, units),
            )
            cur.commit()
        except Exception:
            cur.rollback()
            raise
        res, com = self._balances(link_hash)
        return ReservationResult(True, "RESERVED", "reserved", res, com)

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
        cur = self._conn
        row = cur.execute(
            "SELECT link_hash, state FROM budget_reservations WHERE decision_id = ?",
            (decision_id,),
        ).fetchone()
        if row is None:
            return ReservationResult(False, "MISSING", "reservation_not_found", 0, 0)
        link_hash, state = str(row[0]), str(row[1])
        if state in ("COMMITTED", "RELEASED"):
            res, com = self._balances(link_hash)
            return ReservationResult(True, state, "already_final", res, com)
        cur.execute(
            "UPDATE budget_reservations SET state = 'INDETERMINATE', "
            "outcome_receipt_id = ? WHERE decision_id = ?",
            (receipt_id, decision_id),
        )
        cur.commit()
        res, com = self._balances(link_hash)
        return ReservationResult(True, "INDETERMINATE", "held", res, com)

    def _transition(
        self,
        *,
        decision_id: str,
        receipt_id: str,
        target: str,
        commit_delta: bool,
    ) -> ReservationResult:
        cur = self._conn
        try:
            row = cur.execute(
                "SELECT link_hash, amount, state FROM budget_reservations "
                "WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            if row is None:
                return ReservationResult(
                    False, "MISSING", "reservation_not_found", 0, 0
                )
            link_hash, units, state = str(row[0]), int(row[1]), str(row[2])
            if state == target:
                res, com = self._balances(link_hash)
                return ReservationResult(True, state, "idempotent", res, com)
            if state in ("COMMITTED", "RELEASED"):
                res, com = self._balances(link_hash)
                return ReservationResult(
                    False, state, f"cannot_transition_from_{state}", res, com
                )
            if commit_delta:
                cur.execute(
                    "UPDATE budget_accounts SET reserved = reserved - ?, "
                    "committed = committed + ? WHERE link_hash = ?",
                    (units, units, link_hash),
                )
            else:
                cur.execute(
                    "UPDATE budget_accounts SET reserved = reserved - ? "
                    "WHERE link_hash = ?",
                    (units, link_hash),
                )
            cur.execute(
                "UPDATE budget_reservations SET state = ?, outcome_receipt_id = ? "
                "WHERE decision_id = ?",
                (target, receipt_id, decision_id),
            )
            cur.commit()
        except Exception:
            cur.rollback()
            raise
        res, com = self._balances(link_hash)
        return ReservationResult(True, target, target.lower(), res, com)
