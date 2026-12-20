"""Reconcile execution outcomes into budget reservations and swarm controls.

Maps signed execution receipt states to ``TwoPhaseBudgetLedger`` transitions:

- ``EXECUTED`` -> ``commit`` (irrevocably charged).
- ``NOT_EXECUTED`` -> ``release`` (returned to available budget).
- ``CLAIMED`` / ``INDETERMINATE`` -> ``mark_indeterminate`` (held in
  ``reserved`` so double-spend stays impossible while status is open).
"""

from __future__ import annotations

from dataclasses import dataclass

from .multi_org_budget import ReservationResult, TwoPhaseBudgetLedger
from .swarm_guard import SwarmGuard

_OUTCOME_STATES = frozenset({"EXECUTED", "NOT_EXECUTED", "CLAIMED", "INDETERMINATE"})


@dataclass(frozen=True)
class ReconcileResult:
    ok: bool
    outcome_status: str
    budget_result: ReservationResult
    cohort_suspended: bool = False


def reconcile_outcome(
    *,
    budget_ledger: TwoPhaseBudgetLedger,
    decision_id: str,
    receipt_id: str,
    status: str,
    swarm_guard: SwarmGuard | None = None,
    cohort_id: str | None = None,
    anomaly_reason: str | None = None,
    observed_at: str | None = None,
) -> ReconcileResult:
    """Apply an execution receipt outcome to the budget ledger and optional cohort."""
    if status not in _OUTCOME_STATES:
        raise ValueError(f"unsupported outcome status: {status}")

    if status == "EXECUTED":
        budget_res = budget_ledger.commit(
            decision_id=decision_id, receipt_id=receipt_id
        )
    elif status == "NOT_EXECUTED":
        budget_res = budget_ledger.release(
            decision_id=decision_id, receipt_id=receipt_id
        )
    else:
        budget_res = budget_ledger.mark_indeterminate(
            decision_id=decision_id, receipt_id=receipt_id
        )

    suspended = False
    if anomaly_reason and swarm_guard is not None and cohort_id and observed_at:
        swarm_guard.suspend_cohort(
            cohort_id=cohort_id,
            reason=anomaly_reason,
            updated_at=observed_at,
        )
        suspended = True

    return ReconcileResult(
        ok=budget_res.ok,
        outcome_status=status,
        budget_result=budget_res,
        cohort_suspended=suspended,
    )
