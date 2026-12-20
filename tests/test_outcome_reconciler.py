from __future__ import annotations

import sqlite3

from agent_dna.multi_org_budget import TwoPhaseBudgetLedger
from agent_dna.outcome_reconciler import reconcile_outcome
from agent_dna.swarm_guard import SwarmGuard


def test_reconcile_outcome_commits_releases_and_suspends_on_anomaly():
    conn = sqlite3.connect(":memory:")
    budget = TwoPhaseBudgetLedger(conn)
    swarm = SwarmGuard(conn)
    swarm.register_cohort(
        cohort_id="c1", max_fanout=3, updated_at="2026-12-20T13:00:00Z"
    )

    budget.reserve(decision_id="d1", link_hash="lnk-1", budget=100, amount=40)
    ind = reconcile_outcome(
        budget_ledger=budget,
        decision_id="d1",
        receipt_id="r-ind",
        status="CLAIMED",
    )
    assert ind.ok and ind.budget_result.state == "INDETERMINATE"
    assert ind.budget_result.reserved == 4000

    com = reconcile_outcome(
        budget_ledger=budget,
        decision_id="d1",
        receipt_id="r-ok",
        status="EXECUTED",
    )
    assert com.ok and com.budget_result.state == "COMMITTED"
    assert com.budget_result.committed == 4000 and com.budget_result.reserved == 0

    budget.reserve(decision_id="d2", link_hash="lnk-1", budget=100, amount=30)
    rel = reconcile_outcome(
        budget_ledger=budget,
        decision_id="d2",
        receipt_id="r-fail",
        status="NOT_EXECUTED",
        swarm_guard=swarm,
        cohort_id="c1",
        anomaly_reason="spoofed_tool_output",
        observed_at="2026-12-20T13:05:00Z",
    )
    assert rel.ok and rel.budget_result.state == "RELEASED"
    assert rel.cohort_suspended is True
