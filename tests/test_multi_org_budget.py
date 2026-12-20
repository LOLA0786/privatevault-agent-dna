from __future__ import annotations

import sqlite3

from agent_dna.multi_org_budget import TwoPhaseBudgetLedger


def test_reserve_commit_release_and_no_double_spend():
    conn = sqlite3.connect(":memory:")
    ledger = TwoPhaseBudgetLedger(conn)

    r1 = ledger.reserve(decision_id="d1", link_hash="lnk-1", budget=100, amount=60)
    assert r1.ok and r1.state == "RESERVED"
    assert r1.reserved == 6000 and r1.committed == 0

    over = ledger.reserve(decision_id="d2", link_hash="lnk-1", budget=100, amount=50)
    assert over.ok is False and over.reason == "budget_exceeded"

    ind = ledger.mark_indeterminate(decision_id="d1", receipt_id="rcpt-ind")
    assert ind.ok and ind.state == "INDETERMINATE" and ind.reserved == 6000

    rel = ledger.release(decision_id="d1", receipt_id="rcpt-fail")
    assert rel.ok and rel.state == "RELEASED"
    assert rel.reserved == 0 and rel.committed == 0

    r2 = ledger.reserve(decision_id="d2", link_hash="lnk-1", budget=100, amount=50)
    assert r2.ok and r2.reserved == 5000

    com = ledger.commit(decision_id="d2", receipt_id="rcpt-ok")
    assert com.ok and com.state == "COMMITTED"
    assert com.reserved == 0 and com.committed == 5000

    dup = ledger.commit(decision_id="d2", receipt_id="rcpt-ok")
    assert dup.ok and dup.reason == "idempotent" and dup.committed == 5000
