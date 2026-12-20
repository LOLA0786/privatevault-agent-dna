from __future__ import annotations

import pytest

from examples.cross_org_http_demo import run_demo


def test_cross_org_http_demo_outcomes(capsys: pytest.CaptureFixture[str]) -> None:
    run_demo()
    out = capsys.readouterr().out

    assert "1. VALID PAYMENT: 200" in out
    assert "'admitted': True" in out
    assert "'budget_state': 'RESERVED'" in out
    assert "COMMIT OUTCOME: 200" in out
    assert "'state': 'COMMITTED'" in out

    assert "2. OVER BUDGET: 403" in out
    assert "'stage': 'budget'" in out
    assert "'reason': 'budget_exceeded'" in out

    assert "3. ALTERED ACTION: 403" in out
    assert "'stage': 'policy_intersection'" in out
    assert "'reason': 'action_digest mismatch'" in out

    assert "4. REVOKED AGENT: 403" in out
    assert "'stage': 'revocation'" in out
    assert "RECEIVER_PERMIT_REVOKED" in out
