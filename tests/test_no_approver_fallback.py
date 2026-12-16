"""require_approval with no approver follows PV_NO_APPROVER_FALLBACK.

The default is deny. queue keeps the hold. allow is an explicit opt-in
and never turns a block into an allow. A pinned approver is left alone.
"""

from __future__ import annotations

import time

from agent_dna.advisory import AdvisorySignal, Severity
from agent_dna.approval_fallback import (
    FALLBACK_ENV,
    apply_no_approver_fallback,
    no_approver_fallback_mode,
)
from agent_dna.decision import Decision, DecisionEngine, DecisionResult
from agent_dna.grants import GrantRegistry
from agent_dna.runtime import RuntimeMonitor
from agent_dna.trace import AgentAction


class _Scorer:
    def score(self, action, prev_capability=None):
        return AdvisorySignal(
            agent_id=action.agent_id,
            capability=action.capability,
            drift_score=0.0,
            severity=Severity.INFO,
            reasons=[],
        )


def _hold() -> DecisionResult:
    return DecisionResult(
        decision=Decision.REQUIRE_APPROVAL,
        triggered_by="authorization",
        reason="Capability 'web.fetch_page' is not covered by an approved grant.",
        capability="web.fetch_page",
        agent_id="agent",
        drift_score=0.0,
        severity=Severity.INFO,
    )


def _block() -> DecisionResult:
    return DecisionResult(
        decision=Decision.BLOCK,
        triggered_by="policy",
        reason="customer rule",
        capability="web.fetch_page",
        agent_id="agent",
        drift_score=0.0,
        severity=Severity.CRITICAL,
    )


def test_unset_keeps_the_hold_so_a_person_can_be_asked(monkeypatch):
    monkeypatch.delenv(FALLBACK_ENV, raising=False)
    assert no_approver_fallback_mode() == "queue"
    result = apply_no_approver_fallback(_hold(), approver_configured=False)
    assert result.decision is Decision.REQUIRE_APPROVAL
    assert result.triggered_by == "authorization"


def test_deny_blocks_and_says_why(monkeypatch):
    monkeypatch.setenv(FALLBACK_ENV, "deny")
    result = apply_no_approver_fallback(_hold(), approver_configured=False)
    assert result.decision is Decision.BLOCK
    assert result.triggered_by == "no_approver"
    assert "denied" in result.reason
    assert "PV_APPROVER_TRUST_BUNDLE is unset" in result.reason
    assert "authorization" in result.reason


def test_queue_keeps_the_hold(monkeypatch):
    monkeypatch.setenv(FALLBACK_ENV, "queue")
    result = apply_no_approver_fallback(_hold(), approver_configured=False)
    assert result.decision is Decision.REQUIRE_APPROVAL
    assert result.triggered_by == "authorization"


def test_allow_is_explicit_and_says_so(monkeypatch):
    monkeypatch.setenv(FALLBACK_ENV, "allow")
    result = apply_no_approver_fallback(_hold(), approver_configured=False)
    assert result.decision is Decision.ALLOW
    assert "allow" in result.reason
    assert "no person" in result.reason


def test_allow_does_not_lift_a_block(monkeypatch):
    monkeypatch.setenv(FALLBACK_ENV, "allow")
    result = apply_no_approver_fallback(_block(), approver_configured=False)
    assert result.decision is Decision.BLOCK
    assert result.triggered_by == "policy"


def test_an_unknown_mode_is_deny(monkeypatch):
    monkeypatch.setenv(FALLBACK_ENV, "yes")
    result = apply_no_approver_fallback(_hold(), approver_configured=False)
    assert result.decision is Decision.BLOCK
    assert result.triggered_by == "no_approver"


def test_a_configured_approver_keeps_the_hold(monkeypatch):
    monkeypatch.delenv(FALLBACK_ENV, raising=False)
    result = apply_no_approver_fallback(_hold(), approver_configured=True)
    assert result.decision is Decision.REQUIRE_APPROVAL
    assert result.triggered_by == "authorization"


def test_the_monitor_denies_an_ungranted_call_when_no_approver_is_set(monkeypatch):
    monkeypatch.setenv(FALLBACK_ENV, "deny")
    engine = DecisionEngine(scorer=_Scorer(), authorizer=GrantRegistry())
    action = AgentAction(
        agent_id="agent",
        capability="web.fetch_page",
        timestamp=time.time(),
        arguments={"query": "docs"},
    )
    result = RuntimeMonitor(engine).process(action)
    assert result.decision is Decision.BLOCK
    assert result.triggered_by == "no_approver"
    assert "web.fetch_page" in result.reason


def test_the_monitor_keeps_the_hold_when_an_approver_is_pinned(monkeypatch):
    monkeypatch.delenv(FALLBACK_ENV, raising=False)
    engine = DecisionEngine(scorer=_Scorer(), authorizer=GrantRegistry())
    engine.approvals = object()
    action = AgentAction(
        agent_id="agent",
        capability="web.fetch_page",
        timestamp=time.time(),
        arguments={},
    )
    result = RuntimeMonitor(engine).process(action)
    assert result.decision is Decision.REQUIRE_APPROVAL
