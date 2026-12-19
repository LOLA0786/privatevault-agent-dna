"""A hold is kept when no approver is pinned. It is never turned into an allow.

The only mode is deny, and it is the default (unset, blank, allow and queue
all mean deny). Deny keeps require_approval. With an approver pinned the
reason is unchanged, so a person can approve it. With none, the reason says
the hold is not an allow. A block stays a block.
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


def _hold(trigger: str = "authorization") -> DecisionResult:
    return DecisionResult(
        decision=Decision.REQUIRE_APPROVAL,
        triggered_by=trigger,
        reason=f"held by {trigger}",
        capability="web.fetch_page",
        agent_id="agent",
        drift_score=0.2,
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


def test_the_default_is_deny_and_keeps_the_hold(monkeypatch):
    monkeypatch.delenv(FALLBACK_ENV, raising=False)
    assert no_approver_fallback_mode() == "deny"
    result = apply_no_approver_fallback(_hold(), approver_configured=False)
    assert result.decision is Decision.REQUIRE_APPROVAL
    assert result.triggered_by == "authorization"
    assert "is not an allow" in result.reason
    assert "held by authorization" in result.reason


def test_deny_keeps_drift_consensus_economics_and_ungranted(monkeypatch):
    monkeypatch.setenv(FALLBACK_ENV, "deny")
    for trigger in ("drift", "consensus", "economics", "authorization"):
        result = apply_no_approver_fallback(_hold(trigger), approver_configured=False)
        assert result.decision is Decision.REQUIRE_APPROVAL, trigger
        assert result.decision is not Decision.ALLOW
        assert result.triggered_by == trigger
        assert f"held by {trigger}" in result.reason


def test_allow_is_not_a_mode(monkeypatch):
    monkeypatch.setenv(FALLBACK_ENV, "allow")
    assert no_approver_fallback_mode() == "deny"
    result = apply_no_approver_fallback(_hold("drift"), approver_configured=False)
    assert result.decision is Decision.REQUIRE_APPROVAL
    assert result.decision is not Decision.ALLOW


def test_queue_is_not_a_mode(monkeypatch):
    monkeypatch.setenv(FALLBACK_ENV, "queue")
    result = apply_no_approver_fallback(_hold(), approver_configured=False)
    assert result.decision is Decision.REQUIRE_APPROVAL
    assert "is not an allow" in result.reason


def test_a_block_stays_a_block(monkeypatch):
    monkeypatch.setenv(FALLBACK_ENV, "allow")
    result = apply_no_approver_fallback(_block(), approver_configured=False)
    assert result.decision is Decision.BLOCK
    assert result.triggered_by == "policy"


def test_the_monitor_keeps_an_ungranted_hold_and_says_it_is_not_an_allow(monkeypatch):
    monkeypatch.setenv(FALLBACK_ENV, "deny")
    engine = DecisionEngine(scorer=_Scorer(), authorizer=GrantRegistry())
    action = AgentAction(
        agent_id="agent",
        capability="web.fetch_page",
        timestamp=time.time(),
        arguments={"query": "docs"},
    )
    result = RuntimeMonitor(engine).process(action)
    assert result.decision is Decision.REQUIRE_APPROVAL
    assert result.triggered_by == "authorization"
    assert "is not an allow" in result.reason
    assert "web.fetch_page" in result.reason


def test_the_monitor_keeps_the_hold_when_an_approver_is_pinned(monkeypatch):
    monkeypatch.setenv(FALLBACK_ENV, "deny")
    engine = DecisionEngine(scorer=_Scorer(), authorizer=GrantRegistry())
    engine.approvals = object()
    action = AgentAction(
        agent_id="agent",
        capability="web.fetch_page",
        timestamp=time.time(),
        arguments={"query": "docs"},
    )
    result = RuntimeMonitor(engine).process(action)
    assert result.decision is Decision.REQUIRE_APPROVAL
    assert result.triggered_by == "authorization"
    assert "no_approver" not in result.reason
    assert "is not an allow" not in result.reason
