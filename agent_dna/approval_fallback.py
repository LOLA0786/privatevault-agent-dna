"""What require_approval means when nobody is configured to approve it.

The authorization and policy levels can hold an action for a person. With
``PV_APPROVER_TRUST_BUNDLE`` unset, that hold follows
``PV_NO_APPROVER_FALLBACK``:

* unset — the hold is unchanged, so a client that asks a person still can
  (the Claude Code hook, ADR 0037)
* ``deny`` — the action is blocked, and the reason says so. This is the
  value to set when no person will approve; an app that only has a model
  should set it
* ``queue`` — the hold is unchanged, for a queue outside PrivateVault
* ``allow`` — the action is allowed; an explicit opt-in

An unrecognised or blank value is deny. A configured approver leaves the
verdict unchanged, and a block is never turned into anything else.
"""

from __future__ import annotations

import os

from agent_dna.advisory import Severity
from agent_dna.decision import Decision, DecisionResult

FALLBACK_ENV = "PV_NO_APPROVER_FALLBACK"
MODES = frozenset({"deny", "allow", "queue"})
TRIGGERED_BY_NO_APPROVER = "no_approver"


def no_approver_fallback_mode() -> str:
    """``deny``, ``allow`` or ``queue``.

    Unset keeps the hold (``queue``). A blank or unrecognised value is deny.
    """
    raw = os.environ.get(FALLBACK_ENV)
    if raw is None:
        return "queue"
    raw = raw.strip().lower()
    if raw in MODES:
        return raw
    return "deny"


def approver_is_configured(engine: object) -> bool:
    """True when the engine has an approver trust bundle pinned on it."""
    core = getattr(engine, "engine", engine)
    return getattr(core, "approvals", None) is not None


def apply_no_approver_fallback(
    result: DecisionResult,
    *,
    approver_configured: bool,
    mode: str | None = None,
) -> DecisionResult:
    """Apply the fallback to a hold when no approver is configured."""
    if approver_configured or result.decision is not Decision.REQUIRE_APPROVAL:
        return result
    chosen = no_approver_fallback_mode() if mode is None else mode.strip().lower()
    if chosen not in MODES:
        chosen = "deny"
    if chosen == "queue":
        return result
    held = f"Held by {result.triggered_by}: {result.reason}"
    if chosen == "allow":
        reason = (
            f"{TRIGGERED_BY_NO_APPROVER}: PV_APPROVER_TRUST_BUNDLE is unset and "
            f"{FALLBACK_ENV}=allow, so this require_approval ran with no person. "
            f"{held}"
        )
        decision = Decision.ALLOW
        severity = result.severity
    else:
        reason = (
            f"{TRIGGERED_BY_NO_APPROVER}: PV_APPROVER_TRUST_BUNDLE is unset, so "
            f"this require_approval is denied ({FALLBACK_ENV}=deny). Set "
            f"{FALLBACK_ENV}=queue to keep the hold, or =allow to run it. {held}"
        )
        decision = Decision.BLOCK
        severity = Severity.CRITICAL
    return DecisionResult(
        decision=decision,
        triggered_by=TRIGGERED_BY_NO_APPROVER,
        reason=reason,
        capability=result.capability,
        agent_id=result.agent_id,
        drift_score=result.drift_score,
        severity=severity,
        invariant_message=result.invariant_message,
        advisory_reasons=list(result.advisory_reasons),
        evidence=result.evidence,
        grant_id=result.grant_id,
        policy_id=result.policy_id,
        approval_artifact_digest=result.approval_artifact_digest,
        also_fired=[result.triggered_by, *result.also_fired],
        delegation_seal=result.delegation_seal,
    )
