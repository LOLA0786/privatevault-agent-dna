"""A hold is not an allow when no approver is configured.

``PV_NO_APPROVER_FALLBACK`` has one mode, ``deny``, and that is the default.
Deny keeps the hold: ``require_approval`` stays ``require_approval``. It does
not become an allow. A pinned approver is what can satisfy the hold, through
a signed approval. ``allow`` and ``queue`` are not modes; a value other than
``deny`` is still deny, so a typo cannot run the action.

Missing authority therefore never ends in an allow (INVARIANTS.md 2).
"""

from __future__ import annotations

from agent_dna.decision import Decision, DecisionResult

FALLBACK_ENV = "PV_NO_APPROVER_FALLBACK"
MODE = "deny"
TRIGGERED_BY_NO_APPROVER = "no_approver"


def no_approver_fallback_mode() -> str:
    """Always ``deny``. Unset, blank, ``allow``, ``queue`` and anything else."""
    return MODE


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
    """Keep a hold. Never turn it into an allow.

    ``mode`` is ignored: ``allow`` and ``queue`` are not modes. Deny, the
    only mode, keeps ``require_approval`` so a person can still be asked
    when an approver is pinned, and so a missing approver cannot run the
    action either. The approver flag is part of the call so a pinned
    approver is what the tests set, not an unset default.
    """
    del mode
    if approver_configured or result.decision is not Decision.REQUIRE_APPROVAL:
        return result
    note = (
        f"{TRIGGERED_BY_NO_APPROVER}: PV_APPROVER_TRUST_BUNDLE is unset "
        f"({FALLBACK_ENV}=deny). This hold is kept and is not an allow."
    )
    if note in result.reason:
        return result
    result.reason = f"{result.reason} {note}"
    return result
