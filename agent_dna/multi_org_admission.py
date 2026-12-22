"""Unified fail-closed multi-org admission pipeline.

Evaluates a cross-organisation action in strict order:
1. ``SwarmGuard``: cohort is active, sender is an authorized parent, and
   fan-out is within cap.
2. ``MultiOrgRevocationCache``: every required organisation's signed
   revocation list is fresh and does not revoke the permit, agent, or org.
3. ``evaluate_policy_intersection``: every required organisation supplies a
   valid, unexpired ``ALLOW`` endorsement over the canonical action digest.
4. ``TwoPhaseBudgetLedger.reserve``: atomically holds ``amount`` only after
   all cryptographic checks succeed.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from .multi_org_budget import TwoPhaseBudgetLedger
from .multi_org_policy import (
    MultiOrgTrustStore,
    canonical_action_digest,
    evaluate_policy_intersection,
)
from .multi_org_revocation import MultiOrgRevocationCache
from .swarm_guard import SwarmGuard


@dataclass(frozen=True)
class AdmissionDecision:
    admitted: bool
    stage: str
    reason: str
    action_digest: str
    effective_max_amount: float | None = None
    effective_expires_at: datetime | None = None
    budget_state: str | None = None


def evaluate_admission(
    *,
    action: Mapping[str, Any],
    decision_id: str,
    link_hash: str,
    budget: float,
    amount: float,
    authorization: Mapping[str, Any],
    trust_store: MultiOrgTrustStore,
    revocation_cache: MultiOrgRevocationCache,
    budget_ledger: TwoPhaseBudgetLedger,
    swarm_guard: SwarmGuard,
    cohort_id: str,
    sender_id: str,
    receiver_id: str,
    authorized_parents: set[str] | frozenset[str],
    required_orgs: Sequence[str],
    endorsements: Sequence[Mapping[str, Any]],
    now: datetime,
    clock_skew: timedelta = timedelta(0),
) -> AdmissionDecision:
    """Run all cross-org admission gates in strict fail-closed order."""
    digest = canonical_action_digest(action)

    swarm = swarm_guard.check_peer_instruction(
        cohort_id=cohort_id,
        sender_id=sender_id,
        receiver_id=receiver_id,
        authorized_parents=authorized_parents,
        observed_at=now.isoformat(),
    )
    if not swarm.allowed:
        return AdmissionDecision(False, "swarm_guard", swarm.reason, digest)

    revoked = revocation_cache.refusal(
        required_orgs, authorization, now=now, clock_skew=clock_skew
    )
    if revoked is not None:
        code, detail = revoked
        return AdmissionDecision(False, "revocation", f"{code}: {detail}", digest)

    policy = evaluate_policy_intersection(
        trust_store=trust_store,
        required_orgs=required_orgs,
        action_digest=digest,
        endorsements=endorsements,
        now=now,
    )
    if not policy.allowed:
        return AdmissionDecision(False, "policy_intersection", policy.reason, digest)

    if (
        type(amount) not in (int, float)
        or type(action.get("amount")) not in (int, float)
        or action.get("amount") != amount
    ):
        return AdmissionDecision(
            False, "policy_intersection", "amount mismatch", digest
        )
    if policy.effective_max_amount is not None and amount > policy.effective_max_amount:
        return AdmissionDecision(
            False,
            "policy_intersection",
            f"amount {amount} exceeds effective_max_amount {policy.effective_max_amount}",
            digest,
            effective_max_amount=policy.effective_max_amount,
            effective_expires_at=policy.effective_expires_at,
        )

    if policy.effective_allowed_actions is not None and (
        not isinstance(action.get("operation"), str)
        or action.get("operation") not in policy.effective_allowed_actions
    ):
        return AdmissionDecision(
            False, "policy_intersection", "operation outside intersection", digest
        )
    permit = authorization.get("execution_authorization_id")
    if not isinstance(permit, str) or not permit:
        return AdmissionDecision(False, "policy_intersection", "missing permit", digest)
    # The legacy caller supplies the identity separately. Burn every verified
    # endorsement as well, so changing both caller identifiers cannot replay it.
    tokens = ("permit:" + permit,) + tuple(
        "allow:"
        + canonical_action_digest({k: v for k, v in e.items() if k != "signature"})
        for e in endorsements
    )
    res = budget_ledger.reserve(
        decision_id=decision_id,
        link_hash=link_hash,
        budget=budget,
        amount=amount,
        once=tokens,
    )
    if not res.ok:
        return AdmissionDecision(
            False,
            "budget",
            res.reason,
            digest,
            effective_max_amount=policy.effective_max_amount,
            effective_expires_at=policy.effective_expires_at,
            budget_state=res.state,
        )

    return AdmissionDecision(
        True,
        "admitted",
        "all gates passed and budget reserved",
        digest,
        effective_max_amount=policy.effective_max_amount,
        effective_expires_at=policy.effective_expires_at,
        budget_state=res.state,
    )
