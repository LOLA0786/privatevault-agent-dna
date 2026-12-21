# ADR 0071: Cross-organisation admission and swarm containment architecture

- Status: Accepted
- Date: 2026-12-20

## Context

Earlier changes added independent, fail-closed primitives for multi-organisation
policy intersection, revocation fan-out, two-phase budget accounting, mutual
checkpoint exchange with equivocation detection, identity registration, swarm
cohort containment, unified admission, and outcome reconciliation.

## Decision

Compose the primitives in strict fail-closed order inside
`agent_dna/multi_org_admission.py`:

1. `SwarmGuard` (`agent_dna/swarm_guard.py`, L5) — cohort active, sender is
   an authorized parent, distinct-peer fan-out within cap.
2. `MultiOrgRevocationCache` (`agent_dna/multi_org_revocation.py`, L2) — all
   required organisation revocation lists fresh and not revoked.
3. `evaluate_policy_intersection` (`agent_dna/multi_org_policy.py`, L2) — all
   required organisations signed `ALLOW` over the canonical `action_digest`
   with bounds strictly intersected.
4. `TwoPhaseBudgetLedger.reserve` (`agent_dna/multi_org_budget.py`, L3) —
   atomic hold only after steps 1–3 succeed.

Execution receipts reconcile via `reconcile_outcome`
(`agent_dna/outcome_reconciler.py`, L5), optionally escalating spoofing or
equivocation anomalies into a cohort kill-switch. Peer log integrity is
audited via `CheckpointExchangeStore` (`agent_dna/checkpoint_exchange.py`,
L5), and signing keys with owner/vendor metadata live in `IdentityRegistry`
(`agent_dna/identity_registry.py`, L6).

## Consequences

- Single-organisation deployments remain unchanged unless opted in.
- Direct DB-writer tampering on the agent side remains mitigated primarily by
  the receiver's independent used-permit ledger until external anchoring is
  enabled.
- Model/provider/operator independence labels remain operator-declared unless
  backed by external attestation.
