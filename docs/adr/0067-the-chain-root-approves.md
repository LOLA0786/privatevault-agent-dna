# 0067: Approvals go to the person the delegation chain acts for

Status:     proposed
Date:       2026-12-14
Pinned by:  tests/multi_agent_security/test_root_approval.py::test_role_holders_alone_cannot_approve_for_the_chain
            (role holders alone cannot approve for the chain) and
            tests/multi_agent_security/test_root_approval.py::test_the_flag_only_adds_an_approval
            (the flag never makes an approval easier to get)

## What forced the decision

Since the delegation gate went on `/v1/decide`, an action can carry the
chain it acts for: a root (a person, or the operator), then agent A, then
agent B, each link narrower than the one before. When such an action was
held for approval, the approval bridge (ADR 0020) and the approval policy
(ADR 0031) chose approvers by capability and role alone. A treasury officer
could approve agent B's payment although the authority B was spending was
Alice's, and Alice never saw it. The engine already held the verified chain
when it weighed the approval. It did not use it.

## The decision

- An approval policy rule may set `"root_must_approve": true`. The policy's
  new `root_approvers` maps each delegation root, by the name the
  delegation file pins under `roots`, to the approver principals who may
  approve for it: the person, and anyone they asked to stand in.

      "rules": [
        {"capability": "payments.*", "min_approvals": 1,
         "roles": ["controller"], "root_must_approve": true}
      ],
      "root_approvers": {"alice": ["alice@bank.example", "bob@bank.example"]}

- When the decision was made under a verified chain, the bridge reads the
  chain's root (its first party, `chain_root`) from the delegation seal that
  an approved ALLOW carries into its record. The rule then needs one
  approval from someone named for that root, and everything else it asks,
  from other people. That approval needs no role and fills no `require`
  slot. One person fills one slot: a stand-in who also holds a role counts
  once.
- Refusals spend nothing. No approval from someone named for the root, or
  nobody named for it: `APPROVAL_ROOT_REQUIRED`. The rest of the rule unmet:
  `APPROVAL_QUORUM_NOT_MET`.
- The flag only adds. Every set of approvers it accepts contains one the
  rule accepts without it. An action under no chain is judged by the rule
  without the flag, so leaving the chain out gains an agent nothing. Where
  the root's approval must be unavoidable, the delegation file makes the
  chain mandatory (`required_for`, `required_agents`), and a missing chain
  is a BLOCK.
- The same holds for a channel hold (ADR 0063) that an approval lifts.
- A held decide (202) under a chain whose rule asks for the root says who
  may approve: `approval_needed` names the rule, the root (`on_behalf_of`),
  `root_approvers`, and the rule's count, roles and required roles. It is
  not sealed; the record's reason says why the action is held. An approved
  ALLOW's sealed reason says who approved for whom, and still ends with the
  chain's seal.
- Separation of duties is unchanged. A person named for the root cannot
  approve when they are the caller, the agent, or the principal the action
  runs as.
- `/v1/runtime` names the rules that ask for the root, and says so when no
  delegation file is set and none of them can apply.
- The file stays `pv-approval-policy/0.1`. Earlier runtimes refuse unknown
  fields, so a policy that asks for the root never loads where it would be
  ignored.

## Alternatives rejected

- **The root's approval in place of the rule.** Simpler for a person and
  their own agent. But adding the flag would then let someone with no role
  approve what a treasury officer had to approve before, and an agent with
  chains from two roots could present the one whose approver is easier to
  persuade.
- **Asking for the root whenever a chain is presented.** A root is often
  the operator's own key, not a person who signs approvals, and existing
  policies would change meaning on upgrade.
- **Matching root names to approver principals by name.** The delegation
  file and the approver trust bundle are separate namespaces. A root called
  `operator` and an approver called `operator` would silently be one
  person. The policy names them.
- **The root naming its stand-ins in its signed link.** Better provenance,
  but a new link format and broker support. The operator's policy file is
  where approvers are already named.

## What this costs us

- Every root needs an entry in `root_approvers`. Under such a rule, a chain
  from a root nobody is named for cannot be approved at all.
- A rule under a chain needs one more person than its `min_approvals`. A
  rule with the flag asks at most nine, so the set stays within the ten
  approvals a decide accepts.
- The policy records who stands in, not the person. A stale file lets a
  former stand-in keep approving, as a stale role does (ADR 0031).
- `approval_needed` tells the caller who may approve for its root. Approver
  principals are not secret, but the response did not carry them before.

## What it does not do

- An approval does not name the chain. It binds the exact action and is
  spent once, and it is judged against the chain the decision is made
  under, which need not be one the approver saw.
- Chains do not yet travel through the ADR 0065 paths (the A2A gateway, the
  message SDKs, hand-offs, `pv wrap --store`). Those decisions carry no
  chain, so there is no root to ask.
- There is no approval UI or notification. `approval_needed` is what one
  would route on.
- Only the root is a person here. Every later party in a chain is an agent.

## What would make us revisit

Approvals that name the chain they were given under; stand-ins signed by
the root; a rule where the person alone approves their own agents; chains
carried by the ADR 0065 paths.
