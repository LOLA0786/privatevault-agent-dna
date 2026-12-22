"""Deterministic decisions shared by the locked receiver and offline replay.

All guards precede mutations. A refusal is journalled with the unchanged state.
"""

from __future__ import annotations

from typing import Literal

from .protocol import (
    Doc,
    Outcome,
    Permit,
    Policy,
    RefusedError,
    Revocations,
    digest,
    require,
    verify,
)

Operation = Literal["admit", "outcome", "revocations"]
WINDOW = 300
LIST_TTL = 60


def initial() -> Doc:
    return {"feeds": {}, "permits": {}, "receipts": {}, "accounts": {}}


def _install(policy: Policy, state: Doc, feed: Revocations, now: int) -> Doc:
    org = feed.organisation
    verify(policy, feed, "revoker", now, org)
    require(
        feed.issued <= now < feed.expires <= feed.issued + LIST_TTL,
        "revocation",
        "invalid list window",
    )
    prior = state["feeds"].get(org)
    if prior:
        if prior == feed.model_dump():
            return {"ok": True, "sequence": feed.sequence}
        require(
            prior["sequence"] < feed.sequence and prior["issued"] <= feed.issued,
            "revocation",
            "rollback or conflicting sequence",
        )
        # Tombstones are permanent for this policy epoch. A fresh empty
        # snapshot cannot undo deprovisioning or revive a signing key.
        for field in ("agents", "keys", "delegations", "approvers", "permits"):
            require(
                set(prior[field]).issubset(getattr(feed, field)),
                "revocation",
                "dropped revocation",
            )
        require(
            not prior["suspended"] or feed.suspended, "revocation", "dropped suspension"
        )
    require(
        not any(feed.key_id in f["keys"] for f in state["feeds"].values()),
        "revocation",
        "revoked publisher",
    )
    state["feeds"][org] = feed.model_dump()
    return {"ok": True, "sequence": feed.sequence}


def _fresh(policy: Policy, state: Doc, now: int) -> list[Revocations]:
    lists = []
    for org in policy.organisations:
        entry = state["feeds"].get(org)
        if not entry or not entry["issued"] <= now < entry["expires"]:
            raise RefusedError("revocation", "RECEIVER_REVOCATION_LIST_STALE")
        feed = Revocations.model_validate(entry)
        verify(policy, feed, "revoker", now, org)
        require(not feed.suspended, "revocation", "RECEIVER_PERMIT_REVOKED")
        lists.append(feed)
    return lists


def _not_revoked(
    feeds: list[Revocations],
    keys: set[str],
    agents: set[str],
    links: set[str],
    approvers: set[str],
    permit: str,
) -> None:
    keys = keys.union(f.key_id for f in feeds)
    for f in feeds:
        revoked = (
            keys.intersection(f.keys)
            or agents.intersection(f.agents)
            or links.intersection(f.delegations)
            or approvers.intersection(f.approvers)
            or permit in f.permits
        )
        require(not revoked, "revocation", "RECEIVER_PERMIT_REVOKED")


def _chain(
    policy: Policy, p: Permit, now: int
) -> tuple[set[str], dict[str, tuple[str, int]]]:
    tip = digest(policy)
    limits = policy.bounds
    parent = policy.root
    agents = {parent}
    accounts = {"root": (tip, limits.budget)}
    last = 0
    for link in p.links:
        signer = verify(policy, link, "agent", now)
        require(
            link.parent == tip
            and signer.principal == parent
            and link.child not in agents
            and last <= link.issued <= p.action.issued,
            "delegation",
            "invalid parent or cycle",
        )
        b = link.bounds
        require(
            b.depth < limits.depth
            and now < b.expires <= limits.expires
            and b.budget <= limits.budget
            and set(b.scope) <= set(limits.scope)
            and set(b.destinations) <= set(limits.destinations),
            "delegation",
            "authority widened",
        )
        name = "link:" + link.link_id
        require(name not in accounts, "delegation", "repeated link")
        tip = digest(link)
        accounts[name] = (tip, b.budget)
        limits = b
        parent = link.child
        agents.add(parent)
        last = link.issued
    a = p.action
    require(
        a.chain_tip == tip
        and a.subject == parent
        and a.expires <= limits.expires
        and a.operation in limits.scope
        and a.destination in limits.destinations,
        "delegation",
        "outside grant",
    )
    return agents, accounts


def _quorum(policy: Policy, p: Permit, now: int, action_hash: str) -> list[str]:
    approvals = {a.organisation: a for a in p.approvals}
    required = set(policy.organisations)
    require(
        len(p.endorsements) == len(p.approvals) == len(required)
        and {v.organisation for v in p.endorsements} == set(approvals) == required,
        "policy_intersection",
        "missing or duplicate organisation",
    )
    subjects: set[str] = set()
    for vote in p.endorsements:
        org = vote.organisation
        approval = approvals[org]
        require(
            vote.decision == "ALLOW"
            and vote.action_digest == approval.action_digest == action_hash
            and vote.approval_digest == digest(approval),
            "policy_intersection",
            "approval mismatch or denied",
        )
        require(
            p.action.issued <= approval.issued <= vote.issued <= now
            and now < vote.expires <= approval.expires <= p.action.expires,
            "policy_intersection",
            "stale or future endorsement",
        )
        verify(policy, vote, "organisation", now, org)
        human = verify(policy, approval, "approver", now, org)
        require(
            human.principal == approval.approver == vote.approver
            and human.principal not in subjects,
            "identity",
            "invalid or duplicate approver",
        )
        subjects.add(human.principal)
    return sorted(subjects)


def _reserve(
    state: Doc,
    p: Permit,
    accounts: dict[str, tuple[str, int]],
    action_hash: str,
    now: int,
) -> None:
    a = p.action
    require(a.permit_id not in state["permits"], "replay", "permit already used")
    updates = {}
    for name, (binding, limit) in accounts.items():
        bucket = state["accounts"].get(
            name, {"binding": binding, "reserved": 0, "committed": 0}
        )
        require(bucket["binding"] == binding, "delegation", "link id rebound")
        reserved = bucket["reserved"] + a.amount
        require(reserved + bucket["committed"] <= limit, "budget", "budget_exceeded")
        updates[name] = bucket | {"reserved": reserved}
    state["accounts"].update(updates)
    state["permits"][a.permit_id] = {
        "digest": action_hash,
        "amount": a.amount,
        "accounts": sorted(accounts),
        "state": "RESERVED",
        "admitted": now,
    }


def _admit(policy: Policy, state: Doc, p: Permit, now: int) -> Doc:
    a = p.action
    feeds = _fresh(policy, state, now)
    action_hash = digest(a)
    require(
        a.domain == digest(policy)
        and a.receiver == policy.receiver
        and a.currency == policy.currency,
        "policy_intersection",
        "wrong receiver or policy",
    )
    require(
        a.issued <= now < a.expires <= a.issued + WINDOW,
        "policy_intersection",
        "stale or future permit",
    )
    require(
        p.presenter.action_digest == action_hash,
        "policy_intersection",
        "action_digest mismatch",
    )
    presenter = verify(policy, p.presenter, "agent", now)
    require(
        presenter.principal == a.subject and a.issued <= p.presenter.issued,
        "identity",
        "wrong presenter",
    )
    agents, accounts = _chain(policy, p, now)
    approvers = _quorum(policy, p, now, action_hash)
    keys = {s.key_id for s in [*p.endorsements, *p.approvals, *p.links, p.presenter]}
    _not_revoked(
        feeds,
        keys,
        agents,
        {link.link_id for link in p.links},
        set(approvers),
        a.permit_id,
    )
    # The action expiry is bounded by every ancestor. Freshness can end
    # earlier at an endorsement, a key cutoff or a required list deadline.
    deadline = min(
        a.expires,
        *(v.expires for v in p.endorsements),
        *(f.expires for f in feeds),
        *(policy.registry[k].valid_until for k in keys.union(f.key_id for f in feeds)),
    )
    _reserve(state, p, accounts, action_hash, now)
    return {
        "ok": True,
        "admitted": True,
        "stage": "admitted",
        "budget_state": "RESERVED",
        "valid_before": deadline,
        "action_digest": action_hash,
        "permit_id": a.permit_id,
        "approvers": approvers,
    }


def _outcome(policy: Policy, state: Doc, r: Outcome, now: int) -> Doc:
    verify(policy, r, "executor", now)
    _not_revoked(_fresh(policy, state, now), {r.key_id}, set(), set(), set(), "")
    entry = state["permits"].get(r.permit_id)
    if not entry or entry["digest"] != r.action_digest or entry["admitted"] > r.issued:
        raise RefusedError("receipt", "unmatched outcome")
    payload = digest(r)
    prior = state["receipts"].get(r.receipt_id)
    if prior:
        require(prior == payload, "receipt", "receipt id conflict")
        return {"ok": True, "state": entry["state"], "idempotent": True}
    require(
        entry["state"] in {"RESERVED", "INDETERMINATE"},
        "receipt",
        "outcome already final",
    )
    target = {
        "EXECUTED": "COMMITTED",
        "NOT_EXECUTED": "RELEASED",
        "INDETERMINATE": "INDETERMINATE",
    }[r.status]
    if target != "INDETERMINATE":
        for name in entry["accounts"]:
            account = state["accounts"][name]
            account["reserved"] -= entry["amount"]
            if target == "COMMITTED":
                account["committed"] += entry["amount"]
    entry["state"] = target
    state["receipts"][r.receipt_id] = payload
    return {"ok": True, "state": target}


def decide(
    policy: Policy, state: Doc, operation: Operation, body: Doc, now: int
) -> Doc:
    """Validate exact schemas before any state change. Reject malformed wire input."""
    try:
        if operation == "admit":
            return _admit(policy, state, Permit.model_validate(body), now)
        if operation == "outcome":
            return _outcome(policy, state, Outcome.model_validate(body), now)
        if operation == "revocations":
            return _install(policy, state, Revocations.model_validate(body), now)
        raise ValueError("unknown operation")
    except RefusedError as exc:
        return {
            "ok": False,
            "admitted": False,
            "stage": exc.stage,
            "reason": exc.reason,
        }
