"""Pure admission rules. No command, URL, host path or cost comes from guest code."""

from __future__ import annotations

from typing import NamedTuple

from agent_dna.enterprise.protocol import digest

from .protocol import (
    ZERO,
    Budget,
    Compute,
    Doc,
    Grant,
    Launch,
    Model,
    Policy,
    Revoke,
    Ticket,
    Write,
    require,
    sha,
)


class Plan(NamedTuple):
    job: str
    chain: list[str]
    charge: Budget


def ancestors(state: Doc, job: str, at: int) -> list[str]:
    chain: list[str] = []
    while job:
        row = state["jobs"].get(job)
        require(row and row["state"] == "running", "inactive_parent_or_job")
        require(row["expires"] > at, "expired_ancestor")
        chain.append(job)
        job = row["launch"]["parent"]
    return chain


def remaining(state: Doc, name: str, ceiling: Budget, charge: Budget) -> None:
    previous = state["spent"][name]
    for k, v in charge.model_dump().items():
        require(previous[k] + v <= getattr(ceiling, k), "budget_" + k)


def grant_for(state: Doc, job: str) -> Grant:
    return Grant.model_validate(state["jobs"][job]["launch"]["grant"])


def launch_plan(p: Policy, state: Doc, t: Ticket, a: Launch, at: int) -> Plan:
    outer = p.limit
    chain = []
    if a.parent:
        chain = ancestors(state, a.parent, at)
        parent = state["jobs"][a.parent]
        outer = grant_for(state, a.parent)
        require(
            parent["launch"]["subject"] == t.actor and "spawn" in outer.rights,
            "spawn_denied",
        )
        require(
            t.issued >= parent["admitted"]
            and t.expires <= parent["expires"]
            and a.grant.depth < outer.depth,
            "delegation_window_or_depth",
        )
    else:
        require(t.actor == p.root, "root_only")
    identities = {state["jobs"][j]["launch"]["subject"] for j in chain}
    require(
        a.subject in p.agents and a.subject not in identities | {p.root}, "bad_subject"
    )
    require(a.grant.within(outer) and a.module in a.grant.modules, "widened")
    require(a.device == "cpu" or "cuda" in a.grant.rights, "gpu_denied")
    require(
        sum(row["state"] in ("starting", "running") for row in state["jobs"].values())
        < p.max_workers,
        "capacity",
    )
    duration = t.expires - t.issued
    charge = Budget(
        compute_ms=duration, gpu_ms=duration if a.device == "cuda" else 0, inferences=0
    )
    require(charge.fits(a.grant.ceiling), "job_budget")
    return Plan(t.nonce, chain, charge)


def data_plan(
    p: Policy, state: Doc, t: Ticket, a: Compute | Write | Model, at: int, data: bytes
) -> Plan:
    chain = ancestors(state, a.job, at)
    job = state["jobs"][a.job]
    require(t.actor == job["launch"]["subject"], "wrong_presenter")
    require(job["admitted"] <= t.issued and t.expires <= job["expires"], "job_window")
    rights = grant_for(state, a.job).rights
    if isinstance(a, Compute):
        require("compute" in rights, "compute_denied")
    elif isinstance(a, Write):
        require("write." + a.dataset in rights, "dataset_denied")
        require(0 < len(data) <= 1048576 and sha(data) == a.content, "payload_changed")
        require(state["datasets"].get(a.dataset) == a.previous, "stale_dataset")
        require(a.previous != a.content, "unchanged_dataset")
    else:
        require(p.weights.get(a.model) == a.content, "weight_mismatch")
        right = a.kind + "." + a.model
        if a.destination:
            require(a.destination in p.recipients, "unknown_destination")
            right += "." + a.destination
        require(right in rights, "model_denied")
    return Plan(
        a.job, chain, Budget(compute_ms=0, gpu_ms=0, inferences=int(a.kind == "infer"))
    )


def reserve(p: Policy, state: Doc, t: Ticket, at: int, data: bytes) -> Plan:
    """Check the full chain and then debit every ancestor in one snapshot."""
    a = t.action
    require(t.nonce not in state["used"], "replay")
    require(isinstance(a, Write) or not data, "unexpected_data")
    if isinstance(a, Launch):
        plan = launch_plan(p, state, t, a, at)
    elif isinstance(a, Revoke):
        require(t.actor == p.root and a.job in state["jobs"], "cannot_revoke")
        plan = Plan(a.job, [], ZERO)
    else:
        plan = data_plan(p, state, t, a, at, data)
    remaining(state, "root", p.limit.ceiling, plan.charge)
    for j in plan.chain:
        remaining(state, "job:" + j, grant_for(state, j).ceiling, plan.charge)
    for k in ["root", *("job:" + j for j in plan.chain)]:
        state["spent"][k] = (
            Budget.model_validate(state["spent"][k]).plus(plan.charge).model_dump()
        )
    if isinstance(a, Launch):
        state["spent"]["job:" + plan.job] = plan.charge.model_dump()
        state["jobs"][plan.job] = {
            "launch": a.model_dump(),
            "expires": t.expires,
            "state": "starting",
            "admitted": at,
        }
    state["used"][t.nonce] = digest(t)
    return plan


def descendants(state: Doc, target: str) -> set[str]:
    family = {target}
    # The wire policy limits depth to eight.
    for _ in range(8):
        family.update(
            [j for j, r in state["jobs"].items() if r["launch"]["parent"] in family]
        )
    return family
