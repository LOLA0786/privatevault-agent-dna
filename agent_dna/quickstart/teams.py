"""``pv multi-agent``, ``pv swarm``, ``pv cross-org``: what protects several agents.

    pv swarm [--url http://127.0.0.1:8000]

Each asks the running server which of its controls are on (``GET /v1/runtime``)
and names the setting that turns on the others. What the repository has only as a
library is listed apart: no server uses it, so it protects nobody yet. ``pv swarm stopped``,
``stop`` and ``start`` are in ``stops.py``.

- ``multi-agent``: a few agents that vote, hand over work or write to each other.
- ``swarm``: many agents at once, each small, together too much.
- ``cross-org``: agents of two companies that do not trust each other's word.
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from . import stops
from .verify import _get

Entry = Mapping[str, Any]


def _attached(entry: Entry) -> bool:
    return entry.get("status") in {"attached", "enforced"}


def _limits(entry: Entry) -> Mapping[str, Mapping[str, str]]:
    return entry.get("limits") or {}


@dataclass(frozen=True)
class Control:
    says: str
    key: str  # in the composition of GET /v1/runtime
    setting: str
    on: Callable[[Entry], bool] = _attached


@dataclass(frozen=True)
class Library:
    says: str
    module: str


@dataclass(frozen=True)
class Team:
    says: str
    controls: tuple[Control, ...]
    not_on_the_server: tuple[Library, ...] = ()
    at_the_gate: tuple[str, ...] = ()


TEAMS = {
    "multi-agent": Team(
        "a few agents that vote, hand over work or write to each other",
        (
            Control(
                "Several agents must agree, each vote signed",
                "consensus",
                "PV_CONSENSUS_FILE",
                lambda e: _attached(e) and "pinned voter(s)" in str(e.get("detail")),
            ),
            Control(
                "A payment waits until each role has signed how much may be paid",
                "statements",
                "PV_STATEMENTS_FILE and statements in PV_OPERATIONS_FILE",
            ),
            Control(
                "Authority handed to another agent only shrinks",
                "delegation",
                "PV_DELEGATION_FILE",
            ),
            Control(
                "Whoever starts a payment cannot approve it",
                "lineage",
                "PV_LINEAGE=enforce",
            ),
            Control(
                "Messages between agents are decided and recorded",
                "channels",
                "PV_CHANNELS_FILE",
            ),
        ),
    ),
    "swarm": Team(
        "many agents at once, each small, together too much",
        (
            Control(
                "One daily limit on money for all agents together",
                "money_limits",
                "PV_MONEY_LIMITS",
                lambda e: any(x["per"] != "agent" for x in _limits(e).values()),
            ),
            Control(
                "All parts of one order, trip or loan together stay within its total",
                "totals",
                "PV_TOTAL_BOOK_FILE and total in PV_OPERATIONS_FILE",
            ),
            Control(
                "One cap for a group of agents that you name",
                "circuit_breaker",
                "PV_BREAKER_GROUPS_FILE",
                lambda e: "group_volume_caps" in str(e.get("detail")),
            ),
            Control(
                "When one of a team is stopped, all of it stops",
                "circuit_breaker",
                "PV_BREAKER_GROUPS_FILE and stop_together in it",
                lambda e: "stop_together" in str(e.get("detail")),
            ),
            Control(
                "An agent that runs away is suspended",
                "circuit_breaker",
                "PV_BREAKER_MAX_DECISIONS",
                lambda e: "max_decisions" in str(e.get("detail")),
            ),
            Control(
                "An agent that touches a decoy is suspended",
                "decoys",
                "PV_DECOYS_FILE and PV_DECOY_KEY",
            ),
        ),
    ),
    "cross-org": Team(
        "agents of two companies that do not trust each other's word",
        (
            Control(
                "A payment waits until the other company has signed how much",
                "statements",
                "PV_STATEMENTS_FILE and statements in PV_OPERATIONS_FILE",
            ),
            Control(
                "Each company holds the other's signed log heads",
                "checkpoint_exchange",
                "PV_CHECKPOINT_PEERS_FILE",
            ),
            Control(
                "A permit names the agent that may present it",
                "presenter_binding",
                "PV_PRESENTER_BUNDLE",
            ),
        ),
        (
            Library(
                "A payment checks the revocation list of every company",
                "agent_dna.multi_org_revocation",
            ),
            Library("One budget over several companies", "agent_dna.multi_org_budget"),
        ),
        (
            "Agents of other companies do here only what was agreed (PV_GUESTS_FILE, "
            "pv guests show)",
        ),
    ),
}


def report(name: str, composition: Mapping[str, Entry], url: str) -> str:
    team = TEAMS[name]
    lines = [f"pv {name}: {team.says}", f"  server {url}", ""]
    for control in team.controls:
        entry = composition.get(control.key, {})
        if control.on(entry):
            lines.append(f"  on   {control.says}")
            for limit_id, limit in _limits(entry).items():
                per = "in all" if limit["per"] == "all" else f"per {limit['per']}"
                lines.append(
                    f"         {limit_id}: {limit['max_per_day']} a day, {per}"
                )
        elif entry.get("status") == "shadow":
            lines.append(f"  part {control.says}: it reports and stops nothing")
        else:
            lines.append(f"  off  {control.says}")
            lines.append(f"         turn it on with {control.setting}")
    if team.at_the_gate:
        lines += ["", "At your gate, which this does not ask:"]
        lines += [f"  {says}" for says in team.at_the_gate]
    if team.not_on_the_server:
        lines += ["", "In the repository, and on no server yet:"]
        lines += [f"  {x.says} ({x.module})" for x in team.not_on_the_server]
    return "\n".join(lines)


def cmd_team(args: argparse.Namespace) -> int:
    url = args.url.rstrip("/")
    try:
        answer = json.loads(_get(url + "/v1/runtime", os.getenv(args.api_key_env)))
        composition = answer["composition"]
    except urllib.error.HTTPError as exc:
        # The name is not printed: a key typed there by mistake would show.
        why = "it needs a key, see --api-key-env" if exc.code == 401 else "see its log"
        print(f"pv {args.asks_about}: {url} answered {exc.code}; {why}")
        return 2
    except (OSError, ValueError, KeyError) as exc:
        print(f"pv {args.asks_about}: no PrivateVault answers at {url} ({exc})")
        print("  start one with: pv up")
        return 2
    print(report(args.asks_about, composition, url))
    return 0


def add_parsers(sub: argparse._SubParsersAction) -> None:
    for name, team in TEAMS.items():
        parser = sub.add_parser(name, help=f"what protects {team.says}")
        parser.add_argument("--url", default="http://127.0.0.1:8000")
        parser.add_argument(
            "--api-key-env",
            default="PV_API_KEY",
            help="environment variable with a key, for a server with API keys",
        )
        parser.set_defaults(func=cmd_team, asks_about=name)
        if name == "swarm":
            stops.add_parsers(parser)
