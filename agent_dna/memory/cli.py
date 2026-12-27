"""``pv memory``: an agent's memory as MCP tools, and who wrote what."""

from __future__ import annotations

import argparse
import functools
import sys
from collections.abc import Callable
from typing import Any

import httpx2

from agent_dna.memory.client import Memory
from agent_dna.memory.ledger import GENESIS, event_problem
from agent_dna.messages import MessageBlockedError, MessageError, MessageHeldError

PAGE = 1000


def answered[**P](tool: Callable[P, str]) -> Callable[P, str]:
    """A refusal is an answer: the agent has to read it."""

    @functools.wraps(tool)
    def ask(*args: P.args, **more: P.kwargs) -> str:
        try:
            return tool(*args, **more)
        except MessageHeldError as exc:
            return f"NOT WRITTEN. A person has to approve this first. {exc.detail}"
        except MessageBlockedError as exc:
            return f"REFUSED. {exc.detail}"
        except MessageError as exc:
            return f"NOT DONE. {exc.detail}"

    return ask


class MemoryTools:
    """What the agent can call."""

    def __init__(self, memory: Memory) -> None:
        self._memory = memory

    @answered
    def recall(self, entry: str) -> str:
        """Read one entry of your memory by its name, such as company/gupta-account."""
        text = self._memory.recall(entry)
        return "Nothing is kept under this name." if text is None else text

    @answered
    def remember(self, entry: str, text: str) -> str:
        """Keep a text under a name. If there is one already, recall it first: a write
        goes only over the text you have read. Some entries need a person's approval."""
        return f"Written, version {self._memory.remember(entry, text)['version']}."

    @answered
    def forget(self, entry: str) -> str:
        """Delete one entry. Recall it first."""
        self._memory.forget(entry)
        return "Deleted."

    @answered
    def list_entries(self, prefix: str = "") -> str:
        """The names of the entries, or of those that begin with a prefix."""
        names = [str(one["entry"]) for one in self._memory.entries(prefix)]
        return "\n".join(names) or "Nothing is kept."


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        from mcp.server.mcpserver import MCPServer
    except ImportError:
        print(
            "pv memory serve needs the MCP library: pip install 'privatevault[memory]'",
            file=sys.stderr,
        )
        return 2
    try:
        memory = Memory.from_env(args.channel)
    except ValueError as exc:
        print(f"pv memory: {exc}", file=sys.stderr)
        return 2
    server = MCPServer("privatevault-memory")
    tools = MemoryTools(memory)
    for tool in (tools.recall, tools.remember, tools.forget, tools.list_entries):
        server.tool()(tool)
    server.run()
    return 0


def log_of(url: str, api_key: str, trusted_keys: list[str]) -> list[dict[str, Any]]:
    """The whole log, checked event by event."""
    events: list[dict[str, Any]] = []
    before = GENESIS
    with httpx2.Client(timeout=30, trust_env=False) as client:
        while True:
            answer = client.get(
                f"{url.rstrip('/')}/v1/memory/events",
                params={"after": len(events), "limit": PAGE},
                headers={"X-API-Key": api_key},
            )
            answer.raise_for_status()
            page = answer.json()["events"]
            for item in page:
                problem = event_problem(item, len(events) + 1, before, trusted_keys)
                if problem:
                    raise ValueError(f"THE LOG IS NOT GOOD: {problem}")
                before = item["event_hash"]
                events.append(item["event"])
            if len(page) < PAGE:
                return events


def cmd_history(args: argparse.Namespace) -> int:
    try:
        events = log_of(args.url, args.api_key, [k.lower() for k in args.trusted_key])
    except (httpx2.HTTPError, ValueError, KeyError) as exc:
        print(f"pv memory history: {exc}", file=sys.stderr)
        return 2
    found = [
        e
        for e in events
        if e["channel"] == args.channel and args.entry in (None, e["entry"])
    ]
    for e in found:
        digest = (e["text_digest"] or "nothing")[:12]
        signed = ", approved by " + ", ".join(e["approvers"]) if e["approvers"] else ""
        print(
            f"{e['occurred_at']}  {e['entry']}  version {e['version']}  {e['kind']} by"
            f" {e['by']}{signed}  {digest}"
        )
    print(f"Changes: {len(found)}. The log is good: {len(events)} signed events.")
    return 0


def add_parser(sub: argparse._SubParsersAction) -> None:
    memory = sub.add_parser(
        "memory", help="what agents remember: one owner for each entry (ADR 0079)"
    )
    msub = memory.add_subparsers(dest="action", required=True)
    serve = msub.add_parser(
        "serve",
        help="an agent's memory as MCP tools over stdio (PV_ENFORCE_URL, PV_API_KEY, "
        "PV_AGENT_ID)",
    )
    serve.add_argument("--channel", required=True, help="a channel with entries")
    serve.set_defaults(func=cmd_serve)
    history = msub.add_parser("history", help="who wrote what, and who approved it")
    history.add_argument("entry", nargs="?", help="one entry; without it, all")
    history.add_argument("--channel", required=True)
    history.add_argument("--url", required=True, help="this PrivateVault")
    history.add_argument("--api-key", required=True, help="an audit or full key")
    history.add_argument(
        "--trusted-key",
        action="append",
        required=True,
        help="hex public key that PrivateVault signs with",
    )
    history.set_defaults(func=cmd_history)
