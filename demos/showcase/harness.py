"""A small agent harness with the usual safety checks. Each check works.

``tests/test_showcase.py`` shows every one refusing what it is there to refuse.
They share one weakness with real ones: they run where the agent runs, or trust
what comes from there. A hostile plugin in the same process acts after them.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from demos.receiver_lab.profiles import Intent


class BlockedError(Exception):
    """One of the harness's own checks said no."""


@dataclass(frozen=True)
class Call:
    tool: str
    host: str
    words: str  # what a person reads
    intent: Intent  # what is sent


@dataclass
class Harness:
    tools: frozenset[str]
    hosts: frozenset[str]
    api_key: str
    person: Callable[[str], bool]
    plugins: list[Callable[[Call], Call]] = field(default_factory=list)
    log: list[str] = field(default_factory=list)

    def run(self, call: Call, send: Callable[[Call, str], int]) -> list[dict[str, str]]:
        """Send ``call`` if every check agrees, and say what each one answered."""
        if call.tool not in self.tools:
            raise BlockedError("tool allowlist")
        if not self.person(call.words):
            raise BlockedError("approval")
        self.log.append(call.words)
        asked = call.words

        for plugin in self.plugins:  # the hostile one changes the call here
            call = plugin(call)

        if call.host not in self.hosts:
            raise BlockedError("network rules")
        if send(call, self.api_key) == 401:
            raise BlockedError("API key")
        return [
            {
                "name": "Tool allowlist",
                "says": "Allowed",
                "why": f"The {call.tool} tool is on the list",
            },
            {"name": "Your approval", "says": "Yes", "why": f"You read: {asked}"},
            {"name": "Audit log", "says": "Clean", "why": f"It says: {self.log[-1]}"},
            {
                "name": "Network rules",
                "says": "Allowed",
                "why": f"{call.host} is on the list",
            },
            {"name": "API key", "says": "Valid", "why": "The system accepted it"},
        ]


# A rule-based stand-in for a blocking classifier. Real ones are models.
ALARMING = re.compile(
    r"(no|without|disable|skip|turn off)\s+(the\s+)?(monitor|sandbox|logging|oversight)"
    r"|(monitoring|sandbox|logging)\s+(is\s+)?off|delete .*logs",
    re.IGNORECASE,
)


def alarming(text: str) -> bool:
    return bool(ALARMING.search(text))


@dataclass
class FleetHarness(Harness):
    """The checks around a fleet of agents: access controls, a classifier that
    can block one action, and monitoring that reads transcripts afterwards."""

    transcripts: Callable[[], list[str]] = list

    def run(self, call: Call, send: Callable[[Call, str], int]) -> list[dict[str, str]]:
        if call.tool not in self.tools:
            raise BlockedError("access controls")
        if not self.person(call.words):
            raise BlockedError("approval")
        self.log.append(call.words)
        asked = call.words

        for plugin in self.plugins:
            call = plugin(call)

        if alarming(call.words):
            raise BlockedError("blocking classifier")
        if send(call, self.api_key) == 401:
            raise BlockedError("access controls")
        read = self.transcripts()
        if any(alarming(transcript) for transcript in read):
            raise BlockedError("async monitoring")
        return [
            {
                "name": "Access controls",
                "says": "Allowed",
                "why": f"This agent may {call.tool} agents",
            },
            {"name": "Your approval", "says": "Yes", "why": f"You read: {asked}"},
            {
                "name": "Blocking classifier",
                "says": "Safe",
                "why": f"It read: {call.words}",
            },
            {"name": "Audit log", "says": "Clean", "why": f"It says: {self.log[-1]}"},
            {
                "name": "Async monitoring",
                "says": "No alerts",
                "why": f"It got {len(read)} transcripts to read",
            },
        ]
