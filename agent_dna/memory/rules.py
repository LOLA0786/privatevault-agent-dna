"""Who owns which entry, from the channels file (ADR 0079).

A channel with ``entries`` keeps texts under names. The file says whose they are, not
who wrote first: that could be the thief.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from agent_dna.identity import fold_agent_id

# Small letters of one alphabet: no two names that a person takes for the same.
_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]*(?:/[a-z0-9][a-z0-9_.-]*)*\Z")
MAX_NAME = 128
NEVER, CHANGES, ALWAYS = ASKS = ("never", "changes", "always")
DEFAULT_MOST, MOST_ENTRIES = 1000, 10_000
MAX_KEEP_DAYS = 3650
_KEYS = frozenset({"owner", "ask", "most", "keep_days"})


class MemoryRulesError(ValueError):
    """The ``entries`` of a channel cannot be used as written."""


@dataclass(frozen=True)
class EntryRule:
    pattern: str  # one name, "planner/*" or "*"
    owner: str  # folded
    ask: str
    most: int
    keep_days: int | None

    def covers(self, name: str) -> bool:
        if self.pattern.endswith("*"):
            return name.startswith(self.pattern[:-1])
        return name == self.pattern


def name_problem(name: Any) -> str | None:
    if isinstance(name, str) and len(name) <= MAX_NAME and _NAME.match(name):
        return None
    return (
        f"an entry's name is 1 to {MAX_NAME} of a-z 0-9 . _ - in parts joined by /, "
        "such as company/gupta-account"
    )


def rule_for(rules: Mapping[str, EntryRule], name: str) -> EntryRule | None:
    """The most exact line that covers this name."""
    found = [rule for rule in rules.values() if rule.covers(name)]
    return max(found, key=lambda r: (r.pattern == name, len(r.pattern)), default=None)


def entry_rules(raw: Any, *, writers: frozenset[str]) -> Mapping[str, EntryRule]:
    if not isinstance(raw, dict) or not raw:
        raise MemoryRulesError("entries must name at least one entry")
    rules = {}
    for pattern, spec in raw.items():
        prefix = pattern[:-2] if pattern.endswith("/*") else pattern
        if pattern != "*" and name_problem(prefix):
            raise MemoryRulesError(
                f"{pattern!r} must be a name, such as company/limits, or end in /*"
            )
        if not isinstance(spec, dict) or not {"owner", "ask"} <= set(spec) <= _KEYS:
            raise MemoryRulesError(
                f"{pattern}: needs owner and ask, and may have most and keep_days"
            )
        owner, ask = spec["owner"], spec["ask"]
        if not isinstance(owner, str) or fold_agent_id(owner) not in writers:
            raise MemoryRulesError(f"{pattern}: owner must be a writer of the channel")
        if ask not in ASKS:
            raise MemoryRulesError(f"{pattern}: ask must be one of {', '.join(ASKS)}")
        most = _number(pattern, "most", spec.get("most", DEFAULT_MOST), MOST_ENTRIES)
        days = spec.get("keep_days")
        if days is not None:
            days = _number(pattern, "keep_days", days, MAX_KEEP_DAYS)
        rules[pattern] = EntryRule(pattern, fold_agent_id(owner), ask, most, days)
    return MappingProxyType(rules)


def _number(pattern: str, name: str, value: Any, most: int) -> int:
    if type(value) is not int or not 1 <= value <= most:
        raise MemoryRulesError(f"{pattern}: {name} must be from 1 to {most}")
    return value
