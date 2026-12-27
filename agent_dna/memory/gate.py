"""A write to an agents' memory, or a read of it, on the decision path (ADR 0079).

Runs after the channel's own checks and only escalates, as they do. What the decide
response and the log get comes from here too.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from agent_dna.channels import BLOCK, HOLD, ChannelCheck, ChannelFinding
from agent_dna.memory.ledger import Entry, MemoryLedger, MemoryTamperedError
from agent_dna.memory.rules import (
    ALWAYS,
    CHANGES,
    EntryRule,
    name_problem,
    rule_for,
)

MALFORMED = "memory_malformed"
NO_OWNER = "memory_no_owner"
NOT_THE_OWNER = "memory_not_the_owner"
CHANGED = "memory_changed"
SAME = "memory_same_text"
FULL = "memory_full"
NEEDS_A_PERSON = "memory_needs_a_person"
TAMPERED = "memory_tampered"

_WRITE = (
    '{"entry": <name>, "text": <new text, or null to delete>, "was": <the text '
    "that is there now, or null for none>}"
)
_READ = '{"entry": <name>} or {"list": <how the names begin>}'


@dataclass
class MemoryLook:
    """What the check saw. The write or the answer is made from this and nothing else."""

    channel: str
    entry: str | None = None
    now: Entry | None = None
    text: str | None = None
    rule: EntryRule | None = None
    names: list[dict[str, Any]] | None = None

    def answer(self) -> dict[str, Any]:
        if self.names is not None:
            return {"entries": self.names}
        assert self.now is not None and self.entry is not None
        return self.now.shown(self.entry)

    def read(self) -> dict[str, Any]:
        """For the signed read event: which version somebody was given, not its text."""
        if self.names is not None:
            return {"listed": len(self.names)}
        assert self.now is not None
        return {"entry": self.entry, "version": self.now.version}


class MemoryGate:
    def __init__(self, ledger: MemoryLedger) -> None:
        self.ledger = ledger

    def look(self, check: ChannelCheck, now: float) -> MemoryLook | None:
        """None for a channel that keeps no entries, or when the check has refused
        already: who may not ask learns nothing about what is there."""
        channel = check.channel
        if channel is None or channel.entries is None or check.blocking:
            return None
        look = MemoryLook(channel.name)
        try:
            finding = (
                self._read(look, check.arguments["query"], now)
                if check.reading
                else self._write(look, check, channel.entries, now)
            )
        except MemoryTamperedError as exc:
            finding = ChannelFinding(TAMPERED, str(exc), BLOCK)
        if finding is not None:
            check.findings.append(finding)
        return look

    def _read(self, look: MemoryLook, query: Any, now: float) -> ChannelFinding | None:
        if isinstance(query, dict) and set(query) == {"list"}:
            if isinstance(query["list"], str):
                look.names = self.ledger.listed(look.channel, query["list"], now)
                return None
        if not isinstance(query, dict) or set(query) != {"entry"}:
            return ChannelFinding(MALFORMED, f"a query is {_READ}", BLOCK)
        if problem := name_problem(query["entry"]):
            return ChannelFinding(MALFORMED, problem, BLOCK)
        look.entry = query["entry"]
        look.now = self.ledger.current(look.channel, query["entry"], now)
        return None

    def _write(
        self,
        look: MemoryLook,
        check: ChannelCheck,
        rules: Mapping[str, EntryRule],
        now: float,
    ) -> ChannelFinding | None:
        body = check.arguments["body"]
        if problem := _body_problem(body):
            return ChannelFinding(MALFORMED, problem, BLOCK)
        look.entry, look.text = body["entry"], body["text"]
        name = look.entry
        rule = look.rule = rule_for(rules, name)
        if rule is None:
            return ChannelFinding(
                NO_OWNER, f"no line of {look.channel!r} says whose {name!r} is", BLOCK
            )
        if rule.owner != check.writer:
            return ChannelFinding(
                NOT_THE_OWNER,
                f"{name!r} belongs to {rule.owner!r}, and only they may change it",
                BLOCK,
            )
        look.now = self.ledger.current(look.channel, name, now)
        if body["was"] != look.now.text:
            return ChannelFinding(
                CHANGED,
                f"'was' is not what {name!r} holds now; read it, then write again",
                BLOCK,
            )
        if body["text"] == body["was"]:
            return ChannelFinding(SAME, "this changes nothing", BLOCK)
        if body["was"] is None:
            most = rule.most
            if self.ledger.count(look.channel, rules, rule, now) >= most:
                return ChannelFinding(
                    FULL, f"{rule.pattern!r} has its {most} entries already", BLOCK
                )
        if rule.ask == ALWAYS or (rule.ask == CHANGES and look.now.version):
            return ChannelFinding(
                NEEDS_A_PERSON,
                f"{name!r} is changed only with a person's approval of the old and the "
                "new text",
                HOLD,
            )
        return None


def _body_problem(body: Any) -> str | None:
    if not isinstance(body, dict) or set(body) != {"entry", "text", "was"}:
        return f"a body is exactly {_WRITE}"
    for part in ("text", "was"):
        value = body[part]
        if value is not None and (not isinstance(value, str) or not value):
            return f"{part} must be a text that is not empty, or null"
        if value is not None and "\0" in value:
            return f"{part} must not hold the character U+0000"
    return name_problem(body["entry"])


def approvers_of(approval: Any) -> Sequence[str]:
    """Who signed an approval that was accepted, one or several (ADR 0031)."""
    if not isinstance(approval, Mapping):
        return ()
    blocks = approval.get("approvals", [approval])
    return tuple(str(b["artifact"]["approver_principal"]) for b in blocks)


__all__ = ["MemoryGate", "MemoryLook", "approvers_of"]
