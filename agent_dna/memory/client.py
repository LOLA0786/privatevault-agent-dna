"""An agent's side of its memory (ADR 0079).

    memory = Memory.from_env("store.memory")     # PV_ENFORCE_URL, PV_API_KEY, PV_AGENT_ID
    memory.recall("company/gupta-account")
    memory.remember("planner/today", "call Gupta Traders")

A write goes over the text that this object has read or written last, or over nothing. When
somebody else has written since, PrivateVault refuses it: read, then write again.
"""

from __future__ import annotations

from typing import Any

from agent_dna.channels import CHANNEL_READ, CHANNEL_WRITE
from agent_dna.messages import (
    Messages,
    PrivateVaultUnavailableError,
    decide_payload,
    normalized_body,
    outcome,
)


class Memory:
    def __init__(self, channel: str, messages: Messages) -> None:
        self.channel, self._messages = channel, messages
        self._seen: dict[str, str | None] = {}

    @classmethod
    def from_env(cls, channel: str, env: dict[str, str] | None = None) -> Memory:
        return cls(channel, Messages.from_env(env))

    def recall(self, entry: str) -> str | None:
        """The text, or None when nothing is kept under this name."""
        text: str | None = self._read({"entry": entry})["text"]
        self._seen[entry] = text
        return text

    def entries(self, prefix: str = "") -> list[dict[str, Any]]:
        listed: list[dict[str, Any]] = self._read({"list": prefix})["entries"]
        return listed

    def remember(self, entry: str, text: str) -> dict[str, Any]:
        """Raises MessageHeldError when a person has to approve it: nothing is written
        then. Raises MessageBlockedError when it is refused."""
        return self._write(entry, text)

    def forget(self, entry: str) -> dict[str, Any]:
        return self._write(entry, None)

    def _write(self, entry: str, text: str | None) -> dict[str, Any]:
        body = {"entry": entry, "text": text, "was": self._seen.get(entry)}
        body = normalized_body(body)
        written = self._ask(CHANNEL_WRITE, "body", body, f"the write to {entry!r}")
        self._seen[entry] = body["text"]
        return written

    def _read(self, query: dict[str, Any]) -> dict[str, Any]:
        return self._ask(CHANNEL_READ, "query", query, f"reading {self.channel!r}")

    def _ask(self, capability: str, part: str, value: Any, what: str) -> dict[str, Any]:
        payload = decide_payload(
            self._messages.agent_id,
            capability,
            {"channel": self.channel, part: value},
        )
        answer = outcome(*self._messages.decide(payload), what=what)
        memory = answer.get("memory")
        if not isinstance(memory, dict):
            raise PrivateVaultUnavailableError(
                f"{self.channel!r} keeps no entries (ADR 0079)", response=answer
            )
        return memory


__all__ = ["Memory"]
