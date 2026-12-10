"""pv wrap --store: a shared store is a channel (ADR 0065).

A memory server or a vector store that several agents write to and read
from is a way for them to talk. ``pv wrap --store <channel>`` makes it a
channel: each call to a tool named in ``--store-writes`` is decided as
``channel.write`` on that channel, each call to one in ``--store-reads``
(and every ``resources/read`` and ``prompts/get``) as ``channel.read``,
on the PrivateVault at ``PV_ENFORCE_URL`` with the agent's own key
(``PV_API_KEY``, ``PV_AGENT_ID``). A tool named in neither is refused:
an unknown tool could be a write.

Only an agent the channel names as a writer can put anything in the store,
only a named reader can take anything out, every write is checked like a
message and every agent that wrote to the store is in contact with every
agent that reads it. The store's own credentials stay with ``pv wrap``
(``pv secret set``); agents never hold them. The local decision ``pv
wrap`` always makes (``mcp.<server>.<tool>``) still runs after the channel
decision allows the call.
"""

from __future__ import annotations

import dataclasses
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from agent_dna.channels import TRIGGERED_BY_CHANNEL
from agent_dna.connector.models import ToolCallVerdict
from agent_dna.messages import (
    MessageBlockedError,
    MessageError,
    MessageHeldError,
    Messages,
)
from agent_dna.quickstart import QuickstartError

READS_BY_PROTOCOL = frozenset({"resources/read", "prompts/get"})
_TOOL = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")


@dataclass(frozen=True)
class StoreConfig:
    channel: str
    writes: frozenset[str]
    reads: frozenset[str]


def _tools(flag: str, values: list[str]) -> frozenset[str]:
    names = {n.strip() for value in values for n in value.split(",") if n.strip()}
    bad = sorted(n for n in names if not _TOOL.match(n))
    if bad:
        raise QuickstartError(f"{flag}: not tool names: {', '.join(bad)}")
    return frozenset(names)


def store_config(
    channel: str | None, writes: list[str], reads: list[str]
) -> StoreConfig | None:
    """The store settings on a pv wrap command line, or None without --store."""
    if channel is None:
        if writes or reads:
            raise QuickstartError("--store-writes and --store-reads need --store")
        return None
    store = StoreConfig(
        channel=channel,
        writes=_tools("--store-writes", writes),
        reads=_tools("--store-reads", reads),
    )
    if not store.writes and not store.reads:
        raise QuickstartError(
            "--store needs --store-writes or --store-reads: which tools put "
            "things in the store and which take them out"
        )
    both = sorted(store.writes & store.reads)
    if both:
        raise QuickstartError(
            f"a tool is a write or a read, not both: {', '.join(both)}"
        )
    return store


def store_client(env: Mapping[str, str] | None = None) -> Messages:
    """The agent's own client to PrivateVault, read before pv wrap replaces
    the PV_* environment with the gateway's."""
    try:
        return Messages.from_env(dict(os.environ if env is None else env))
    except ValueError as exc:
        raise QuickstartError(
            f"--store decides on your PrivateVault: {exc} (and PV_ENFORCE_URL "
            "if it is not http://127.0.0.1:8000)"
        ) from exc


class StoreChannelMiddleware:
    """Wraps the gateway's ConnectorMiddleware: the channel decision first,
    then the local one. Keeps ConnectorMiddleware's ``handle`` contract."""

    def __init__(
        self, inner: Any, *, store: StoreConfig, messages: Messages, prefix: str
    ) -> None:
        self.inner = inner
        self.store = store
        self.messages = messages
        self.prefix = prefix

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    def _refused(
        self, decision: str, reason: str, record_hash: str | None
    ) -> ToolCallVerdict:
        return ToolCallVerdict(
            decision=decision,
            triggered_by=TRIGGERED_BY_CHANNEL,
            reason=f"store {self.store.channel}: {reason}",
            agent_id=self.messages.agent_id,
            record_hash=record_hash,
        )

    def handle(self, request: Any) -> Any:
        operation = str((request.context or {}).get("operation", ""))
        tool = str(request.tool)
        name = tool[len(self.prefix) :] if tool.startswith(self.prefix) else tool
        call = {"tool": name, "arguments": dict(request.arguments)}
        context = {"transport": "mcp", "store": self.store.channel, "tool": name}
        try:
            if operation in READS_BY_PROTOCOL or (
                operation == "tools/call" and name in self.store.reads
            ):
                self.messages.read(self.store.channel, call, context=context)
            elif operation == "tools/call" and name in self.store.writes:
                self.messages.send(self.store.channel, call, context=context)
            else:
                return self._refused(
                    "block",
                    f"{name!r} is neither a declared write nor a declared read "
                    "of this store, so it is refused: an unknown tool could be a "
                    "write (--store-writes, --store-reads)",
                    None,
                )
        except MessageHeldError as exc:
            return self._refused("require_approval", exc.detail, exc.record_hash)
        except MessageBlockedError as exc:
            return self._refused("block", exc.detail, exc.record_hash)
        except MessageError as exc:
            return self._refused("block", exc.detail, None)
        verdict = self.inner.handle(request)
        if verdict.decision == "allow":
            return dataclasses.replace(
                verdict,
                reason=f"{verdict.reason} (store {self.store.channel}: allowed)",
            )
        return verdict
