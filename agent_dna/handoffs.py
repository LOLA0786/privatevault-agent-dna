"""Hand-offs inside agent frameworks are messages too (ADR 0065).

When one agent hands work to another inside a framework, the hand-off is a
message on a channel: decided by PrivateVault (``channel.write``) before the
next agent sees it, recorded, and counted as contact between the two. A
hold or a refusal stops the hand-off with ``MessageHeldError`` or
``MessageBlockedError``; when PrivateVault cannot be asked, with
``PrivateVaultUnavailableError``. Nothing here imports a framework: each
adapter uses only the hook the framework documents.

* OpenAI Agents SDK: ``handoff(agent, input_filter=openai_handoff_filter(pv,
  "triage-to-billing"))``; the history the next agent receives is the body.
* LangGraph: wrap a node, ``graph.add_node("planner", langgraph_node(pv,
  "planner-out", planner))``; what the node returns (a state update, or a
  ``Command``'s update) is the body, checked before LangGraph routes it.
* CrewAI: ``Task(..., guardrail=crewai_guardrail(pv, "research-out"))``; the
  task's output is the body. A refusal fails the guardrail with the reason,
  and CrewAI retries the task.
* Google ADK: ``Agent(..., before_agent_callback=adk_before_agent(pv,
  "to-billing"))``; what the agent is handed (the user content of the
  invocation) is the body.

Inside one process these are checks and records, not permits: there is no
separate receiver to show a permit to. Between processes, send with
``Messages.send`` and receive with ``MessageReceiver`` (or go through the
A2A gateway), so the receiver checks the permit itself.
"""

from __future__ import annotations

import dataclasses
import functools
import inspect
from collections.abc import Callable
from typing import Any

from .messages import MessageBlockedError, MessageError, Messages, SentMessage

MAX_DEPTH = 32


def jsonable(value: Any, _depth: int = 0) -> Any:
    """A JSON form of a framework object: pydantic models, dataclasses,
    objects with ``to_dict``, mappings and sequences; anything else as
    text. Deep structures are cut at MAX_DEPTH levels."""
    if _depth > MAX_DEPTH:
        return "..."
    if value is None or isinstance(value, bool | int | float | str):
        return value
    nested = _depth + 1
    if isinstance(value, dict):
        return {str(k): jsonable(v, nested) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [jsonable(v, nested) for v in value]
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        try:
            return jsonable(dump(mode="json"), nested)
        except TypeError:
            return jsonable(dump(), nested)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            f.name: jsonable(getattr(value, f.name), nested)
            for f in dataclasses.fields(value)
        }
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return jsonable(to_dict(), nested)
    return str(value)


def hand_off(
    messages: Messages, channel: str, body: Any, *, framework: str
) -> SentMessage:
    """Decide one hand-off; raise if it is not allowed."""
    return messages.send(
        channel, jsonable(body), context={"transport": framework, "handoff": True}
    )


# ---- OpenAI Agents SDK -----------------------------------------------------


def _item(item: Any) -> Any:
    to_input = getattr(item, "to_input_item", None)
    if callable(to_input):
        return jsonable(to_input())
    return jsonable(getattr(item, "raw_item", item))


def openai_handoff_filter(
    messages: Messages,
    channel: str,
    *,
    then: Callable[[Any], Any] | None = None,
) -> Callable[[Any], Any]:
    """An ``input_filter`` for ``agents.handoff``: the history the next agent
    receives is decided before it runs. ``then`` is another filter to apply
    first (such as ``handoff_filters.remove_all_tools``); what it returns is
    what is decided and handed on."""

    def input_filter(data: Any) -> Any:
        handed = then(data) if then is not None else data
        history = getattr(handed, "input_history", None)
        body = {
            "input_history": history
            if isinstance(history, str)
            else [_item(i) for i in history or ()],
            "pre_handoff_items": [
                _item(i) for i in getattr(handed, "pre_handoff_items", ()) or ()
            ],
            "new_items": [_item(i) for i in getattr(handed, "new_items", ()) or ()],
        }
        hand_off(messages, channel, body, framework="openai-agents")
        return handed

    return input_filter


# ---- LangGraph -------------------------------------------------------------


def _update(result: Any) -> Any:
    """What a node hands on: a state update, or a Command's update."""
    if hasattr(result, "goto") and hasattr(result, "update"):
        return {"update": jsonable(result.update), "goto": jsonable(result.goto)}
    return result


def langgraph_node(
    messages: Messages,
    channel: str,
    node: Callable[..., Any],
    *,
    select: Callable[[Any], Any] | None = None,
) -> Callable[..., Any]:
    """Wrap a LangGraph node: what it returns is decided before LangGraph
    routes it on. ``select`` picks the part that is the message (such as
    the last entry of ``messages``); by default, the whole update."""

    def body_of(result: Any) -> Any:
        return select(result) if select is not None else _update(result)

    if inspect.iscoroutinefunction(node):

        @functools.wraps(node)
        async def run_async(*args: Any, **kwargs: Any) -> Any:
            result = await node(*args, **kwargs)
            hand_off(messages, channel, body_of(result), framework="langgraph")
            return result

        return run_async

    @functools.wraps(node)
    def run(*args: Any, **kwargs: Any) -> Any:
        result = node(*args, **kwargs)
        hand_off(messages, channel, body_of(result), framework="langgraph")
        return result

    return run


# ---- CrewAI ----------------------------------------------------------------


def crewai_guardrail(messages: Messages, channel: str) -> Callable[[Any], Any]:
    """A ``Task`` guardrail: the task's output is decided before the next
    task, or the crew, receives it. (True, output) when allowed; (False,
    the reason) otherwise, so CrewAI retries the task with the reason."""

    def guardrail(output: Any) -> tuple[bool, Any]:
        body = {
            "agent": jsonable(getattr(output, "agent", None)),
            "task": jsonable(
                getattr(output, "name", None) or getattr(output, "description", None)
            ),
            "output": jsonable(getattr(output, "raw", output)),
        }
        try:
            hand_off(messages, channel, body, framework="crewai")
        except MessageError as exc:
            return False, f"PrivateVault did not pass this output on: {exc.detail}"
        return True, output

    return guardrail


# ---- Google ADK ------------------------------------------------------------


def adk_before_agent(messages: Messages, channel: str) -> Callable[[Any], Any]:
    """A ``before_agent_callback``: what the agent is handed is decided
    before it runs. Allowed, it returns None and the agent runs; otherwise
    the hand-off stops with the error."""

    def before_agent(callback_context: Any) -> None:
        body = {
            "agent": jsonable(getattr(callback_context, "agent_name", None)),
            "invocation_id": jsonable(getattr(callback_context, "invocation_id", None)),
            "user_content": jsonable(getattr(callback_context, "user_content", None)),
        }
        hand_off(messages, channel, body, framework="google-adk")
        return None

    return before_agent


__all__ = [
    "MessageBlockedError",
    "adk_before_agent",
    "crewai_guardrail",
    "hand_off",
    "jsonable",
    "langgraph_node",
    "openai_handoff_filter",
]
