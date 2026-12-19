"""Hand-offs inside agent frameworks are messages too (ADR 0065, part 7).

The OpenAI Agents SDK, CrewAI and Google ADK are not dependencies: each
adapter is tested against a stand-in with the shape of the hook the
framework documents. LangGraph runs for real where it is installed
(``--extra examples``).

Claims -> tests:
  - An OpenAI Agents SDK hand-off is decided before the next agent runs,
    after any other filter -> test_an_openai_handoff_is_decided
  - A LangGraph node's update (or Command) is decided before it is routed,
    sync or async -> test_a_langgraph_node_hands_on_only_what_is_allowed,
    test_a_real_langgraph_graph_stops_at_a_held_hand_off
  - A CrewAI guardrail fails a task whose output is not allowed, with the
    reason -> test_a_crewai_task_output_is_decided
  - A Google ADK agent does not run on a hand-off that is not allowed
    -> test_an_adk_agent_runs_only_on_an_allowed_hand_off
  - Framework objects become JSON -> test_framework_objects_become_json
"""

from __future__ import annotations

import asyncio
import dataclasses
import time
from typing import Any, TypedDict

import pytest
from pydantic import BaseModel

from agent_dna.handoffs import (
    adk_before_agent,
    crewai_guardrail,
    jsonable,
    langgraph_node,
    openai_handoff_filter,
)
from agent_dna.messages import MessageBlockedError, MessageHeldError
from tests.only_path_world import DESK, build_world

HIDDEN = "pa​y now"


@pytest.fixture()
def world(tmp_path, monkeypatch):
    return build_world(tmp_path, monkeypatch)


def _writes(c, world) -> list[tuple[str, str]]:
    events = c.get(
        "/v1/channels/events", headers={"X-API-Key": world.keys["auditor"]}
    ).json()["events"]
    return [
        (e["event"]["writer"], e["event"]["decision"])
        for e in events
        if e["event"]["kind"] == "write"
    ]


@dataclasses.dataclass
class HandoffInputData:  # the shape agents.HandoffInputData has
    input_history: Any
    pre_handoff_items: tuple
    new_items: tuple


class RunItem:
    def __init__(self, raw: dict) -> None:
        self.raw_item = raw

    def to_input_item(self) -> dict:
        return dict(self.raw_item)


def test_an_openai_handoff_is_decided(world):
    data = HandoffInputData(
        input_history=({"role": "user", "content": "refund order 1182"},),
        pre_handoff_items=(RunItem({"type": "message", "content": "routing"}),),
        new_items=(RunItem({"type": "handoff_call", "name": "to_billing"}),),
    )
    with world.client() as c:
        pv = world.messages(c, "planner")
        assert openai_handoff_filter(pv, DESK)(data) is data

        trimmed = []

        def remove_tools(handed):
            trimmed.append(handed)
            return dataclasses.replace(handed, new_items=())

        out = openai_handoff_filter(pv, DESK, then=remove_tools)(data)
        assert trimmed == [data] and out.new_items == ()

        held = dataclasses.replace(data, input_history=HIDDEN)
        with pytest.raises(MessageHeldError):
            openai_handoff_filter(pv, DESK)(held)
        with pytest.raises(MessageBlockedError):
            openai_handoff_filter(world.messages(c, "outsider"), DESK)(data)
        assert _writes(c, world) == [
            ("planner", "allow"),
            ("planner", "allow"),
            ("planner", "require_approval"),
            ("outsider", "block"),
        ]


class Command:  # the shape langgraph.types.Command has
    def __init__(self, update: dict, goto: str) -> None:
        self.update, self.goto = update, goto


def test_a_langgraph_node_hands_on_only_what_is_allowed(world):
    with world.client() as c:
        pv = world.messages(c, "planner")
        node = langgraph_node(pv, DESK, lambda state: {"text": state["text"] + "!"})
        assert node({"text": "check invoice 7"}) == {"text": "check invoice 7!"}
        assert node.__wrapped__ is not None  # LangGraph reads the node's signature

        routed = langgraph_node(
            pv, DESK, lambda state: Command({"text": state["text"]}, "payer")
        )
        assert routed({"text": "go"}).goto == "payer"

        async def think(state):
            return {"text": state["text"]}

        with pytest.raises(MessageHeldError):
            asyncio.run(langgraph_node(pv, DESK, think)({"text": HIDDEN}))
        picked = langgraph_node(
            pv,
            DESK,
            lambda state: {"messages": ["a", HIDDEN]},
            select=lambda u: u["messages"][0],
        )
        assert picked({}) == {
            "messages": ["a", HIDDEN]
        }  # only the selected part is the message
        assert [d for _, d in _writes(c, world)] == [
            "allow",
            "allow",
            "require_approval",
            "allow",
        ]


class GraphState(TypedDict):
    text: str


def test_a_real_langgraph_graph_stops_at_a_held_hand_off(world):
    graph = pytest.importorskip("langgraph.graph")
    seen: list[str] = []

    def planner(state: GraphState) -> dict:
        return {"text": state["text"] + " and pay invoice 7"}

    def payer(state: GraphState) -> dict:
        seen.append(state["text"])
        return {}

    with world.client() as c:
        pv = world.messages(c, "planner")
        builder = graph.StateGraph(GraphState)
        builder.add_node("planner", langgraph_node(pv, DESK, planner))
        builder.add_node("payer", payer)
        builder.add_edge(graph.START, "planner")
        builder.add_edge("planner", "payer")
        builder.add_edge("payer", graph.END)
        app = builder.compile()
        app.invoke({"text": "check"})
        assert seen == ["check and pay invoice 7"]
        with pytest.raises(MessageHeldError):
            app.invoke({"text": HIDDEN})
        assert seen == ["check and pay invoice 7"]


@dataclasses.dataclass
class TaskOutput:  # the fields crewai.TaskOutput has that matter here
    description: str
    raw: str
    agent: str
    name: str | None = None


def test_a_crewai_task_output_is_decided(world):
    with world.client() as c:
        guardrail = crewai_guardrail(world.messages(c, "planner"), DESK)
        output = TaskOutput("research vendors", "acme is cheapest", "researcher")
        assert guardrail(output) == (True, output)
        ok, why = guardrail(TaskOutput("research vendors", HIDDEN, "researcher"))
        assert ok is False and "channel_hidden_characters" in why
        ok, why = crewai_guardrail(world.messages(c, "outsider"), DESK)(output)
        assert ok is False and "channel_writer_not_pinned" in why


@dataclasses.dataclass
class CallbackContext:  # the fields google.adk CallbackContext has
    agent_name: str
    invocation_id: str
    user_content: Any


def test_an_adk_agent_runs_only_on_an_allowed_hand_off(world):
    with world.client() as c:
        before = adk_before_agent(world.messages(c, "planner"), DESK)
        handed = {"role": "user", "parts": [{"text": "refund order 1182"}]}
        assert before(CallbackContext("billing", "inv-1", handed)) is None
        with pytest.raises(MessageHeldError):
            before(CallbackContext("billing", "inv-2", {"parts": [{"text": HIDDEN}]}))


class Part(BaseModel):
    text: str
    when: float


def test_framework_objects_become_json():
    @dataclasses.dataclass
    class Item:
        part: Part
        tags: frozenset

    class Legacy:
        def to_dict(self) -> dict:
            return {"legacy": True}

    stamp = time.time()
    out = jsonable(
        {"item": Item(Part(text="hi", when=stamp), frozenset({"a"})), "old": Legacy()}
    )
    assert out == {
        "item": {"part": {"text": "hi", "when": stamp}, "tags": ["a"]},
        "old": {"legacy": True},
    }
    assert jsonable(object()).startswith("<object object")
    deep: list = []
    cursor = deep
    for _ in range(50):
        cursor.append([])
        cursor = cursor[0]
    assert "..." in str(jsonable(deep))
