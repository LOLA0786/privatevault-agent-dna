"""ADR 0080, rule 10: an agent that has read personal data writes nothing to anybody until
a person has read it. A guard says that the agent has read it, and covers ``"text"``.
"""

from __future__ import annotations

import json
import time
from typing import Any

import pytest

from agent_dna.apikeys import generate_key
from agent_dna.guards.config import GuardConfigError
from agent_dna.guards.gate import findings_digest
from agent_dna.operation_registry import takes_text
from tests.guard_world import OPERATIONS, operation, start  # noqa: F401
from tests.memory_world import World as MemoryWorld

HAS_READ = "HAS_READ_DATA"
SAYS = "This agent has read personal data. Read its text before it leaves."
CODES = {HAS_READ: {"about": "agent", "then": "hold", "says": SAYS}}
GUARD = {
    "id": "mail-guard",
    "mode": "enforce",
    "covers": "text",
    "silent_after_seconds": 900,
    "most_open": 200,
    "codes": CODES,
}
SHORT = {"type": "string", "maxLength": 20}
MAIL = operation(
    "mail",
    {"to": {"type": "string", "maxLength": 20}, "text": {"type": "string"}},
    moves=False,
)
LOOK_UP = operation(
    "look-up",
    {
        "id": SHORT,
        "fields": {"type": "array", "items": {"enum": ["name", "address"]}},
    },
    moves=False,
)
MOVE = operation("move", {"account": SHORT, "amount": {"type": "integer"}}, moves=False)
HERE = [MAIL, LOOK_UP, MOVE]


def closed(**properties: Any) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "additionalProperties": False,
    }


@pytest.fixture()
def world(start, monkeypatch, tmp_path):  # noqa: F811
    grants = [
        {"agent_id": "payer", "capability": o["capability"], "granted_by": "t"}
        for o in HERE
    ]
    (tmp_path / "text-grants.json").write_text(json.dumps(grants))
    return start(
        GUARD,
        operations=HERE,
        PV_GRANTS_FILE=str(tmp_path / "text-grants.json"),
        PV_BASELINE_CAPABILITIES=",".join(o["capability"] for o in HERE),
    )


def ask_all(world: Any) -> dict[str, str]:
    asked = {
        "mail": {"to": "swift", "text": "12 MG Road"},
        "look-up": {"id": "C-7", "fields": ["name"]},
        "move": {"account": "5010", "amount": 5},
    }
    return {name: world.ask(name, said)["decision"] for name, said in asked.items()}


def test_after_reading_data_only_its_words_are_held(world):
    assert world.report().status_code == 202
    assert set(ask_all(world).values()) == {"allow"}
    world.report((HAS_READ, "payer"))
    assert ask_all(world) == {
        "mail": "require_approval",
        "look-up": "allow",
        "move": "allow",
    }


def test_the_person_signs_for_these_words(world):
    world.report((HAS_READ, "Payer"))  # however the name is written
    words = {"to": "swift", "text": "12 MG Road"}
    held = world.ask("mail", words)
    assert held["triggered_by"] == "guard" and SAYS in held["reason"]
    shown = held["guard_findings"]
    assert findings_digest(shown["findings"]) == shown["digest"]
    signed = world.people.approve(
        world.action("mail", words), request_id="req-1", findings=shown["digest"]
    )
    other = {**words, "text": "12 MG Road, born 1 Jan 1990"}
    assert world.ask("mail", other, signed)["decision"] == "require_approval"
    assert world.ask("mail", words, signed)["decision"] == "allow"
    assert world.ask("mail", words)["decision"] == "require_approval"  # the next one


def test_until_a_person_says_that_it_is_settled(world):
    world.report((HAS_READ, "payer"))
    (found,) = world.overview()["findings"]
    assert world.clear(found["finding_id"], because="settled").status_code == 200
    assert ask_all(world)["mail"] == "allow"


def test_a_data_gate_that_went_quiet_holds_words_and_nothing_else(world):
    world.report()
    world.since_last_report(901)
    assert ask_all(world) == {
        "mail": "require_approval",
        "look-up": "allow",
        "move": "allow",
    }


def test_the_guard_is_told_what_its_word_does_here(world):
    assert world.report().json() == {
        "mode": "enforce",
        "covers": "text",
        "silent_after_seconds": 900,
        "codes": {HAS_READ: {"about": "agent", "then": "hold"}},
    }


def test_a_request_that_no_operation_describes_counts_as_text(start):  # noqa: F811
    """An audit-only decide: the agent acts on the answer, and nobody knows with what."""
    world = start(GUARD)
    body = {
        "agent_id": "payer",
        "capability": "test.read",
        "timestamp": time.time(),
        "arguments": {"id": "7"},
    }
    answers = []
    for findings in ([], [(HAS_READ, "payer")]):
        world.report(*findings)
        answers.append(world.post("/v1/decide", body, "payer").json()["decision"])
    assert answers == ["allow", "require_approval"]


def test_a_permit_for_words_allowed_before_is_refused_after(start):  # noqa: F811
    world = start(GUARD)  # there the account may be any text
    world.report()
    allowed = world.pay("50100222333444")
    assert allowed["decision"] == "allow"
    world.report((HAS_READ, "payer"))
    refused = world.permit(allowed, "50100222333444")
    assert refused.status_code == 403 and "AUTHORIZE_GUARD_FINDING" in refused.text


@pytest.mark.parametrize(
    "changes, why",
    [
        ({"codes": {HAS_READ: {**CODES[HAS_READ], "about": "bank account"}}}, "agent"),
        ({"covers": "texts"}, '"text"'),
    ],
)
def test_bad_files_do_not_start(start, changes, why):  # noqa: F811
    with pytest.raises(GuardConfigError, match=why):
        start({**GUARD, **changes}, operations=OPERATIONS)


# ---- which requests carry text -------------------------------------------------------

OPEN: dict[str, Any] = {
    "a text": closed(note={"type": "string"}),
    "a long one": closed(note={"type": "string", "maxLength": 21}),
    "one that may be a number": closed(note={"type": ["integer", "string"]}),
    "a pattern is no limit": closed(note={"type": "string", "pattern": "^.*$"}),
    "a field without a type": closed(note={}),
    "anything": {"type": "object"},
    "a field that no line names": {"type": "object", "properties": {"id": SHORT}},
    "names that match a pattern": {
        **closed(id=SHORT),
        "patternProperties": {"^x": {"type": "string"}},
    },
    "deeper": closed(to=closed(name={"type": "string"})),
    "word by word": closed(words={"type": "array", "items": SHORT}),
    "five words": closed(words={"type": "array", "items": SHORT, "maxItems": 5}),
    "in a tuple": closed(words={"type": "array", "prefixItems": [{"type": "string"}]}),
    "one of two": closed(note={"anyOf": [SHORT, {"type": "string"}]}),
    "somewhere else": closed(note={"$ref": "#/$defs/note"}),
}
CLOSED: dict[str, Any] = {
    "no field": closed(),
    "a short one": closed(id=SHORT),
    "a number": closed(amount={"type": "integer"}, due={"type": ["number", "null"]}),
    "a choice": closed(why={"enum": ["a delivery that has to arrive today", "other"]}),
    "one value": closed(why={"const": "a delivery that has to arrive today"}),
    "some choices": closed(fields={"type": "array", "items": {"enum": ["a", "b"]}}),
    "short, said twice": closed(id={"allOf": [{"type": "string"}, SHORT]}),
    "either is short": closed(id={"oneOf": [SHORT, {"type": "integer"}]}),
}


@pytest.mark.parametrize("schema", OPEN.values(), ids=OPEN.keys())
def test_what_is_open_counts_as_text(schema):
    assert takes_text(schema)


@pytest.mark.parametrize("schema", CLOSED.values(), ids=CLOSED.keys())
def test_what_is_closed_does_not(schema):
    assert not takes_text(schema)


# ---- the way round: tell another agent, or remember it -------------------------------


def test_it_cannot_tell_another_agent_or_remember_it(tmp_path, monkeypatch):
    world = MemoryWorld(tmp_path, monkeypatch)
    key = generate_key("mail-guard", "guards:report")
    known = tmp_path / "keys.json"
    listed = json.loads(known.read_text())
    listed[key["hash"]] = {"name": "mail-guard", "scope": "guards:report"}
    known.write_text(json.dumps(listed))
    guards = {"spec": "pv-guards/0.1", "guards": [GUARD]}
    world.write("guards.json", guards)
    monkeypatch.setenv("PV_GUARDS_FILE", world.path("guards.json"))
    with world.running():
        assert world.client is not None

        def report(*agents: str) -> None:
            found = [{"code": HAS_READ, "about": [agent]} for agent in agents]
            sent = world.client.post(  # type: ignore[union-attr]
                "/v1/guards/findings",
                headers={"X-API-Key": key["key"]},
                json={"findings": found},
            )
            assert sent.status_code == 202

        report()
        assert world.put("planner", "planner/a", "hello").status_code == 200
        report("planner")
        held = world.put("planner", "planner/b", "Meena, 12 MG Road")
        assert held.json()["decision"] == "require_approval"
        assert world.text("planner/b") is None
        assert world.text("planner/a", agent="planner") == "hello"  # reading goes on
        assert world.put("scout", "scout/a", "hello").status_code == 200
        request = world.request("planner", "planner/b", "Meena, 12 MG Road", None)
        plain = world.post("planner", world.signed(request))
        assert plain.json()["decision"] == "require_approval"  # signed for no finding
        shown = held.json()["guard_findings"]["digest"]
        signed = world.post("planner", world.signed(request, findings=shown))
        assert signed.json()["decision"] == "allow"
