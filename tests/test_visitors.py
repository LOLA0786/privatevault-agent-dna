"""ADR 0087, step 1, with nothing patched. Two forwarders send their agents to one container
terminal. Each has a server of its own, and the terminal has a gate with a file of its own."""

from __future__ import annotations

import time
from typing import Any

import pytest

from tests.guests_world import may
from tests.visitors_world import LIST_SECONDS, HouseGate, Visitor

GATE = "orders.terminal.example"
FREE = {"container": {"pattern": "MSKU[0-9]{7}", "not": ["MSKU4719999"]}}
BODY = {"truck": {"type": "string", "maxLength": 12}}
RELEASE = may(
    "container.release",
    "POST /api/containers/{container}/release",
    "container:{container}",
    where=FREE,
    body=BODY,
    once="release of container {container}",
)
# What each forwarder's own server lets its agent ask for. It knows nothing of the other one,
# and nothing of the container that customs holds.
OWN = {
    "operation_id": "release",
    "capability": "container.release",
    "transport": "https",
    "destination": GATE,
    "operation": RELEASE["operation"],
    "where": {"container": {"pattern": "MSKU[0-9]{7}"}},
    "resource": RELEASE["resource"],
    "parameters_schema": RELEASE["parameters_schema"],
}


def release(number: int, truck: str = "MH04AB1234") -> tuple[str, str, dict[str, Any]]:
    container = f"MSKU{number}"
    path = f"POST /api/containers/{container}/release"
    return path, f"container:{container}", {"truck": truck}


@pytest.fixture
def terminal(tmp_path):
    parts: list[Any] = []
    try:
        for name in ("forwarder-a", "forwarder-b"):
            parts.append(Visitor(tmp_path / name, f"{name}.example", OWN))
        a, b = parts
        for server in (a, b):
            server.wait(server.ready)
        gate = HouseGate(
            tmp_path / "terminal",
            "terminal.example",
            GATE,
            {a: [RELEASE], b: [RELEASE]},
        )
        parts.append(gate)
        gate.wait(lambda: gate.ready(a) and gate.ready(b))
        gate.looks_again(a)
        gate.looks_again(b)
        yield gate, a, b
    finally:
        for part in parts:
            part.stop()


def test_two_servers_say_yes_and_the_container_goes_out_once(terminal):
    gate, a, b = terminal
    one, other = a.permit(*release(4711001)), b.permit(*release(4711001, "GJ01ZZ9999"))
    assert gate.bring(a, one) == (200, None)
    assert gate.bring(b, other) == (409, "RECEIVER_DUPLICATE_TRANSACTION")
    assert gate.bring(b, b.permit(*release(4711002))) == (200, None)
    assert gate.done() == [release(4711001)[0], release(4711002)[0]]
    assert all("x-pv-guest" in one["header_names"] for one in gate.system.seen())


def test_somebody_has_the_key_of_one_forwarder(terminal):
    gate, a, b = terminal
    real = b.permit(*release(4711002))
    held = release(4719999)
    # Its own server would say yes: nobody at the forwarder knows what customs holds.
    assert gate.bring(b, b.permit(*held)) == (403, "RECEIVER_ORDER_NOT_AGREED")
    others = {
        "the gate of the yard": ("POST /api/yard/open", "yard", {}),
        "a container of another line": (
            "POST /api/containers/CMAU0000001/release",
            "container:CMAU0000001",
            {"truck": "GJ01ZZ9999"},
        ),
        "signed for one, sent for another": (held[0], *release(4711003)[1:]),
    }
    for what, order in others.items():
        said = gate.bring(b, b.forge(real, *order))
        assert said == (403, "RECEIVER_ORDER_NOT_AGREED"), what
    for_a = b.forge(a.permit(*release(4711004)), *release(4711004))
    assert gate.bring(b, for_a) == (403, "RECEIVER_PERMIT_SIGNATURE_INVALID")
    assert gate.done() == []
    # The other forwarder notices nothing.
    assert gate.bring(a, a.permit(*release(4711004))) == (200, None)


def test_one_forwarder_stops_its_agent_and_then_its_server_is_off(terminal):
    gate, a, b = terminal
    early, late = b.permit(*release(4711001)), b.permit(*release(4711002))
    b.stops_its_agent()
    gate.looks_again(b)
    assert gate.bring(b, early) == (403, "RECEIVER_PERMIT_REVOKED")
    b.stop()
    time.sleep(LIST_SECONDS + 1)
    assert gate.bring(b, late) == (503, "RECEIVER_REVOCATION_LIST_STALE")
    assert gate.bring(a, a.permit(*release(4711001))) == (200, None)
    assert gate.done() == [release(4711001)[0]]
