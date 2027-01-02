"""One entry for many things, in the operations file of a server (ADR 0087). The gate of the
company where it happens reads its own file with the same code: ``tests/receiver/test_guests.py``.

A person signs for the name, and the system acts on the address. These are the ways to make
one say something else than the other."""

from __future__ import annotations

import re

import pytest

from agent_dna.operation_registry import (
    OPERATION_MISMATCH,
    OperationRegistryError,
    parse_operation_registry,
)

LAPTOP, LAPTOP_8, PAYMENTS = "a7" * 20, "a8" * 20, "c4" * 20
ENTRY = {
    "operation_id": "isolate",
    "capability": "endpoint.isolate",
    "transport": "https",
    "destination": "defender.bank.example",
    "operation": "POST /api/machines/{computer}/isolate",
    "where": {"computer": {"pattern": "[0-9a-fA-F]{40}", "not": [PAYMENTS]}},
    "resource": "machine:{computer}",
    "parameters_schema": {"type": "object"},
}


def _load(**changes):
    entry = {k: v for k, v in (ENTRY | changes).items() if v is not None}
    return parse_operation_registry(
        {"spec": "pv-operations/0.1", "operations": [entry]}
    )


def _check(registry, operation, resource):
    return registry.check(
        "endpoint.isolate",
        {"action": "endpoint.isolate", "resource": resource, "parameters": {}},
        {
            "transport": "https",
            "destination": "defender.bank.example",
            "operation": operation,
        },
    )


@pytest.mark.parametrize(
    "computer, name, ok",
    [
        (LAPTOP, f"machine:{LAPTOP}", True),
        (LAPTOP_8, f"machine:{LAPTOP_8}", True),
        (LAPTOP_8, f"machine:{LAPTOP}", False),  # signed for laptop 7
        (LAPTOP, f"machine:{LAPTOP} ", False),
        (PAYMENTS, f"machine:{PAYMENTS}", False),
        (PAYMENTS.upper(), f"machine:{PAYMENTS.upper()}", False),
        (f"%61{LAPTOP[1:]}", f"machine:%61{LAPTOP[1:]}", False),  # %61 is an a
        (f"{LAPTOP}%2F..%2F{PAYMENTS}", f"machine:{LAPTOP}", False),
        (f"{LAPTOP}/../{PAYMENTS}", f"machine:{LAPTOP}", False),
        ("..", "machine:..", False),
        (LAPTOP[:-1], f"machine:{LAPTOP[:-1]}", False),
        (f"{LAPTOP}0", f"machine:{LAPTOP}0", False),
        (f"{LAPTOP}\n", f"machine:{LAPTOP}\n", False),
    ],
)
def test_the_name_and_the_address_are_of_one_thing(computer, name, ok):
    said = _check(_load(), f"POST /api/machines/{computer}/isolate", name)
    assert said.ok is ok, said.detail
    if not ok:
        assert said.reason_code == OPERATION_MISMATCH


@pytest.mark.parametrize(
    "name",
    [".", "..", "%2e%2e", "a%2Fb", "pay%2D01", "a+b", "a b", "a;b", "a\\b", "\u00e1"],
)
def test_a_wide_pattern_takes_ids_only(name):
    """``.+`` is written quickly."""
    registry = _load(where={"computer": {"pattern": ".+"}})
    for computer, ok in ((name, False), ("a", True)):
        address = f"POST /api/machines/{computer}/isolate"
        assert _check(registry, address, f"machine:{computer}").ok is ok


@pytest.mark.parametrize(
    "name, ok",
    [
        *((same, False) for same in ("PAY-01", "pay-01", "PAY-1", "pay1", "pay-01.")),
        *((same, False) for same in ("PAY_01", "pay-001", "~PAY-01", "P-A-Y-01")),
        *((other, True) for other in ("PAY-10", "PAY-011", "PAY-2", "PAY-0", "PAY-")),
    ],
)
def test_what_is_left_out_is_left_out_in_any_spelling(name, ok):
    """Many systems find the same computer under each of them."""
    registry = _load(where={"computer": {"pattern": ".+", "not": ["PAY-01"]}})
    address = f"POST /api/machines/{name}/isolate"
    assert _check(registry, address, f"machine:{name}").ok is ok


def test_what_is_listed_is_taken_as_it_is_written():
    registry = _load(where={"computer": {"one_of": ["till.1", "till-2"]}})
    for name, ok in (("till.1", True), ("till-2", True), ("tillX1", False)):
        address = f"POST /api/machines/{name}/isolate"
        assert _check(registry, address, f"machine:{name}").ok is ok


def test_two_parts_keep_their_places():
    registry = _load(
        operation="POST /sites/{site}/machines/{computer}/isolate",
        where={
            "site": {"one_of": ["pune", "nashik"]},
            "computer": {"pattern": "[a-z0-9-]+"},
        },
        resource="machine:{computer}/of/{site}",
    )
    address = "POST /sites/pune/machines/till-2/isolate"
    assert _check(registry, address, "machine:till-2/of/pune").ok
    assert not _check(registry, address, "machine:pune/of/till-2").ok


SCHEMA = {
    "type": "object",
    "properties": {"paise": {"type": "integer"}, "to": {"type": "string"}},
    "required": ["paise", "to"],
    "additionalProperties": False,
}
MONEY = {"amount": "paise", "unit": "minor", "currencies": ["INR"], "to": ["to"]}


@pytest.mark.parametrize(
    "changes, says",
    [
        ({"where": None}, '"where" says for each part'),
        ({"where": {"machine": {"pattern": "x"}}}, '"where" says for each part'),
        ({"where": {"computer": {}}}, '{"pattern": "[0-9a-f]{40}"}'),
        ({"where": {"computer": {"pattern": "("}}}, "where.computer.pattern"),
        ({"where": {"computer": {"pattern": "(a+)+"}}}, "repeats a group"),
        ({"where": {"computer": {"one_of": []}}}, "lists IDs"),
        ({"where": {"computer": {"one_of": ["a", "A"]}}}, "each once"),
        ({"where": {"computer": {"one_of": ["a b"]}}}, "lists IDs"),
        (
            {"where": {"computer": {"pattern": "[0-9]+", "not": ["c4c4"]}}},
            "'c4c4' does not fit the pattern",
        ),
        ({"resource": None}, "resource names what"),
        ({"resource": "machines"}, "resource has each part that varies once"),
        ({"resource": "{computer}:{computer}"}, "once"),
        ({"resources": ["machine:1"]}, 'comes from "resource"'),
        ({"resource_prefix": "machine:"}, 'comes from "resource"'),
        ({"operation": "POST /machines?id={computer}"}, "before any '?'"),
        ({"operation": "POST /machines/{computer"}, "before any '?'"),
        ({"operation": "POST /machines/{Computer}"}, "short name of its own"),
        ({"operation": "POST /{computer}/of/{computer}"}, "short name of its own"),
        ({"operation": "POST /m/{a}{computer}"}, "only one part can vary"),
        (
            {
                "operation": "POST /m/{a}/{computer}",
                "where": {"a": {"pattern": "x"}, "computer": {"pattern": "x"}},
                "resource": "{a}-{computer}",
            },
            "something that no ID has",
        ),
        ({"moves": MONEY, "parameters_schema": SCHEMA}, "has one address"),
    ],
)
def test_an_entry_that_is_not_clear_stops_the_start(changes, says):
    with pytest.raises(OperationRegistryError, match=re.escape(says)):
        _load(**changes)


def test_an_entry_without_a_part_that_varies_is_what_it_was():
    registry = _load(operation="POST /all", where=None, resource=None)
    assert _check(registry, "POST /all", "anything").ok
    fixed = _load(operation="POST /all", where=None, resource="machines")
    assert _check(fixed, "POST /all", "machines").ok
    assert not _check(fixed, "POST /all", "anything").ok
