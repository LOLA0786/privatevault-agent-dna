"""Reading what a request moves (ADR 0077).

Claims -> tests:
  - Amounts are exact, in the declared unit, and in whole minor units
    -> test_amounts
  - One receiver is read one way; a name with look-alike characters is refused
    -> test_receivers
  - A currency that is not listed, and a missing field, are refused
    -> test_what_cannot_be_read
  - A declaration that leaves a second amount possible, or names a field the
    operation does not have, stops start-up -> test_bad_declarations
  - A request covered by two operations that differ in what they move is refused
    -> test_two_answers_are_none
  - A limit is written with its currency -> test_limits
  - The server does not start with limits and declarations that cannot meet, nor,
    under the secure profile, with an operation that does not say
    -> test_start_up_refuses, test_the_secure_profile_wants_every_operation_to_say
  - A cap reads rows from before it named a currency, and the release before this one
    reads its rows -> test_the_table_from_before
"""

from __future__ import annotations

import json
import sqlite3
from decimal import Decimal

import pytest

from agent_dna import money
from agent_dna.circuit_breaker import BreakerConfig, CircuitBreaker
from agent_dna.money import Money, MoneyError, MoneyUnreadableError, parse_money
from agent_dna.operation_registry import (
    OPERATION_AMBIGUOUS,
    OperationRegistryError,
    parse_operation_registry,
)

ANY = {"type": ["string", "integer", "null", "boolean"]}
SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "amount": ANY,
        "currency": ANY,
        "account": ANY,
        "bank": {
            "type": "object",
            "additionalProperties": False,
            "properties": {"code": ANY},
        },
    },
}
MOVES = {
    "amount": "amount",
    "unit": "major",
    "currency": "currency",
    "currencies": ["INR", "JPY", "KWD"],
    "to": ["account", "bank.code"],
}


def _entry(moves, schema=None, **more):
    return {
        "operation_id": "pay",
        "capability": "pay",
        "transport": "https",
        "destination": "bank.example",
        "operation": "POST /pay",
        "parameters_schema": SCHEMA if schema is None else schema,
        "moves": moves,
        **more,
    }


def _registry(*entries):
    return parse_operation_registry(
        {"spec": "pv-operations/0.1", "operations": list(entries)}
    )


def _check(registry, parameters=None):
    dispatch = {
        "transport": "https",
        "destination": "bank.example",
        "operation": "POST /pay",
    }
    action = {"action": "pay", "resource": "r", "parameters": parameters or {}}
    return registry.check("pay", action, dispatch)


def _read(moves=None, **fields):
    rule = _check(_registry(_entry({**MOVES, **(moves or {})}))).moves
    given = {
        "amount": 5,
        "currency": "INR",
        "account": "17",
        "bank": {"code": "ABCD0000001"},
        **fields,
    }
    return rule.read({k: v for k, v in given.items() if v is not ...}, "pay")


@pytest.mark.parametrize(
    ("unit", "currency", "amount", "minor"),
    [
        ("major", "INR", 500000, 50000000),
        ("major", "INR", "19999.50", 1999950),
        ("minor", "INR", 1999950, 1999950),
        ("minor", "INR", "1999950", 1999950),
        ("major", "JPY", 500, 500),
        ("major", "KWD", "1.005", 1005),
        ("major", "INR", 1000000000, 100000000000),  # the default ceiling, in rupees
        ("minor", "INR", 100000000000, 100000000000),
    ],
)
def test_amounts(unit, currency, amount, minor):
    read = _read({"unit": unit}, amount=amount, currency=currency)
    assert read.money == Money(minor, currency)


@pytest.mark.parametrize(
    "written", [17, "17", " 17", "17 ", "\uff11\uff17", "17\n", "\t17"]
)
def test_receivers(written):
    assert _read(account=written, bank={"code": "abcd0000001"}).to == "17|ABCD0000001"
    assert _read({"to": []}).to == "operation:pay"  # one receiver for all it pays


@pytest.mark.parametrize(
    "fields",
    [
        *({"amount": a} for a in (0, -5, True, None, ..., 10**9 + 1, 2**63)),
        *({"amount": a} for a in ("", "0", "-5", "5,00,000", "5e5", " 5", "1.005")),
        *({"amount": a} for a in ("\uff15", "NaN", "Infinity", "0x10", "9" * 16)),
        *({"currency": c} for c in ("USD", "inr", "", None, 1, ...)),
        *({"account": a} for a in ("", " ", None, True, ..., "V\u201117", "\u041017")),
        *({"account": a} for a in ("1|2", "a\u0000b", "1" * 129)),
        {"bank": ...},
    ],
)
def test_what_cannot_be_read(fields):
    with pytest.raises(MoneyUnreadableError):
        _read(**fields)


def _schema(**properties):
    return {**SCHEMA, "properties": {**SCHEMA["properties"], **properties}}


OPEN = {"type": "object"}
BAD = {
    "open": (MOVES, {k: v for k, v in SCHEMA.items() if k != "additionalProperties"}),
    "open below": (MOVES, _schema(notes=OPEN)),
    "open in a list": (MOVES, _schema(lines={"type": "array", "items": OPEN})),
    "a list of anything": (MOVES, _schema(lines={"type": "array"})),
    "open at a place in a list": (
        MOVES,
        _schema(lines={"type": "array", "items": ANY, "prefixItems": [OPEN]}),
    ),
    "open as one of two types": (MOVES, _schema(notes={"type": ["string", "object"]})),
    "a field of no type": (MOVES, _schema(notes={})),
    "patterns": (MOVES, {**SCHEMA, "patternProperties": {"^t": ANY}}),
    "a field it does not have": ({**MOVES, "amount": "total"}, SCHEMA),
    "a receiver it does not have": ({**MOVES, "to": ["bank.branch"]}, SCHEMA),
    "no unit": ({k: v for k, v in MOVES.items() if k != "unit"}, SCHEMA),
    "another unit": ({**MOVES, "unit": "rupees"}, SCHEMA),
    "no currency": ({**MOVES, "currencies": []}, SCHEMA),
    "a currency in words": ({**MOVES, "currencies": ["rupee"]}, SCHEMA),
    "currencies nobody names": (
        {k: v for k, v in MOVES.items() if k != "currency"},
        SCHEMA,
    ),
    "an unknown key": ({**MOVES, "amout": "amount"}, SCHEMA),
    "true": (True, SCHEMA),
    "null": (None, SCHEMA),
    "to as text": ({**MOVES, "to": "account"}, SCHEMA),
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_bad_declarations(case):
    moves, schema = BAD[case]
    with pytest.raises(OperationRegistryError):
        _registry(_entry(moves, schema))


def test_two_answers_are_none():
    lax = _entry(False, OPEN, operation_id="lax")
    for entries in ((_entry(MOVES), lax), (lax, _entry(MOVES))):
        match = _check(_registry(*entries), {"amount": 5})
        assert not match.ok and match.reason_code == OPERATION_AMBIGUOUS
    assert _check(_registry(lax, _entry(False, OPEN)), {"amount": 5}).moves is False
    # The same answer under two names: a limit that lists one would miss the other.
    twice = _registry(_entry(MOVES), _entry(MOVES, operation_id="again"))
    assert _check(twice, {"amount": 5}).reason_code == OPERATION_AMBIGUOUS


def test_limits():
    assert parse_money("INR 500000") == Money(50000000, "INR")
    assert parse_money("INR 0.01") == Money(1, "INR")
    assert str(parse_money("KWD 5")) == "KWD 5.000"
    for text in ("500000", "INR", "INR -5", "INR 0", "INR 5,00,000", "INR 1.001"):
        with pytest.raises(MoneyError):
            parse_money(text)
    for text in ("inr 5", "INR  5", "INR 5 ", "INR 1e5", "INR nan", 5, None):
        with pytest.raises(MoneyError):
            parse_money(text)


def _breaker(path, cap=None, **more):
    limits = {"max_decisions": None, "max_consecutive_refusals": None}
    return CircuitBreaker(
        path,
        BreakerConfig(window_seconds=3600, max_cumulative_amount=cap, **limits, **more),
    )


def test_caps_name_one_currency(tmp_path):
    for own, group in (("INR 5", 5), (5, "INR 5"), ("INR 5", "USD 5")):
        with pytest.raises(MoneyError):
            _breaker(
                tmp_path / "b.db",
                own,
                groups={"g": ["a"]},
                group_volume_caps={"g": group},
            )


def test_a_group_cap_in_a_currency_judges_its_members(tmp_path):
    breaker = _breaker(
        tmp_path / "b.db", groups={"g": ["a", "b"]}, group_volume_caps={"g": "INR 100"}
    )
    rupees = Money(6000, "INR")
    assert breaker.reserve("a", None, rupees)[0] is None
    for member, moved in (("b", None), ("b", Money(1, "USD"))):
        with pytest.raises(money.MoneyNotCountedError):
            breaker.reserve(member, 1, moved)
    assert breaker.reserve("b", None, False)[0] is None
    assert breaker.reserve("other", None, None)[0] is None
    tripped = breaker.reserve("b", None, rupees)[0]
    assert "cumulative INR 120.00 across 2 agents" in tripped


OLD_TABLE = """
CREATE TABLE breaker_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, ts REAL NOT NULL,
    decision TEXT NOT NULL, amount TEXT);
"""


def test_the_table_from_before(tmp_path):
    path = tmp_path / "b.db"
    with sqlite3.connect(path) as old:
        old.executescript(OLD_TABLE)
        insert = "INSERT INTO breaker_events (agent_id, ts, decision, amount) "
        now = "strftime('%s', 'now')"
        old.execute(f"{insert} VALUES ('a', {now}, 'allow', 'decimal:60.50')")
        old.execute(f"{insert} VALUES ('a', {now}, 'block', 'decimal:99')")
    for _ in range(2):  # the second start finds the column
        breaker = _breaker(path, "INR 100")
    assert breaker.reserve("a", None, Money(3950, "INR"))[0] is None  # exactly 100
    assert breaker.reserve("a", None, Money(1, "INR"))[0] is not None
    # What 0.7.0 does with this table: no currency, and the amounts are rupees.
    with sqlite3.connect(path) as old:
        old.execute(f"{insert} VALUES ('a', {now}, 'allow', 'decimal:1')")
        rows = old.execute(
            "SELECT amount FROM breaker_events WHERE decision != 'block'"
        )
        assert sum(Decimal(r[0].removeprefix("decimal:")) for r in rows) == 101


@pytest.mark.parametrize(
    ("cap", "operations", "says"),
    [
        ("2000000", [_entry(MOVES)], "write each cap with its currency"),
        ("INR 2000000", None, "PV_OPERATIONS_FILE is unset"),
        ("INR 20,00,000", [_entry(MOVES)], "is not an amount with its currency"),
        ("nan", None, "is not an amount with its currency"),
    ],
)
def test_start_up_refuses(tmp_path, monkeypatch, cap, operations, says):
    with pytest.raises((RuntimeError, MoneyError), match=says):
        _start(tmp_path, monkeypatch, operations, PV_BREAKER_MAX_AMOUNT=cap)


@pytest.mark.parametrize(
    ("cap", "operations"),
    [
        ("INR 2000000", [_entry(MOVES)]),
        ("2000000", [_entry(False)]),
        ("2000000", None),
        ("", [_entry(MOVES)]),
    ],
)
def test_start_up_accepts(tmp_path, monkeypatch, cap, operations):
    _start(tmp_path, monkeypatch, operations, PV_BREAKER_MAX_AMOUNT=cap)


def _start(tmp_path, monkeypatch, operations, **env):
    from tests.test_authorize_mint_claim import build_mint_env

    if operations is not None:
        path = tmp_path / "operations.json"
        document = {"spec": "pv-operations/0.1", "operations": operations}
        path.write_text(json.dumps(document))
        monkeypatch.setenv("PV_OPERATIONS_FILE", str(path))
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    for _ in build_mint_env(tmp_path, monkeypatch):
        pass


def test_the_secure_profile_wants_every_operation_to_say(tmp_path):
    from api.server import _operation_registry
    from tools.init_secure_profile import provision

    silent = _entry(False, operation_id="silent")
    del silent["moves"]
    path = tmp_path / "operations.json"
    path.write_text(
        json.dumps({"spec": "pv-operations/0.1", "operations": [_entry(MOVES), silent]})
    )
    env = {"PV_OPERATIONS_FILE": str(path)}
    assert _operation_registry(env).silent == ["silent"]
    with pytest.raises(RuntimeError, match="Missing in: silent"):
        _operation_registry({**env, "PV_SECURE_PROFILE": "1"})
    with pytest.raises(OperationRegistryError, match="Missing in: silent"):
        provision(
            tmp_path / "out",
            org="acme.example",
            agents=["payer"],
            grants=[],
            operations=[silent],
        )
