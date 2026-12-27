"""``PV_MONEY_LIMITS`` (ADR 0077, rule 5). The attacks are in ``test_money_attacks.py``.

Claims -> tests:
  - A setting that would not count what it says stops start-up -> test_bad_limits
  - Operations that name receivers by different IDs cannot share a limit per receiver
    -> test_receivers_must_be_comparable
  - The day is the operator's; a person's approval lifts a limit and still counts
    -> test_the_day_and_an_approval
  - ``agent`` counts each agent, ``all`` everything -> test_per_agent_and_in_all
  - An account number is not written out in the sealed reason
    -> test_the_reason_hides_an_account_number
  - A fault while counting leaves nothing counted -> test_a_fault_counts_nothing
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from agent_dna.decide_limits import DecideLimits
from agent_dna.money_limits import MoneyLimitError, MoneyLimits, money_limits_from_env
from agent_dna.operation_registry import parse_operation_registry

NOON = datetime(2026, 12, 27, 12, tzinfo=UTC)
LIMIT = {"id": "day", "max_per_day": "INR 100", "per": "receiver"}


def _registry(**operations):
    """Each operation with the fields of its ``moves`` to change; False is no money."""
    text = {"type": "string"}
    schema = {
        "type": "object",
        "properties": {"amount": text, "account": text},
        "additionalProperties": False,
    }
    moves = {
        "amount": "amount",
        "unit": "major",
        "currencies": ["INR"],
        "to": ["account"],
        "to_kind": "bank account",
    }
    return parse_operation_registry(
        {
            "spec": "pv-operations/0.1",
            "operations": [
                {
                    "operation_id": name,
                    "capability": name,
                    "transport": "https",
                    "destination": "bank.example",
                    "operation": f"POST /{name}",
                    "parameters_schema": schema,
                    "moves": change
                    and {k: v for k, v in {**moves, **change}.items() if v is not None},
                }
                for name, change in operations.items()
            ],
        }
    )


SAME = {"unit": "major"}
TWO = _registry(neft=SAME, upi=SAME, read=False)


def _parse(*limits, registry=TWO):
    return money_limits_from_env({"PV_MONEY_LIMITS": json.dumps(limits)}, registry)


@pytest.mark.parametrize(
    "raw",
    [
        "{",
        "{}",
        "[]",
        "[5]",
        *(
            json.dumps([{**LIMIT, **change}])
            for change in (
                {"id": ""},
                {"id": 5},
                {"max_per_day": 100},
                {"max_per_day": "100"},
                {"per": "vendor"},
                {"operations": []},
                {"operations": ["neft", "read"]},
                {"operations": ["nef"]},
                {"operations": "neft"},
                {"utc_offset_minutes": 900},
                {"utc_offset_minutes": True},
                {"max": "INR 5"},
            )
        ),
        json.dumps([LIMIT, LIMIT]),
        json.dumps([{"id": "day", "per": "all"}]),
    ],
)
def test_bad_limits(raw):
    with pytest.raises(MoneyLimitError):
        money_limits_from_env({"PV_MONEY_LIMITS": raw}, TWO)


def test_a_limit_needs_something_that_moves_money():
    for registry in (None, _registry(read=False)):
        with pytest.raises(MoneyLimitError, match="says that it moves money"):
            _parse(LIMIT, registry=registry)
    assert money_limits_from_env({}, None) == []


def test_receivers_must_be_comparable():
    for other in ({"to_kind": "vendor number"}, {"to_kind": None}):
        registry = _registry(neft=SAME, payout=other)
        with pytest.raises(MoneyLimitError, match="the same kind of ID"):
            _parse(LIMIT, registry=registry)
        # One operation, or a limit that is not per receiver, compares nothing.
        assert _parse({**LIMIT, "operations": ["neft"]}, registry=registry)
        assert _parse({**LIMIT, "per": "all"}, registry=registry)


def _limits(tmp_path, *limits):
    return MoneyLimits(_parse(*limits), DecideLimits(tmp_path / "limits.db"))


def _claim(limits, amount, *, agent="a", to="1", now=NOON, approved=False, **money):
    read = {
        "minor_units": amount * 100,
        "currency": "INR",
        "to": to,
        "operation": "neft",
        **money,
    }
    evidence = {"bound": {"money": read}}
    return limits.claim(evidence, agent, approved=approved, now=now)


def test_the_day_and_an_approval(tmp_path):
    limits = _limits(tmp_path, {**LIMIT, "utc_offset_minutes": 330})
    assert len(_claim(limits, 100)) == 1
    assert "on 2026-12-27; INR 1.00 more needs a human approval" in _claim(limits, 1)
    assert len(_claim(limits, 900, approved=True)) == 1
    assert "has INR 1000.00 of INR 100.00" in _claim(limits, 1)
    late = datetime(2026, 12, 27, 18, 29, tzinfo=UTC)  # 23:59 in India
    assert isinstance(_claim(limits, 1, now=late), str)
    assert len(_claim(limits, 1, now=late.replace(minute=30))) == 1


def test_per_agent_and_in_all(tmp_path):
    limits = _limits(
        tmp_path, {**LIMIT, "per": "agent"}, {**LIMIT, "id": "all", "per": "all"}
    )
    assert len(_claim(limits, 60)) == 2
    assert "day: agent a has" in _claim(limits, 41, to="2")
    assert "all: everything together has" in _claim(limits, 41, agent="b", to="2")
    assert len(_claim(limits, 40, agent="b", to="2", operation="upi")) == 2


def test_the_reason_hides_an_account_number(tmp_path):
    limits = _limits(tmp_path, LIMIT)
    refused = _claim(limits, 101, to="50100123456789|ABCD0001234")
    assert "receiver ...6789|...1234 has" in refused
    assert "50100123" not in refused


def test_a_fault_counts_nothing(tmp_path, monkeypatch):
    limits = _limits(tmp_path, LIMIT, {**LIMIT, "id": "all", "per": "all"})
    take, calls = limits._ledger.take, []

    def fails_second(*args, **kwargs):
        calls.append(args)
        if len(calls) == 2:
            raise OSError("disk full")
        return take(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(limits._ledger, "take", fails_second)
        with pytest.raises(OSError):
            _claim(limits, 100)
    assert len(_claim(limits, 100)) == 2
