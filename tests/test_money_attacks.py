"""Ways past a limit on money, tried on the running server (ADR 0077).

Each test states what must hold for money, whatever the request calls it.

Claims -> tests:
  - A cap holds when one system counts in paise and another in rupees
    -> test_a_cap_means_the_same_in_rupees_and_paise
  - Dollars are not counted as rupees -> test_dollars_are_not_rupees
  - The amount counted is the amount sent: not one the caller states beside the
    request, nor a small one placed next to the real one
    -> test_the_counted_amount_is_the_sent_amount,
       test_the_caller_cannot_say_what_the_server_read
  - "Ask a person above X" applies to the amount under its declared name, and no
    other name gets through -> test_a_rule_on_the_amount_cannot_be_renamed_away
  - A cap on money lets a request through that moves none, and refuses one whose
    operation does not say -> test_a_cap_lets_a_read_through,
    test_a_cap_refuses_what_nobody_declared
  - A payment that was held, or refused by a later control, uses up no cap
    -> test_held_payments_use_no_cap, test_a_later_refusal_gives_the_cap_back
  - A daily limit per receiver holds across payment systems, however the receiver is
    typed, and across agents, one by one or all at once
    -> test_three_systems_share_one_limit, test_one_receiver_however_it_is_typed,
       test_a_swarm_shares_one_limit
  - Several limits count together; one that refuses leaves no count in the others
    -> test_two_limits_count_all_or_nothing
  - A payment that a later control refuses, or a fault ends, uses up no limit
    -> test_a_later_refusal_or_fault_gives_the_limit_back
  - A limit refuses what it cannot count
    -> test_a_limit_refuses_what_it_cannot_count
  - A delegation proof stays valid beside the server's reading
    -> tests/multi_agent_security/test_mint.py
"""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from agent_dna.apikeys import generate_key
from tests.decide_binding import decide_json, dispatch_context_for
from tests.test_authorize_mint_claim import AGENT, ORG, build_mint_env

LAKH = 100_000
TEXT, NUMBER = {"type": "string"}, {"type": "integer"}


def _operation(name, operation, fields, moves=None):
    entry = {
        "operation_id": name,
        "capability": f"test.{name}",
        "transport": "https",
        "destination": f"{name}.example",
        "operation": operation,
        "parameters_schema": {
            "type": "object",
            "properties": fields,
            "additionalProperties": False,
        },
    }
    return entry if moves is None else {**entry, "moves": moves}


OPERATIONS = {
    entry["operation_id"]: entry
    for entry in (
        _operation(  # counts in rupees, and names the currency
            "bank",
            "POST /v1/transfers",
            {"vendor": TEXT, "amount": NUMBER, "currency": TEXT},
            {
                "amount": "amount",
                "unit": "major",
                "currency": "currency",
                "currencies": ["INR"],
                "to": ["vendor"],
                "to_kind": "vendor",
            },
        ),
        _operation(  # counts in paise
            "payouts",
            "POST /v1/payouts",
            {"vendor": TEXT, "amount": NUMBER},
            {
                "amount": "amount",
                "unit": "minor",
                "currencies": ["INR"],
                "to": ["vendor"],
                "to_kind": "vendor",
            },
        ),
        _operation(  # names the vendor deeper in the request
            "refunds",
            "POST /v1/refunds",
            {
                "total": TEXT,
                "currency": TEXT,
                "party": {
                    "type": "object",
                    "properties": {"id": TEXT},
                    "additionalProperties": False,
                },
            },
            {
                "amount": "total",
                "unit": "major",
                "currencies": ["INR", "USD"],
                "currency": "currency",
                "to": ["party.id"],
                "to_kind": "vendor",
            },
        ),
        _operation("contacts", "GET /v1/contact", {"id": TEXT}, False),
        _operation("undeclared", "POST /v1/pay", {"amount": NUMBER, "value": NUMBER}),
    )
}
ASK_ABOVE_ONE_LAKH = [
    {
        "id": "large",
        "capability": "*",
        "outcome": "require_approval",
        "reason": "above 1 lakh",
        "condition": {
            "field": "evidence.bound.money.minor_units",
            "operator": ">",
            "value": LAKH * 100,
        },
    }
]


class Server:
    def __init__(self, env, keys):
        self._env = env
        self._keys = keys
        self.module = env["server"]

    def ask(self, name, arguments, *, sealed=True, agent=AGENT, **extra) -> dict:
        entry = OPERATIONS[name]
        body = decide_json(
            agent,
            entry["capability"],
            arguments=arguments,
            resource="resource:1",
            org=ORG,
            dispatch_context=dispatch_context_for(
                adapter="https",
                transport="https",
                operation=entry["operation"],
                destination=entry["destination"],
                wire_content_type="application/json",
            ),
        )
        if not sealed:
            del body["execution_action"], body["dispatch_context"]
        return (
            self._env["client"]
            .post(
                "/v1/decide",
                headers={"X-API-Key": self._keys.get(agent, self._env["key"])},
                json={**body, **extra},
            )
            .json()
        )

    def bank(self, amount, vendor="V-17", agent=AGENT) -> str:
        arguments = {"vendor": vendor, "amount": amount, "currency": "INR"}
        return self.ask("bank", arguments, agent=agent)["decision"]

    def payout(self, amount, vendor="V-17", agent=AGENT) -> str:
        paise = {"vendor": vendor, "amount": amount * 100}
        return self.ask("payouts", paise, agent=agent)["decision"]


def _writer(grants, more_keys):
    """``build_mint_env`` writes its own grants and keys; these take their place."""
    write = Path.write_text

    def write_text(self, data, *args, **kwargs):
        if self.name == "grants.json":
            data = json.dumps(grants)
        if self.name == "keys.json":
            keys = {k["hash"]: {"name": k["name"], "scope": "full"} for k in more_keys}
            data = json.dumps({**json.loads(data), **keys})
        return write(self, data, *args, **kwargs)

    return write_text


@pytest.fixture()
def start(tmp_path, monkeypatch):
    running = []

    def _start(policy=None, operations=OPERATIONS, swarm=(), **env) -> Server:
        capabilities = [entry["capability"] for entry in OPERATIONS.values()]
        monkeypatch.setenv("PV_BASELINE_CAPABILITIES", ",".join(capabilities))
        monkeypatch.setenv("PV_BREAKER_WINDOW_SECONDS", "3600")
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        files = {}
        if operations:
            document = {
                "spec": "pv-operations/0.1",
                "operations": [*operations.values()],
            }
            files["PV_OPERATIONS_FILE"] = document
        if policy is not None:
            files["PV_POLICY_FILE"] = {"version": "1.0", "policies": policy}
        for name, content in files.items():
            path = tmp_path / f"{name}.json"
            path.write_text(json.dumps(content))
            monkeypatch.setenv(name, str(path))
        keys = {agent: generate_key(agent, "full") for agent in swarm}
        grants = [
            {"agent_id": agent, "capability": c, "granted_by": "test"}
            for agent in (AGENT, *swarm)
            for c in capabilities
        ]
        with monkeypatch.context() as patch:
            patch.setattr(Path, "write_text", _writer(grants, keys.values()))
            running.append(build_mint_env(tmp_path, monkeypatch))
            return Server(next(running[-1]), {a: k["key"] for a, k in keys.items()})

    yield _start
    for env in running:
        for _ in env:
            pass


CAP = {"PV_BREAKER_MAX_AMOUNT": "INR 2000000"}  # Rs 20 lakh an hour


def test_a_cap_means_the_same_in_rupees_and_paise(start):
    server = start(**CAP)
    answers = [server.bank(10 * LAKH), server.payout(9 * LAKH), server.payout(LAKH)]
    assert answers == ["allow"] * 3
    over = server.ask("payouts", {"vendor": "V-1", "amount": 1})  # one paisa
    assert over["decision"] == "block"
    assert "cumulative INR 2000000.01 in" in over["reason"]


def test_dollars_are_not_rupees(start):
    server = start(**CAP)
    refused = server.ask("bank", {"vendor": "V", "amount": 5, "currency": "USD"})
    assert refused["decision"] == "block"
    assert "MONEY_UNREADABLE: the currency is not one of INR" in refused["reason"]


@pytest.mark.parametrize(
    ("arguments", "extra"),
    [
        ({"value": 900 * LAKH}, {"evidence": {"amount": 1}}),
        ({"amount": 1, "total": 900 * LAKH}, {}),
    ],
    ids=["stated beside the request", "a small one next to the real one"],
)
def test_the_counted_amount_is_the_sent_amount(start, arguments, extra):
    server = start(**CAP)
    paid = server.ask("bank", {"vendor": "V", "currency": "INR", **arguments}, **extra)
    assert paid["decision"] == "block"


def test_a_stated_amount_counts_for_no_operation(start):
    """Without a declaration, too: the caller's evidence is never the amount."""
    operations = {"undeclared": OPERATIONS["undeclared"]}
    server = start(operations=operations, PV_BREAKER_MAX_AMOUNT="2000000")
    stated = {"evidence": {"amount": 1}}
    assert server.ask("undeclared", {"value": 900 * LAKH}, **stated)["decision"] == (
        "block"
    )
    assert server.ask("undeclared", {"amount": 5})["decision"] == "allow"


@pytest.mark.parametrize("money", [False, {"minor_units": 1, "currency": "INR"}])
def test_the_caller_cannot_say_what_the_server_read(start, money):
    server = start(**CAP)
    stated = {"evidence": {"bound": {"money": money}}}
    payment = {"vendor": "V", "amount": 900 * LAKH, "currency": "INR"}
    assert server.ask("bank", payment, **stated)["decision"] == "block"
    # Not sealed to an operation: a word reserved for the server is an error.
    assert "reserved" in str(server.ask("bank", payment, sealed=False, **stated))


def test_a_rule_on_the_amount_cannot_be_renamed_away(start):
    server = start(policy=ASK_ABOVE_ONE_LAKH)
    assert server.bank(5 * LAKH) == "require_approval"
    assert server.payout(5 * LAKH) == "require_approval"
    assert server.payout(1500) == "allow"  # 150000 paise are not 1.5 lakh rupees
    for renamed in ({"value": 5 * LAKH}, {"transfer": {"amount": 5 * LAKH}}):
        assert server.ask("payouts", {"vendor": "V", **renamed})["decision"] == "block"


def test_a_cap_lets_a_read_through(start):
    server = start(**CAP)
    assert server.ask("contacts", {"id": "7"})["decision"] == "allow"


def test_a_cap_refuses_what_nobody_declared(start):
    server = start(**CAP)
    for answer in (
        server.ask("undeclared", {"amount": 5}),
        server.ask("contacts", {"id": "7"}, sealed=False),
    ):
        assert answer["decision"] == "block"
        assert "MONEY_UNDECLARED" in answer["reason"]
        assert "suspended" not in answer["reason"]
    assert server.bank(5) == "allow"  # and it suspends nobody


def test_held_payments_use_no_cap(start):
    server = start(policy=ASK_ABOVE_ONE_LAKH, **CAP)
    assert {server.bank(5 * LAKH) for _ in range(4)} == {"require_approval"}
    assert server.bank(5 * LAKH) == "require_approval"
    assert server.bank(500) == "allow"


def test_a_later_refusal_gives_the_cap_back(start):
    one_a_day = json.dumps({"POST /v1/transfers": {"key": "vendor", "max_count": 1}})
    server = start(PV_DECIDE_LIMITS=one_a_day, **CAP)
    assert server.bank(5 * LAKH) == "allow"
    assert {server.bank(5 * LAKH) for _ in range(5)} == {"block"}  # the day's limit
    assert server.bank(15 * LAKH, vendor="V-18") == "allow"
    assert server.bank(1, vendor="V-19") == "block"  # and now the cap is full


def _limits(*limits) -> dict[str, str]:
    return {"PV_MONEY_LIMITS": json.dumps(limits)}


VENDOR_DAY = {
    "id": "vendor-day",
    "max_per_day": "INR 500000",
    "per": "receiver",
    "utc_offset_minutes": 330,
}


def test_three_systems_share_one_limit(start):
    server = start(**_limits(VENDOR_DAY))
    assert server.bank(3 * LAKH) == "allow"
    assert server.payout(2 * LAKH) == "allow"
    over = server.ask("payouts", {"vendor": "V-17", "amount": 1})
    assert over["decision"] == "block"
    assert (
        "MONEY_LIMIT: vendor-day: receiver V-17 has INR 500000.00 of INR 500000.00 on"
        in over["reason"]
    )
    assert server.bank(5 * LAKH, vendor="V-18") == "allow"


def test_one_receiver_however_it_is_typed(start):
    server = start(**_limits(VENDOR_DAY))
    typed = ["V-17", "v-17", "V-17 ", " V-17", "V\u201117", "\uff36-17"]
    answers = [server.bank(5 * LAKH, vendor=v) for v in typed]
    assert answers == ["allow", *["block"] * 5]


def test_a_swarm_shares_one_limit(start):
    swarm = [f"payer-{n}" for n in range(10)]
    server = start(swarm=swarm, **_limits(VENDOR_DAY))
    together = threading.Barrier(len(swarm))

    def pay(n):
        together.wait()
        system = server.bank if n % 2 else server.payout
        return system(LAKH, agent=swarm[n])

    with ThreadPoolExecutor(len(swarm)) as pool:
        answers = list(pool.map(pay, range(len(swarm))))
    assert answers.count("allow") == 5 and answers.count("block") == 5


def test_two_limits_count_all_or_nothing(start):
    all_day = {"id": "all-day", "max_per_day": "INR 800000", "per": "all"}
    server = start(**_limits(VENDOR_DAY, all_day))
    assert server.bank(5 * LAKH, vendor="V-1") == "allow"
    assert server.bank(4 * LAKH, vendor="V-2") == "block"  # nine lakh in all
    assert server.bank(LAKH, vendor="V-1") == "block"  # six lakh to V-1
    # Neither refusal used anything: three lakh are left, for V-2 as well.
    assert server.bank(3 * LAKH, vendor="V-2") == "allow"
    assert server.bank(1, vendor="V-3") == "block"


def test_a_later_refusal_or_fault_gives_the_limit_back(start, monkeypatch):
    server = start(**_limits(VENDOR_DAY))
    module = server.module

    def refuse(result, _request):
        return module._limit_block(result, "refused by a later control")

    def fail(_result, _request):
        raise OSError("fault before the seal")

    for later in (refuse, fail):
        with monkeypatch.context() as patch:
            patch.setattr(module, "_suspended_since", later)
            if later is fail:
                with pytest.raises(OSError):
                    server.bank(5 * LAKH)
            else:
                assert server.bank(5 * LAKH) == "block"
    assert server.bank(5 * LAKH) == "allow"


def test_a_limit_refuses_what_it_cannot_count(start):
    server = start(**_limits(VENDOR_DAY))
    dollars = {"total": "5", "currency": "USD", "party": {"id": "V-17"}}
    for answer, code in (
        (server.ask("undeclared", {"amount": 5}), "MONEY_UNDECLARED"),
        (server.ask("contacts", {"id": "7"}, sealed=False), "MONEY_UNDECLARED"),
        (server.ask("refunds", dollars), "MONEY_CURRENCY"),
    ):
        assert answer["decision"] == "block" and code in answer["reason"]
    assert server.ask("contacts", {"id": "7"})["decision"] == "allow"
