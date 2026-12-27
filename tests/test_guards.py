"""``PV_GUARDS_FILE`` and the ledger of findings (ADR 0078). The attacks are in
``test_guard_attacks.py``."""

from __future__ import annotations

import copy
import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from agent_dna.guards.config import GuardConfigError, guards_from_env, parse_guards
from agent_dna.guards.gate import GuardGate, subject_of
from agent_dna.guards.ledger import GuardLedger, Reported
from agent_dna.operation_registry import (
    OperationRegistryError,
    parse_operation_registry,
)
from agent_dna.pg_compat import PgCompatConnection
from tests.guard_world import (
    MAIL_CODES,
    OPERATIONS,
    TEXT,
    guard,
    guards_file,
    start,  # noqa: F401
)
from tests.pg_support import requires_pg


def registry(*operations):
    return parse_operation_registry(
        {"spec": "pv-operations/0.1", "operations": list(operations or OPERATIONS)}
    )


def code(**changes):
    return {"A_CODE": {**MAIL_CODES["ACCOUNT_CAME_BY_MAIL"], **changes}}


# ---- the file -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "why"),
    [
        ({"mode": "on"}, "mode is 'observe' or 'enforce'"),
        ({"id": "Mail Guard"}, "id is written like-this"),
        ({"extra": 1}, "a guard has"),
        ({"covers": []}, 'covers is "\\*", or lists'),
        ({"covers": ["nothing"]}, "pay, add-account, read"),
        ({"covers": ["pay", "read"]}, "read names no bank account"),
        ({"covers": "*"}, 'needs a code about "agent"'),
        ({"silent_after_seconds": 5}, "from 60 to 86400"),
        ({"most_open": True}, "whole number"),
        ({"codes": {}}, "at least one code"),
        ({"codes": code(then="allow")}, "then is 'hold' or 'stop'"),
        ({"codes": code(about="vendor")}, "no covered operation names one"),
        ({"codes": code(says="one\ntwo")}, "says is one line"),
        ({"codes": code(says="")}, "says is one line"),
        ({"codes": {"a code": MAIL_CODES["ACCOUNT_CAME_BY_MAIL"]}}, "LIKE_THIS"),
        ({"codes": {"GUARD_SILENT": MAIL_CODES["ACCOUNT_CAME_BY_MAIL"]}}, "server's"),
        ({"model": "yes"}, "model is true or false"),
        ({"model": True}, "may only hold"),
    ],
)
def test_bad_files_do_not_start(changes, why):
    with pytest.raises(GuardConfigError, match=why):
        parse_guards(guards_file(guard(**changes)), registry())


def test_two_guards_need_two_names():
    with pytest.raises(GuardConfigError, match="two guards have one id"):
        parse_guards(guards_file(guard(), guard()), registry())


def test_one_id_has_one_shape_in_every_operation():
    """An account number here and a number with its IFSC there never match."""
    longer = copy.deepcopy(OPERATIONS[1])
    longer["parameters_schema"]["properties"]["ifsc"] = TEXT
    longer["names"] = {"bank account": ["bank.number", "ifsc"]}
    with pytest.raises(GuardConfigError, match="different numbers of fields"):
        parse_guards(guards_file(guard()), registry(OPERATIONS[0], longer))


def test_a_guard_with_a_model_may_hold():
    parse_guards(guards_file(guard(model=True, codes=code())), registry())


def test_no_file_no_guards(tmp_path):
    assert guards_from_env({}, None) is None
    with pytest.raises(GuardConfigError, match="cannot read"):
        guards_from_env({"PV_GUARDS_FILE": str(tmp_path / "none.json")}, None)
    broken = tmp_path / "broken.json"
    broken.write_text(json.dumps({"spec": "pv-guards/9", "guards": [guard()]}))
    with pytest.raises(GuardConfigError, match="spec 'pv-guards/0.1'"):
        guards_from_env({"PV_GUARDS_FILE": str(broken)}, registry())


# ---- what an operation names -----------------------------------------------------------


@pytest.mark.parametrize(
    ("names", "why"),
    [
        ({}, "names is an object"),
        (["bank"], "names is an object"),
        ({"agent": ["bank.number"]}, "empty, taken"),
        ({"bank account": []}, "lists its fields"),
        ({"bank account": ["bank.iban"]}, "no field 'bank.iban'"),
    ],
)
def test_bad_names_do_not_start(names, why):
    with pytest.raises(OperationRegistryError, match=why):
        registry({**OPERATIONS[1], "names": names})


def test_an_operation_that_names_somebody_lists_every_field():
    """A second account next to the named one would go unseen."""
    opened = copy.deepcopy(OPERATIONS[1])
    del opened["parameters_schema"]["properties"]["bank"]["additionalProperties"]
    with pytest.raises(OperationRegistryError, match="lists every field"):
        registry(opened)


def test_one_kind_is_said_once():
    twice = {**OPERATIONS[0], "names": {"bank account": ["account"]}}
    with pytest.raises(OperationRegistryError, match="said by moves.to_kind"):
        registry(twice)


def test_two_names_for_one_request_are_a_block(start):  # noqa: F811
    other = {**OPERATIONS[1], "operation_id": "same", "names": {"vendor": ["vendor"]}}
    world = start(guard(covers=["pay"]), operations=[*OPERATIONS, other])
    added = world.ask("add-account", {"vendor": "V", "bank": {"number": "1"}})
    assert added["decision"] == "block" and "OPERATION_AMBIGUOUS" in added["reason"]


# ---- agents ------------------------------------------------------------------------------


def test_a_finding_about_an_agent_holds_all_it_asks(start):  # noqa: F811
    codes = code(about="agent", says="This agent reads far more than it needs.")
    world = start(guard(covers="*", codes=codes))
    world.report()
    assert world.ask("read", {"id": "1"})["decision"] == "allow"
    world.report(("A_CODE", " PAYER "))
    held = world.ask("read", {"id": "1"})
    assert held["decision"] == "require_approval"
    assert "reads far more" in held["reason"]


# ---- what operators and people see ----------------------------------------------------------


def test_the_runtime_says_which_guards_there_are_and_no_more(start):  # noqa: F811
    world = start(guard())
    world.report(("ACCOUNT_CAME_BY_MAIL", "5010012345"))
    key = {"X-API-Key": world.keys["payer"]}
    said = world.client.get("/v1/runtime", headers=key).json()["composition"]["guards"]
    assert said["guards"]["mail-guard"]["mode"] == "enforce"
    assert "2345" not in json.dumps(said) and "open" not in json.dumps(said)


def test_the_overview_shows_what_a_person_needs(start):  # noqa: F811
    world = start(guard())
    world.report(("ACCOUNT_CAME_BY_MAIL", "5010012345"))
    world.pay("5010012345")
    seen = world.overview()
    (finding,) = seen["findings"]
    assert finding["about"] == "bank account ...2345"
    assert finding["says"] == MAIL_CODES["ACCOUNT_CAME_BY_MAIL"]["says"]
    assert (finding["reports"], finding["requests"], finding["then"]) == (1, 1, "hold")
    assert seen["guards"]["mail-guard"]["open"] == 1
    assert seen["head"]["seq"] == 1


def test_without_a_file_there_is_no_door(start):  # noqa: F811
    world = start()
    assert world.report().status_code == 404
    assert "guards" not in json.dumps(world.pay("1")["record"])


# ---- several servers ---------------------------------------------------------------------------


def _same_finding_at_once(ledgers) -> None:
    found = [Reported("A_CODE", subject_of("bank account", ["501"]))]
    barrier = threading.Barrier(16)

    def report(n: int) -> None:
        barrier.wait()
        ledgers[n % len(ledgers)].report("mail-guard", found, 1000.0 + n)

    with ThreadPoolExecutor(16) as pool:
        list(pool.map(report, range(16)))
    for ledger in ledgers:
        (row,) = ledger.listed(limit=10)
        assert row["reports"] == 16
        assert ledger.state_of("mail-guard").last_report == 1015.0
        assert ledger.verify() == []
        assert ledger.head()["seq"] == 1


def test_one_finding_reported_at_once_is_one_finding(tmp_path):
    _same_finding_at_once([GuardLedger(tmp_path / "pv.db")] * 2)


def test_findings_are_cleared_all_or_none(tmp_path):
    """Two people clear at once: the second signature named something already gone."""
    ledger = GuardLedger(tmp_path / "pv.db")
    found = [Reported("A_CODE", subject_of("bank account", [n])) for n in ("1", "2")]
    ledger.report("mail-guard", found, 1000.0)
    ids = [f["finding_id"] for f in ledger.listed(limit=10)]
    ended = {"because": "wrong", "approval": "sha256:0", "approvers": ("cfo",)}
    assert ledger.clear("mail-guard", ids[:1], now=1001.0, **ended)
    assert not ledger.clear("mail-guard", ids, now=1002.0, **ended)
    assert not ledger.clear("other-guard", ids[1:], now=1002.0, **ended)
    assert [f["finding_id"] for f in ledger.listed(limit=10)] == ids[1:]
    assert ledger.head()["seq"] == 3 and ledger.verify() == []


@requires_pg
def test_two_servers_see_one_set_of_findings(dsn):
    from agent_dna.pg_store import PostgresDecisionStore

    stores = [PostgresDecisionStore(dsn, max_size=16) for _ in range(2)]
    try:
        ledgers = [GuardLedger(PgCompatConnection(s.pool, "guards")) for s in stores]
        _same_finding_at_once(ledgers)
        config = parse_guards(guards_file(guard(codes=code())), registry())
        gate = GuardGate(config, ledgers[0])
        look = gate.look("payer", ["pay"], {"bank account": "0501"}, now=1016.0)
        assert [m.code for m in look.holds] == ["A_CODE"]
        finding = look.holds[0].finding_id
        ended = {"because": "wrong", "approval": "sha256:0", "approvers": ("cfo",)}
        assert ledgers[1].clear("mail-guard", [finding], now=1017.0, **ended)
        assert not ledgers[0].clear("mail-guard", [finding], now=1018.0, **ended)
        assert not gate.look(
            "payer", ["pay"], {"bank account": "501"}, now=1018.0
        ).holds
    finally:
        for store in stores:
            store.close()
