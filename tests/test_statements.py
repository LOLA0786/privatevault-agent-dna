"""ADR 0085, rules 1 to 3 and 8: a payment waits until each role has signed how much may be
paid, and all payments for that order stay within the smallest number.
"""

# ruff: noqa: F811 - pytest finds the imported fixtures by their names

from __future__ import annotations

import json
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from nacl.signing import SigningKey

from agent_dna.authority_v01 import encode_public_key
from agent_dna.bills.book import BillConfigError
from agent_dna.bills.statements import (
    StatementError,
    make_statement,
    obligations_digest,
    read_statement,
    roles_from_env,
)
from agent_dna.cli import main as pv
from agent_dna.money import Money
from agent_dna.operation_registry import (
    OperationRegistryError,
    parse_operation_registry,
)
from agent_dna.quickstart import teams
from tests.bill_world import (  # noqa: F401
    ACCOUNT,
    BANK,
    ORG,
    bill,
    book,
    book_file,
    gate,
    operation,
    start,
)
from tests.statement_world import (  # noqa: F401
    BRANCH,
    BUYER,
    CLERK,
    KEYS,
    OPERATIONS_THAT_WAIT,
    STORES,
    begin,
    roles,
    roles_file,
    said,
    works,
)
from tests.test_totals import allowed, blocked, refused
from tests.total_world import PO, TRIP, total_file, totals  # noqa: F401

PO_9 = ("purchase-order", PO)
DAY = 86400


def waits(answer: dict[str, Any], code: str) -> str:
    return blocked(answer, code, by="statement").removeprefix(f"{code}: ")


@pytest.fixture
def agreed(works):
    """Purchase has said that the order is right, up to its full value."""
    works.says(BUYER, 100_000)
    return works


# ---- the factory -----------------------------------------------------------------


def test_nobody_else_can_stand_in_for_stores(works):
    """Purchase and the book say yes, and nobody has seen the goods."""
    assert waits(works.ask("bank", "B-1"), "STATEMENT_MISSING") == (
        "purchase has said nothing about purchase-order PO-9 yet"
    )
    works.says(BUYER, 100_000)
    works.says(BUYER, 100_000, ago=-1)
    assert waits(works.ask("bank", "B-1"), "STATEMENT_MISSING") == (
        "stores has said nothing about purchase-order PO-9 yet"
    )
    works.says(STORES, 45_000, says="100 of 100 pieces came")
    answer = allowed(works.ask("bank", "B-1"))
    assert works.permit(answer, "bank", "B-1").status_code == 200


def test_who_approves_sees_what_was_said(agreed):
    agreed.says(STORES, 45_000, says="100 of 100 pieces came")
    answer = allowed(agreed.ask("bank", "B-1"))
    purchase, stores = answer["statements"]
    assert (purchase["role"], purchase["minor_units"]) == ("purchase", 100_000_00)
    assert stores["says"] == "100 of 100 pieces came"
    assert (stores["agent_id"], stores["minor_units"]) == (STORES, 45_000_00)
    sealed = json.dumps(answer["record"]["evidence"])
    assert stores["digest"] in sealed and "100 of 100 pieces came" in sealed


def test_an_honest_payment_goes_all_the_way(begin, gate, monkeypatch):
    works = begin({"bank.example": {gate.KEY_ID: gate.public_key}})
    gate.open(monkeypatch)
    works.says(BUYER, 100_000)
    works.says(STORES, 45_000)
    permit = works.permit(allowed(works.ask("bank", "B-1")), "bank", "B-1")
    assert gate.send(permit).status_code == 200
    assert len(gate.bank.posts) == 1


def test_the_permit_names_what_was_said(agreed):
    """A gate compares that with what it has itself (ADR 0085, rule 5)."""
    agreed.says(STORES, 45_000)
    answer = allowed(agreed.ask("bank", "B-1"))
    named = obligations_digest(answer["statements"])
    permit = agreed.permit(answer, "bank", "B-1").json()["authorization"]
    assert permit["obligations_digest"] == named != "sha256:" + "0" * 64
    # Without statements there is nothing to name.
    advance = allowed(agreed.ask("freight", "S-1"))
    permit = agreed.permit(advance, "freight", "S-1").json()["authorization"]
    assert permit["obligations_digest"] == "sha256:" + "0" * 64


@pytest.mark.parametrize("mode", ["server", "caller"])
def test_the_caller_does_not_say_what_was_said(begin, mode, monkeypatch):
    works = begin(PV_PERMIT_EVIDENCE=mode)
    works.says(BUYER, 100_000)
    works.says(STORES, 45_000)
    answer = allowed(works.ask("bank", "B-1"))
    post = works.world.post

    def with_zeros(path: str, body: Any, agent: str) -> Any:
        if path == "/v1/authorize":
            body["obligations_digest"] = named
        return post(path, body, agent)

    monkeypatch.setattr(works.world, "post", with_zeros)
    named = "sha256:" + "0" * 64
    said = works.permit(answer, "bank", "B-1")
    assert said.status_code == 403
    assert said.json()["detail"]["reason_code"] == "AUTHORIZE_EVIDENCE_MISMATCH"
    named = obligations_digest(answer["statements"])
    assert works.permit(answer, "bank", "B-1").status_code == 200


# ---- the trader ------------------------------------------------------------------


def test_eighty_of_a_hundred_pieces_are_not_paid_as_a_hundred(agreed, book):
    agreed.says(STORES, 36_000, says="80 of 100 pieces came")
    assert waits(agreed.ask("bank", "B-1"), "STATEMENT_EXCEEDED") == (
        "stores says up to INR 36000.00 for purchase-order PO-9, INR 45000.00 is too much"
    )
    # Accounts books the debit note. The bill is for what came now.
    book.bills["B-1"] = bill("B-1", version=2, minor_units=36_000_01)
    waits(agreed.ask("bank", "B-1", paise=36_000_01), "STATEMENT_EXCEEDED")
    book.bills["B-1"] = bill("B-1", version=3, minor_units=36_000_00)
    allowed(agreed.ask("bank", "B-1", paise=36_000_00))


def test_stores_says_who_may_get_it(agreed):
    agreed.says(STORES, 45_000, to="1234")
    assert waits(agreed.ask("bank", "B-1"), "STATEMENT_DIFFERS") == (
        "stores has signed for purchase-order PO-9 to another receiver than this one"
    )
    agreed.says(STORES, 45_000, to=ACCOUNT, ago=-1)
    answer = allowed(agreed.ask("bank", "B-1"))
    assert answer["statements"][1]["to"] == ACCOUNT


def test_all_bills_of_an_order_together(agreed, book):
    """Goods for Rs 36,000 are not paid twice because there are two bills."""
    agreed.says(STORES, 36_000)
    for name, rupees in (("B-1", 20_000), ("B-2", 16_000), ("B-3", 1)):
        book.bills[name] = bill(name, minor_units=rupees * 100)
    allowed(agreed.ask("bank", "B-1", paise=20_000_00))
    allowed(agreed.as_agent("payer-2").ask("bank", "B-2", paise=16_000_00))
    assert waits(agreed.ask("bank", "B-3", paise=100), "STATEMENT_EXCEEDED") == (
        "stores says up to INR 36000.00 for purchase-order PO-9, INR 36000.00 is taken, "
        "and INR 1.00 more is too much"
    )


def test_what_the_book_has_as_paid_counts(agreed, totals):
    agreed.says(STORES, 60_000)
    out = [{"part": "B-0", "minor_units": 20_000_00}]
    totals.known[PO_9] = {**totals.known[PO_9], "out": out}
    waits(agreed.ask("bank", "B-1"), "STATEMENT_EXCEEDED")
    agreed.says(STORES, 65_000, ago=-1)
    allowed(agreed.ask("bank", "B-1"))


def test_forty_payments_at_the_same_moment(agreed, book):
    agreed.says(STORES, 36_000)
    for n in range(40):
        book.bills[f"C-{n}"] = bill(f"C-{n}", minor_units=1_000_00)
    together = threading.Barrier(8)

    def pay(worker: int) -> int:
        agent = agreed.as_agent(("payer", "payer-2")[worker % 2])
        together.wait()
        answers = [
            agent.ask("bank", f"C-{worker * 5 + n}", paise=1_000_00) for n in range(5)
        ]
        return sum(one["decision"] == "allow" for one in answers)

    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(pay, range(8))) == 36


def test_without_an_order_it_is_about_the_bill(works, book):
    about = ("bill", "B-1")
    waits(works.ask("branch", "B-1"), "STATEMENT_MISSING")
    works.says(STORES, 36_000, about)
    assert waits(works.ask("branch", "B-1"), "STATEMENT_EXCEEDED") == (
        "stores says up to INR 36000.00 for bill B-1, INR 45000.00 is too much"
    )
    works.says(STORES, 45_000, about, ago=-1)
    answer = allowed(works.ask("branch", "B-1"))
    assert works.permit(answer, "branch", "B-1").status_code == 200
    # Another bill is another thing, also when only its spelling differs.
    book.bills["b-2"] = bill("b-2")
    works.says(STORES, 45_000, ("bill", "B-2"))
    assert "and not of bill b-2" in waits(
        works.ask("branch", "b-2"), "STATEMENT_DIFFERS"
    )


# ---- transport: an advance, and the balance when the delivery note is back -------


def test_the_advance_does_not_wait_and_counts(works):
    allowed(works.ask("freight", "ADVANCE"))  # Rs 32,000
    about = ("trip", TRIP)
    balance = {"paise": 48_000_00}
    waits(works.ask("balance", "BALANCE", **balance), "STATEMENT_MISSING")
    works.says(BRANCH, 75_000, about, says="two drums are broken")
    waits(works.ask("balance", "BALANCE", **balance), "STATEMENT_EXCEEDED")
    allowed(works.ask("balance", "BALANCE", paise=43_000_00))
    said_by_the_server = works.world.client.get(
        "/v1/runtime", headers={"X-API-Key": works.world.keys["payer"]}
    ).json()["composition"]["statements"]
    assert said_by_the_server["operations"] == {
        "bank": ["purchase", "stores"],
        "branch": ["stores"],
        "balance": ["depot"],
    }
    assert said_by_the_server["same_total_without_waiting"] == ["freight"]


# ---- the newest word of a role ---------------------------------------------------


def test_a_newer_one_replaces_it_and_zero_takes_it_back(agreed):
    agreed.says(STORES, 45_000, ago=30)
    assert agreed.says(STORES, 0, ago=20, says="the wrong drums")["newest"] is True
    assert waits(agreed.ask("bank", "B-1"), "STATEMENT_EXCEEDED") == (
        "stores says up to INR 0.00 for purchase-order PO-9, INR 45000.00 is too much"
    )
    # Somebody who kept the old one brings it again, or finds an older one.
    assert agreed.says(STORES, 45_000, ago=30)["newest"] is False
    assert agreed.says(STORES, 45_000, ago=40)["newest"] is False
    waits(agreed.ask("bank", "B-1"), "STATEMENT_EXCEEDED")
    # Another one of stores speaks for stores.
    agreed.says(CLERK, 45_000, ago=10)
    allowed(agreed.ask("bank", "B-1"))


def test_of_two_in_one_second_the_smaller_one_counts(agreed):
    now = datetime.now(UTC)
    for order in ((45_000, 0), (0, 45_000)):
        now -= timedelta(seconds=-5)
        for rupees in order:
            agreed.says(STORES, rupees, now=now)
        waits(agreed.ask("bank", "B-1"), "STATEMENT_EXCEEDED")


def test_it_is_about_this_version_of_this_order(agreed, totals):
    agreed.says(STORES, 45_000, ("purchase-order", "PO-8"))
    agreed.says(STORES, 45_000, ("trip", PO))
    waits(agreed.ask("bank", "B-1"), "STATEMENT_MISSING")
    agreed.says(STORES, 45_000, version=2)
    assert "spoke of version 2" in waits(agreed.ask("bank", "B-1"), "STATEMENT_DIFFERS")
    agreed.says(STORES, 45_000, ago=-1)
    totals.change(PO_9)
    assert waits(agreed.ask("bank", "B-1"), "STATEMENT_DIFFERS") == (
        "purchase spoke of version 1 of purchase-order PO-9, and it is version 2 now"
    )


def test_it_ends(agreed, monkeypatch):
    agreed.says(STORES, 45_000, ago=100, lasts=timedelta(seconds=160))
    allowed(agreed.ask("bank", "B-1"))

    class Later(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return datetime.now(tz) + timedelta(seconds=61)

    monkeypatch.setattr("agent_dna.bills.statements.datetime", Later)
    assert "what stores said about purchase-order PO-9 ended at 20" in waits(
        agreed.ask("bank", "B-2"), "STATEMENT_ENDED"
    )


def test_it_never_allows_more_than_the_book(works, totals):
    """Rule 8: a statement turns no no into a yes."""
    works.says(BUYER, 900_000)
    works.says(STORES, 900_000)
    totals.change(PO_9, minor_units=44_000_00, version=1)
    blocked(works.ask("bank", "B-1"), "TOTAL_EXCEEDED")
    blocked(works.ask("bank", "B-1", paise=1), "BILL_DIFFERS", by="bill")


def test_dollars_are_no_rupees(agreed):
    agreed.says(STORES, 0, money=Money(45_000_00, "USD"))
    assert "stores spoke of USD" in waits(
        agreed.ask("bank", "B-1"), "STATEMENT_DIFFERS"
    )


# ---- who may say it --------------------------------------------------------------


def _other(document: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return {**document, **changes}


@pytest.mark.parametrize(
    ("document", "says"),
    [
        (
            lambda: said(BUYER, 45_000, role="stores"),
            "purchase-agent has no key k1 for stores",
        ),
        (
            lambda: said("stranger", 45_000, key=SigningKey.generate()),
            "stranger has no key",
        ),
        (lambda: said(STORES, 45_000, role="owner"), "has no key k1 for owner"),
        (lambda: said(STORES, 45_000, key_id="k2"), "has no key k2"),
        (
            lambda: said(STORES, 45_000, key=KEYS[BUYER]),
            "the signature is not that of this key",
        ),
        (
            lambda: _other(said(STORES, 36_000), minor_units=45_000_00),
            "the signature is not",
        ),
        (lambda: _other(said(CLERK, 36_000), agent_id=STORES), "the signature is not"),
        (lambda: _other(said(STORES, 1), signature="ed25519:x"), "the signature"),
        (
            lambda: said(STORES, 45_000, organisation_id="other"),
            "for another organisation",
        ),
        (lambda: said(STORES, 45_000, ago=-90), "made in the future"),
        (
            lambda: said(STORES, 45_000, ago=9, lasts=timedelta(seconds=5)),
            "it has ended",
        ),
        (lambda: {}, "other fields"),
    ],
)
def test_what_does_not_count_is_not_kept(agreed, document, says):
    answer = agreed.bring(document())
    assert answer.status_code == 403
    detail = answer.json()["detail"]
    assert detail["reason_code"] == "STATEMENT_REFUSED" and says in detail["detail"]
    waits(agreed.ask("bank", "B-1"), "STATEMENT_MISSING")


def test_whoever_pays_cannot_say_that_the_goods_came(agreed):
    agreed.says("payer-2", 45_000, ago=9)
    other = agreed.as_agent("payer-2")
    assert waits(other.ask("bank", "B-1"), "STATEMENT_BY_PAYER") == (
        "payer-2 spoke for stores about purchase-order PO-9, and cannot pay for it too"
    )
    allowed(agreed.ask("bank", "B-1"))  # somebody else may


def test_another_spelling_of_the_payer_is_the_payer(begin, roles_file):
    key = KEYS["payer-2"]
    named = {STORES: {"k1": encode_public_key(KEYS[STORES])}}
    named |= {"Payer-2": {"k1": encode_public_key(key)}}
    works = begin(PV_STATEMENTS_FILE=roles_file(roles(stores=named)))
    works.says(BUYER, 100_000)
    works.bring(said("Payer-2", 45_000, key=key))
    other = works.as_agent("payer-2")
    waits(other.ask("bank", "B-1"), "STATEMENT_BY_PAYER")


def _stop(works: Any, agent: str) -> None:
    works.world.server.state["store"].suspend(
        "agent",
        agent,
        reason="runs away",
        suspended_by="r.iyer",
        suspended_at="2027-01-01T00:00:00Z",
    )


def test_a_stopped_agent_has_said_nothing(agreed):
    agreed.says(STORES, 45_000, ago=9)
    _stop(agreed, "Stores-Agent")
    assert waits(agreed.ask("bank", "B-1"), "STATEMENT_BY_STOPPED") == (
        "stores-agent spoke for stores about purchase-order PO-9, and is stopped"
    )
    # An older one of somebody else does not take its place, and a newer one does.
    agreed.says(CLERK, 45_000, ago=20)
    waits(agreed.ask("bank", "B-1"), "STATEMENT_BY_STOPPED")
    agreed.says(CLERK, 45_000)
    allowed(agreed.ask("bank", "B-1"))


def test_a_key_that_is_taken_out_takes_its_statements_with_it(begin, roles_file):
    works = begin()
    works.says(BUYER, 100_000)
    works.says(STORES, 45_000, ("purchase-order", PO))
    works = begin()  # a restart keeps them
    allowed(works.ask("bank", "B-1"))
    only = {CLERK: {"k1": encode_public_key(KEYS[CLERK])}}
    works = begin(PV_STATEMENTS_FILE=roles_file(roles(stores=only)))
    assert "what stores said about purchase-order PO-9 does not count" in waits(
        works.ask("bank", "B-2"), "STATEMENT_MISSING"
    )


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ("document = REPLACE(document, '3600000', '4500000')", "STATEMENT_MISSING"),
        ("thing_digest = ?", "STATEMENT_DIFFERS"),
    ],
)
def test_who_writes_into_the_database_writes_no_statement(agreed, change, code):
    agreed.says(STORES, 36_000, ("purchase-order", "PO-8") if "?" in change else PO_9)
    statements = agreed.world.server.state["bills"].statements
    conn = statements._store._conn
    where = (statements._thing(*PO_9),) if "?" in change else ()
    conn.execute(f"UPDATE statements SET {change} WHERE role = 'stores'", where)
    conn.commit()
    waits(agreed.ask("bank", "B-1"), code)


# ---- between the decision and the permit -----------------------------------------


@pytest.mark.parametrize(
    ("then", "says"),
    [
        (lambda w: w.says(STORES, 0, ago=-5), "STATEMENT_CHANGED"),
        (lambda w: w.says(STORES, 44_999.99, ago=-5), "STATEMENT_CHANGED"),
        (lambda w: w.says(STORES, 99_000, ago=-5), "STATEMENT_CHANGED"),
        (lambda w: w.says(CLERK, 45_000, ago=-5), "STATEMENT_CHANGED"),
        (lambda w: _stop(w, BUYER), "STATEMENT_BY_STOPPED"),
    ],
)
def test_what_was_said_since_the_decision(agreed, then, says):
    agreed.says(STORES, 45_000)
    answer = allowed(agreed.ask("bank", "B-1"))
    then(agreed)
    assert refused(agreed.permit(answer, "bank", "B-1")).startswith(f"{says}: ")


def test_it_is_as_before_if_nothing_new_was_said(agreed):
    word = said(STORES, 45_000, ago=30)
    agreed.bring(word)
    answer = allowed(agreed.ask("bank", "B-1"))
    # The same one again. One that is signed anew is a new one, whatever its number is.
    assert agreed.bring(word).json()["newest"] is True
    agreed.says(STORES, 1, ago=60)
    assert agreed.permit(answer, "bank", "B-1").status_code == 200


def test_a_person_cannot_stand_in_for_stores(begin, tmp_path):
    ask = {"id": "ask", "outcome": "require_approval", "reason": "ask"}
    policy = tmp_path / "ask.json"
    policies = [{**ask, "capability": "test.bank"}]
    policy.write_text(json.dumps({"version": "1.0", "policies": policies}))
    works = begin(PV_POLICY_FILE=str(policy))
    works.says(BUYER, 100_000)
    yes = works.approve("bank", bill_id="B-1")
    waits(works.ask("bank", "B-1", approval=yes), "STATEMENT_MISSING")
    works.says(STORES, 45_000, says="100 of 100 pieces came")
    held = works.ask("bank", "B-1")
    assert held["decision"] == "require_approval"  # and the statement is no yes
    assert held["statements"][1]["says"] == "100 of 100 pieces came"
    allowed(works.ask("bank", "B-1", approval=yes))


# ---- settings --------------------------------------------------------------------


def test_one_without_the_other_does_not_start(begin, start, roles_file, book_file):
    with pytest.raises(BillConfigError, match="unset, .* wait for a role: bank, bra"):
        begin(PV_STATEMENTS_FILE="")
    some = {"purchase": roles()["roles"]["purchase"]}
    with pytest.raises(BillConfigError, match="nobody is in the role depot or stores"):
        begin(PV_STATEMENTS_FILE=roles_file({**roles(), "roles": some}))
    alone = [operation("bank", destination="bank.example", **BANK)]
    with pytest.raises(BillConfigError, match='no operation has "statements"'):
        start(
            operations=alone,
            PV_BILL_BOOK_FILE=book_file(),
            PV_TOTAL_BOOK_FILE="",
            PV_STATEMENTS_FILE=roles_file(),
        )


def test_a_key_of_the_server_is_no_key_of_a_role(begin, roles_file, tmp_path):
    begin()
    ours = json.loads((tmp_path / "PV_TRUST_BUNDLE.json").read_text())["keys"][0]
    named = roles(stores={STORES: {"k1": ours["public_key"]}})
    with pytest.raises(BillConfigError, match="roles: a key of stores-agent is in the"):
        begin(PV_STATEMENTS_FILE=roles_file(named))


def test_without_statements_there_is_no_such_route(start, book_file):
    alone = [operation("bank", destination="bank.example", **BANK)]
    world = start(operations=alone, PV_BILL_BOOK_FILE=book_file())
    answer = world.post("/v1/statements", {"statement": said(STORES, 1)}, "payer")
    assert answer.status_code == 404


KEY = encode_public_key(SigningKey.generate())


@pytest.mark.parametrize(
    ("document", "says"),
    [
        ([], "an object with spec"),
        ({"spec": "pv-roles/0.1"}, "an object with spec"),
        ({"spec": "pv-roles/0.2", "roles": {"a": {"b": {"c": KEY}}}}, "an object with"),
        ({"spec": "pv-roles/0.1", "roles": {}}, "an object with spec"),
        ({"spec": "pv-roles/0.1", "roles": {"Stores": {"b": {"c": KEY}}}}, "an object"),
        ({"spec": "pv-roles/0.1", "roles": {"a": {}}}, "an object with spec"),
        ({"spec": "pv-roles/0.1", "roles": {"a": {"b": {}}}}, "an object with spec"),
        ({"spec": "pv-roles/0.1", "roles": {"a": {" b": {"c": KEY}}}}, "an object"),
        ({"spec": "pv-roles/0.1", "roles": {"a": {"b": {"c": 1}}}}, "an object with"),
        ({"spec": "pv-roles/0.1", "roles": {"a": {"b": {"c": "x"}}}}, "b, key c: "),
        (
            {
                "spec": "pv-roles/0.1",
                "roles": {"a": {"x": {"c": KEY}, "y": {"c": KEY}}},
            },
            "x and y sign with the same key",
        ),
        (
            {
                "spec": "pv-roles/0.1",
                "roles": {"a": {"x": {"c": KEY}}, "b": {"X": {"c": KEY}}},
            },
            "X is in a and in b, and an agent has one role",
        ),
    ],
)
def test_a_roles_file_that_says_it_wrong(tmp_path, document, says):
    path = tmp_path / "roles.json"
    path.write_text(json.dumps(document))
    with pytest.raises(BillConfigError, match=re.escape(says)):
        roles_from_env({"PV_STATEMENTS_FILE": str(path)})


def test_a_roles_file_that_cannot_be_read(tmp_path):
    with pytest.raises(BillConfigError, match="cannot read"):
        roles_from_env({"PV_STATEMENTS_FILE": str(tmp_path / "none.json")})
    assert roles_from_env({}) is None


@pytest.mark.parametrize("wrong", [[], "stores", ["Stores"], ["a", "a"], [1], None])
def test_an_operation_that_says_it_wrong(wrong):
    one = {**OPERATIONS_THAT_WAIT[0], "statements": wrong}
    with pytest.raises(OperationRegistryError, match="lists the roles, each once"):
        parse_operation_registry({"spec": "pv-operations/0.1", "operations": [one]})


@pytest.mark.parametrize("about", [False, None])
def test_statements_are_about_something(about):
    one = operation("bank", destination="bank.example", **BANK, statements=["stores"])
    one = {**one, "bill": about} if about is not None else {**one}
    if about is None:
        del one["bill"]
    with pytest.raises(OperationRegistryError, match="this operation has neither"):
        parse_operation_registry({"spec": "pv-operations/0.1", "operations": [one]})


@pytest.mark.parametrize(
    "changes",
    [
        {"spec": "pv-statement/0.2"}, {"version": 0}, {"version": True},
        {"version": "1"}, {"minor_units": -1}, {"minor_units": 1.5},
        {"minor_units": 2**53}, {"currency": "Rs"}, {"id": "PO 9"}, {"of": "Order"},
        {"role": ""}, {"says": "a\nb"}, {"says": "x" * 201}, {"says": None},
        {"issued_at": "2027-01-01"}, {"ends_at": "2027-01-01T00:00:00Z"},
        {"ends_at": "2029-01-01T00:00:00Z"}, {"more": 1},
    ],
)  # fmt: skip
def test_a_statement_that_cannot_be_read(changes):
    good = said(STORES, 1, now=datetime(2027, 1, 1, tzinfo=UTC))
    assert read_statement(good).money == Money(100, "INR")
    with pytest.raises(StatementError):
        read_statement({**good, **changes})


def test_a_statement_lasts_a_year_at_most():
    how = {"organisation_id": ORG, "role": "stores", "agent_id": STORES, "key_id": "k1",
           "of": "order", "thing_id": "1", "version": 1, "money": Money(1, "INR")}  # fmt: skip
    make_statement(KEYS[STORES], **how, lasts=timedelta(days=366))
    for lasts in (timedelta(days=366, seconds=1), timedelta(0)):
        with pytest.raises(StatementError, match="within 366 days"):
            make_statement(KEYS[STORES], **how, lasts=lasts)


# ---- the command for stores ------------------------------------------------------


def test_stores_says_it_with_the_command(begin, roles_file, tmp_path, capsys):
    key = tmp_path / "stores.key"
    who = ["--role", "stores", "--agent", STORES, "--key-file", str(key)]
    assert pv(["statements", "key", *who]) == 0
    entry = json.loads(capsys.readouterr().out)
    assert key.stat().st_mode & 0o777 == 0o600
    assert pv(["statements", "key", *who]) == 2  # it does not write over a key
    works = begin(PV_STATEMENTS_FILE=roles_file(roles(**entry)))
    works.says(BUYER, 100_000)
    capsys.readouterr()

    say = ["statements", "say", *who, "--organisation", ORG, "--of", "purchase-order",
           "--id", PO, "--version", "1", "--says", "100 of 100 came",
           "--to", ACCOUNT]  # fmt: skip
    assert pv([*say, "--amount", "INR 45000"]) == 0
    body = json.loads(capsys.readouterr().out)
    assert works.world.post("/v1/statements", body, "payer-2").json()["newest"]
    allowed(works.ask("bank", "B-1"))
    for wrong in (["--amount", "45000"], ["--amount", "INR 1", "--days", "0"]):
        assert pv([*say, *wrong]) == 2
    capsys.readouterr()
    assert pv([*say, "--amount", "INR 0"]) == 0
    assert json.loads(capsys.readouterr().out)["statement"]["minor_units"] == 0

    where = os.environ.get("PV_DATABASE_URL") or os.environ["PV_DB_PATH"]
    assert pv(["statements", "list", "--db", where]) == 0
    said_so = capsys.readouterr().out.splitlines()
    assert len(said_so) == 2
    assert (
        "stores (stores-agent): purchase-order PO-9 version 1, up to INR 45000.00 to "
        f"{ACCOUNT} until "
    ) in said_so[1]
    assert said_so[1].endswith(": 100 of 100 came  [brought by payer-2]")
    assert pv(["statements", "list", "--db", str(tmp_path / "none.db")]) == 2


def test_the_list_of_controls_has_it(works):
    composition = works.world.client.get(
        "/v1/runtime", headers={"X-API-Key": works.world.keys["payer"]}
    ).json()["composition"]
    for command in ("multi-agent", "cross-org"):
        control = next(
            one for one in teams.TEAMS[command].controls if one.key == "statements"
        )
        assert control.on(composition["statements"])
    assert composition["statements"]["roles"]["stores"] == ["payer-2", STORES, CLERK]
