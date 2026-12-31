"""ADR 0085, rule 4: all parts of one order, trip or purchase order together are never more
than its total, over all agents, routes and servers. The server and the receiver are real, and
the book is a stand-in.
"""

# ruff: noqa: F811 - pytest finds the imported fixtures by their names

from __future__ import annotations

import importlib
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from fastapi.testclient import TestClient

from agent_dna.bills.attempts import BillAttempts, Share, TotalExceededError
from agent_dna.bills.book import BillConfigError, bill_digest, book_file_from_env
from agent_dna.bills.gate import receivers_of
from agent_dna.bills.totals import TOTAL_BOOK_SPEC, TOTALS_ENV, part_digest
from agent_dna.cli import main as pv
from agent_dna.operation_registry import (
    OperationRegistryError,
    parse_operation_registry,
)
from agent_dna.quickstart import secure_profile, teams
from agents.core.gate import PrivateVaultGate
from agents.core.tools import ReceiverSpec, RiskClass, Tool
from tests.bill_world import (  # noqa: F401
    BANK,
    NO_BILL,
    ORG,
    BankGate,
    bill,
    book,
    book_file,
    gate,
    operation,
    start,
)
from tests.test_init_secure_profile import _load_env
from tests.total_world import (  # noqa: F401
    CARRIER,
    CUSTOMER,
    OPERATIONS,
    ORDER,
    PO,
    TRIP,
    WITH_BILLS,
    Desk,
    desk,
    total,
    total_file,
    totals,
)

HOUR = 3600


def blocked(answer: dict[str, Any], code: str, by: str = "total") -> str:
    assert answer["decision"] == "block", answer["reason"]
    assert answer["reason"].startswith(f"{code}: "), answer["reason"]
    assert answer["triggered_by"] == by
    return str(answer["reason"])


def refused(permit: Any) -> str:
    assert permit.status_code == 403, permit.text
    detail = permit.json()["detail"]
    assert detail["reason_code"] == "AUTHORIZE_BILL_REFUSED"
    return str(detail["detail"])


def allowed(answer: dict[str, Any]) -> dict[str, Any]:
    assert answer["decision"] == "allow", answer["reason"]
    return answer


# ---- the payment platform --------------------------------------------------------


def test_two_agents_cannot_refund_more_than_the_order(desk):
    """Rs 6,000 each on an order of Rs 10,000, before the first is in the ledger."""
    first = allowed(desk.ask("refund", "RF-1"))
    other = desk.as_agent("payer-2")
    assert blocked(other.ask("refund", "RF-2"), "TOTAL_EXCEEDED") == (
        "TOTAL_EXCEEDED: order ORD-77 has INR 6000.00 of INR 10000.00 taken, and "
        "INR 6000.00 more is too much"
    )
    assert desk.permit(first, "refund", "RF-1").status_code == 200
    blocked(other.ask("refund", "RF-2"), "TOTAL_EXCEEDED")
    allowed(other.ask("refund", "RF-2", rupees="4000"))
    blocked(other.ask("refund", "RF-3", rupees="0.01"), "TOTAL_EXCEEDED")


def test_another_route_takes_from_the_same_total(desk):
    allowed(desk.ask("refund", "RF-1"))
    other = desk.as_agent("payer-2")
    blocked(other.ask("transfer", "UTR-1"), "TOTAL_EXCEEDED")
    allowed(other.ask("transfer", "UTR-1", paise=4_000_00))
    blocked(desk.ask("refund", "RF-2", rupees="1"), "TOTAL_EXCEEDED")


def test_forty_agents_at_the_same_moment(desk):
    """Rs 300 each on Rs 10,000: 33 of them, and never 34."""
    together = threading.Barrier(8)

    def refund(worker: int) -> int:
        agent = desk.as_agent(("payer", "payer-2")[worker % 2])
        together.wait()
        return sum(
            agent.ask("refund", f"RF-{worker}-{n}", rupees="300")["decision"] == "allow"
            for n in range(5)
        )

    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(refund, range(8))) == 33


def test_two_servers_on_one_database_share_a_total(desk):
    where = desk.world.server.state["bills"]._attempts
    servers = [BillAttempts(where._pg or where.path) for _ in range(4)]

    def take(server: BillAttempts, thing: str, part: str) -> bool:
        share = Share(thing, part, 30, 100, {})
        how = {"holder": part, "now": time.time(), "hold_seconds": 9}
        try:
            return server.take(f"{thing}-{part}", part, share=share, **how)
        except TotalExceededError:
            return False

    with ThreadPoolExecutor(8) as pool:
        for n in range(30):
            tries = [
                pool.submit(take, server, f"t{n}", f"{i}-{again}")
                for i, server in enumerate(servers)
                for again in range(2)
            ]
            assert sum(t.result() for t in tries) == 3


def test_each_part_goes_once(desk):
    first = allowed(desk.ask("refund", "RF-1", rupees="1000"))
    assert first["total"] == {
        "of": "order",
        "id": ORDER,
        "part": "RF-1",
        "version": 1,
        "minor_units": 10_000_00,
        "currency": "INR",
        "digest": part_digest(ORG, "order", ORDER, "RF-1"),
    }
    again = desk.as_agent("payer-2").ask("refund", "rf-1", rupees="1000")
    said = blocked(again, "BILL_TAKEN", by="bill")
    assert f"decision {first['record']['decision_id']} has rf-1 of order ORD-77" in said
    known = again["total"]["first_attempt"]
    assert known["decision_id"] == first["record"]["decision_id"]


def test_the_permit_names_the_part(desk):
    answer = allowed(desk.ask("refund"))
    for wrong in (NO_BILL, part_digest(ORG, "order", ORDER, "RF-2")):
        said = refused(desk.permit(answer, "refund", digest=wrong))
        assert "has to be the digest of RF-1 of order ORD-77" in said
    permit = desk.permit(answer, "refund")
    named = permit.json()["authorization"]["dispatch"]["idempotency_key_digest"]
    assert named == answer["total"]["digest"]
    # The answer got lost: the same request brings the same permit.
    assert desk.permit(answer, "refund").json() == permit.json() | {
        "at_time": desk.permit(answer, "refund").json()["at_time"]
    }


@pytest.mark.parametrize("careless", [True, False])
def test_another_spelling_is_the_same_order(desk, totals, careless):
    """A book that finds every spelling, and says it back, opens no second total."""
    allowed(desk.ask("refund", "RF-1"))
    if careless:
        order = totals.known["order", ORDER]
        totals.find = lambda about: {**order, "id": about[1]}
        blocked(desk.ask("refund", "RF-2", order="ord-77"), "TOTAL_EXCEEDED")
    else:
        blocked(desk.ask("refund", "RF-2", order="ord-77"), "TOTAL_UNKNOWN")


@pytest.mark.parametrize(
    ("changes", "says"),
    [
        ({"upi": "ravi@upi"}, "another upi than the book has for order ORD-77"),
        ({"upi": "Asha@upi"}, "another upi than"),
        ({"currency": "USD"}, "another currency than"),
        ({"upi": "ravi@upi", "currency": "USD"}, "another upi and currency than"),
    ],
)
def test_the_order_of_somebody_else(desk, changes, says):
    """An agent names an order with much left, and its own friend."""
    said = blocked(desk.ask("refund", **changes), "TOTAL_DIFFERS")
    assert says in said and "asha" not in said


@pytest.mark.parametrize("field", ["order", "refund"])
@pytest.mark.parametrize("wrong", ["", "RF 1", "x" * 129, "RF\u20131"])
def test_what_is_no_id_is_not_asked_for(desk, totals, field, wrong):
    totals.heard.clear()
    blocked(desk.ask("refund", **{field: wrong}), "TOTAL_UNKNOWN")
    assert totals.heard == []


# ---- what went out without PrivateVault ------------------------------------------


def test_a_refund_on_the_dashboard_counts(desk, totals):
    totals.goes_out("RF-0", 5000)
    blocked(desk.ask("refund", "RF-1"), "TOTAL_EXCEEDED")
    allowed(desk.ask("refund", "RF-1", rupees="5000"))


def test_a_part_that_is_in_the_ledger_by_now_counts_once(desk, totals):
    answer = allowed(desk.ask("refund", "RF-1"))
    assert desk.permit(answer, "refund", "RF-1").status_code == 200
    # With the more of the two, when the ledger has another amount.
    for in_the_ledger, left in ((6500, 3500), (5500, 4000), (6000, 4000)):
        out = [{"part": "rf-1", "minor_units": in_the_ledger * 100}]
        totals.change(out=out)
        blocked(desk.ask("refund", "RF-2", rupees=f"{left}.01"), "TOTAL_EXCEEDED")
    allowed(desk.ask("refund", "RF-2", rupees="4000"))


def test_what_has_gone_out_does_not_go_again(desk, totals):
    totals.goes_out("RF-1", 100)
    said = blocked(desk.ask("refund", "RF-1", rupees="100"), "TOTAL_PART_OUT")
    assert "RF-1 of order ORD-77 has gone out already" in said


CHANGED = {
    "refunded on the dashboard": (
        {"out": [{"part": "RF-0", "minor_units": 5_000_00}]},
        "TOTAL_EXCEEDED",
    ),
    "a smaller total": ({"minor_units": 5_999_99}, "TOTAL_EXCEEDED"),
    "closed": ({"payable": False, "why": "a chargeback is open"}, "TOTAL_CLOSED"),
    "another customer": ({"to": {"upi": ["ravi@upi"]}}, "TOTAL_DIFFERS"),
    "the same part": (
        {"out": [{"part": "RF-1", "minor_units": 6_000_00}]},
        "TOTAL_PART_OUT",
    ),
}


@pytest.mark.parametrize("change", CHANGED)
def test_what_changed_after_the_decision_gives_no_permit(desk, totals, change):
    answer = allowed(desk.ask("refund"))
    changes, code = CHANGED[change]
    totals.change(**changes)
    assert refused(desk.permit(answer, "refund")).startswith(code)


def test_a_total_that_grew_after_the_decision_is_no_reason_to_stop(desk, totals):
    answer = allowed(desk.ask("refund"))
    totals.change(minor_units=12_000_00)
    assert desk.permit(answer, "refund").status_code == 200
    allowed(desk.ask("refund", "RF-2"))


# ---- the transport company -------------------------------------------------------


def test_an_advance_and_the_balance(desk, totals):
    """Rs 80,000 of freight: 40 percent before, 60 after. Then a waiting charge."""
    advance = allowed(desk.ask("freight", "ADV-1"))
    assert desk.permit(advance, "freight", "ADV-1").status_code == 200
    branch = desk.as_agent("payer-2")
    blocked(branch.ask("freight", "BAL-1", paise=80_000_00), "TOTAL_EXCEEDED")
    balance = allowed(branch.ask("freight", "BAL-1", paise=48_000_00))
    assert (
        branch.permit(balance, "freight", "BAL-1", paise=48_000_00).status_code == 200
    )
    blocked(desk.ask("freight", "WAIT-1", paise=2_000_00), "TOTAL_EXCEEDED")
    totals.change(("trip", TRIP), minor_units=82_000_00)
    allowed(desk.ask("freight", "WAIT-1", paise=2_000_00))


def test_an_order_and_a_trip_with_one_name_are_two_things(desk, totals):
    totals.known["trip", ORDER] = total(ORDER, 32_000_00, CARRIER)
    allowed(desk.ask("refund", "RF-1", rupees="10000"))
    allowed(desk.ask("freight", "RF-1", trip=ORDER))


# ---- when a part ends ------------------------------------------------------------


def test_an_allow_that_was_never_used_gives_its_share_back(desk):
    allowed(desk.ask("refund", "RF-1"))
    desk.later(HOUR)
    allowed(desk.ask("refund", "RF-2"))
    blocked(desk.ask("refund", "RF-1"), "TOTAL_EXCEEDED")
    # The first one again, with what it asks for now.
    allowed(desk.ask("refund", "RF-1", rupees="4000"))
    desk.later(HOUR)
    allowed(desk.ask("refund", "RF-1", rupees="1000"))
    allowed(desk.ask("refund", "RF-3", rupees="9000"))


def test_no_time_gives_back_the_share_of_a_permit(desk, start, total_file):
    answer = allowed(desk.ask("refund", "RF-1"))
    assert desk.permit(answer, "refund", "RF-1").status_code == 200
    desk.later(600 * HOUR)
    blocked(desk.ask("refund", "RF-2"), "TOTAL_EXCEEDED")
    later = Desk(start(operations=OPERATIONS, PV_TOTAL_BOOK_FILE=total_file()))
    blocked(later.ask("refund", "RF-2"), "TOTAL_EXCEEDED")


@pytest.fixture
def refunding(start, total_file, gate, monkeypatch):
    receivers = {"bank.example": {gate.KEY_ID: gate.public_key}}
    world = start(
        operations=OPERATIONS,
        grants=("payer", "payer-2"),
        PV_TOTAL_BOOK_FILE=total_file(receivers),
    )
    gate.open(monkeypatch)
    return Desk(world)


def test_the_receivers_word_gives_a_share_back(refunding, gate, capsys):
    """The payment company said no. Its gate signs that, and the share is free."""
    gate.bank.answer = (422, {})
    permit = refunding.permit(
        allowed(refunding.ask("refund", "RF-1")), "refund", "RF-1"
    )
    assert gate.send(permit).status_code == 422
    blocked(refunding.ask("refund", "RF-2"), "TOTAL_EXCEEDED")
    word = gate.ask(permit)["receipt"]
    freed = refunding.world.post("/v1/bills/free", {"receipt": word}, "payer-2")
    assert freed.json() == {
        "bill": "RF-1 of order ORD-77",
        "word": "RECEIVER_NOT_EXECUTED",
        "freed": "now",
    }
    attempts = refunding.world.server.state["bills"]._attempts
    assert attempts._conn.execute("SELECT 1 FROM total_shares").fetchall() == []
    attempts._conn.commit()
    again = allowed(refunding.ask("refund", "RF-2"))
    # The same word a second time frees nothing more.
    refunding.world.post("/v1/bills/free", {"receipt": word}, "payer-2")
    blocked(refunding.ask("refund", "RF-3"), "TOTAL_EXCEEDED")

    # And what was done, or what nobody knows, is not given back.
    gate.bank.answer = (500, {})
    permit = refunding.permit(again, "refund", "RF-2")
    assert gate.send(permit).status_code == 500
    assert gate.ask(permit)["receipt"] is None
    # One permit gets in once, whatever a server says that forgot everything.
    assert gate.send(permit).status_code == 409


def test_the_operator_asks_for_parts_as_for_bills(
    refunding, gate, total_file, tmp_path, capsys
):
    gate.bank.answer = (422, {})
    permit = refunding.permit(
        allowed(refunding.ask("refund", "RF-1")), "refund", "RF-1"
    )
    gate.send(permit)
    attempts = refunding.world.server.state["bills"]._attempts
    database = ["--db", str(attempts.path or os.environ["PV_DATABASE_URL"])]
    assert pv(["bills", "list", *database]) == 0
    assert '"bill": "RF-1 of order ORD-77"' in capsys.readouterr().out
    file = str(tmp_path / "total-book.json")
    receiver = ["--receiver", "bank.example", "--url", gate.url, "--book-file", file]
    assert pv(["bills", "ask", *receiver, *database]) == 0
    assert "RF-1 of order ORD-77: free" in capsys.readouterr().out
    allowed(refunding.ask("refund", "RF-2"))


# ---- a person --------------------------------------------------------------------


@pytest.fixture
def careful(start, total_file, tmp_path):
    """Every refund waits for a person."""
    rule = {"id": "ask", "outcome": "require_approval", "reason": "ask"}
    policy = {"version": "1.0", "policies": [{**rule, "capability": "test.refund"}]}
    path = tmp_path / "ask.json"
    path.write_text(json.dumps(policy))
    return Desk(
        start(
            operations=OPERATIONS,
            PV_TOTAL_BOOK_FILE=total_file(),
            PV_POLICY_FILE=str(path),
        )
    )


def test_two_yeses_are_not_more_than_the_total(careful):
    """Each fits when the person is asked, and both together do not."""
    for part in ("RF-1", "RF-2"):
        assert careful.ask("refund", part)["decision"] == "require_approval"
    first, second = (
        careful.world.people.approve(
            careful.action("refund", careful.request("refund", part)),
            request_id="req-1",
        )
        for part in ("RF-1", "RF-2")
    )
    allowed(careful.ask("refund", "RF-1", approval=first))
    blocked(careful.ask("refund", "RF-2", approval=second), "TOTAL_EXCEEDED")
    # Nobody is asked for one that does not fit.
    blocked(careful.ask("refund", "RF-3"), "TOTAL_EXCEEDED")


# ---- a bill that is a part of a purchase order -----------------------------------


@pytest.fixture
def trader(start, book_file, book, total_file, totals):
    book.bills = {n: bill(n) for n in ("B-1", "B-2", "B-3")}  # Rs 45,000 each
    receiver = {"bank account": ["50100222333444"], "IFSC": ["HDFC0000001"]}
    totals.known["purchase-order", PO] = total(PO, 100_000_00, receiver)
    return Desk(
        start(
            operations=WITH_BILLS,
            PV_BILL_BOOK_FILE=book_file(),
            PV_TOTAL_BOOK_FILE=total_file(),
        )
    )


def test_the_bills_of_one_purchase_order(trader, totals):
    answer = allowed(trader.ask("bank", "B-1"))
    assert answer["total"]["part"] == "B-1"
    assert answer["total"]["digest"] == bill_digest(ORG, "B-1")
    assert trader.permit(answer, "bank", "B-1").status_code == 200
    blocked(trader.ask("bank", "B-1"), "BILL_TAKEN", by="bill")
    allowed(trader.ask("bank", "B-2"))
    said = blocked(trader.ask("bank", "B-3"), "TOTAL_EXCEEDED")
    assert "purchase-order PO-9 has INR 90000.00 of INR 100000.00 taken" in said
    totals.change(("purchase-order", PO), minor_units=135_000_00)
    allowed(trader.ask("bank", "B-3"))


# ---- a refusal later, and big numbers --------------------------------------------


def test_what_another_rule_stops_takes_nothing(start, total_file):
    day = [{"id": "day", "max_per_day": "INR 5000", "per": "all"}]
    desk = Desk(
        start(
            operations=OPERATIONS,
            PV_TOTAL_BOOK_FILE=total_file(),
            PV_MONEY_LIMITS=json.dumps(day),
        )
    )
    assert desk.ask("refund", "RF-1")["triggered_by"] == "decide_limit"
    attempts = desk.world.server.state["bills"]._attempts
    for table in ("bill_attempts", "total_shares"):
        rows = attempts._conn.execute(f"SELECT 1 FROM {table}").fetchall()
        assert rows == []
    attempts._conn.commit()


def test_five_hundred_crore_fit(desk, totals):
    """A hundred crore is the most that one payment may be (PV_AMOUNT_ABSOLUTE_CEILING)."""
    totals.change(minor_units=5_000_000_000_00)
    for n in range(5):
        allowed(desk.ask("refund", f"RF-{n}", rupees="1000000000"))
    blocked(desk.ask("refund", "RF-9", rupees="0.01"), "TOTAL_EXCEEDED")


# ---- a book that is not clear ----------------------------------------------------


def _other(said: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return {**said, "total": {**said["total"], **changes}}


UNREADABLE = {
    "another order": lambda said: _other(said, id="ORD-78"),
    "another question": lambda said: {**said, "question": "0" * 64},
    "another contract": lambda said: {**said, "spec": "pv-bill-answer/0.1"},
    "more than it was asked": lambda said: {**said, "left": 4},
    "no list of what is out": lambda said: {
        **said,
        "total": {k: v for k, v in said["total"].items() if k != "out"},
    },
    "nothing is out": lambda said: _other(said, out=None),
    "out without an ID": lambda said: _other(said, out=[{"minor_units": 1}]),
    "out without an amount": lambda said: _other(said, out=[{"part": "RF-0"}]),
    "less than nothing is out": lambda said: _other(
        said, out=[{"part": "RF-0", "minor_units": -100}]
    ),
    "true is out": lambda said: _other(said, out=[{"part": "x", "minor_units": True}]),
    "a text is no amount": lambda said: _other(said, minor_units="1000000"),
    "less than nothing": lambda said: _other(said, minor_units=-1),
    "closed without a reason": lambda said: _other(said, payable=False),
    "no receivers": lambda said: _other(said, to=["asha@upi"]),
    "a text": lambda said: {**said, "total": ORDER},
    "nothing": lambda _said: b"",
    "half an answer": lambda said: json.dumps(said).encode()[:-1],
}


@pytest.mark.parametrize("spoiled", UNREADABLE)
def test_no_clear_answer_is_no_payment(desk, totals, spoiled):
    answer = allowed(desk.ask("refund", "RF-1", rupees="1"))
    totals.answer = UNREADABLE[spoiled]
    blocked(desk.ask("refund", "RF-2", rupees="1"), "TOTAL_BOOK_SILENT")
    assert "TOTAL_BOOK_SILENT" in refused(
        desk.permit(answer, "refund", "RF-1", rupees="1")
    )


def test_a_book_that_lacks_a_kind_of_receiver_says_which(desk, totals):
    totals.change(to={"bank account": CUSTOMER["bank account"]})
    said = blocked(desk.ask("refund"), "TOTAL_DIFFERS")
    assert "the book has no upi for order ORD-77" in said


def test_a_total_of_nothing_and_the_same_part_twice_in_the_ledger(desk, totals):
    totals.change(minor_units=0)
    blocked(desk.ask("refund", rupees="0.01"), "TOTAL_EXCEEDED")
    totals.change(minor_units=10_000_00)
    totals.goes_out("RF-0", 3000)
    totals.goes_out("rf-0", 3000)
    blocked(desk.ask("refund", rupees="4000.01"), "TOTAL_EXCEEDED")
    allowed(desk.ask("refund", rupees="4000"))


# ---- the settings ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "says"),
    [
        ({"moves": False}, "with a total, moves says to and to_kind"),
        ({"total": "order"}, "total is an object such as"),
        ({"total": {"of": "order"}}, "total is an object such as"),
        ({"total": {"of": "order", "id": "order", "x": "y"}}, "total is an object"),
        ({"total": {"of": "order", "id": "order"}}, "total has a part"),
        ({"total": {"of": "order", "id": "nr", "part": "refund"}}, "no field 'nr'"),
        ({"total": {"of": "order", "id": "order", "part": "nr"}}, "no field 'nr'"),
        ({"total": {"of": "order", "id": "", "part": "refund"}}, "as dotted text"),
        ({"total": {"of": "order", "id": 7, "part": "refund"}}, "as dotted text"),
        ({"total": {"of": "The order", "id": "order", "part": "refund"}}, "short word"),
        ({"bill": "refund"}, "total has a part"),
        ({"bill": False}, "total has a part"),
    ],
)
def test_an_operation_that_says_it_wrong(changes, says):
    entry = {**OPERATIONS[0], **changes}
    with pytest.raises(OperationRegistryError, match=says):
        parse_operation_registry({"spec": "pv-operations/0.1", "operations": [entry]})


def test_one_file_without_the_other_does_not_start(start, total_file):
    with pytest.raises(BillConfigError, match="and these operations name a total"):
        start(operations=OPERATIONS)
    with pytest.raises(BillConfigError, match='has its "total"'):
        start(PV_TOTAL_BOOK_FILE=total_file())


def test_a_total_that_was_switched_off_gives_no_permit(desk, start):
    answer = allowed(desk.ask("refund"))
    without = [{k: v for k, v in o.items() if k != "total"} for o in OPERATIONS]
    later = Desk(
        start(operations=without, PV_TOTAL_BOOK_FILE="", PV_PERMIT_EVIDENCE="caller")
    )
    assert "PV_TOTAL_BOOK_FILE is unset" in refused(later.permit(answer, "refund"))


def test_two_files_that_know_one_receiver_differently(tmp_path, total_file, book_file):
    keys = [BankGate(tmp_path / name).public_key for name in ("a", "b")]
    first = book_file_from_env(
        {"PV_BILL_BOOK_FILE": book_file({"bank": {"k": keys[0]}})}
    )
    for key, agree in ((keys[0], True), (keys[1], False)):
        env = {TOTALS_ENV: total_file({"bank": {"k": key}, "wallet": {"k": keys[1]}})}
        second = book_file_from_env(env, TOTALS_ENV, TOTAL_BOOK_SPEC)
        if agree:
            assert set(receivers_of(first, second)) == {"bank", "wallet"}
            continue
        with pytest.raises(BillConfigError, match="two keys by the name k"):
            receivers_of(first, second)


def test_the_strict_profile_takes_a_total_for_a_bill(tmp_path, monkeypatch, total_file):
    strict = tmp_path / "strict"
    assert secure_profile.main(["--out", str(strict), "--org", ORG]) == 0
    _load_env(strict / "secure.env", monkeypatch)
    monkeypatch.setenv("PV_TOTAL_BOOK_FILE", total_file())
    import api.server as server

    document = {"spec": "pv-operations/0.1", "operations": [OPERATIONS[2]]}
    (strict / "operations.json").write_text(json.dumps(document))
    importlib.reload(server)
    with TestClient(server.app) as client:
        assert client.get("/ready").status_code == 200


def test_the_server_says_what_has_a_total(desk):
    key = {"X-API-Key": desk.world.keys["payer"]}
    shown = desk.world.client.get("/v1/runtime", headers=key).json()["composition"]
    assert shown["totals"]["operations"] == ["refund", "transfer", "freight"]
    assert shown["bills"]["status"] == "not_configured"
    assert "on   All parts of one order" in teams.report("swarm", shown, "http://s")


def test_our_agents_name_the_part_in_the_permit(desk):
    receiver = ReceiverSpec(
        "bank.example", "bank.example", "POST /v1/refund", "bank.v1"
    )
    tool = Tool(
        name="refund",
        description="Refund an order.",
        capability="test.refund",
        risk=RiskClass.MONEY,
        receiver=receiver,
        resource=lambda _arguments: "book:1",
    )
    agent = PrivateVaultGate(
        client=desk.world.client,
        api_key=desk.world.keys["payer"],
        agent_id="payer",
        organisation_id=ORG,
        peer_identity=b"peer",
        dispatcher=None,
    )
    outcome = agent.decide(tool, desk.request("refund"))
    permit = agent.mint(outcome, tool, desk.request("refund"))
    named = permit.authorization["dispatch"]["idempotency_key_digest"]
    assert named == part_digest(ORG, "order", ORDER, "RF-1")


def test_a_kind_of_bank_with_the_old_file_is_unchanged():
    """An operation that says nothing of a total is a part of nothing."""
    entry = operation("bank", **BANK)
    known = parse_operation_registry(
        {"spec": "pv-operations/0.1", "operations": [entry]}
    )
    assert known.totalled == [] and known.billed == ["bank"]
