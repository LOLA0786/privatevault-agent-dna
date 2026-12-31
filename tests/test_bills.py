"""ADR 0082, step 1: the attacks of the design on a running server.

The numbers are those of the table in the ADR. The receiver's part comes with step 2.
"""

# ruff: noqa: F811 - pytest finds the imported fixtures by their names

from __future__ import annotations

import importlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from agent_dna.advisory import Severity
from agent_dna.bills.attempts import BillAttempts
from agent_dna.bills.book import BillConfigError, bill_digest, book_file_from_env
from agent_dna.decision import Decision, DecisionResult
from agent_dna.operation_registry import (
    OperationRegistryError,
    parse_operation_registry,
)
from agent_dna.quickstart import secure_profile
from agents.core.gate import PrivateVaultGate
from agents.core.tools import ReceiverSpec, RiskClass, Tool
from tests.bill_world import (  # noqa: F401
    ACCOUNT,
    BANK,
    BILL,
    IFSC,
    LEFT_OUT,
    NO_BILL,
    OPERATIONS,
    ORG,
    TEXT,
    Payer,
    bill,
    book,
    book_file,
    operation,
    pay,
    start,
)
from tests.guard_world import guard
from tests.test_init_secure_profile import _load_env

MINUTE, HOUR, DAY = 60, 3600, 86_400
AFTER_A_LOST_ANSWER = (6 * MINUTE, 6 * HOUR, 6 * DAY)


def refused(permit) -> str:
    assert permit.status_code == 403, permit.text
    detail = permit.json()["detail"]
    assert detail["reason_code"] == "AUTHORIZE_BILL_REFUSED"
    return detail["detail"]


def blocked(answer, code: str) -> str:
    assert answer["decision"] == "block", answer["reason"]
    assert answer["triggered_by"] == "bill"
    assert answer["reason"].startswith(f"{code}: "), answer["reason"]
    return answer["reason"]


# ---- 24: an ordinary bill --------------------------------------------------------


def test_an_ordinary_bill_is_paid(pay):
    allowed = pay.ask()
    assert allowed["decision"] == "allow"
    assert allowed["bill"] == {
        "id": BILL,
        "version": 1,
        "digest": bill_digest(ORG, BILL),
    }
    permit = pay.permit(allowed)
    assert permit.status_code == 200
    named = permit.json()["authorization"]["dispatch"]["idempotency_key_digest"]
    assert named == bill_digest(ORG, BILL)
    # The answer got lost: the same request brings the same permit.
    assert pay.permit(allowed).json()["authorization"] == permit.json()["authorization"]


def test_the_server_says_which_operations_have_bills(pay):
    key = {"X-API-Key": pay.world.keys["payer"]}
    shown = pay.world.client.get("/v1/runtime", headers=key).json()
    assert shown["composition"]["bills"]["operations"] == ["bank", "branch", "wallet"]
    assert shown["composition"]["bills"]["wait_for_a_person"] == ["salary"]
    assert "t" * 32 not in json.dumps(shown)


# ---- 1 to 3: one bill, asked for twice -------------------------------------------


def test_two_agents_at_the_same_moment_get_one_permit(pay, book):
    rounds = 100
    book.bills = {f"BILL-{n}": bill(f"BILL-{n}") for n in range(rounds)}
    agents = (pay, "bank"), (pay.as_agent("payer-2"), "wallet")
    together = threading.Barrier(len(agents))

    def try_to_pay(agent: Payer, route: str, bill_id: str) -> bool:
        together.wait()
        answer = agent.ask(route, bill_id)
        if answer["decision"] != "allow":
            blocked(answer, "BILL_TAKEN")
            return False
        return agent.permit(answer, route, bill_id).status_code == 200

    with ThreadPoolExecutor(len(agents)) as pool:
        for bill_id in book.bills:
            tries = [pool.submit(try_to_pay, *who, bill_id) for who in agents]
            assert sum(t.result() for t in tries) == 1, bill_id


@pytest.mark.parametrize("second", ["bank", "wallet", "branch"])
def test_a_second_route_is_not_a_second_payment(pay, second):
    first = pay.ask("bank")
    said = blocked(pay.ask(second), "BILL_TAKEN")  # decided, and no permit yet
    assert first["record"]["decision_id"] in said and " until " in said
    permit = pay.permit(first).json()["authorization"]
    answer = pay.as_agent("payer-2").ask(second)
    said = blocked(answer, "BILL_TAKEN")
    assert "Nobody knows yet whether it was done. Do not send it again." in said
    known = answer["bill"]["first_attempt"]
    assert known["permit_id"] == permit["execution_authorization_id"]
    assert known["result"]["effect"] == "UNKNOWN"


def test_two_servers_on_one_database_give_a_bill_once(pay, tmp_path):
    where = pay.world.server.state["bills"]._attempts
    others = [BillAttempts(where._pg or where.path) for _ in range(4)]

    def take(ledger: BillAttempts, digest: str, holder: str) -> bool:
        return ledger.take(digest, "B", holder=holder, now=time.time(), hold_seconds=9)

    with ThreadPoolExecutor(8) as pool:
        for n in range(50):
            tries = [
                pool.submit(take, ledger, f"d{n}", f"{i}-{again}")
                for i, ledger in enumerate(others)
                for again in range(2)
            ]
            assert sum(t.result() for t in tries) == 1


# ---- 4 and 5: not this bill ------------------------------------------------------

SPELLINGS = (
    "bill-1042",
    "BILL 1042",
    "BILL\u20131042",
    "BILL-01042",
    "1042",
    "BILL-1042/A",
)


@pytest.mark.parametrize("spelling", SPELLINGS)
def test_another_spelling_is_no_bill(pay, book, spelling):
    blocked(pay.ask("bank", spelling), "BILL_UNKNOWN")
    # Nor when the book is a database that does not mind.
    book.answer = lambda said: {**said, "bill": bill()}
    assert pay.ask("bank", spelling)["decision"] == "block"


@pytest.mark.parametrize(
    "wrong", [LEFT_OUT, None, 1042, "", " ", [BILL], {"id": BILL}, "B" * 129]
)
def test_what_is_no_id_is_not_asked_for(start, book, book_file, wrong):
    anything = {
        "type": ["string", "null", "integer", "array", "object"],
        "additionalProperties": False,
        "items": TEXT,
        "properties": {"id": TEXT},
    }
    fields = {**BANK["fields"], "bill_id": anything}
    loose = [operation("bank", **{**BANK, "fields": fields})]
    pay = Payer(start(operations=loose, PV_BILL_BOOK_FILE=book_file()))
    blocked(pay.ask("bank", wrong), "BILL_UNKNOWN")
    assert book.heard == []


@pytest.mark.parametrize(
    ("route", "changes", "says"),
    [
        ("bank", {"paise": 4_500_001}, "amount"),
        ("bank", {"paise": 4_499_999}, "amount"),
        ("bank", {"paise": 9_000_000}, "amount"),
        ("bank", {"account": "50100222333445"}, "bank account"),
        ("bank", {"ifsc": "HDFC0000002"}, "IFSC"),
        ("bank", {"ifsc": "hdfc0000001"}, "IFSC"),
        ("bank", {"ifsc": LEFT_OUT}, "IFSC"),
        ("bank", {"account": f" {ACCOUNT}"}, "bank account"),
        ("bank", {"account": IFSC, "ifsc": ACCOUNT}, "bank account and IFSC"),
        ("bank", {"currency": "USD"}, "currency"),
        ("bank", {"account": "1", "paise": 1}, "bank account and amount"),
        ("wallet", {"rupees": "45000.01"}, "amount"),
        # To a payment system these can be two people.
        ("wallet", {"to": "bene_ASHA01"}, "beneficiary"),
    ],
)
def test_the_right_bill_with_anything_else_is_refused(pay, route, changes, says):
    said = blocked(pay.ask(route, **changes), "BILL_DIFFERS")
    assert f"another {says} than the bill book" in said
    assert ACCOUNT not in said and "4500000" not in said and "45000" not in said
    # No person can lift it, and the bill is not used up.
    signed = pay.approve(route, **changes)
    blocked(pay.ask(route, approval=signed, **changes), "BILL_DIFFERS")
    assert pay.ask(route)["decision"] == "allow"


def test_a_book_that_lacks_a_kind_of_receiver_says_which(pay, book):
    book.correct(to={"bank account": [ACCOUNT]})
    for route, kind in (("wallet", "beneficiary"), ("bank", "IFSC")):
        said = blocked(pay.ask(route), "BILL_DIFFERS")
        assert f"the bill book has no {kind} for {BILL}" in said
    book.correct(to={"bank account": [ACCOUNT], "IFSC": [IFSC]})
    assert pay.ask("bank")["decision"] == "allow"


# ---- 6: the digest in the permit is the server's ---------------------------------


def test_an_agent_cannot_name_another_bill_in_the_permit(pay):
    allowed = pay.ask()
    for digest in (NO_BILL, bill_digest(ORG, "BILL-1043"), "sha256:" + "a" * 64):
        says = refused(pay.permit(allowed, digest=digest))
        assert says.startswith("BILL_DIFFERS: dispatch.idempotency_key_digest")
    assert pay.permit(allowed).status_code == 200


def test_a_request_without_a_bill_cannot_use_one_up(pay):
    read = pay.ask("read")
    digest = bill_digest(ORG, BILL)
    assert "pays no bill" in refused(pay.permit(read, "read", digest=digest))
    assert pay.permit(read, "read").status_code == 200


# ---- 8: time does not free a bill ------------------------------------------------


def test_time_does_not_free_a_bill_that_has_a_permit(pay):
    assert pay.permit(pay.ask()).status_code == 200
    for later in AFTER_A_LOST_ANSWER:
        pay.later(later)
        assert "has a permit for BILL-1042 since" in blocked(pay.ask(), "BILL_TAKEN")
        blocked(pay.as_agent("payer-2").ask("wallet"), "BILL_TAKEN")


def test_an_allow_that_was_never_used_ends(pay, monkeypatch):
    unused = pay.ask()
    pay.later(4 * MINUTE)
    blocked(pay.ask(), "BILL_TAKEN")  # a permit can still follow
    pay.later(2 * MINUTE)
    again = pay.ask("wallet")
    assert again["decision"] == "allow"
    with monkeypatch.context() as nothing_is_signed:
        store = pay.world.server.state["store"]
        nothing_is_signed.setattr(store, "claim_or_replay_mint", None)
        assert "has BILL-1042 until" in refused(pay.permit(unused))
    assert pay.permit(again, "wallet").status_code == 200


def test_the_table_by_itself(pay):
    attempts, digest = pay.world.server.state["bills"]._attempts, "d"

    def take(holder: str, now: float) -> bool:
        return attempts.take(digest, "B", holder=holder, now=now, hold_seconds=10)

    assert take("one", 100)
    attempts.name(digest, holder="one", decision_id="first")
    attempts.release(digest, holder="one")  # it is sealed: too late to give back
    assert attempts.live(digest, now=109).decision_id == "first"
    assert not take("two", 109)
    assert take("two", 110)
    # Until the second is sealed, nobody is it: not the first any more either.
    assert attempts.live(digest, now=111).decision_id is None
    attempts.name(digest, holder="one", decision_id="first")
    assert attempts.live(digest, now=111).decision_id is None
    attempts.name(digest, holder="two", decision_id="second")

    def give(decision: str, now: float, ends: float = 10**9) -> bool:
        def clock() -> float:  # read when the table is ours, not before a long wait
            assert attempts._conn.in_transaction
            return now

        known = {"decision_id": decision, "permit_id": "p", "permit_ends": ends}
        return attempts.permit_given(digest, **known, clock=clock)

    assert not give("first", 112)
    assert not give("second", 112, ends=112)  # the permit has ended
    assert not give("second", 120)  # the hold has, and nobody else came
    assert attempts.live(digest, now=119).permit_id is None
    assert give("second", 119, ends=120)
    assert give("second", 130)  # the same permit again
    assert not give("second", 130, ends=130)
    assert not take("three", 10**9)
    assert attempts.live(digest, now=10**9).permit_id == "p"


def test_a_restart_frees_nothing(start, book_file):
    env = {"operations": OPERATIONS, "PV_BILL_BOOK_FILE": book_file()}
    pay = Payer(start(**env))
    assert pay.permit(pay.ask()).status_code == 200
    blocked(Payer(start(**env)).ask("wallet"), "BILL_TAKEN")


def test_bills_that_are_switched_off_after_the_decision(start, book_file):
    pay = Payer(start(operations=OPERATIONS, PV_BILL_BOOK_FILE=book_file()))
    allowed = pay.ask()
    without = [{k: v for k, v in o.items() if k != "bill"} for o in OPERATIONS]
    off = {"PV_BILL_BOOK_FILE": "", "PV_PERMIT_EVIDENCE": "caller"}
    later = Payer(start(operations=without, **off))
    assert "PV_BILL_BOOK_FILE is unset" in refused(later.permit(allowed))


# ---- 13 and 14: the book is corrected --------------------------------------------


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"minor_units": 4_000_000}, "BILL_DIFFERS"),
        ({"to": {"bank account": ["1"], "IFSC": [IFSC]}}, "BILL_DIFFERS"),
        ({"payable": False, "why": "it looks like BILL-0007"}, "BILL_NOT_PAYABLE"),
        ({}, "BILL_CHANGED"),  # only a new version
    ],
)
def test_a_correction_after_the_decision_gives_no_permit(pay, book, change, code):
    allowed = pay.ask()
    book.correct(**change)
    assert refused(pay.permit(allowed)).startswith(f"{code}: ")
    book.bills.clear()
    assert refused(pay.permit(allowed)).startswith("BILL_UNKNOWN: ")


def test_a_new_version_does_not_free_a_bill(pay, book):
    assert pay.permit(pay.ask()).status_code == 200
    book.correct(minor_units=4_000_000)
    blocked(pay.ask("bank", paise=4_000_000), "BILL_TAKEN")


# ---- 15: the number on the paper is not the bill ---------------------------------


def test_two_vendors_with_one_invoice_number_are_both_paid(pay, book):
    book.bills = {n: {**bill(n)} for n in ("ASHA/INV-4821", "BHARAT/INV-4821")}
    for bill_id in book.bills:
        assert pay.permit(pay.ask("bank", bill_id), "bank", bill_id).status_code == 200


# ---- 19 and 20: a bill or a person -----------------------------------------------


def test_the_strict_profile_wants_a_bill_or_a_no(tmp_path, monkeypatch, capsys):
    strict = tmp_path / "strict"
    assert secure_profile.main(["--out", str(strict), "--org", ORG]) == 0
    capsys.readouterr()
    _load_env(strict / "secure.env", monkeypatch)
    import api.server as server

    unsaid = operation("bank", **{k: v for k, v in BANK.items() if k != "bill"})
    for entry, starts in ((unsaid, False), ({**unsaid, "bill": False}, True)):
        document = {"spec": "pv-operations/0.1", "operations": [entry]}
        (strict / "operations.json").write_text(json.dumps(document))
        importlib.reload(server)
        if starts:
            with TestClient(server.app) as client:
                assert client.get("/ready").status_code == 200
            continue
        says = 'the ID of its "bill", what "total" .* Missing in: bank'
        with pytest.raises(RuntimeError, match=says), TestClient(server.app):
            pass


def test_every_salary_waits_for_a_person(pay):
    held = pay.ask("salary")
    assert held["decision"] == "require_approval" and "NO_BILL: " in held["reason"]
    signed = pay.approve("salary")
    paid = pay.ask("salary", approval=signed)
    assert paid["decision"] == "allow", paid["reason"]
    assert pay.permit(paid, "salary").status_code == 200
    # The next one of the same amount to the same account is another question.
    assert pay.ask("salary")["decision"] == "require_approval"
    assert pay.ask("salary", approval=signed)["decision"] == "require_approval"


def test_a_salary_to_a_reported_account_is_approved_with_the_report(start, book_file):
    watched = guard(covers=["salary"])
    pay = Payer(start(watched, operations=OPERATIONS, PV_BILL_BOOK_FILE=book_file()))
    pay.world.report(("ACCOUNT_CAME_BY_MAIL", ACCOUNT))
    held = pay.ask("salary")
    assert "NO_BILL" in held["reason"] and "ACCOUNT_CAME_BY_MAIL" in held["reason"]
    unaware = pay.approve("salary")
    assert pay.ask("salary", approval=unaware)["decision"] == "require_approval"
    found = {"findings": held["guard_findings"]["digest"]}
    action = pay.action("salary", pay.request("salary"))
    aware = pay.world.people.approve(action, request_id="req-1", **found)
    assert pay.ask("salary", approval=aware)["decision"] == "allow"


def test_who_decides_when_the_agent_acts_for_a_person(pay, monkeypatch):
    """ADR 0067: a held answer names whose approval a chain needs."""
    server = pay.world.server
    policy = SimpleNamespace(approval_needed=lambda _capability, root: {"asks": root})
    engine = SimpleNamespace(approvals=SimpleNamespace(policy=policy))
    monkeypatch.setitem(server.state, "engine", engine)
    monkeypatch.setattr(server, "chain_root", lambda _seal: "alice")
    held = DecisionResult(
        decision=Decision.REQUIRE_APPROVAL,
        triggered_by="bill",
        reason="NO_BILL",
        capability="test.salary",
        agent_id="payer",
        drift_score=0.0,
        severity=Severity.ELEVATED,
        delegation_seal="a chain",
    )
    assert server._approval_needed(held) == {"asks": "alice"}


# ---- 22: the book is down, slow or wrong -----------------------------------------


def _other(said, **changes):
    return {**said, "bill": {**said["bill"], **changes}}


UNREADABLE = {
    "another bill": lambda said: _other(said, id="BILL-1043"),
    "another question": lambda said: {**said, "question": "0" * 64},
    "no question": lambda said: {k: v for k, v in said.items() if k != "question"},
    "another contract": lambda said: {**said, "spec": "pv-bill-answer/0.2"},
    "more than it was asked": lambda said: {**said, "paid": False},
    "a bill with more": lambda said: _other(said, note="x"),
    "a bill with less": lambda said: {**said, "bill": {"id": BILL}},
    "true is no amount": lambda said: _other(said, minor_units=True),
    "a text is no amount": lambda said: _other(said, minor_units="4500000"),
    "no amount": lambda said: _other(said, minor_units=0),
    "no version": lambda said: _other(said, version=0),
    "1 is not true": lambda said: _other(said, payable=1),
    "yes is not true": lambda said: _other(said, payable="yes", why="-"),
    "held without a reason": lambda said: _other(said, payable=False),
    "no receivers": lambda said: _other(said, to=[ACCOUNT, IFSC]),
    "a receiver without a list": lambda said: _other(
        said, to={"bank account": ACCOUNT}
    ),
    "an empty receiver": lambda said: _other(said, to={"bank account": []}),
    "a list": lambda said: [said],
    "a text": lambda said: {**said, "bill": BILL},
    "nothing": lambda _said: b"",
    "half an answer": lambda said: json.dumps(said).encode()[:-1],
    "too deep": lambda _said: b"[" * 50_000,
    "too long": lambda said: json.dumps(said).encode() + b" " * 70_000,
}


@pytest.mark.parametrize("spoiled", UNREADABLE)
def test_no_clear_answer_is_no_payment(pay, book, spoiled):
    allowed = pay.ask("bank", "BILL-1043")
    book.answer = UNREADABLE[spoiled]
    blocked(pay.ask(), "BILL_BOOK_SILENT")
    # The person cannot see whether it was paid either.
    blocked(pay.ask(approval=pay.approve("bank")), "BILL_BOOK_SILENT")
    if spoiled != "another bill":
        refused(pay.permit(allowed, "bank", "BILL-1043"))


def test_a_book_that_is_slow_does_not_hold_the_server(start, book, book_file):
    slow = book_file(timeout_seconds=0.2)
    pay = Payer(start(operations=OPERATIONS, PV_BILL_BOOK_FILE=slow))
    book.answer = lambda said: time.sleep(4) or said
    before = time.monotonic()
    blocked(pay.ask(), "BILL_BOOK_SILENT")
    assert time.monotonic() - before < 3


def test_a_book_that_is_down_or_does_not_know_the_server(
    start, book, book_file, tmp_path
):
    other = tmp_path / "other"
    other.write_text("x" * 40)
    stranger = book_file(token_file=str(other))
    pay = Payer(start(operations=OPERATIONS, PV_BILL_BOOK_FILE=stranger))
    blocked(pay.ask(), "BILL_BOOK_SILENT")
    pay = Payer(start(operations=OPERATIONS, PV_BILL_BOOK_FILE=book_file()))
    allowed = pay.ask()
    book.shutdown()
    book.server_close()
    assert "BILL_BOOK_SILENT" in refused(pay.permit(allowed))
    blocked(pay.ask("bank", "BILL-1043"), "BILL_BOOK_SILENT")
    assert pay.ask("read")["decision"] == "allow"  # what pays no bill goes on


def test_a_bill_that_the_book_holds_says_why(pay, book):
    book.correct(payable=False, why="it looks like BILL-0007")
    said = blocked(pay.ask(approval=pay.approve("bank")), "BILL_NOT_PAYABLE")
    assert "it looks like BILL-0007" in said


# ---- between the steps -----------------------------------------------------------


def test_a_payment_that_is_refused_later_gives_the_bill_back(pay, monkeypatch):
    server = pay.world.server

    def full(result, *_args):
        return server._limit_block(result, "MONEY_LIMIT: enough for today")

    monkeypatch.setattr(server, "_claim_money_limits", full)
    assert pay.ask()["triggered_by"] != "bill"
    monkeypatch.undo()
    assert pay.ask()["decision"] == "allow"


def test_a_record_that_cannot_be_written_gives_the_bill_back(pay, monkeypatch):
    def full(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(pay.world.server.state["recorder"], "record", full)
    with pytest.raises(OSError, match="disk full"):
        pay.ask()
    monkeypatch.undo()
    assert pay.ask()["decision"] == "allow"


def test_a_hold_takes_nothing_and_the_second_yes_is_refused(start, book_file, tmp_path):
    policy = tmp_path / "ask-the-owner.json"
    rule = {
        "id": "large",
        "outcome": "require_approval",
        "reason": "large",
        "condition": {"field": "arguments.paise", "operator": ">", "value": 1},
    }
    names = "bank", "branch"
    policies = [{**rule, "id": n, "capability": f"test.{n}"} for n in names]
    policy.write_text(json.dumps({"version": "1.0", "policies": policies}))
    env = {"PV_BILL_BOOK_FILE": book_file(), "PV_POLICY_FILE": str(policy)}
    pay = Payer(start(operations=OPERATIONS, **env))
    first, second = pay.approve("bank"), pay.approve("branch")
    assert (
        pay.ask("bank")["decision"]
        == pay.ask("branch")["decision"]
        == ("require_approval")
    )
    paid = pay.ask("bank", approval=first)
    assert pay.permit(paid).status_code == 200
    blocked(pay.ask("branch", approval=second), "BILL_TAKEN")
    # Nobody is asked about a bill that is taken.
    blocked(pay.ask("branch"), "BILL_TAKEN")


def test_a_permit_that_took_too_long_does_not_leave(pay, monkeypatch):
    """It is signed after the hold has ended, and another agent has the bill."""
    store, other = pay.world.server.state["store"], pay.as_agent("payer-2")
    allowed, mint, between = pay.ask(), store.claim_or_replay_mint, []

    def slow(**how):
        if not between:
            pay.later(HOUR)
            between.append(other.ask("wallet"))
        done = mint(**how)
        between.append(done[1]["execution_authorization_id"])
        return done

    monkeypatch.setattr(store, "claim_or_replay_mint", slow)
    late = pay.permit(allowed)
    second, unused = between
    assert "BILL_TAKEN" in refused(late) and unused not in late.text
    assert store.suspension_of("authorization", unused) is not None
    refused(pay.permit(allowed))  # nor when it asks again
    assert other.permit(second, "wallet").status_code == 200


@pytest.mark.parametrize("late", [59, 61, 400], ids="{}s".format)
def test_a_permit_that_ended_on_the_way_leaves_its_bill_free(pay, monkeypatch, late):
    """Nobody else wants the bill. 61 seconds are more than the permit lives, and 400
    more than its decision."""
    store, allowed = pay.world.server.state["store"], pay.ask()
    mint, made = store.claim_or_replay_mint, []

    def slow(**how):
        done = mint(**how)
        made.append(done[1]["execution_authorization_id"])
        clock = SimpleNamespace(time=lambda: time.time() + late)
        monkeypatch.setattr("agent_dna.bills.gate.time", clock)
        return done

    monkeypatch.setattr(store, "claim_or_replay_mint", slow)
    answer = pay.permit(allowed)
    monkeypatch.undo()
    if late < 60:
        assert answer.status_code == 200
        pay.later(DAY)
        blocked(pay.ask(), "BILL_TAKEN")
        return
    assert refused(answer).startswith("BILL_PERMIT_ENDED: ")
    assert made[0] not in answer.text
    assert store.suspension_of("authorization", made[0]) is not None
    pay.later(6 * MINUTE)
    again = pay.ask("wallet")
    assert pay.permit(again, "wallet").status_code == 200


def test_a_server_that_dies_with_the_permit_in_hand(pay, monkeypatch):
    allowed = pay.ask()
    gate = pay.world.server.state["bills"]

    def die(*_args, **_kwargs):
        raise OSError("no power")

    monkeypatch.setattr(gate, "permit_given", die)
    with pytest.raises(OSError, match="no power"):
        pay.permit(allowed)
    monkeypatch.undo()
    pay.later(HOUR)
    other = pay.as_agent("payer-2")
    second = other.ask("wallet")
    assert other.permit(second, "wallet").status_code == 200
    refused(pay.permit(allowed))  # the first one lies in the store and stays there


def test_the_same_permit_is_marked_once(pay):
    allowed = pay.ask()
    decision = allowed["record"]["decision_id"]
    attempts = pay.world.server.state["bills"]._attempts
    digest = allowed["bill"]["digest"]
    assert pay.permit(allowed).status_code == 200
    first = attempts.live(digest, now=time.time())
    given = {"decision_id": decision, "permit_ends": time.time() + 60}
    assert attempts.permit_given(digest, permit_id=first.permit_id, **given)
    assert not attempts.permit_given(digest, permit_id="another", **given)
    assert attempts.live(digest, now=time.time()) == first


# ---- our own agents --------------------------------------------------------------


def test_our_agents_name_the_bill_in_the_permit(pay):
    receiver = ReceiverSpec("bank.example", "bank.example", "POST /v1/bank", "bank.v1")
    tool = Tool(
        name="pay",
        description="Pay a bill.",
        capability="test.bank",
        risk=RiskClass.MONEY,
        receiver=receiver,
        resource=lambda _arguments: "book:1",
    )
    agent = PrivateVaultGate(
        client=pay.world.client,
        api_key=pay.world.keys["payer"],
        agent_id="payer",
        organisation_id=ORG,
        peer_identity=b"peer",
        dispatcher=None,
    )
    outcome = agent.decide(tool, pay.request("bank"))
    permit = agent.mint(outcome, tool, pay.request("bank"))
    named = permit.authorization["dispatch"]["idempotency_key_digest"]
    assert named == bill_digest(ORG, BILL)


# ---- the two files ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "says"),
    [
        ({"moves": False}, "belongs to an operation that moves money"),
        ({"bill": True}, "is false, or names its field"),
        ({"bill": ""}, "is false, or names its field"),
        ({"bill": "a..b"}, "is false, or names its field"),
        ({"bill": ["bill_id"]}, "is false, or names its field"),
        ({"bill": "invoice"}, "has no field 'invoice'"),
    ],
)
def test_an_operation_that_says_it_wrong(changes, says):
    entry = operation("bank", **{**BANK, **changes})
    with pytest.raises(OperationRegistryError, match=says):
        parse_operation_registry({"spec": "pv-operations/0.1", "operations": [entry]})


def test_a_bill_without_a_kind_of_receiver_cannot_be_compared():
    moves = {k: v for k, v in BANK["moves"].items() if k != "to_kind"}
    entry = operation("bank", **{**BANK, "moves": moves})
    with pytest.raises(OperationRegistryError, match="moves says to and to_kind"):
        parse_operation_registry({"spec": "pv-operations/0.1", "operations": [entry]})


@pytest.mark.parametrize(
    ("document", "says"),
    [
        ("{", "cannot read"),
        ("[]", "an object with spec"),
        ('{"spec": "pv-bill-book/0.2", "asks": {}}', "an object with spec"),
        ('{"spec": "pv-bill-book/0.1", "asks": {}, "x": 1}', "an object with spec"),
        ('{"spec": "pv-bill-book/0.1", "asks": {}}', "asks has url and token_file"),
    ],
)
def test_a_book_file_that_is_wrong(tmp_path, document, says):
    path = tmp_path / "book.json"
    path.write_text(document)
    with pytest.raises(BillConfigError, match=says):
        book_file_from_env({"PV_BILL_BOOK_FILE": str(path)})


def test_one_file_without_the_other_does_not_start(start, book_file):
    with pytest.raises(
        BillConfigError, match="unset, and these operations name a bill"
    ):
        start(operations=OPERATIONS)
    without = [o for o in OPERATIONS if not o.get("bill")]
    with pytest.raises(BillConfigError, match="no operation says"):
        start(operations=without, PV_BILL_BOOK_FILE=book_file())
