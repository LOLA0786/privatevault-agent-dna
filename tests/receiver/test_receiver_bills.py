"""ADR 0082, step 2, at the receiver: a bill gets in once over all routes, and what became
of a permit is said for good, or not at all.

The numbers are those of the attacks in the ADR.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from starlette.testclient import TestClient

from agent_dna.authority_v01 import sha256_digest
from agent_dna.receiver import gate as g
from agent_dna.receiver.asgi import ReceiverGateMiddleware, ReceiverGateProxy
from agent_dna.receiver.ledger import ReceiverLedger, TransactionStateError
from agent_dna.receiver.permit_header import PERMIT_HEADER, encode_permit_header
from agent_dna.receiver.receipts import (
    OUTCOME_PATH,
    RECEIVER_NEVER_ADMITTED,
    RECEIVER_NOT_EXECUTED,
    verify_receiver_receipt_chain,
)
from agent_dna.receiver.transactions import (
    CLAIMED,
    EXECUTED,
    INDETERMINATE,
    NOT_EXECUTED,
)
from tests.pg_support import requires_pg
from tests.results_world import Bank

from ._world import NOW, OPERATION, ORG, PARAMETERS, RECEIVER, World, wire_for

BILL = "sha256:" + "b" * 64
OTHER = "POST /v2/payouts"
AFTER = NOW + timedelta(seconds=30)  # the permits of this world end at 12:01:00


class Bills(World):
    def send(self, permit: dict[str, Any], *, at: datetime = NOW) -> g.ReceiverDecision:
        path = permit["dispatch"]["operation"].split()[1]
        return self.gate.check(
            method="POST",
            path=path,
            headers={PERMIT_HEADER: encode_permit_header(permit)},
            body=wire_for(permit["action"]["parameters"]),
            received_at=at,
        )

    def ask(self, permit: dict[str, Any], *, at: datetime = AFTER) -> dict[str, Any]:
        status, answer = self.gate.permit_outcome(
            headers={PERMIT_HEADER: encode_permit_header(permit)}, asked_at=at
        )
        assert status == 200, answer
        return answer

    def bill_permit(self, **how: Any) -> dict[str, Any]:
        return self.permit(**{"bill": BILL, "approval_artifact_digest": None, **how})


@pytest.fixture(params=["sqlite", pytest.param("postgresql", marks=requires_pg)])
def w(request, tmp_path):
    shared = request.param == "postgresql"
    ledger = ReceiverLedger(request.getfixturevalue("dsn")) if shared else None
    yield Bills(tmp_path, ledger, bill_operations=frozenset({OPERATION, OTHER}))
    if ledger is not None:
        ledger.close()


# ---- 7: a payment has a bill, or a person ----------------------------------------


def test_a_permit_without_a_bill_is_refused(w):
    refused = w.send(w.permit(approval_artifact_digest=None))
    assert (refused.http_status, refused.reason_code) == (403, g.RECEIVER_BILL_REQUIRED)
    placeholder = "sha256:" + "0" * 64
    refused = w.send(w.permit(approval_artifact_digest=placeholder))
    assert refused.reason_code == g.RECEIVER_BILL_REQUIRED
    assert w.ledger.transactions() == []


def test_a_permit_without_a_bill_gets_in_with_a_persons_yes(w):
    assert w.send(w.permit()).admitted  # as a salary: the server had a person decide
    assert w.send(w.permit(operation="POST /v1/notes", approval_artifact_digest=None))


def test_a_gate_that_asks_for_no_bills_is_as_it_was(tmp_path):
    w = Bills(tmp_path)
    assert w.send(w.bill_permit()).admitted and w.send(w.bill_permit()).admitted
    assert w.ledger.transactions() == []


# ---- one bill, over all routes ---------------------------------------------------


@pytest.mark.parametrize("second", [OPERATION, OTHER, "POST /v1/not-listed"])
def test_a_bill_gets_in_once_over_all_routes(w, second):
    first = w.bill_permit()
    assert w.send(first).admitted
    again = w.bill_permit(operation=second)
    refused = w.send(again)
    assert (refused.http_status, refused.reason_code) == (409, g.RECEIVER_BILL_TAKEN)
    assert refused.receipt["reason_code"] == g.RECEIVER_BILL_TAKEN
    assert not w.ledger.is_consumed(ORG, again["execution_authorization_id"])


def test_two_at_the_same_moment(w):
    together = threading.Barrier(2)

    def send(permit: dict[str, Any]) -> bool:
        together.wait()
        return w.send(permit).admitted

    with ThreadPoolExecutor(2) as pool:
        for n in range(50):
            bill = "sha256:" + f"{n:064x}".replace("0", "c", 1)
            both = [w.bill_permit(bill=bill, operation=o) for o in (OPERATION, OTHER)]
            assert sum(pool.map(send, both)) == 1


# ---- 10: it never got in ---------------------------------------------------------


def test_an_unused_permit_is_said_to_be_unused_only_after_its_end(w):
    permit = w.bill_permit()
    early = w.ask(permit, at=AFTER - timedelta(microseconds=1))
    assert early == {"word": None, "state": "NOT_ADMITTED_YET", "receipt": None}
    said = w.ask(permit)
    assert said["word"] == said["receipt"]["reason_code"] == RECEIVER_NEVER_ADMITTED
    assert said["receipt"]["execution_authorization_digest"] == sha256_digest(permit)
    assert w.ask(permit, at=AFTER + timedelta(days=9)) == said  # the same receipt
    assert w.send(w.bill_permit()).admitted  # and the bill is free here


def test_a_question_before_the_end_takes_nothing(w):
    permit = w.bill_permit()
    w.ask(permit, at=NOW)
    assert w.send(permit).admitted


def test_a_clock_that_is_set_back_does_not_let_it_in(w):
    permit = w.bill_permit()
    assert w.ask(permit)["word"] == RECEIVER_NEVER_ADMITTED
    assert w.send(permit, at=NOW).reason_code == g.RECEIVER_PERMIT_CONSUMED


def test_the_clock_tolerance_counts_for_the_question_too(tmp_path):
    w = Bills(tmp_path, clock_skew=timedelta(seconds=10))
    permit, late = w.bill_permit(), AFTER + timedelta(seconds=9)
    assert w.ask(permit, at=late)["word"] is None
    assert w.send(permit, at=late).admitted


def test_a_ledger_from_a_backup_does_not_say_never(w):
    """It has forgotten the payment, and would sign that there was none."""
    before, after = w.bill_permit(), w.bill_permit(not_before="2026-10-08T12:00:20Z")
    w.gate.record_outcome(w.send(w.bill_permit(ea_id="eauth-known")), 422)
    w.gate.ledger_restored_at = datetime(2026, 10, 8, 12, 0, 10, tzinfo=UTC)
    later = AFTER + timedelta(days=9)
    assert w.ask(before, at=later) == {
        "word": None,
        "state": "LEDGER_RESTORED",
        "receipt": None,
    }
    assert w.ask(after, at=later)["word"] == RECEIVER_NEVER_ADMITTED
    # What it does remember, it says.
    known = w.bill_permit(ea_id="eauth-known")
    assert w.ask(known, at=later)["word"] == RECEIVER_NOT_EXECUTED


def test_a_ledger_from_a_backup_lets_no_older_permit_in(w):
    """It was used, and the ledger has forgotten that (ADR 0086)."""
    w.gate.ledger_restored_at = datetime(2026, 10, 8, 12, 0, 10, tzinfo=UTC)
    refused = w.send(w.bill_permit())
    assert (refused.admitted, refused.http_status) == (False, 403)
    assert refused.reason_code == "RECEIVER_LEDGER_RESTORED"
    starts = datetime.fromisoformat(w.bill_permit()["not_before"])
    w.gate.ledger_restored_at = starts
    assert not w.send(w.bill_permit()).admitted
    w.gate.ledger_restored_at = starts - timedelta(seconds=1)
    assert w.send(w.bill_permit()).admitted


def test_it_is_let_in_or_said_to_be_unused_and_never_both(w):
    """The question and the payment meet at the last moment."""
    together = threading.Barrier(2)

    def send(permit: dict[str, Any]) -> bool:
        together.wait()
        return w.send(permit).admitted

    def ask(permit: dict[str, Any]) -> bool:
        together.wait()
        return w.ask(permit)["word"] == RECEIVER_NEVER_ADMITTED

    seen = set()
    with ThreadPoolExecutor(2) as pool:
        for n in range(50):
            permit = w.bill_permit(bill="sha256:" + f"{n:064x}".replace("0", "d", 1))
            got_in, unused = pool.submit(send, permit), pool.submit(ask, permit)
            assert got_in.result() != unused.result()
            seen.add(got_in.result())
    assert seen  # which of them wins is up to the moment


# ---- 11 and 12: it got in --------------------------------------------------------


@pytest.mark.parametrize("status", [400, 422])
def test_not_done_is_said_and_frees_the_bill(w, status):
    first = w.bill_permit()
    let_in = w.send(first)
    assert w.ask(first, at=NOW)["state"] == "CLAIMED"
    assert w.gate.record_outcome(let_in, status) == NOT_EXECUTED
    said = w.ask(first, at=NOW)  # the permit has not ended, and need not
    assert said["word"] == RECEIVER_NOT_EXECUTED
    second = w.bill_permit(operation=OTHER)
    assert w.gate.record_outcome(w.send(second), 200) == EXECUTED
    # The first one's word is still its own, now that the bill is the second one's.
    assert w.ask(first) == said and w.ask(second)["state"] == EXECUTED
    assert w.send(w.bill_permit()).reason_code == g.RECEIVER_BILL_TAKEN


@pytest.mark.parametrize("status", [None, 500, 503, 408, 409, 429])
def test_not_known_is_never_a_word_until_a_person_has_looked(w, status):
    permit = w.bill_permit()
    assert w.gate.record_outcome(w.send(permit), status) == INDETERMINATE
    later = AFTER + timedelta(days=400)
    assert w.ask(permit, at=later) == {
        "word": None,
        "state": INDETERMINATE,
        "receipt": None,
    }
    assert w.send(w.bill_permit()).reason_code == g.RECEIVER_BILL_TAKEN
    _resolve(w, NOT_EXECUTED)
    assert w.ask(permit)["word"] == RECEIVER_NOT_EXECUTED
    assert w.send(w.bill_permit()).admitted


def test_a_person_who_says_done_closes_it(w):
    permit = w.bill_permit()
    w.gate.record_outcome(w.send(permit), None)
    _resolve(w, EXECUTED)
    assert w.ask(permit)["state"] == EXECUTED
    assert w.send(w.bill_permit()).reason_code == g.RECEIVER_BILL_TAKEN
    with pytest.raises(TransactionStateError, match="claim is EXECUTED"):
        _resolve(w, NOT_EXECUTED)


def _resolve(w: Bills, to: str, operation: str = "bill", key: str = BILL) -> None:
    w.ledger.resolve_transaction(
        ORG, operation, key, resolution=to, actor="ops: a.kumar", note="looked", at="t"
    )


def test_a_permit_that_claimed_nothing_gets_no_word(tmp_path):
    w = Bills(tmp_path)
    permit = w.bill_permit()
    w.gate.record_outcome(w.send(permit), 422)
    assert w.ask(permit) == {"word": None, "state": INDETERMINATE, "receipt": None}


# ---- the bill beside the key in the request --------------------------------------


@pytest.mark.parametrize("by", ["bill", "key"])
def test_the_two_claims_of_one_request_end_together(tmp_path, by):
    w = Bills(
        tmp_path,
        bill_operations=frozenset({OPERATION}),
        transaction_keys={OPERATION: "ref"},
    )

    def permit(ref: str, bill: str) -> dict[str, Any]:
        return w.bill_permit(parameters={**PARAMETERS, "ref": ref}, bill=bill)

    other_bill = "sha256:" + "e" * 64
    first = permit("INV-1", BILL)
    assert w.gate.record_outcome(w.send(first), 503) == INDETERMINATE
    # Either one holds it: this number with another bill, and this bill with another.
    same_number = w.send(permit("INV-1", other_bill))
    assert same_number.reason_code == g.RECEIVER_DUPLICATE_TRANSACTION
    assert w.send(permit("INV-2", BILL)).reason_code == g.RECEIVER_BILL_TAKEN
    named = ("bill", BILL) if by == "bill" else (OPERATION, "INV-1")
    _resolve(w, NOT_EXECUTED, *named)
    assert {row["state"] for row in w.ledger.transactions()} == {NOT_EXECUTED}
    for claim in (("bill", BILL), (OPERATION, "INV-1")):
        last = w.ledger.transaction_events(ORG, *claim)[-1]
        assert (last["to_state"], last["actor"]) == (NOT_EXECUTED, "ops: a.kumar")
    assert w.send(permit("INV-1", BILL)).admitted


def test_the_end_of_one_payment_is_not_the_end_of_another(w):
    other_bill = "sha256:" + "e" * 64
    one = w.send(w.bill_permit(ea_id="eauth-1"))
    assert w.send(w.bill_permit(ea_id="eauth-2", bill=other_bill)).admitted
    w.gate.record_outcome(one, 422)
    states = {row["transaction_key"]: row["state"] for row in w.ledger.transactions()}
    assert states == {BILL: NOT_EXECUTED, other_bill: CLAIMED}


# ---- who may ask -----------------------------------------------------------------


def test_only_a_permit_for_this_receiver_is_answered(w, tmp_path):
    (tmp_path / "another").mkdir()
    stranger = Bills(tmp_path / "another")
    changed = w.bill_permit() | {"request_id": "another"}
    asked = {
        g.RECEIVER_PERMIT_SIGNATURE_INVALID: stranger.bill_permit(),
        g.RECEIVER_AUDIENCE_MISMATCH: w.bill_permit(audience="another.example"),
    }
    for reason, permit in (
        *asked.items(),
        (g.RECEIVER_PERMIT_SIGNATURE_INVALID, changed),
    ):
        status, answer = w.gate.permit_outcome(
            headers={PERMIT_HEADER: encode_permit_header(permit)}, asked_at=AFTER
        )
        assert (status, answer["reason_code"]) == (403, reason)
        assert answer["receipt"] is None and answer["word"] is None
    assert w.gate.permit_outcome(headers={})[1]["reason_code"] == (
        g.RECEIVER_PERMIT_MISSING
    )
    assert list(w.ledger.iter_receipts()) == []


def test_a_permit_from_before_the_trust_bundle_changed_is_answered(w):
    old = w.bill_permit(trust_bundle_digest="sha256:" + "9" * 64)
    assert w.send(old).reason_code == g.RECEIVER_TRUST_BUNDLE_MISMATCH
    assert w.ask(old)["word"] == RECEIVER_NEVER_ADMITTED


def test_a_ledger_that_does_not_answer_is_no_word(w, monkeypatch):
    def broken(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(w.ledger, "last_word", broken)
    header = {PERMIT_HEADER: encode_permit_header(w.bill_permit())}
    status, answer = w.gate.permit_outcome(headers=header, asked_at=AFTER)
    assert status == 503 and answer["word"] is None


def test_the_words_are_in_the_chain(w):
    done, unused = w.bill_permit(), w.bill_permit(bill="sha256:" + "f" * 64)
    w.gate.record_outcome(w.send(done), 422)
    for _ in range(3):
        w.ask(done), w.ask(unused)
    chain = list(w.ledger.iter_receipts())
    assert [r["reason_code"] for r in chain] == [
        None,
        RECEIVER_NOT_EXECUTED,
        RECEIVER_NEVER_ADMITTED,
    ]
    report = verify_receiver_receipt_chain(
        chain, receiver_public_keys=w.published_keys, receiver_id=RECEIVER
    )
    assert report.ok, report.failures


# ---- over HTTP -------------------------------------------------------------------


@pytest.mark.parametrize("shape", ["proxy", "middleware"])
def test_the_question_is_the_gates_and_goes_no_further(tmp_path, shape):
    w, bank = Bills(tmp_path, bill_operations=frozenset({OPERATION})), Bank()
    reached: list[str] = []

    async def app(scope: Any, _receive: Any, _send: Any) -> None:
        reached.append(scope["path"])

    gated = (
        ReceiverGateProxy(
            w.gate, f"http://127.0.0.1:{bank.port}", allow_http_upstream=True
        )
        if shape == "proxy"
        else ReceiverGateMiddleware(app, w.gate)
    )
    client = TestClient(gated)
    long_ago = w.bill_permit()
    header = {PERMIT_HEADER: encode_permit_header(long_ago)}
    said = client.post(OUTCOME_PATH, headers=header)
    assert said.status_code == 200 and said.json()["word"] == RECEIVER_NEVER_ADMITTED
    assert client.post(OUTCOME_PATH, headers=header, content=b"{}").status_code == 400
    # Any other way to this path is a request like all others, and has no permit for it.
    other = client.get(OUTCOME_PATH, headers=header), client.post(OUTCOME_PATH + "?a=1")
    assert [r.status_code for r in other] == [403, 403]
    assert reached == [] and bank.posts == []
    bank.shutdown()


def test_a_bill_operation_is_one_that_writes(tmp_path):
    for wrong in ("GET /v1/bills", "/v1/pay", "pay"):
        with pytest.raises(ValueError, match="an operation that pays bills"):
            Bills(tmp_path, bill_operations=frozenset({wrong}))


def test_now_is_the_clock_of_the_gate(tmp_path):
    w = Bills(tmp_path)
    ends = datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=5)
    running = w.bill_permit(expires_at=ends.strftime("%Y-%m-%dT%H:%M:%SZ"))
    header = {PERMIT_HEADER: encode_permit_header(running)}
    assert w.gate.permit_outcome(headers=header)[1]["word"] is None
