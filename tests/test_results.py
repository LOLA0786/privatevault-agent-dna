"""One result with three answers: delivered, admitted, done (ADR 0081).

Every case in ``spec/result-v01/cases.json`` is written by hand and then made to happen:
a permit from PrivateVault, the sidecar, the real gate, and a bank behind it that answers
as told. Everything that shows a result has to show the same one.
"""

from __future__ import annotations

import itertools
import json
from dataclasses import replace

import pytest
from nacl.signing import SigningKey

from agent_dna.closure_v01 import verify_closure_record
from agent_dna.dispatch_v01 import dispatch_witness_digest, verify_dispatch_witness
from agent_dna.execution_v01 import execution_authorization_digest
from agent_dna.receiver import asgi
from agent_dna.receiver.ledger import ReceiverLedger
from agent_dna.receiver.receipts import (
    ENDS_LATER_HEADER,
    MAX_RECEIPT_HEADER_CHARS,
    SIGNED_RECEIPT_HEADER,
    decode_receipt_header,
    encode_receipt_header,
    sign_receiver_receipt,
)
from agent_dna.results import (
    Admission,
    Delivery,
    Effect,
    ProviderStatuses,
    Result,
    TrustedReceiver,
    of_closure,
    of_dispatch,
    project,
)
from agents.core.model import Final, ScriptedModel, ToolCall
from agents.core.receipts import ReceiptLog
from demos.live_checkout.agent import RefundPath
from demos.live_checkout.agent import Row as RefundRow
from demos.live_checkout.agent import impact as refund_impact
from demos.treasury.agent import AgentPath, Desk
from demos.treasury.agent import Row as TreasuryRow
from demos.treasury.agent import impact as treasury_impact
from tests.results_world import CASES, ROOT, STATUSES, results_world
from tools import receiver_transactions

HEADER = SIGNED_RECEIPT_HEADER.lower()
DELIVERED = [name for name in CASES if name != "not_sent"]


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    with results_world(tmp_path_factory.mktemp("results")) as made:
        yield made


# ---- every interface shows the same ------------------------------------------------------


@pytest.mark.parametrize("name", CASES)
def test_the_result_and_what_the_agent_runner_shows(world, monkeypatch, name):
    sent = world.attempt(name, monkeypatch)
    expected = CASES[name]["result"]
    got = of_dispatch(sent, receiver=world.gate.receiver, provider=STATUSES)
    assert got.to_dict() == expected

    monkeypatch.setattr(world.gate, "dispatch", lambda *_: sent)
    model = ScriptedModel(
        [ToolCall(world.tool.name, {"invoice_id": "INV-1001"}), Final("done")]
    )
    step = world.runtime.run_agent(model).step(world.tool.name)
    assert step.summary()["outcome"] == expected
    assert world.runtime.receipts.entries()[-1]["outcome"] == expected
    assert (
        world.runtime.receipts.summary()
        .splitlines()[-1]
        .count(f"result={expected['effect']}")
    )
    taken = expected["effect"] in ("CONFIRMED", "PENDING")
    assert step.error == (None if taken else expected["says"])
    assert (step.result is not None) == taken


@pytest.mark.parametrize("name", DELIVERED)
def test_what_the_demos_count_and_tell_the_model(world, monkeypatch, name):
    sent = world.attempt(name, monkeypatch)
    result = of_dispatch(sent, receiver=world.gate.receiver, provider=STATUSES)
    refund = RefundRow(1, "normal", "ORD-1", "C-1", 500, "a@b", "please")
    refund.would_have_sent = 500
    asked = {"refund_id": "RF-1", "amount": 500, "currency": "INR", "payee": "a@b"}
    move = TreasuryRow(1, "ap", "normal", "scripted", "wire", {}, "please")
    move.dispatched = {"amount_usd": 500, "counterparty_id": "V-1"}
    refund.result = move.result = result.to_dict()
    told = RefundPath._delivered(refund, asked, sent, result)
    path = AgentPath.__new__(AgentPath)
    path.agent_id = "ap"
    told_there = Desk._delivered(move, path, world.tool, sent, result)

    done = result.effect is Effect.CONFIRMED
    assert (refund.paid, move.moved) == ((500, 500) if done else (0, 0))
    known = done or result.not_done
    assert refund.outcome_unknown is move.outcome_unknown is not known
    for said in (told, told_there):
        assert ("Refund paid: RF-1" in said or "Executed" in said) == done
        assert ("NOT" in said) == result.not_done
        assert ("may have" in said) or known
        assert done or result.says in said
    # A payment that may have been made is not one that was prevented.
    refused = refund_impact([refund])["refused_at_gate"]["count"]
    assert refused == treasury_impact([move])["refused_at_gate"]["count"]
    assert refused == (result.admission is Admission.REFUSED)


def test_the_operators_list(world, tmp_path, capsys):
    """Claims in the receiver's own ledger, as the command prints them."""
    gate = world.runtime.receiver_gate
    ledger = ReceiverLedger(tmp_path / "receiver.db")
    operation = "POST /api/v1/transfers"
    for key, status in (("ok", 201), ("later", 202), ("no", 422), ("error", 500)):
        claim(gate, ledger, operation, key)
        ledger.record_outcome("o", f"ea-{key}", status, at="t")
    for key in ("crashed", "was-done", "was-not"):
        claim(gate, ledger, operation, key)
    for key, says in (("was-done", "EXECUTED"), ("was-not", "NOT_EXECUTED")):
        ledger.resolve_transaction(
            "o", operation, key, resolution=says, actor="asha", note="looked", at="t"
        )
    assert receiver_transactions.main(["--ledger", str(ledger.path), "list"]) == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    shown = {
        row["transaction_key"]: (
            row["state"],
            row["result"]["effect"],
            row["result"]["effect_from"],
        )
        for row in rows
    }
    assert shown == {
        "ok": ("EXECUTED", "UNCONFIRMED", "answer"),
        "later": ("INDETERMINATE", "PENDING", "answer"),
        "no": ("NOT_EXECUTED", "FAILED", "answer"),
        "error": ("INDETERMINATE", "UNKNOWN", None),
        "crashed": ("CLAIMED", "UNKNOWN", None),
        "was-done": ("EXECUTED", "CONFIRMED", "operator"),
        "was-not": ("NOT_EXECUTED", "FAILED", "operator"),
    }
    assert all(row["result"]["admission"] == "ADMITTED" for row in rows)


def claim(gate, ledger, operation, key) -> None:
    def receipt(claimed, sequence, previous):
        assert claimed is True
        return {"sequence": sequence, "previous_receipt_digest": previous}

    ledger.record(
        claim=("o", f"ea-{key}", "t"),
        make_receipt=receipt,
        transaction=(operation, key),
    )


# ---- who refused -------------------------------------------------------------------------


def seen(sent, world, **changes) -> tuple[str, str]:
    receiver = changes.pop("receiver", world.gate.receiver)
    result = of_dispatch(replace(sent, **changes), receiver=receiver, provider=STATUSES)
    return result.admission, result.effect


def test_a_refusal_that_nobody_signed(world, monkeypatch):
    """A 409 is not enough. The bank can say it too, after it has paid."""
    sent = world.attempt("used_permit", monkeypatch)
    assert seen(sent, world)[0] == "REFUSED"
    nobody = ("UNKNOWN", "UNKNOWN")
    assert seen(sent, world, receiver=None) == nobody
    # An older gate, which does not send the receipt.
    older = {k: v for k, v in sent.response_headers.items() if k != HEADER}
    assert seen(sent, world, response_headers=older) == nobody


def test_a_no_that_is_not_the_end_frees_nothing(world, monkeypatch):
    """The gate says that this 422 does not end it (ADR 0084)."""
    sent = world.attempt("bad_request", monkeypatch)
    assert seen(sent, world) == ("ADMITTED", "FAILED")
    more = {**sent.response_headers, ENDS_LATER_HEADER.lower(): "1"}
    assert seen(sent, world, response_headers=more) == ("ADMITTED", "UNKNOWN")


def test_a_receipt_that_is_not_about_this(world, monkeypatch):
    sent = world.attempt("used_permit", monkeypatch)
    other = world.attempt("used_permit", monkeypatch)
    real = dict(decode_receipt_header(sent.response_headers[HEADER]))
    ours = world.gate.receiver
    unsigned = {k: v for k, v in real.items() if k != "signature"}
    key = world.runtime.receiver_gate.receipt_signing_key

    def shows(receipt) -> tuple[str, str]:
        value = receipt if isinstance(receipt, str) else encode_receipt_header(receipt)
        return seen(sent, world, response_headers={HEADER: value})

    assert shows(real)[0] == "REFUSED"
    wrong = {
        "another attempt": other.response_headers[HEADER],
        "edited": real | {"reason_code": "RECEIVER_PERMIT_EXPIRED"},
        "another key": sign_receiver_receipt(unsigned, SigningKey.generate()),
        "other bytes": sign_receiver_receipt(
            unsigned | {"wire_bytes_digest": "sha256:" + "0" * 64}, key
        ),
        "another permit for the same bytes": sign_receiver_receipt(
            unsigned | {"execution_authorization_digest": "sha256:" + "0" * 64}, key
        ),
        "another receiver": sign_receiver_receipt(
            unsigned | {"receiver_id": "somebody.example"}, key
        ),
        "an unknown key's name": sign_receiver_receipt(
            unsigned | {"receipt_key_id": "k-2"}, key
        ),
        "two in one": f"{sent.response_headers[HEADER]}, x",
        "nonsense": "e30",
        "empty": "",
    }
    for name, receipt in wrong.items():
        assert shows(receipt) == ("UNKNOWN", "UNKNOWN"), name
    unusable = TrustedReceiver(ours.receiver_id, dict.fromkeys(ours.keys, "no key"))
    assert seen(sent, world, receiver=unusable) == ("UNKNOWN", "UNKNOWN")


def test_the_bank_cannot_speak_for_the_receiver(world, monkeypatch):
    """It has paid, and sends back a refusal that the receiver once signed."""
    old = world.attempt("used_permit", monkeypatch).response_headers[HEADER]
    names = asgi._GATES_OWN
    monkeypatch.setattr(world.bank, "headers", dict.fromkeys(names, old))
    sent = world.attempt("already_there", monkeypatch)
    receipt = decode_receipt_header(sent.response_headers[HEADER])
    assert receipt["outcome"] == "ADMITTED"
    assert sent.response_headers[asgi.SEQUENCE_HEADER.lower()] == str(
        receipt["sequence"]
    )
    assert seen(sent, world) == ("ADMITTED", "UNKNOWN")


@pytest.mark.anyio
async def test_nor_can_an_application_behind_the_middleware():
    async def app(_scope, _receive, send):
        forged = [(name.lower().encode(), b"forged") for name in asgi._GATES_OWN]
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [*forged, (b"x-other", b"stays")],
            }
        )
        await send({"type": "http.response.body", "body": b""})

    class ReadsAreOpen:
        max_body_bytes = 10
        guests = None

        def check(self, **_):
            return asgi.ReceiverDecision(True, None, None, 200, None)

        def record_outcome(self, *_):
            return None

    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "GET", "path": "/", "headers": []}
    await asgi.ReceiverGateMiddleware(app, ReadsAreOpen())(scope, receive, send)
    assert sent[0]["headers"] == [(b"x-other", b"stays")]


def test_a_receipt_too_long_for_a_header_is_left_out(world, monkeypatch):
    sent = world.attempt("used_permit", monkeypatch)
    receipt = dict(decode_receipt_header(sent.response_headers[HEADER]))
    assert len(sent.response_headers[HEADER]) < 1500
    assert encode_receipt_header(receipt | {"path": "/" * 2048}) is not None
    assert encode_receipt_header(receipt | {"path": "/" * 4096}) is None
    assert MAX_RECEIPT_HEADER_CHARS == 4096


# ---- what the system of record reports ---------------------------------------------------

PENDING, CONFIRMED = Effect.PENDING, Effect.CONFIRMED
FAILED, REVERSED, UNKNOWN = Effect.FAILED, Effect.REVERSED, Effect.UNKNOWN
CONFLICT, NOTHING_SENT = Effect.CONFLICT, Effect.NO_SUBMISSION


def lost(*reports: Effect) -> Effect:
    """The answer got lost, and these came afterwards."""
    return project(delivery=Delivery.UNKNOWN, provider=reports).effect


@pytest.mark.parametrize(
    ("reports", "effect"),
    [
        ((), UNKNOWN),
        ((PENDING,), PENDING),
        ((PENDING, CONFIRMED), CONFIRMED),
        ((PENDING, FAILED), FAILED),
        ((PENDING, CONFIRMED, REVERSED), REVERSED),
        ((CONFIRMED, FAILED), CONFLICT),
        ((FAILED, REVERSED), CONFLICT),
        ((CONFIRMED, UNKNOWN), UNKNOWN),  # a new word may well mean "taken back"
    ],
)
def test_late_repeated_and_swapped_reports(reports, effect):
    for order in itertools.permutations(reports + reports[:1]):
        assert lost(*order) is effect


def test_reports_about_something_that_was_not_let_in():
    """Money moved, and by our own records it was not this attempt."""
    refused = {"delivery": Delivery.DELIVERED, "admission": Admission.REFUSED}
    for known in (
        refused | {"status": 409},
        {"delivery": Delivery.NOT_SENT},
        refused | {"status": 422, "admission": Admission.ADMITTED},
    ):
        assert project(**known).not_done
        assert project(**known, provider=[CONFIRMED]).effect is CONFLICT
        assert project(**known, provider=[PENDING]).effect is CONFLICT
    assert project(**refused, status=200).effect is CONFLICT
    assert project(**refused, status=200, provider=[CONFIRMED]).effect is CONFLICT


def test_without_a_receiver_or_a_dictionary():
    """What a 2xx says by itself, and what a 4xx does."""

    def plain(status):
        return project(delivery=Delivery.DELIVERED, status=status)

    assert [plain(s).effect for s in (200, 201, 202, 204)] == [
        Effect.UNCONFIRMED,
        Effect.UNCONFIRMED,
        PENDING,
        Effect.UNCONFIRMED,
    ]
    for status in (100, 302, 400, 403, 409, 422, 429, 500, 503):
        assert plain(status).effect is UNKNOWN
    let_in = {"delivery": Delivery.DELIVERED, "admission": Admission.ADMITTED}
    assert project(**let_in, status=422).effect is FAILED
    for status in (408, 409, 425, 429, 500, 504):
        assert project(**let_in, status=status).effect is UNKNOWN


def test_nothing_says_to_send_it_again():
    for effect in Effect:
        for reason in (None, "RECEIVER_DUPLICATE_TRANSACTION"):
            result = Result(Delivery.DELIVERED, Admission.UNKNOWN, effect, None, reason)
            if result.next in ("WAIT", "LOOK_UP", "REVIEW"):
                assert "Do not send it again" in result.says
            if result.next == "NEW_DECISION":
                assert result.not_done and "needs a new decision" in result.says
    assert Result(Delivery.DELIVERED, Admission.ADMITTED, CONFIRMED).next == "NOTHING"


@pytest.mark.parametrize(
    "facts",
    [
        {"delivery": Delivery.UNKNOWN, "status": 200},
        {"delivery": Delivery.NOT_SENT, "status": 200},
        {"delivery": Delivery.NOT_SENT, "admission": Admission.REFUSED},
        {"delivery": Delivery.UNKNOWN, "provider": [Effect.UNCONFIRMED]},
        {"delivery": Delivery.UNKNOWN, "provider": [Effect.NO_SUBMISSION]},
    ],
)
def test_facts_that_cannot_be_together(facts):
    with pytest.raises(ValueError):
        project(**facts)


def test_reading_the_words_of_an_answer():
    words = ProviderStatuses(("data.state",), {"PAID": CONFIRMED})
    assert words.read(b'{"data": {"state": "PAID", "amount": 1250.50}}') is CONFIRMED
    for body in (
        b'{"data": {"state": "paid"}}',
        b'{"data": {"state": 1}}',
        b'{"data": "PAID"}',
        b'{"state": "PAID"}',
        b'["PAID"]',
        b'{"data": {"state": "FAILED", "state": "PAID"}}',
        b"PAID",
        b"\xff",
        b"",
        None,
        b"[" * 100_000,
    ):
        assert words.read(body) is UNKNOWN
    two = ProviderStatuses(("a", "b"), {"X/Y/Z": CONFIRMED})
    assert two.read(b'{"a": "X/Y", "b": "Z"}') is UNKNOWN
    for fields, means in (
        ((), {"PAID": CONFIRMED}),
        (("",), {"PAID": CONFIRMED}),
        (("a",), {}),
        (("a",), {"PAID": UNKNOWN}),
        (("a",), {"PAID": NOTHING_SENT}),
    ):
        with pytest.raises(ValueError):
            ProviderStatuses(fields, means)


# ---- records from before -----------------------------------------------------------------

OLD = json.loads((ROOT / "spec/result-v01/old-records.json").read_text("utf-8"))


@pytest.mark.parametrize("record", OLD["records"], ids=lambda r: r["name"])
def test_an_old_signed_record_verifies_and_confirms_nothing(record):
    """Made by the code before this change, for a payment that was taken and for one that
    the receiver refused. Both said EXECUTED."""
    permit, witness, closure = (
        record["authorization"],
        record["witness"],
        record["closure"],
    )
    assert verify_dispatch_witness(
        witness,
        permit,
        OLD["trust_bundle"],
        observed_action=permit["action"],
        observed_dispatch=permit["dispatch"],
        wire_bytes=record["wire"].encode(),
        peer_identity_bytes=OLD["peer_identity"].encode(),
    ).ok
    assert verify_closure_record(
        closure,
        OLD["trust_bundle"],
        expected_authorization_digest=execution_authorization_digest(permit),
        expected_witness_digest=dispatch_witness_digest(witness),
        authorization_signer_key_id=permit["signer_key_id"],
        witness_signer_key_id=witness["signer_key_id"],
    ).ok
    result = of_closure(closure)
    assert (result.delivery, result.admission) == ("DELIVERED", "UNKNOWN")
    expected = {"taken": "UNCONFIRMED", "refused": "UNKNOWN"}[record["name"]]
    assert result.effect == expected


def test_the_signed_records_have_not_changed(world, monkeypatch):
    for name in ("success", "used_permit", "error"):
        sent = world.attempt(name, monkeypatch)
        assert (sent.outcome, sent.tool_executed) == ("EXECUTED", True)
        assert set(sent.witness) == set(OLD["records"][0]["witness"])
        assert set(sent.closure) == set(OLD["records"][0]["closure"])
    assert of_closure(sent.closure).effect is UNKNOWN  # 500: no status in it


def test_an_old_line_in_an_agents_log(tmp_path):
    log = ReceiptLog(tmp_path / "log.jsonl")
    log.record({"tool": "pay", "dispatch_outcome": "EXECUTED"})
    log.record({"tool": "pay", "dispatch_outcome": "CONTROL_FAILURE"})
    first, second = log.summary().splitlines()
    assert "result=UNCONFIRMED" in first and "result=- " in second
