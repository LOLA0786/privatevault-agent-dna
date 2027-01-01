"""``pv statements bring``: another company takes a statement to the gate that pays, and
believes only what that gate has signed (ADR 0085, rule 5)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from nacl.signing import SigningKey
from starlette.testclient import TestClient

from agent_dna.authority_v01 import encode_public_key, sign_document
from agent_dna.bills.word import WordRefusedError, bring_statement
from agent_dna.cli import main as pv
from agent_dna.receiver.asgi import ReceiverGateProxy
from tests.receiver._world import NOW, RECEIVER
from tests.receiver.test_receiver_statements import Loan, says

KEY_ID = "bank-receiver-01"


class Wire(ThreadingHTTPServer):
    """Between the two companies. It may change what it carries."""

    daemon_threads = True

    def __init__(self, gate: Any) -> None:
        self.client = TestClient(ReceiverGateProxy(gate, "https://bank.example"))
        self.out = lambda body: body
        self.back = lambda answer: answer
        wire = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"]))
                said = wire.client.post(self.path, content=wire.out(body))
                answer = wire.back(said.json())
                raw = (
                    answer if isinstance(answer, bytes) else json.dumps(answer).encode()
                )
                self.send_response(said.status_code)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *_: Any) -> None:
                return

        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, args=(0.02,), daemon=True).start()


@pytest.fixture
def gate(tmp_path):
    return Loan(tmp_path)


@pytest.fixture
def wire(gate):
    between = Wire(gate.gate)
    yield between
    between.shutdown()
    between.server_close()


@pytest.fixture
def bring(gate, wire):
    def _bring(document: Any, **changes: Any) -> dict[str, Any]:
        known = {"receiver_id": RECEIVER, "keys": gate.published_keys, **changes}
        return bring_statement(
            f"http://127.0.0.1:{wire.server_port}", document, **known
        )

    return _bring


def now(rupees: float = 800_000, **changes: Any) -> dict[str, Any]:
    from datetime import datetime, timedelta

    ago = timedelta(seconds=changes.pop("ago", 0))
    return says(rupees, **{"now": datetime.now(NOW.tzinfo) - ago, **changes})


def test_the_gate_says_what_it_means_for_the_payments(bring):
    yes = now(ago=5)
    assert bring(yes)["reason_code"] == "RECEIVER_STATEMENT_KEPT"
    assert bring(now(0))["reason_code"] == "RECEIVER_STATEMENT_KEPT"
    assert bring(yes)["reason_code"] == "RECEIVER_STATEMENT_OLD"


def test_an_answer_of_somebody_else_is_no_answer(gate, bring):
    stranger = {KEY_ID: encode_public_key(SigningKey.generate())}
    for changes, words in (
        ({"keys": stranger}, "signature is not the receiver's"),
        ({"keys": {"other": gate.gate.receipt_public_key}}, "no known key"),
        ({"receiver_id": "another.example"}, "no known key of another.example"),
    ):
        with pytest.raises(WordRefusedError, match=words):
            bring(now(0), **changes)


def test_the_wire_says_that_it_arrived(gate, wire, bring):
    """It keeps the no to itself, and hands back something that the gate has signed."""
    before = bring(now(ago=9))
    wire.back = lambda _answer: before
    with pytest.raises(WordRefusedError, match="signed that for something else"):
        bring(now(0))
    wire.back = lambda answer: answer
    wire.out = lambda _body: json.dumps({"statement": now(ago=7)}).encode()
    with pytest.raises(WordRefusedError, match="signed that for something else"):
        bring(now(0))


def test_the_words_are_those_that_were_signed(gate, wire, bring):
    gate.gate.take_statement(json.dumps({"statement": now(0)}).encode())
    wire.back = lambda answer: {**answer, "reason_code": "RECEIVER_STATEMENT_KEPT"}
    assert bring(now(ago=5))["reason_code"] == "RECEIVER_STATEMENT_OLD"

    def signed_again(answer: dict[str, Any]) -> dict[str, Any]:
        receipt = {k: v for k, v in answer["receipt"].items() if k != "signature"}
        receipt["reason_code"] = "RECEIVER_STATEMENT_KEPT"
        forged = sign_document(
            receipt, SigningKey.generate(), signature_field="signature"
        )
        return {**answer, "receipt": forged}

    wire.back = signed_again
    with pytest.raises(WordRefusedError, match="signature is not the receiver's"):
        bring(now(ago=4))


def test_a_receipt_of_a_payment_is_no_answer(gate, wire, bring):
    """The gate has signed it, and not for a statement."""
    paid = gate.pay()
    wire.back = lambda answer: {**answer, "receipt": paid.receipt}
    with pytest.raises(WordRefusedError, match="signed that for something else"):
        bring(now(0))


def test_the_gate_does_not_take_it(gate, wire, bring):
    with pytest.raises(
        WordRefusedError, match="the gate does not take it: .*signature"
    ):
        bring({**now(), "minor_units": 1})
    gate.gate.statements = None
    with pytest.raises(WordRefusedError, match="the gate has signed nothing"):
        bring(now())


@pytest.mark.parametrize("answer", [b"", b"[]", b"<html>", {}, {"receipt": 1}])
def test_what_answers_is_no_gate(wire, bring, answer):
    wire.back = lambda _answer: answer
    with pytest.raises((WordRefusedError, ValueError)):
        bring(now(0))


# ---- as a command ----------------------------------------------------------------


@pytest.fixture
def typed(gate, wire, tmp_path, capsys):
    def _typed(document: Any, **changes: str) -> tuple[int, str]:
        file = tmp_path / "said.json"
        file.write_text(json.dumps(document))
        flags = {
            "file": str(file),
            "gate": f"http://127.0.0.1:{wire.server_port}",
            "receiver": RECEIVER,
            "receiver-key": f"{KEY_ID}={gate.gate.receipt_public_key}",
            **changes,
        }
        code = pv(
            [
                "statements",
                "bring",
                *(x for k, v in flags.items() for x in (f"--{k}", v)),
            ]
        )
        said = capsys.readouterr()
        return code, said.out + said.err

    return _typed


def test_the_command(typed, tmp_path):
    receipt = tmp_path / "receipt.json"
    code, said = typed({"statement": now(ago=5)}, receipt=str(receipt))
    assert (code, said) == (
        0,
        "RECEIVER_STATEMENT_KEPT: it counts for loan LN-88; nothing has been paid\n",
    )
    assert json.loads(receipt.read_text())["reason_code"] == "RECEIVER_STATEMENT_KEPT"
    typed({"statement": now(0)})
    code, said = typed({"statement": now(ago=5)})
    assert code == 1 and "has signed a newer one about loan LN-88" in said


@pytest.mark.parametrize(
    ("document", "changes", "words"),
    [
        ([], {}, "is not what pv statements say writes"),
        ({"statement": {}}, {}, "the gate does not take it"),
        (None, {"file": "/nowhere"}, "No such file"),
        (None, {"gate": "http://bank.example"}, "http only to this same computer"),
        (None, {"gate": "http://127.0.0.1:1"}, "refused"),
        (None, {"receiver-key": "k"}, "no known key"),
        (None, {"ca": "/nowhere"}, "No such file"),
    ],
)
def test_what_goes_wrong_is_said_and_counts_as_not_arrived(
    typed, document, changes, words
):
    said = {"statement": now()} if document is None else document
    code, text = typed(said, **changes)
    assert code == 2 and words.lower() in text.lower()
