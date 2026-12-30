"""ADR 0084, step 1: "received" is not "done", and an unclear no is not a no.

The numbers are those of the attacks in the ADR.
"""

from __future__ import annotations

import json
import threading
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from starlette.testclient import TestClient

from agent_dna.receiver import gate as g
from agent_dna.receiver.asgi import ReceiverGateMiddleware, ReceiverGateProxy
from agent_dna.receiver.ledger import ReceiverLedger
from agent_dna.receiver.permit_header import PERMIT_HEADER, encode_permit_header
from agent_dna.receiver.receipts import ENDS_LATER_HEADER, RECEIVER_NOT_EXECUTED
from agent_dna.receiver.transactions import (
    EXECUTED,
    INDETERMINATE,
    NOT_EXECUTED,
    NOT_EXECUTED_STATUSES,
)
from agent_dna.results import of_transaction
from tests.pg_support import requires_pg

from ._world import NOW, OPERATION, ORG, PARAMETERS, wire_for
from .test_receiver_bills import BILL, OTHER, Bills

COMPANY = OPERATION  # the payment company's route
BANK = OTHER  # answers for good
ANSWERS = [200, 201, 202, 302, 409, 429, 500, None, *sorted(NOT_EXECUTED_STATUSES)]
PAYS = {"bill_operations": frozenset({COMPANY, BANK})}
LATER = {**PAYS, "ends_later": frozenset({COMPANY})}


@pytest.fixture(params=["sqlite", pytest.param("postgresql", marks=requires_pg)])
def ledger(request, tmp_path):
    shared = request.param == "postgresql"
    ledger = ReceiverLedger(
        request.getfixturevalue("dsn") if shared else tmp_path / "receiver.db"
    )
    yield ledger
    if shared:
        ledger.close()


def says(w: Bills, to: str) -> None:
    w.ledger.resolve_transaction(
        ORG, "bill", BILL, resolution=to, actor="ops: a.kumar", note="looked", at="t"
    )


def shown(w: Bills) -> tuple[Any, ...]:
    (row,) = w.ledger.transactions()
    result = of_transaction(row)
    return row["state"], result.effect, result.effect_from


# ---- 1: received, and then it failed ---------------------------------------------


@pytest.mark.parametrize("kind", [PAYS, LATER])
def test_received_is_not_done(tmp_path, ledger, kind):
    w = Bills(tmp_path, ledger, **kind)
    first = w.bill_permit()
    assert w.gate.record_outcome(w.send(first), 202) == INDETERMINATE
    assert shown(w) == (INDETERMINATE, "PENDING", "answer")
    assert w.ask(first)["word"] is None
    assert w.send(w.bill_permit()).reason_code == g.RECEIVER_BILL_TAKEN
    assert len(w.ledger.transactions(open_only=True)) == 1
    says(w, NOT_EXECUTED)
    assert w.ask(first)["word"] == RECEIVER_NOT_EXECUTED
    assert shown(w) == (NOT_EXECUTED, "FAILED", "operator")
    assert w.send(w.bill_permit()).admitted


# ---- no HTTP status is the end of it ---------------------------------------------


@pytest.mark.parametrize("status", ANSWERS)
def test_no_status_ends_what_ends_later(tmp_path, ledger, status):
    w = Bills(tmp_path, ledger, **LATER)
    first = w.bill_permit()
    assert w.gate.record_outcome(w.send(first), status) == INDETERMINATE
    assert w.ask(first)["word"] is None
    for route in (COMPANY, BANK):
        again = w.send(w.bill_permit(operation=route))
        assert again.reason_code == g.RECEIVER_BILL_TAKEN
    # Nobody is told that it is done, or that it is not.
    assert shown(w)[1] in ("UNCONFIRMED", "PENDING", "UNKNOWN")
    says(w, EXECUTED)
    assert shown(w) == (EXECUTED, "CONFIRMED", "operator")


@pytest.mark.parametrize(("status", "ends"), [(200, EXECUTED), (422, NOT_EXECUTED)])
def test_the_other_routes_stay_as_they_were(tmp_path, ledger, status, ends):
    w = Bills(tmp_path, ledger, **LATER)
    let_in = w.send(w.bill_permit(operation=BANK))
    assert w.gate.record_outcome(let_in, status) == ends
    assert w.send(w.bill_permit()).admitted is (ends == NOT_EXECUTED)


def test_the_number_in_the_request_is_held_too(tmp_path, ledger):
    w = Bills(
        tmp_path,
        ledger,
        transaction_keys={COMPANY: "ref"},
        ends_later=frozenset({COMPANY}),
    )
    body = {**PARAMETERS, "ref": "INV-1"}
    assert w.gate.record_outcome(w.send(w.permit(parameters=body)), 400)
    again = w.send(w.permit(parameters=body))
    assert again.reason_code == g.RECEIVER_DUPLICATE_TRANSACTION


def test_a_new_permit_after_a_persons_word_starts_afresh(tmp_path, ledger):
    """The person's word was about the first one, not about the second."""
    w = Bills(tmp_path, ledger, **LATER)
    w.gate.record_outcome(w.send(w.bill_permit()), 202)
    says(w, NOT_EXECUTED)
    w.gate.record_outcome(w.send(w.bill_permit()), 202)
    assert shown(w) == (INDETERMINATE, "PENDING", "answer")


def test_it_needs_something_to_hold(tmp_path):
    for wrong in ("POST /v1/nothing-is-claimed-here", "/v1/pay", "GET /v1/bills"):
        with pytest.raises(ValueError, match="an operation that ends later"):
            Bills(tmp_path, **PAYS, ends_later=frozenset({wrong}))


# ---- 2: something between us and the company sends it twice ----------------------


class Company(ThreadingHTTPServer):
    """Pays each transfer ID once. A second request with the same one is a 400."""

    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Company)
        self.paid: list[str] = []
        threading.Thread(target=self.serve_forever, daemon=True).start()


class Relay(ThreadingHTTPServer):
    """A load balancer that lost the first answer and sent the request once more."""

    daemon_threads = True

    def __init__(self, company: Company) -> None:
        super().__init__(("127.0.0.1", 0), _Relay)
        self.company = company
        threading.Thread(target=self.serve_forever, daemon=True).start()


class _Quiet(BaseHTTPRequestHandler):
    def log_message(self, *_: Any) -> None:
        return

    def body(self) -> bytes:
        return self.rfile.read(int(self.headers["Content-Length"]))

    def answer(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Company(_Quiet):
    server: Company

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler name
        transfer = json.loads(self.body())["transfer_id"]
        if transfer in self.server.paid:
            self.answer(400, b'{"message": "transfer_id already exists"}')
            return
        self.server.paid.append(transfer)
        self.answer(200, b'{"status": "RECEIVED"}')


class _Relay(_Quiet):
    server: Relay

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler name
        body = self.body()
        for _ in range(2):
            company = HTTPConnection(*self.server.company.server_address)
            company.request("POST", self.path, body)
            last = company.getresponse()
            status, said = last.status, last.read()
        self.answer(status, said)


@pytest.mark.parametrize(("kind", "paid"), [(LATER, ["T1"]), (PAYS, ["T1", "T2"])])
def test_a_double_send_on_the_way_is_no_second_payment(tmp_path, kind, paid):
    """Undeclared, the 400 frees the bill, and it is paid twice. That is why a route to a
    payment company has to be declared."""
    w, company = Bills(tmp_path, **kind), Company()
    relay = Relay(company)
    url = f"http://127.0.0.1:{relay.server_address[1]}"
    client = TestClient(ReceiverGateProxy(_on_time(w), url, allow_http_upstream=True))
    for transfer in ("T1", "T2"):
        _pay(client, w, transfer)
    assert company.paid == paid
    relay.shutdown()
    company.shutdown()


def _on_time(w: Bills) -> Any:
    """The gate of ``w`` at the time of its permits."""
    check = w.gate.check
    w.gate.check = lambda **how: check(**{**how, "received_at": NOW})  # type: ignore[method-assign]
    return w.gate


def _pay(client: TestClient, w: Bills, transfer: str) -> Any:
    body = {**PARAMETERS, "transfer_id": transfer}
    permit = w.bill_permit(parameters=body)
    return client.post(
        COMPANY.split()[1],
        headers={
            PERMIT_HEADER: encode_permit_header(permit),
            "Content-Type": "application/json",
        },
        content=wire_for(body),
    )


# ---- what the caller is told -----------------------------------------------------


@pytest.mark.parametrize("shape", ["proxy", "middleware"])
@pytest.mark.parametrize("kind", [PAYS, LATER])
def test_the_answer_says_that_it_is_not_the_end(tmp_path, shape, kind):
    w, company = Bills(tmp_path, **kind), Company()
    company.paid.append("T1")

    async def app(_scope: Any, _receive: Any, send: Any) -> None:
        forged = (ENDS_LATER_HEADER.lower().encode(), b"no")
        await send({"type": "http.response.start", "status": 400, "headers": [forged]})
        await send({"type": "http.response.body", "body": b"{}"})

    gated = (
        ReceiverGateProxy(
            _on_time(w),
            f"http://127.0.0.1:{company.server_address[1]}",
            allow_http_upstream=True,
        )
        if shape == "proxy"
        else ReceiverGateMiddleware(app, _on_time(w))
    )
    client = TestClient(gated)
    said = _pay(client, w, "T1")
    assert said.status_code == 400
    assert said.headers.get(ENDS_LATER_HEADER) == ("1" if kind is LATER else None)
    assert shown(w)[0] == (INDETERMINATE if kind is LATER else NOT_EXECUTED)
    company.shutdown()


# ---- a ledger from before --------------------------------------------------------


def test_an_old_202_is_not_a_persons_word(tmp_path, ledger):
    """Before, 202 closed a claim as done. Nobody has looked at it, and it says so."""
    w = Bills(tmp_path, ledger, **PAYS)
    w.gate.record_outcome(w.send(w.bill_permit()), 202)
    with ledger._session() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("UPDATE receiver_transactions SET state = 'EXECUTED'")
        conn.commit()
    assert shown(w) == (EXECUTED, "PENDING", "answer")
