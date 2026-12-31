"""A real server with a bill book, for ``test_bills.py``.

The book is a stand-in that keeps the contract of ``agent_dna.bills.book``.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

from agent_dna.bills import book as contract
from agent_dna.bills.word import ask_receiver
from agent_dna.receiver.ledger import ReceiverLedger
from agent_dna.receiver.permit_header import PERMIT_HEADER, encode_permit_header
from network.receiver_kit import keygen
from network.receiver_kit.config import build_app, build_gate, settings_from_env
from tests.decide_binding import decide_json, dispatch_context_for, execution_action_for
from tests.guard_world import ORG, TEXT, World, operation, start  # noqa: F401
from tests.results_world import Bank
from tests.test_api_approval_bridge import _dispatch
from tests.test_authorize_mint_claim import _authorize_body

ACCOUNT, IFSC = "50100222333444", "HDFC0000001"
BILL = "BILL-1042"
TOKEN = "bills-" + "t" * 32
NO_BILL = "sha256:" + "0" * 64
WHOLE = {"type": "integer"}
LEFT_OUT: Any = object()

BANK = {
    "fields": {
        "bill_id": TEXT,
        "account": TEXT,
        "ifsc": TEXT,
        "paise": WHOLE,
        "currency": TEXT,
    },
    "moves": {
        "amount": "paise",
        "unit": "minor",
        "currency": "currency",
        "currencies": ["INR", "USD"],
        "to": ["account"],
        "to_kind": "bank account",
    },
    "names": {"IFSC": ["ifsc"]},
    "bill": "bill_id",
}
OPERATIONS = [
    operation("bank", destination="bank.example", **BANK),
    # Another receiver with a ledger of its own.
    operation("branch", destination="branch.example", **BANK),
    operation(  # another payment system, with its own names for everything
        "wallet",
        destination="wallet.example",
        fields={
            "to": TEXT,
            "rupees": TEXT,
            "note": {
                "type": "object",
                "properties": {"bill": TEXT},
                "additionalProperties": False,
            },
        },
        moves={
            "amount": "rupees",
            "unit": "major",
            "currencies": ["INR"],
            "to": ["to"],
            "to_kind": "beneficiary",
        },
        bill="note.bill",
    ),
    operation(
        "salary",
        destination="bank.example",
        fields={"account": TEXT, "paise": WHOLE},
        moves={
            "amount": "paise",
            "unit": "minor",
            "currencies": ["INR"],
            "to": ["account"],
            "to_kind": "bank account",
        },
        bill=False,
    ),
    operation("read", destination="bank.example", fields={"id": TEXT}, moves=False),
]


def bill(bill_id: str = BILL, **changes: Any) -> dict[str, Any]:
    return {
        "id": bill_id,
        "version": 1,
        "payable": True,
        "minor_units": 4_500_000,
        "currency": "INR",
        "to": {
            "bank account": [ACCOUNT],
            "IFSC": [IFSC],
            "beneficiary": ["bene_Asha01"],
        },
        **changes,
    }


class Book(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self) -> None:
        self.bills = {b["id"]: b for b in (bill(), bill("BILL-1043"))}
        self.heard: list[str] = []
        self.answer = lambda answer: answer  # a test may spoil it
        book = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.headers["Authorization"] != f"Bearer {TOKEN}":
                    self.send_error(401)
                    return
                assert set(asked) == {"spec", "question", "bill"}
                book.heard.append(asked["bill"])
                said = book.answer(
                    {
                        "spec": contract.ANSWER_SPEC,
                        "question": asked["question"],
                        "bill": book.bills.get(asked["bill"]),
                    }
                )
                raw = said if isinstance(said, bytes) else json.dumps(said).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *_args: object) -> None:
                return

        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, args=(0.02,), daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}/v1/firms/acme/bills"

    def correct(self, **changes: Any) -> None:
        old = self.bills[BILL]
        self.bills[BILL] = {**old, "version": old["version"] + 1, **changes}


class Payer:
    """An agent that asks and fetches its permits, over any of the routes."""

    operations = OPERATIONS

    def __init__(self, world: World, agent: str = "payer") -> None:
        self.world, self.agent = world, agent

    def as_agent(self, agent: str) -> Payer:
        return type(self)(self.world, agent)

    @staticmethod
    def request(name: str, bill_id: Any = BILL, **changes: Any) -> dict[str, Any]:
        usual = {
            "bank": {
                "bill_id": bill_id,
                "account": ACCOUNT,
                "ifsc": IFSC,
                "paise": 4_500_000,
                "currency": "INR",
            },
            "wallet": {
                "to": "bene_Asha01",
                "rupees": "45000",
                "note": {"bill": bill_id},
            },
            "salary": {"account": ACCOUNT, "paise": 4_500_000},
            "read": {"id": "1"},
        }
        request = {**usual["bank" if name == "branch" else name], **changes}
        return {k: v for k, v in request.items() if v is not LEFT_OUT}

    @classmethod
    def route(cls, name: str) -> dict[str, str]:
        where = next(o for o in cls.operations if o["operation_id"] == name)
        return {"operation": where["operation"], "destination": where["destination"]}

    def action(self, name: str, request: dict[str, Any]) -> dict[str, Any]:
        return execution_action_for(
            self.agent, f"test.{name}", request, resource="book:1", org=ORG
        )

    def ask(
        self, name: str = "bank", *args: Any, approval: Any = None, **changes: Any
    ) -> dict[str, Any]:
        body = decide_json(
            self.agent,
            f"test.{name}",
            arguments=self.request(name, *args, **changes),
            resource="book:1",
            org=ORG,
            request_id="req-1",
            dispatch_context=dispatch_context_for(**self.route(name)),
            **({} if approval is None else {"approval": approval}),
        )
        return self.world.post("/v1/decide", body, self.agent).json()

    def permit(
        self,
        answer: dict[str, Any],
        name: str = "bank",
        *args: Any,
        digest: str | None = None,
        **changes: Any,
    ) -> Any:
        record = answer["record"]
        action = self.action(name, self.request(name, *args, **changes))
        claim = answer.get("bill") or answer.get("total")
        own = claim["digest"] if claim else NO_BILL
        route = self.route(name)
        body = _authorize_body(
            record,
            wire=json.dumps(
                action["parameters"], sort_keys=True, separators=(",", ":")
            ).encode(),
            dispatch={
                **_dispatch(),
                **route,
                "credential_audience": route["destination"],
                "idempotency_key_digest": digest or own,
            },
            action=action,
        )
        body.update(agent_id=self.agent, organisation_id=ORG)
        if record["triggered_by"] == "approval":
            body["approval_artifact_digest"] = record["approval_ref"]
        for sealed_by_the_server in (
            "authority_receipt_digest",
            "state_snapshot_digest",
            "policy_bundle_digest",
            "obligations_digest",
        ):
            del body[sealed_by_the_server]
        return self.world.post("/v1/authorize", body, self.agent)

    def approve(self, name: str, **changes: Any) -> dict[str, Any]:
        action = self.action(name, self.request(name, **changes))
        return self.world.people.approve(action, request_id="req-1")

    # ---- time ------------------------------------------------------------------

    def later(self, seconds: float) -> None:
        """Every hold is that much older."""
        attempts = self.world.server.state["bills"]._attempts
        attempts._write(
            "UPDATE bill_attempts SET taken_at = taken_at - ?, "
            "held_until = held_until - ?, permit_at = permit_at - ?",
            (seconds, seconds, seconds),
        )


class BankGate:
    """The receiver kit, set up by its settings, with a bank behind it that answers what a
    test tells it. It serves on a port, as a receiver does."""

    KEY_ID = "gate-key-1"

    def __init__(self, folder: Path, database: str | None = None) -> None:
        self.folder, self.bank, self.late = folder, Bank(), timedelta(0)
        self._key, _, self.public_key = keygen.generate("receiver", folder / "gate")
        self._database = database
        self.url = ""

    @property
    def settings(self) -> dict[str, str]:
        return {
            "PV_RECEIVER_ID": "bank.example",
            "PV_RECEIVER_DESTINATIONS": "bank.example",
            "PV_RECEIVER_BILL_OPERATIONS": "POST /v1/bank; POST /v1/salary",
            "PV_TRUST_BUNDLE_FILE": str(self.folder / "PV_TRUST_BUNDLE.json"),
            "PV_RECEIPT_KEY_FILE": str(self._key),
            "PV_RECEIPT_KEY_ID": self.KEY_ID,
            "PV_LEDGER_PATH": str(self.folder / "receiver.db"),
            "PV_UPSTREAM": f"http://127.0.0.1:{self.bank.port}",
            "PV_ALLOW_HTTP_UPSTREAM": "1",
            "PV_RECEIVER_ALLOW_PLAINTEXT": "1",
            "PV_RECEIVER_REQUIRE_PRESENTER": "0",
            "PV_RECEIVER_ALLOW_NO_REVOCATION": "1",
        }

    def open(self, monkeypatch: Any) -> None:
        """After the server has written its trust bundle."""
        gate_now = self

        class Clock(datetime):
            @classmethod
            def now(cls, tz: Any = None) -> datetime:
                return datetime.now(tz) + gate_now.late

        monkeypatch.setattr("agent_dna.receiver.gate.datetime", Clock)
        settings = settings_from_env(self.settings)
        self.gate = build_gate(settings)
        if self._database:
            self.gate.ledger = ReceiverLedger(self._database)
        self._served = uvicorn.Server(
            uvicorn.Config(
                build_app(settings, self.gate),
                port=0,
                log_level="error",
                lifespan="off",
            )
        )
        threading.Thread(target=self._served.run, daemon=True).start()
        while not self._served.started:
            time.sleep(0.01)
        port = self._served.servers[0].sockets[0].getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"

    def close(self) -> None:
        if self.url:
            self._served.should_exit = True
            self.gate.ledger.close()
        self.bank.shutdown()
        self.bank.server_close()

    def send(self, permit: Any) -> httpx.Response:
        """The payment that this permit is for."""
        ea = permit.json()["authorization"]
        return httpx.post(
            self.url + ea["dispatch"]["operation"].split()[1],
            content=json.dumps(
                ea["action"]["parameters"], sort_keys=True, separators=(",", ":")
            ),
            headers={
                "Content-Type": "application/json",
                PERMIT_HEADER: encode_permit_header(ea),
            },
        )

    def ask(self, permit: Any) -> dict[str, Any]:
        return ask_receiver(self.url, permit.json()["authorization"])


@pytest.fixture
def gate(tmp_path, request):
    postgresql = "postgresql" in request.node.name
    gate = BankGate(tmp_path, request.getfixturevalue("dsn") if postgresql else None)
    yield gate
    gate.close()


@pytest.fixture
def paying(start, book_file, gate, monkeypatch):  # noqa: F811
    """A server and the gate of the bank, which know each other's keys."""
    receivers = {"bank.example": {gate.KEY_ID: gate.public_key}}
    world = start(
        operations=OPERATIONS,
        grants=("payer", "payer-2"),
        PV_BILL_BOOK_FILE=book_file(receivers),
    )
    gate.open(monkeypatch)
    return Payer(world)


@pytest.fixture
def book():
    book = Book()
    yield book
    book.shutdown()
    book.server_close()


@pytest.fixture
def book_file(book, tmp_path):
    """Write ``PV_BILL_BOOK_FILE``; a test may change what it says."""

    def _write(receivers: Any = None, **changes: Any) -> str:
        token, path = tmp_path / "bills-token", tmp_path / "bill-book.json"
        token.write_text(TOKEN + "\n")
        asks = {"url": book.url, "token_file": str(token), "timeout_seconds": 10}
        said = {"spec": contract.BOOK_SPEC, "asks": {**asks, **changes}}
        path.write_text(
            json.dumps(said if receivers is None else {**said, "receivers": receivers})
        )
        return str(path)

    return _write


@pytest.fixture
def pay(start, book_file):  # noqa: F811
    world = start(
        operations=OPERATIONS,
        grants=("payer", "payer-2"),
        PV_BILL_BOOK_FILE=book_file(),
    )
    return Payer(world)
