"""A real server with a bill book, for ``test_bills.py``.

The book is a stand-in that keeps the contract of ``agent_dna.bills.book``.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from agent_dna.bills import book as contract
from tests.decide_binding import decide_json, dispatch_context_for, execution_action_for
from tests.guard_world import ORG, TEXT, World, operation, start  # noqa: F401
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

    def __init__(self, world: World, agent: str = "payer") -> None:
        self.world, self.agent = world, agent

    def as_agent(self, agent: str) -> Payer:
        return Payer(self.world, agent)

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

    @staticmethod
    def route(name: str) -> dict[str, str]:
        where = next(o for o in OPERATIONS if o["operation_id"] == name)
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
        own = answer["bill"]["digest"] if answer.get("bill") else NO_BILL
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


@pytest.fixture
def book():
    book = Book()
    yield book
    book.shutdown()
    book.server_close()


@pytest.fixture
def book_file(book, tmp_path):
    """Write ``PV_BILL_BOOK_FILE``; a test may change what it says."""

    def _write(**changes: Any) -> str:
        token, path = tmp_path / "bills-token", tmp_path / "bill-book.json"
        token.write_text(TOKEN + "\n")
        asks = {"url": book.url, "token_file": str(token), "timeout_seconds": 10}
        path.write_text(
            json.dumps({"spec": contract.BOOK_SPEC, "asks": {**asks, **changes}})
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
