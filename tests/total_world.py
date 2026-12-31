"""A payment platform, a transport company and a trader on one server, with a total book, for
``test_totals.py``. The book is a stand-in that keeps the contract of ``agent_dna.bills.totals``.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from agent_dna.bills import totals as contract
from tests.bill_world import BANK as BILLED
from tests.bill_world import LEFT_OUT, TEXT, TOKEN, WHOLE, Payer, operation, start

__all__ = ["start"]  # the fixture

ORDER, TRIP, PO = "ORD-77", "TRIP-5", "PO-9"
CUSTOMER = {"upi": ["asha@upi"], "bank account": ["50100011112222"]}
CARRIER = {"bank account": ["000405060708"]}
FIELDS = {"account": TEXT, "paise": WHOLE}
TO_A_BANK = {
    "amount": "paise",
    "unit": "minor",
    "currencies": ["INR"],
    "to": ["account"],
    "to_kind": "bank account",
}
OPERATIONS = [
    operation(  # the payment company's own refund
        "refund",
        destination="bank.example",
        fields={
            "order": TEXT,
            "refund": TEXT,
            "rupees": TEXT,
            "currency": TEXT,
            "upi": TEXT,
        },
        moves={
            "amount": "rupees",
            "unit": "major",
            "currency": "currency",
            "currencies": ["INR", "USD"],
            "to": ["upi"],
            "to_kind": "upi",
        },
        total={"of": "order", "id": "order", "part": "refund"},
    ),
    operation(  # when that fails, somebody sends it by bank transfer
        "transfer",
        destination="bank.example",
        fields={
            **FIELDS,
            "why": {
                "type": "object",
                "properties": {"order": TEXT},
                "additionalProperties": False,
            },
        }
        | {"reference": TEXT},
        moves=TO_A_BANK,
        total={"of": "order", "id": "why.order", "part": "reference"},
    ),
    operation(  # an advance, the balance, and what else belongs to the trip
        "freight",
        destination="bank.example",
        fields={**FIELDS, "trip": TEXT, "slip": TEXT},
        moves=TO_A_BANK,
        total={"of": "trip", "id": "trip", "part": "slip"},
    ),
]
WITH_BILLS = [
    operation(
        "bank",
        destination="bank.example",
        **{**BILLED, "fields": {**BILLED["fields"], "po": TEXT}},
        total={"of": "purchase-order", "id": "po"},
    )
]


def total(total_id: str, minor_units: int, to: Any, **changes: Any) -> dict[str, Any]:
    return {
        "id": total_id,
        "version": 1,
        "payable": True,
        "minor_units": minor_units,
        "currency": "INR",
        "to": to,
        "out": [],
        **changes,
    }


class Totals(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self) -> None:
        self.known = {
            ("order", ORDER): total(ORDER, 10_000_00, CUSTOMER),
            ("trip", TRIP): total(TRIP, 80_000_00, CARRIER),
        }
        self.heard: list[tuple[str, str]] = []
        self.find = self.known.get  # a book may be careless with spellings
        self.answer = lambda answer: answer  # a test may spoil it
        book = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.headers["Authorization"] != f"Bearer {TOKEN}":
                    self.send_error(401)
                    return
                assert set(asked) == {"spec", "question", "of", "id"}
                about = (asked["of"], asked["id"])
                book.heard.append(about)
                said = book.answer(
                    {
                        "spec": contract.ANSWER_SPEC,
                        "question": asked["question"],
                        "total": book.find(about),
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

    def change(self, about: tuple[str, str] = ("order", ORDER), **changes: Any) -> None:
        old = self.known[about]
        self.known[about] = {**old, "version": old["version"] + 1, **changes}

    def goes_out(self, part: str, rupees: int) -> None:
        """Somebody refunds it on the payment company's dashboard."""
        order = self.known["order", ORDER]
        out = [*order["out"], {"part": part, "minor_units": rupees * 100}]
        self.known["order", ORDER] = {**order, "out": out}


class Desk(Payer):
    """An agent that refunds, or pays freight."""

    operations = [*OPERATIONS, *WITH_BILLS]

    @staticmethod
    def request(name: str, part: Any = "RF-1", **changes: Any) -> dict[str, Any]:
        usual: dict[str, dict[str, Any]] = {
            "refund": {
                "order": ORDER,
                "refund": part,
                "rupees": "6000",
                "currency": "INR",
                "upi": "asha@upi",
            },
            "transfer": {
                "account": "50100011112222",
                "paise": 6_000_00,
                "why": {"order": ORDER},
                "reference": part,
            },
            "freight": {
                "account": "000405060708",
                "paise": 32_000_00,
                "trip": TRIP,
                "slip": part,
            },
            "bank": {**Payer.request("bank", part), "po": PO},
        }
        request = {**usual[name], **changes}
        return {k: v for k, v in request.items() if v is not LEFT_OUT}


@pytest.fixture
def totals():
    book = Totals()
    yield book
    book.shutdown()
    book.server_close()


@pytest.fixture
def total_file(totals, tmp_path):
    """Write ``PV_TOTAL_BOOK_FILE``; a test may change what it says."""

    def _write(receivers: Any = None, **changes: Any) -> str:
        token, path = tmp_path / "totals-token", tmp_path / "total-book.json"
        token.write_text(TOKEN + "\n")
        url = f"http://127.0.0.1:{totals.server_port}/v1/totals"
        asks = {"url": url, "token_file": str(token), "timeout_seconds": 10, **changes}
        said: dict[str, Any] = {"spec": contract.TOTAL_BOOK_SPEC, "asks": asks}
        if receivers is not None:
            said["receivers"] = receivers
        path.write_text(json.dumps(said))
        return str(path)

    return _write


@pytest.fixture
def desk(start, total_file):  # noqa: F811
    world = start(
        operations=OPERATIONS,
        grants=("payer", "payer-2"),
        PV_TOTAL_BOOK_FILE=total_file(),
    )
    return Desk(world)
