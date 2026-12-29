"""One payment through the real gate, and a system of record behind it that answers what a
test tells it to. For tests only.
"""

from __future__ import annotations

import itertools
import json
import socket
import struct
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from agent_dna.connector.adapters.exact_byte_http import ExactByteDispatchResult
from agent_dna.results import Effect, ProviderStatuses
from agents.core.gate import PermitBundle, wire_for
from agents.core.harness import Harness, Runtime
from agents.core.transport import AsgiSidecarSession
from agents.personas.finance_ops import tools as finance

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = json.loads((ROOT / "spec/result-v01/cases.json").read_text("utf-8"))
CASES = {case["name"]: case for case in GOLDEN["cases"]}
STATUSES = ProviderStatuses(
    tuple(GOLDEN["statuses"]["fields"]),
    {words: Effect(means) for words, means in GOLDEN["statuses"]["means"].items()},
)
HANG_UP = None


class _Handler(BaseHTTPRequestHandler):
    server: Bank

    def log_message(self, *_: Any) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler name
        self._send(200, {"ok": True})

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler name
        body = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
        self.server.posts.append(json.loads(body))
        status, answer = self.server.answer
        if status is HANG_UP:
            # A reset, not an orderly end: the bank died after it had the request.
            option = struct.pack("ii", 1, 0)
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, option)
            self.close_connection = True
            return
        self._send(status, answer)

    def _send(self, status: int, answer: Any) -> None:
        body = answer if isinstance(answer, str) else json.dumps(answer)
        self.send_response(status)
        for name, value in self.server.headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())


class Bank(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int = 0) -> None:
        super().__init__(("127.0.0.1", port), _Handler)
        self.answer: tuple[int | None, Any] = (200, {})
        self.headers: dict[str, str] = {}
        self.posts: list[Any] = []
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    def seen(self) -> list[Any]:
        return self.posts


class ResultsWorld:
    def __init__(self, runtime: Runtime) -> None:
        self.runtime, self.gate = runtime, runtime.gate
        self.bank: Bank = runtime.upstream  # type: ignore[assignment]
        self.tool = runtime.registry.get("create_payment_instruction")
        self._numbers = itertools.count(1)

    def permit(self) -> tuple[PermitBundle, dict[str, Any]]:
        arguments = finance.payment_arguments("INV-1001")
        arguments |= {"invoice_id": f"INV-{next(self._numbers)}", "amount": 1}
        decided = self.gate.decide(self.tool, arguments)
        assert decided.allowed, decided.reason
        return self.gate.mint(decided, self.tool, arguments), arguments

    def present(self, permit: PermitBundle, arguments: dict[str, Any]) -> Any:
        """Straight to the gate, without the sidecar."""
        return self.runtime.receiver.post(
            "/api/v1/transfers",
            content=wire_for(arguments),
            headers={
                "X-PV-Execution-Authorization": permit.header,
                "Content-Type": "application/json",
            },
        )

    def attempt(self, name: str, monkeypatch: Any) -> ExactByteDispatchResult:
        """The golden case ``name``, made to happen."""
        case = CASES[name]
        permit, arguments = self.permit()
        self.bank.answer = (200, {})
        with monkeypatch.context() as patch:
            if case["answer"] == "used_permit":
                assert self.present(permit, arguments).status_code == 200
            elif case["answer"] == "its_own_rules":
                refuses = (lambda *_: "not on a Sunday",)
                patch.setattr(self.runtime.receiver_gate, "local_checks", refuses)
            elif case["answer"] == "lost":
                patch.setattr(AsgiSidecarSession, "write", _arrives_and_is_lost)
            elif case["answer"] == "not_sent":
                arguments = arguments | {"amount": 999}
            else:
                self.bank.answer = (case["answer"], case["body"])
            return self.gate.dispatch(permit, self.tool, arguments)


_write = AsgiSidecarSession.write


def _arrives_and_is_lost(self: AsgiSidecarSession, wire: bytes, **more: Any) -> Any:
    _write(self, wire, **more)
    raise TimeoutError("read timed out after the request was sent")


@contextmanager
def results_world(folder: Path) -> Iterator[ResultsWorld]:
    pay = replace(
        finance.PAY_TOOL, receiver=replace(finance.PAYMENTS, statuses=STATUSES)
    )
    tools = [pay if tool is finance.PAY_TOOL else tool for tool in finance.TOOLS]
    persona = ROOT / "agents/personas/finance_ops/persona.yaml"
    with Harness.start(persona, folder, tools=tools, upstream_factory=Bank) as runtime:
        yield ResultsWorld(runtime)


__all__ = [
    "CASES",
    "HANG_UP",
    "ROOT",
    "STATUSES",
    "Bank",
    "ResultsWorld",
    "results_world",
]
