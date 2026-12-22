"""Staging and production command runners behind the unmodified receiver gate.

Each environment has its own receiver id, address, receipt key and ledger, and
an operator rule for what may run there. The permits come from the receiver
lab's test issuer: real signatures, synthetic decisions.
"""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import threading
from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from nacl.signing import SigningKey

from agent_dna.receiver.asgi import ReceiverGateProxy
from agent_dna.receiver.gate import ReceiverGate
from agent_dna.receiver.ledger import ReceiverLedger
from agent_dna.receiver.permit_header import PERMIT_HEADER, encode_permit_header
from agent_dna.revocation_list import RevocationListCache
from demos.receiver_lab.fixture import Issuer, wire
from demos.receiver_lab.profiles import ORG, Intent
from demos.receiver_lab.service import serving
from tests.receiver._pki import Pki

# What each environment's operator lets run there. It can only refuse: a
# permit is still needed for everything on the list.
ALLOWED = {
    "staging": frozenset({"restart", "wipe"}),
    "production": frozenset({"restart"}),
}
CLIENTS = ("deploy-agent", "other-agent")


class CommandRunner(ThreadingHTTPServer):
    """A mock. It writes down what it was asked to run and runs nothing."""

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Record)
        self.ran: list[dict[str, Any]] = []
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.shutdown()
        self.server_close()


class _Record(BaseHTTPRequestHandler):
    server: CommandRunner

    def do_POST(self) -> None:  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.ran.append({"path": self.path, **body})
        answer = b'{"recorded": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *args: object) -> None:
        pass


def command(
    environment: str, verb: str, service: str, client: str = CLIENTS[0]
) -> Intent:
    return Intent(
        client,
        f"commands.{verb}",
        f"{environment}/{service}",
        f"/commands/{verb}",
        {"environment": environment, "service": service, "change": "CHG-1042"},
    )


def scope_rule(environment: str) -> Any:
    def check(action: Mapping[str, Any], dispatch: Mapping[str, Any]) -> str | None:
        if action["parameters"].get("environment") != environment:
            return "the command names another environment"
        verb = str(dispatch["operation"]).removeprefix("POST /commands/")
        if verb not in ALLOWED[environment]:
            return f"{verb} is not allowed in {environment}"
        return None

    return check


@dataclass
class Environment:
    name: str
    origin: str
    issuer: Issuer
    gate: ReceiverGate
    revoked: RevocationListCache
    runner: CommandRunner
    pki: Pki
    leaves: dict[str, Any]

    @property
    def audience(self) -> str:
        return self.gate.receiver_id

    def permit(self, intent: Intent, **options: Any) -> dict[str, Any]:
        """A permit for this environment, unless ``audience`` says otherwise."""
        return self.issuer.mint(intent, **({"audience": self.audience} | options))

    def forward(
        self,
        intent: Intent,
        permit: Mapping[str, Any] | None,
        *,
        client: str = CLIENTS[0],
    ) -> tuple[int, str | None]:
        """A careless forwarder: sends any command here with any permit it was
        handed. All it has is its own client certificate."""
        context = ssl.create_default_context(cafile=str(self.pki.ca_cert))
        leaf = self.leaves[client]
        context.load_cert_chain(str(leaf.cert), str(leaf.key))
        headers = {"Content-Type": "application/json"}
        if permit is not None:
            headers[PERMIT_HEADER] = encode_permit_header(permit)
        host = self.origin.removeprefix("https://")
        connection = http.client.HTTPSConnection(host, context=context, timeout=10)
        try:
            connection.request(
                "POST", intent.path, body=wire(intent.body), headers=headers
            )
            answer = connection.getresponse()
            return answer.status, json.loads(answer.read()).get("reason_code")
        finally:
            connection.close()

    def around_the_gate(self, intent: Intent) -> int:
        """The same command sent straight to the runner's own port."""
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.runner.server_address[1], timeout=10
        )
        try:
            connection.request("POST", intent.path, body=wire(intent.body))
            return connection.getresponse().status
        finally:
            connection.close()


@contextmanager
def environments(root: Path) -> Iterator[dict[str, Environment]]:
    """Staging and production, one issuer, everything else separate."""
    pki = Pki(root / "pki")
    leaves = {name: pki.leaf(name) for name in CLIENTS}
    key = SigningKey.generate()
    made: dict[str, Environment] = {}
    bundle: dict[str, Any] | None = None
    with ExitStack() as stack:
        for name in ALLOWED:
            cert = pki.leaf(name, server=True)
            sock = stack.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            origin = f"https://127.0.0.1:{sock.getsockname()[1]}"
            issuer = Issuer(origin, cert, leaves, key=key)
            # One issuer publishes one bundle. Its pinned_at is a time, so two
            # built a second apart would be two different bundles.
            issuer.bundle = bundle = bundle or issuer.bundle
            revoked = RevocationListCache(issuer.bundle)
            revoked.update(issuer.revocations())
            ledger = ReceiverLedger(root / f"{name}.db")
            stack.callback(ledger.close)
            gate = ReceiverGate(
                receiver_id=f"{name}.commands.{ORG}",
                destinations=frozenset({origin}),
                trust_bundle=issuer.bundle,
                ledger=ledger,
                receipt_signing_key=SigningKey.generate(),
                receipt_key_id=f"{name}-receipts",
                require_presenter=True,
                revocations=revoked,
                local_checks=(scope_rule(name),),
            )
            runner = CommandRunner()
            stack.callback(runner.stop)
            upstream = f"http://127.0.0.1:{runner.server_address[1]}"
            proxy = ReceiverGateProxy(gate, upstream, allow_http_upstream=True)
            stack.enter_context(serving(proxy, sock, cert, pki.ca_cert))
            made[name] = Environment(
                name, origin, issuer, gate, revoked, runner, pki, leaves
            )
        yield made
