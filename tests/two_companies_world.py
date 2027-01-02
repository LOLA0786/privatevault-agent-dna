"""Two companies, each with its own decision server, its own gate, its own database, keys,
certificates, books and bank. Each server and gate is a process of its own.

Between them go signed statements and a client certificate. Neither has an API key of the
other, and no database has anything of both.
"""

from __future__ import annotations

import json
import os
import random
import socket
import ssl
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from nacl.signing import SigningKey

from agent_dna.apikeys import generate_key
from agent_dna.authority_v01 import CANONICALIZATION, TRUST_SPEC, encode_public_key
from agent_dna.bills.statements import ROLES_SPEC, make_statement
from agent_dna.bills.totals import TOTAL_BOOK_SPEC
from agent_dna.execution_v01 import sign_execution_authorization
from agent_dna.money import Money
from agent_dna.presenter_identity import (
    PRESENTER_BUNDLE_SPEC,
    certificate_der_from_pem,
    presenter_identity_digest,
)
from agent_dna.receiver.permit_header import PERMIT_HEADER, encode_permit_header
from network.receiver_kit import keygen
from tests.decide_binding import decide_json, dispatch_context_for, execution_action_for
from tests.guard_world import TEXT, operation
from tests.receiver._pki import Pki
from tests.results_world import Bank
from tests.test_api_approval_bridge import _dispatch
from tests.test_authorize_mint_claim import _authorize_body
from tests.total_world import TOKEN, Totals, total

ROOT = Path(__file__).resolve().parents[1]
AGENT = "pay-agent"
SEALED_BY_THE_SERVER = (
    "authority_receipt_digest",
    "state_snapshot_digest",
    "policy_bundle_digest",
    "obligations_digest",
)


def _free_port() -> int:
    """Below those that the system gives to outgoing connections. One of these could be gone
    before the server has started."""
    while True:
        port = random.randint(20_000, 30_000)
        with socket.socket() as free:
            try:
                free.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port


def _wire(parameters: Any) -> bytes:
    return json.dumps(parameters, sort_keys=True, separators=(",", ":")).encode()


class Company:
    """``share`` is what its own book says that it pays for the ``thing``, and ``to`` whom.
    ``role`` is what the other company calls it."""

    def __init__(
        self,
        folder: Path,
        role: str,
        *,
        thing: tuple[str, str],
        share: int,
        to: str,
        waits_for: str,
    ) -> None:
        folder.mkdir()
        self.folder, self.role, self.thing = folder, role, thing
        self.name, self.receiver = f"{role}.example", f"pay.{role}.example"
        self.share, self.to, self.waits_for = share, to, waits_for
        self.speaker, self.voice = f"{role}-desk", SigningKey.generate()
        self.signer = SigningKey.generate()
        self.book, self.bank = Totals(), Bank()
        account = {"bank account": [to]}
        self.book.known = {thing: total(thing[1], share * 100, account)}
        self.book.find = self.book.known.get
        self._processes: list[subprocess.Popen[bytes]] = []
        self.api, self.gate = (f"{s}://127.0.0.1" for s in ("http", "https"))
        self._receipts, _, self.receipt_key = keygen.generate("receiver", folder / "k")
        self.pki = Pki(folder / "pki")
        self.mine, self.guest = self.pki.leaf("own-agent"), self.pki.leaf("partner")
        self.presenter = presenter_identity_digest(
            certificate_der_from_pem(self.mine.cert.read_bytes())
        )

    # ---- setting it up -----------------------------------------------------------

    def _file(self, name: str, content: Any) -> str:
        path = self.folder / name
        path.write_text(content if isinstance(content, str) else json.dumps(content))
        path.chmod(0o600)
        return str(path)

    def start(self, partner: Company) -> None:
        of, thing_id = self.thing
        pay = operation(
            "pay",
            {"for": TEXT, "part": TEXT, "paise": {"type": "integer"}, "to": TEXT},
            moves={
                "amount": "paise",
                "unit": "minor",
                "currencies": ["INR"],
                "to": ["to"],
                "to_kind": "bank account",
            },
            total={"of": of, "id": "for", "part": "part"},
            statements=[self.waits_for],
        )
        pay["destination"] = self.receiver
        self.operations = self._file(
            "operations.json", {"spec": "pv-operations/0.1", "operations": [pay]}
        )
        key = {"key-1": encode_public_key(partner.voice)}
        self.roles = self._file(
            "roles.json",
            {"spec": ROLES_SPEC, "roles": {self.waits_for: {partner.speaker: key}}},
        )
        keys = {n: generate_key(n, s) for n, s in ((AGENT, "full"), ("gate", "audit"))}
        self.key = keys[AGENT]["key"]
        self._begin("server", self._server(keys), "-m", "uvicorn", "api.server:app")
        self._begin(
            "gate", self._gate(keys["gate"]), "-m", "network.receiver_kit.serve"
        )

    def _server(self, keys: dict[str, Any]) -> dict[str, str]:
        port = _free_port()
        self.api += f":{port}"
        ledger = SigningKey.generate()
        (self.folder / "exec.key").write_bytes(bytes(self.signer))
        signer = {
            "key_id": "k1",
            "principal": f"runtime@{self.name}",
            "algorithm": "ed25519",
            "public_key": encode_public_key(self.signer),
            "usages": ["execution_authorization_signer"],
        }
        self.bundle = self._file(
            "bundle.json",
            {
                "spec": TRUST_SPEC,
                "canonicalization": CANONICALIZATION,
                "organisation_id": self.name,
                "bundle_version": 1,
                "pinned_at": "2026-01-01T00:00:00Z",
                "keys": [signer],
            },
        )
        grant = {"agent_id": AGENT, "capability": "test.pay", "granted_by": "owner"}
        asks = {
            "url": f"http://127.0.0.1:{self.book.server_port}/v1/totals",
            "token_file": self._file("token", TOKEN),
            "timeout_seconds": 10,
        }
        book = {"spec": TOTAL_BOOK_SPEC, "asks": asks}
        presenters = {
            "spec": PRESENTER_BUNDLE_SPEC,
            "organisation_id": self.name,
            "presenters": {AGENT: [self.presenter]},
        }
        return {
            "UVICORN_PORT": str(port),
            "PV_DB_PATH": str(self.folder / "pv.db"),
            "PV_API_KEYS_FILE": self._file(
                "keys.json",
                {
                    k["hash"]: {"name": k["name"], "scope": k["scope"]}
                    for k in keys.values()
                },
            ),
            "PV_GRANTS_FILE": self._file("grants.json", [grant]),
            "PV_POLICY_FILE": self._file(
                "policy.json", {"version": "1.0", "policies": []}
            ),
            "PV_OPERATIONS_FILE": self.operations,
            "PV_STATEMENTS_FILE": self.roles,
            "PV_TOTAL_BOOK_FILE": self._file("book.json", book),
            "PV_TRUST_BUNDLE": self.bundle,
            "PV_PRESENTER_BUNDLE": self._file("presenters.json", presenters),
            "PV_EXECUTION_SIGNER_KEY": str(self.folder / "exec.key"),
            "PV_RECEIPT_SIGNING_KEY": bytes(ledger).hex(),
            "PV_TRUSTED_PUBLIC_KEYS": bytes(ledger.verify_key).hex(),
            "PV_BASELINE_CAPABILITIES": "test.pay",
        }

    def _gate(self, key: dict[str, Any]) -> dict[str, str]:
        port, tls = _free_port(), self.pki.leaf("gate", server=True)
        self.gate += f":{port}"
        return {
            "PV_RECEIVER_HOST": "127.0.0.1",
            "PV_RECEIVER_PORT": str(port),
            "PV_RECEIVER_ID": self.receiver,
            "PV_RECEIVER_DESTINATIONS": self.receiver,
            "PV_RECEIVER_BILL_OPERATIONS": "POST /v1/pay",
            "PV_RECEIVER_TLS_CERT": str(tls.cert),
            "PV_RECEIVER_TLS_KEY": str(tls.key),
            "PV_RECEIVER_CLIENT_CA": str(self.pki.ca_cert),
            "PV_TRUST_BUNDLE_FILE": self.bundle,
            "PV_RECEIPT_KEY_FILE": str(self._receipts),
            "PV_RECEIPT_KEY_ID": "gate-key-1",
            "PV_LEDGER_PATH": str(self.folder / "gate.db"),
            "PV_OPERATIONS_FILE": self.operations,
            "PV_STATEMENTS_FILE": self.roles,
            "PV_UPSTREAM": f"http://127.0.0.1:{self.bank.port}",
            "PV_ALLOW_HTTP_UPSTREAM": "1",
            "PV_REVOCATION_URL": f"{self.api}/v1/revocations",
            "PV_REVOCATION_API_KEY_FILE": self._file("gate-api.key", key["key"]),
            "PV_ALLOW_HTTP_REVOCATION": "1",
            "PV_REVOCATION_REFRESH_SECONDS": "1",
        }

    def _begin(self, name: str, env: dict[str, str], *program: str) -> None:
        clean = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
        with (self.folder / f"{name}.log").open("ab") as log:
            self._processes.append(
                subprocess.Popen(
                    [sys.executable, *program],
                    cwd=ROOT,
                    env={**clean, **env},
                    stdout=log,
                    stderr=subprocess.STDOUT,
                )
            )

    def wait(self) -> None:
        """Until both answer."""
        end = time.monotonic() + 90
        while time.monotonic() < end and all(p.poll() is None for p in self._processes):
            try:
                if httpx.get(f"{self.api}/ready").status_code == 200:
                    code = self.to_gate("/v1/pay", {}).json()["reason_code"]
                    assert code == "RECEIVER_PERMIT_MISSING"
                    self.gate_looks_again()
                    return
            except httpx.TransportError:
                pass
            time.sleep(0.1)
        logs = [(self.folder / f"{n}.log").read_text() for n in ("server", "gate")]
        raise AssertionError(f"{self.name} did not start:\n" + "\n".join(logs)[-4000:])

    def gate_looks_again(self) -> None:
        """Until the gate has a list of stopped agents that is younger than this call."""

        def fetched() -> int:
            return (self.folder / "server.log").read_text().count("/v1/revocations")

        # The second one begins after the first one is in place.
        enough, end = fetched() + 2, time.monotonic() + 60
        while fetched() < enough:
            assert time.monotonic() < end, "the gate asks for no list"
            time.sleep(0.05)

    def stop(self) -> None:
        for process in self._processes:
            process.terminate()
        for process in self._processes:
            process.wait(20)
        for server in (self.book, self.bank):
            server.shutdown()
            server.server_close()

    # ---- what its own people do --------------------------------------------------

    def post(self, path: str, body: Any) -> httpx.Response:
        return httpx.post(
            self.api + path, headers={"X-API-Key": self.key}, json=body, timeout=30
        )

    def to_gate(
        self, path: str, body: Any, headers: Any = None, leaf: Any = None
    ) -> httpx.Response:
        tls = ssl.create_default_context(cafile=str(self.pki.ca_cert))
        tls.load_cert_chain((leaf or self.mine).cert, (leaf or self.mine).key)
        headers = {"Content-Type": "application/json", **(headers or {})}
        content = body if isinstance(body, bytes) else _wire(body)
        with httpx.Client(verify=tls, timeout=30) as client:
            return client.post(self.gate + path, content=content, headers=headers)

    def _action(self, rupees: float, part: str) -> dict[str, Any]:
        request = {
            "for": self.thing[1],
            "part": part,
            "paise": round(rupees * 100),
            "to": self.to,
        }
        return execution_action_for(
            AGENT, "test.pay", request, resource="book:1", org=self.name
        )

    def ask(self, rupees: float | None = None, part: str = "P-1") -> dict[str, Any]:
        action = self._action(self.share if rupees is None else rupees, part)
        where = {"operation": "POST /v1/pay", "destination": self.receiver}
        body = decide_json(
            AGENT,
            "test.pay",
            arguments=action["parameters"],
            resource="book:1",
            org=self.name,
            request_id="req-1",
            dispatch_context=dispatch_context_for(**where),
        )
        return dict(self.post("/v1/decide", body).json()) | {"asked": action}

    def permit(self, answer: dict[str, Any]) -> dict[str, Any]:
        assert answer["decision"] == "allow", answer
        action = answer["asked"]
        dispatch = {
            **_dispatch(),
            "operation": "POST /v1/pay",
            "destination": self.receiver,
            "credential_audience": self.receiver,
            "idempotency_key_digest": answer["total"]["digest"],
        }
        body = _authorize_body(
            answer["record"],
            wire=_wire(action["parameters"]),
            dispatch=dispatch,
            action=action,
        )
        body.update(
            agent_id=AGENT,
            organisation_id=self.name,
            presenter_identity_digest=self.presenter,
        )
        for name in SEALED_BY_THE_SERVER:
            del body[name]
        said = self.post("/v1/authorize", body)
        assert said.status_code == 200, said.text
        return dict(said.json()["authorization"])

    def send(self, permit: dict[str, Any], leaf: Any = None) -> httpx.Response:
        return self.to_gate(
            "/v1/pay",
            permit["action"]["parameters"],
            {PERMIT_HEADER: encode_permit_header(permit)},
            leaf,
        )

    def forge(self, permit: dict[str, Any], **changes: Any) -> dict[str, Any]:
        """What somebody makes who has taken over the decision server, with its key."""
        unsigned = {k: v for k, v in permit.items() if k != "signature"}
        return sign_execution_authorization({**unsigned, **changes}, self.signer)

    # ---- what it says to the other company ---------------------------------------

    def says(self, other: Company, rupees: float, **changes: Any) -> dict[str, Any]:
        """Signed for the other one, and not yet sent."""
        of, thing_id = other.thing
        ago = timedelta(seconds=changes.pop("ago", 0))
        fields = {
            "organisation_id": other.name,
            "role": self.role,
            "agent_id": self.speaker,
            "key_id": "key-1",
            "of": of,
            "thing_id": thing_id,
            "version": 1,
            "money": Money(round(rupees * 100), "INR"),
            "now": datetime.now(UTC) - ago,
        }
        return make_statement(self.voice, **{**fields, **changes})

    def hears(self, document: dict[str, Any]) -> tuple[Any, Any]:
        """Its own people take what came from the other one to the server and to the gate."""
        body = {"statement": document}
        server, gate = (
            self.post("/v1/statements", body),
            self.to_gate("/.well-known/privatevault/statement", body),
        )
        return server, gate

    def takes_back(self, to: Company, document: Any) -> subprocess.CompletedProcess:
        """As a person at this company types it, straight to the gate of the other one."""
        file = self._file("take-back.json", {"statement": document})
        return subprocess.run(
            [
                *(sys.executable, "-m", "agent_dna.cli", "statements", "bring"),
                *("--file", file, "--gate", to.gate, "--receiver", to.receiver),
                *("--receiver-key", f"gate-key-1={to.receipt_key}"),
                *("--ca", str(to.pki.ca_cert)),
                *("--cert", str(to.guest.cert), "--key", str(to.guest.key)),
                *("--receipt", str(self.folder / "receipt.json")),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
