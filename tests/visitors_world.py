"""Companies whose agents come to the gate of another one. Each has its own decision server,
database, keys and certificate authority. Every server, and the gate, is a process of its own.

What a visitor asks for, its own server has allowed. ``forge`` is the same without the server:
somebody has its signing key, and can sign any permit that it could.
"""

from __future__ import annotations

import json
import os
import ssl
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from nacl.signing import SigningKey

from agent_dna.apikeys import generate_key
from agent_dna.authority_v01 import sha256_digest
from agent_dna.execution_v01 import sha256_bytes_digest, sign_execution_authorization
from agent_dna.presenter_identity import (
    PRESENTER_BUNDLE_SPEC,
    certificate_der_from_pem,
    presenter_identity_digest,
)
from agent_dna.receiver.guests import GUESTS_SPEC
from agent_dna.receiver.permit_header import PERMIT_HEADER, encode_permit_header
from agent_dna.sqlite_store import SQLiteDecisionStore
from network.receiver_kit import keygen, upstream
from tests.decide_binding import decide_json, dispatch_context_for
from tests.receiver._pki import Pki
from tests.receiver._world import trust_bundle_for
from tests.test_api_approval_bridge import _dispatch
from tests.test_authorize_mint_claim import _authorize_body
from tests.two_companies_world import SEALED_BY_THE_SERVER, _free_port, _wire

ROOT = Path(__file__).resolve().parents[1]
AGENT = "field-agent"
LIST_SECONDS = 4  # how long a visitor's list of stopped agents counts


class Process:
    def __init__(self, folder: Path) -> None:
        folder.mkdir()
        self.folder, self._running = folder, None

    def file(self, name: str, content: Any) -> str:
        path = self.folder / name
        path.write_text(content if isinstance(content, str) else json.dumps(content))
        path.chmod(0o600)
        return str(path)

    def begin(self, env: dict[str, str], *program: str) -> None:
        clean = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
        with (self.folder / "log").open("ab") as log:
            self._running = subprocess.Popen(
                [sys.executable, *program],
                cwd=ROOT,
                env={**clean, **env},
                stdout=log,
                stderr=subprocess.STDOUT,
            )

    def wait(self, ready: Any) -> None:
        end = time.monotonic() + 90
        while time.monotonic() < end and self._running.poll() is None:
            try:
                if ready():
                    return
            except httpx.TransportError:
                pass
            time.sleep(0.1)
        log = (self.folder / "log").read_text()
        raise AssertionError(f"{self.folder.name} did not start:\n{log[-4000:]}")

    def stop(self) -> None:
        if self._running is not None and self._running.poll() is None:
            self._running.terminate()
            self._running.wait(20)


class Visitor(Process):
    """``order`` is the one entry of its operations file."""

    def __init__(self, folder: Path, name: str, order: dict[str, Any]) -> None:
        super().__init__(folder)
        self.name, self.order = name, order
        self.signer = SigningKey.generate()
        self.bundle = trust_bundle_for(self.signer, org=name)
        self.pki = Pki(folder / "pki")
        self.leaf = self.pki.leaf(AGENT)
        self.presenter = presenter_identity_digest(
            certificate_der_from_pem(self.leaf.cert.read_bytes())
        )
        port = _free_port()
        self.api = f"http://127.0.0.1:{port}"
        self.keys = {
            n: generate_key(n, s)
            for n, s in ((AGENT, "full"), ("gate", "revocations:read"))
        }
        self.begin(self._env(port), "-m", "uvicorn", "api.server:app")

    def _env(self, port: int) -> dict[str, str]:
        ledger = SigningKey.generate()
        (self.folder / "exec.key").write_bytes(bytes(self.signer))
        capability = self.order["capability"]
        grant = {"agent_id": AGENT, "capability": capability, "granted_by": "owner"}
        presenters = {
            "spec": PRESENTER_BUNDLE_SPEC,
            "organisation_id": self.name,
            "presenters": {AGENT: [self.presenter]},
        }
        known = {
            key["hash"]: {"name": key["name"], "scope": key["scope"]}
            for key in self.keys.values()
        }
        operations = {"spec": "pv-operations/0.1", "operations": [self.order]}
        return {
            "UVICORN_PORT": str(port),
            "PV_DB_PATH": str(self.folder / "pv.db"),
            "PV_API_KEYS_FILE": self.file("keys.json", known),
            "PV_GRANTS_FILE": self.file("grants.json", [grant]),
            "PV_POLICY_FILE": self.file("policy.json", self.policy()),
            "PV_OPERATIONS_FILE": self.file("operations.json", operations),
            "PV_TRUST_BUNDLE": self.file("bundle.json", self.bundle),
            "PV_PRESENTER_BUNDLE": self.file("presenters.json", presenters),
            "PV_EXECUTION_SIGNER_KEY": str(self.folder / "exec.key"),
            "PV_RECEIPT_SIGNING_KEY": bytes(ledger).hex(),
            "PV_TRUSTED_PUBLIC_KEYS": bytes(ledger.verify_key).hex(),
            "PV_BASELINE_CAPABILITIES": capability,
            "PV_REVOCATION_LIST_TTL_SECONDS": str(LIST_SECONDS),
        }

    def policy(self) -> dict[str, Any]:
        return {"version": "1.0", "policies": []}

    def ready(self) -> bool:
        return httpx.get(f"{self.api}/ready").status_code == 200

    def post(self, path: str, body: Any) -> httpx.Response:
        key = {"X-API-Key": self.keys[AGENT]["key"]}
        return httpx.post(self.api + path, headers=key, json=body, timeout=30)

    def ask(
        self, operation: str, resource: str, body: dict[str, Any]
    ) -> dict[str, Any]:
        """What its own server says to one order."""
        where = {"operation": operation, "destination": self.order["destination"]}
        asked = decide_json(
            AGENT,
            self.order["capability"],
            arguments=body,
            resource=resource,
            org=self.name,
            request_id=f"req-{uuid.uuid4().hex}",
            dispatch_context=dispatch_context_for(**where),
        )
        said = dict(self.post("/v1/decide", asked).json())
        return said | {"asked": asked["execution_action"], "operation": operation}

    def permit(
        self, operation: str, resource: str, body: dict[str, Any]
    ) -> dict[str, Any]:
        said = self.ask(operation, resource, body)
        assert said["decision"] == "allow", said
        dispatch = {
            **_dispatch(),
            "operation": operation,
            "destination": self.order["destination"],
            "credential_audience": self.order["destination"],
        }
        wire, action = _wire(body), said["asked"]
        mint = _authorize_body(
            said["record"], wire=wire, dispatch=dispatch, action=action
        )
        mint |= {
            "agent_id": AGENT,
            "organisation_id": self.name,
            "presenter_identity_digest": self.presenter,
        }
        for name in SEALED_BY_THE_SERVER:
            del mint[name]
        minted = self.post("/v1/authorize", mint)
        assert minted.status_code == 200, minted.text
        return dict(minted.json()["authorization"])

    def forge(
        self,
        like: dict[str, Any],
        operation: str,
        resource: str,
        body: dict[str, Any],
        **changes: Any,
    ) -> dict[str, Any]:
        now = datetime.now(UTC).replace(microsecond=0)
        action = like["action"] | {"resource": resource, "parameters": body}
        unsigned = {k: v for k, v in like.items() if k != "signature"} | {
            "execution_authorization_id": f"eauth-{uuid.uuid4()}",
            "decision_receipt_digest": sha256_digest(uuid.uuid4().hex),
            "action": action,
            "action_digest": sha256_digest(action),
            "expected_wire_bytes_digest": sha256_bytes_digest(_wire(body)),
            "expected_wire_bytes_length": len(_wire(body)),
            "dispatch": like["dispatch"] | {"operation": operation},
            "not_before": f"{now:%Y-%m-%dT%H:%M:%SZ}",
            "expires_at": f"{now + timedelta(seconds=60):%Y-%m-%dT%H:%M:%SZ}",
        }
        return sign_execution_authorization(unsigned | changes, self.signer)

    def stops_its_agent(self) -> None:
        store = SQLiteDecisionStore(str(self.folder / "pv.db"))
        store.suspend(
            "agent",
            AGENT,
            reason="it asks for things nobody ordered",
            suspended_by="its operator",
            suspended_at="2027-01-01T00:00:00Z",
        )
        store.close()


class HouseGate(Process):
    """The gate of the company where it happens, in front of its own system."""

    def __init__(
        self, folder: Path, name: str, receiver: str, guests: dict[Visitor, list[Any]]
    ) -> None:
        super().__init__(folder)
        self.name, self.receiver = name, receiver
        self.system = upstream.start()
        self.pki = Pki(folder / "pki")
        port = _free_port()
        self.url = f"https://127.0.0.1:{port}"
        self.begin(self._env(port, guests), "-m", "network.receiver_kit.serve")

    def _env(self, port: int, guests: dict[Visitor, list[Any]]) -> dict[str, str]:
        tls = self.pki.leaf("gate", server=True)
        receipts, _, self.receipt_key = keygen.generate("receiver", self.folder / "k")
        agreed = {}
        for guest, orders in guests.items():
            self.file(f"{guest.name}.json", guest.bundle)
            self.file(f"{guest.name}.key", guest.keys["gate"]["key"])
            agreed[guest.name] = {
                "trust_bundle": f"{guest.name}.json",
                "until": f"{datetime.now(UTC) + timedelta(days=90):%Y-%m-%dT%H:%M:%SZ}",
                "revocations": {
                    "url": f"{guest.api}/v1/revocations",
                    "api_key_file": f"{guest.name}.key",
                },
                "may": orders,
            }
        file = {"spec": GUESTS_SPEC, "house": self.name, "guests": agreed}
        # Each company's agents have certificates of their own company.
        authorities = "".join(guest.pki.ca_cert.read_text() for guest in guests)
        return {
            "PV_RECEIVER_HOST": "127.0.0.1",
            "PV_RECEIVER_PORT": str(port),
            "PV_RECEIVER_ID": self.receiver,
            "PV_RECEIVER_DESTINATIONS": self.receiver,
            "PV_RECEIVER_TLS_CERT": str(tls.cert),
            "PV_RECEIVER_TLS_KEY": str(tls.key),
            "PV_RECEIVER_CLIENT_CA": self.file("guests-ca.pem", authorities),
            "PV_GUESTS_FILE": self.file("guests.json", file),
            "PV_RECEIPT_KEY_FILE": str(receipts),
            "PV_RECEIPT_KEY_ID": "gate-key-1",
            "PV_LEDGER_PATH": str(self.folder / "gate.db"),
            "PV_UPSTREAM": f"http://127.0.0.1:{self.system.port}",
            "PV_ALLOW_HTTP_UPSTREAM": "1",
            "PV_ALLOW_HTTP_REVOCATION": "1",
            "PV_REVOCATION_REFRESH_SECONDS": "1",
        }

    def call(
        self, guest: Visitor, method: str, path: str, body: bytes, headers: Any = None
    ) -> httpx.Response:
        tls = ssl.create_default_context(cafile=str(self.pki.ca_cert))
        tls.load_cert_chain(guest.leaf.cert, guest.leaf.key)
        headers = {"Content-Type": "application/json", **(headers or {})}
        with httpx.Client(verify=tls, timeout=30) as client:
            return client.request(
                method, self.url + path, content=body, headers=headers
            )

    def bring(self, guest: Visitor, permit: dict[str, Any]) -> tuple[int, str | None]:
        """The status, and the reason when it was refused."""
        method, _, path = permit["dispatch"]["operation"].partition(" ")
        said = self.call(
            guest,
            method,
            path,
            _wire(permit["action"]["parameters"]),
            {PERMIT_HEADER: encode_permit_header(permit)},
        )
        refused = said.status_code >= 400
        return said.status_code, said.json()["reason_code"] if refused else None

    def ready(self, guest: Visitor) -> bool:
        said = self.call(guest, "POST", "/", b"{}").json()
        return bool(said["reason_code"] == "RECEIVER_PERMIT_MISSING")

    def looks_again(self, guest: Visitor) -> None:
        """Until it has a list of this guest's stopped agents that is younger than this call."""

        def fetched() -> int:
            return (guest.folder / "log").read_text().count("/v1/revocations")

        # The second one begins after the first one is in place.
        enough = fetched() + 2
        guest.wait(lambda: fetched() >= enough)

    def done(self) -> list[str]:
        """What its own system was told to do."""
        return [f"{one['method']} {one['path']}" for one in self.system.seen()]

    def stop(self) -> None:
        super().stop()
        self.system.shutdown()
        self.system.server_close()
