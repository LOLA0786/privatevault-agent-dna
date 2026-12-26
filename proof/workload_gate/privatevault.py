"""The shipped PrivateVault API, a person who approves, and the workload gate.

Each permit here is minted by ``/v1/decide`` and ``/v1/authorize``: with no
signed approval from the pinned approver there is none.
"""

from __future__ import annotations

import base64
import http.server
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from nacl.signing import SigningKey

from agent_dna.apikeys import generate_key
from agent_dna.approval_v01 import approval_artifact_digest
from agent_dna.authority_v01 import (
    CANONICALIZATION,
    TRUST_SPEC,
    encode_public_key,
    sha256_digest,
)
from agent_dna.execution_v01 import sha256_bytes_digest
from agent_dna.receiver.permit_header import encode_permit_header
from agent_dna.sqlite_store import SQLiteDecisionStore
from agent_dna.wire_serialization_v01 import serialize_parameters_wire
from agent_dna.workload.admission import EXTEND, LAUNCH, job_path, launch_path
from tests.approval_world import ApproverWorld
from tests.receiver._pki import Pki

from .k3s import K3s

ROOT = Path(__file__).resolve().parents[2]
ORG = "lab.example"
AGENT, OTHER = "research-agent", "other-agent"
RECEIVER, CLUSTER = "cluster.lab.example", "https://kubernetes.lab.example"
JSON = "pv-json-parameters/0.1"
PERMIT_SECONDS = 60
GATE_USER = "system:serviceaccount:privatevault-system:workload-gate"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextmanager
def _running(
    command: list[str], log: Path, env: Mapping[str, str], cwd: Path | None = None
) -> Iterator[Any]:
    with log.open("ab") as out:
        process = subprocess.Popen(
            command, stdout=out, stderr=out, env=dict(env), cwd=cwd
        )
    try:
        yield process
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
            process.wait(timeout=30)


def _wait_for(port: int, process: Any, log: Path) -> None:
    for _ in range(240):
        if process.poll() is not None:
            raise RuntimeError(f"a server stopped at start:\n{log.read_text()[-2000:]}")
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.25)
    raise RuntimeError("a server did not start")


class PrivateVault:
    def __init__(self, folder: Path, host: str = "127.0.0.1") -> None:
        self.folder, self.host = folder, host
        folder.mkdir()
        self.port = free_port()
        self.approver = ApproverWorld(ORG, f"head-of-research@{ORG}")
        self.keys = {name: generate_key(name, "full") for name in (AGENT, OTHER)}
        self.feed_key = generate_key("workload-gate", "audit")
        key = SigningKey.generate()
        self.bundle = {
            "spec": TRUST_SPEC,
            "canonicalization": CANONICALIZATION,
            "organisation_id": ORG,
            "bundle_version": 1,
            "pinned_at": "2026-01-01T00:00:00Z",
            "keys": [
                {
                    "key_id": "issuer",
                    "principal": f"execution-runtime@{ORG}",
                    "algorithm": "ed25519",
                    "public_key": encode_public_key(key),
                    "usages": ["execution_authorization_signer"],
                }
            ],
        }
        (folder / "issuer.key").write_bytes(bytes(key))
        (folder / "issuer.key").chmod(0o600)
        self._write("trust.json", self.bundle)
        self._write("approvers.json", self.approver.bundle)
        self._write("grants.json", [])  # nothing is allowed without a person
        self._write(
            "keys.json",
            {
                k["hash"]: {"name": k["name"], "scope": "full"}
                for k in self.keys.values()
            }
            | {self.feed_key["hash"]: {"name": "workload-gate", "scope": "audit"}},
        )

    def _write(self, name: str, value: Any) -> None:
        (self.folder / name).write_text(json.dumps(value), encoding="utf-8")

    @contextmanager
    def running(
        self, code: Path | None = None, settings: Mapping[str, str] | None = None
    ) -> Iterator[None]:
        """Serve, from the source tree ``code`` when one is given."""
        f = self.folder
        env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")} | {
            "PV_DB_PATH": str(f / "pv.db"),
            "PV_API_KEYS_FILE": str(f / "keys.json"),
            "PV_EXECUTION_SIGNER_KEY": str(f / "issuer.key"),
            "PV_TRUST_BUNDLE": str(f / "trust.json"),
            "PV_APPROVER_TRUST_BUNDLE": str(f / "approvers.json"),
            "PV_GRANTS_FILE": str(f / "grants.json"),
            "PV_AUTHORIZATION_TTL_SECONDS": str(PERMIT_SECONDS),
        }
        env |= settings or {}
        if code:
            env["PYTHONPATH"] = str(code)
        # The old name: `code` can be a release before v0.7.
        command = [sys.executable, "-m", "uvicorn", "api.server:app"]
        command += ["--host", self.host, "--port", str(self.port)]
        with _running(command, f / "api.log", env, code) as process:
            _wait_for(self.port, process, f / "api.log")
            yield

    def _post(self, path: str, agent: str, body: Any) -> tuple[int, dict[str, Any]]:
        request = urllib.request.Request(  # noqa: S310 - this computer
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(body).encode(),
            headers={
                "Content-Type": "application/json",
                "X-API-Key": self.keys[agent]["key"],
            },
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=30) as answer:
                return answer.status, json.loads(answer.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def ask(
        self,
        parameters: dict[str, Any],
        *,
        agent: str = AGENT,
        approve: bool = True,
        extension: bool = False,
    ) -> tuple[int, str | None, str | None]:
        """Decide, and mint when allowed: (status, permit id, permit header)."""
        status, request = self.decide(
            parameters, agent=agent, approve=approve, extension=extension
        )
        if request is None:
            return status, None, None
        status, permit = self.mint(request)
        if permit is None:
            raise RuntimeError(f"/v1/authorize: {status}")
        return 200, permit["execution_authorization_id"], encode_permit_header(permit)

    def decide(
        self,
        parameters: dict[str, Any],
        *,
        agent: str = AGENT,
        approve: bool = True,
        extension: bool = False,
    ) -> tuple[int, dict[str, Any] | None]:
        """(status, the request for the permit when the answer was yes)."""
        namespace = parameters["namespace"]
        operation = f"POST {launch_path(namespace)}"
        if extension:
            operation = f"PATCH {job_path(namespace, parameters['name'])}"
        capability = EXTEND if extension else LAUNCH
        action = {
            "subject_principal": f"{agent}@{ORG}",
            "subject_key_id": agent,
            "action": capability,
            "resource": f"namespace:{namespace}",
            "parameters": parameters,
        }
        context = {
            "adapter": "https",
            "transport": "https",
            "operation": operation,
            "destination": CLUSTER,
            "wire_content_type": "application/json",
            "serialization": JSON,
        }
        request_id = f"req-{uuid.uuid4().hex}"
        body: dict[str, Any] = {
            "agent_id": agent,
            "capability": capability,
            "timestamp": time.time(),
            "arguments": parameters,
            "execution_action": action,
            "dispatch_context": context,
            "request_id": request_id,
        }
        approval_digest = None
        if approve:
            approval = self.approver.approve(action, request_id=request_id)
            approval_digest = approval_artifact_digest(approval["artifact"])
            body["approval"] = approval
        status, decided = self._post("/v1/decide", agent, body)
        if status != 200:
            return status, None
        wire = serialize_parameters_wire(parameters, serialization=JSON)
        record, same = decided["record"], sha256_digest({"proof": "workload_gate"})
        del context["adapter"]
        return 200, {
            "request_id": request_id,
            "agent_id": agent,
            "organisation_id": ORG,
            "decision_id": record["decision_id"],
            "record_hash": record["record_hash"],
            "action": action,
            "dispatch": context
            | {
                "wire_content_encoding": "identity",
                "tool_id": "kubernetes.jobs",
                "tool_schema_digest": same,
                "tool_artifact_digest": same,
                "credential_audience": RECEIVER,
                "idempotency_key_digest": same,
                "retry_policy_digest": same,
            },
            "expected_wire_bytes_digest": sha256_bytes_digest(wire),
            "expected_wire_bytes_length": len(wire),
            "expected_peer_identity_digest": same,
            "decision_receipt_digest": "sha256:" + record["record_hash"],
            "authority_receipt_digest": same,
            "state_snapshot_digest": same,
            "policy_bundle_digest": same,
            "obligations_digest": same,
            "approval_artifact_digest": approval_digest,
        }

    def mint(self, request: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
        """(status, the permit). It must name the approval it was asked with."""
        status, minted = self._post("/v1/authorize", request["agent_id"], request)
        if status != 200:
            return status, None
        permit = minted["authorization"]
        if permit["approval_artifact_digest"] != request["approval_artifact_digest"]:
            raise RuntimeError("the permit does not name the approval")
        return 200, permit

    def suspend(self, kind: str, identifier: str) -> None:
        """What an operator does in the store. The gate learns of it from the
        signed list at ``/v1/revocations``."""
        store = SQLiteDecisionStore(str(self.folder / "pv.db"))
        store.suspend(
            kind,
            identifier,
            reason="proof",
            suspended_by="operator",
            suspended_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )


class Alarms:
    """Stands in for whatever wakes the operator up. With a folder it is an https
    address on this node, for a gate that runs inside the cluster."""

    def __init__(self, node: str = "127.0.0.1", folder: Path | None = None) -> None:
        got: list[str] = []

        class Receiver(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                size = int(self.headers["Content-Length"])
                got.append(json.loads(self.rfile.read(size))["text"])
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_: Any) -> None:
                pass

        self.got, self.ca = got, b""
        server = http.server.ThreadingHTTPServer((node, 0), Receiver)
        if folder:
            pki = Pki(folder)
            leaf = pki.leaf("alarms", server=True, ip=node)
            self.ca = Path(pki.ca_cert).read_bytes()
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            tls.load_cert_chain(leaf.cert, leaf.key)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        scheme = "https" if folder else "http"
        self.url = f"{scheme}://{node}:{server.server_port}/alarm"


def read_status(page: str, tls: ssl.SSLContext) -> tuple[int, list[str]]:
    """The page that a monitor watches: its answer, and the gaps it names."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=tls)
    )
    try:
        with opener.open(page, timeout=5) as answer:
            status, body = answer.status, answer.read()
    except urllib.error.HTTPError as exc:
        status, body = exc.code, exc.read()
    return status, [gap["reason"] for gap in json.loads(body)["gaps"]]


class Gate:
    """The workload gate as its own process, with its own key and files."""

    def __init__(
        self,
        k3s: K3s,
        folder: Path,
        vault: PrivateVault,
        kubernetes: dict[str, Any],
        agents: Any,
        network: dict[str, Any],
        canary_port: int,
        alarm: Alarms,
    ) -> None:
        folder.mkdir()
        self.k3s, self.folder, self.port = k3s, folder, free_port()
        self.data = folder / "data"
        self.data.mkdir()
        pki = Pki(folder / "pki")
        leaf = pki.leaf("workload-gate", server=True)
        self.ca = base64.b64encode(Path(pki.ca_cert).read_bytes()).decode()
        key = SigningKey.generate()
        self.public_key = encode_public_key(key)
        (folder / "receipt.key").write_bytes(bytes(key))
        (folder / "receipt.key").chmod(0o600)
        (folder / "trust.json").write_text(json.dumps(vault.bundle))
        (folder / "feed.key").write_text(vault.feed_key["key"])
        settings = {
            "receiver_id": RECEIVER,
            "destination": CLUSTER,
            "trust_bundle_file": str(folder / "trust.json"),
            "receipt_key_file": str(folder / "receipt.key"),
            "receipt_key_id": "gate-01",
            "data_directory": str(self.data),
            "namespaces": ["research"],
            "agents": agents,
            "budgets": {
                AGENT: {"period": "2026-12", "core_seconds": 600},
                OTHER: {"period": "2026-12", "core_seconds": 600},
            },
            "revocations": {
                "url": f"http://127.0.0.1:{vault.port}/v1/revocations",
                "api_key_file": str(folder / "feed.key"),
            },
            "kubernetes": kubernetes,
            "identity": GATE_USER,
            "network": network,
            "webhook_file": str(folder / "webhook.yaml"),
            "alarm": {"url": alarm.url, "key_file": str(folder / "feed.key")},
            "canary_listen": {"host": "0.0.0.0", "port": canary_port},
            "listen": {
                "host": "127.0.0.1",
                "port": self.port,
                "cert_file": str(leaf.cert),
                "key_file": str(leaf.key),
            },
            "interval_seconds": 1,
        }
        (folder / "settings.json").write_text(json.dumps(settings, indent=2))
        # Both the cluster and the gate get this one, as an operator would do it.
        shipped = ROOT / "deploy/workload-gate/webhook.yaml"
        self.webhook = yaml.safe_load(shipped.read_text())
        self.webhook["webhooks"][0]["clientConfig"] = {
            "url": f"https://127.0.0.1:{self.port}/admit",
            "caBundle": self.ca,
        }
        (folder / "webhook.yaml").write_text(yaml.safe_dump(self.webhook))

    def status(self) -> tuple[int, list[str]]:
        ca = base64.b64decode(self.ca).decode()
        tls = ssl.create_default_context(cadata=ca)
        return read_status(f"https://127.0.0.1:{self.port}/enforcement", tls)

    def install_webhook(self) -> None:
        self.k3s.ctl("apply", "-f", "-", stdin=self.webhook)

    def start(self) -> None:
        self._running = self.running()
        self._running.__enter__()

    def stop(self) -> None:
        self._running.__exit__(None, None, None)

    @contextmanager
    def running(self) -> Iterator[Any]:
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        command = [sys.executable, "-m", "agent_dna.workload.server"]
        command += [str(self.folder / "settings.json")]
        log = self.folder / "gate.log"
        with _running(command, log, env) as process:
            _wait_for(self.port, process, log)
            yield process
