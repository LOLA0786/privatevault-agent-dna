"""Two organisations, each a real PrivateVault API process with its own keys,
ledger and secure profile. Nothing is shared but public keys."""

from __future__ import annotations

import json
import os
import shlex
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from agent_dna.apikeys import PEERS_SCOPE, generate_key
from agent_dna.sqlite_store import SQLiteDecisionStore
from tools.init_secure_profile import provision

ROOT = Path(__file__).resolve().parents[1]
CAPABILITY = "crm.read"


@dataclass
class Organisation:
    name: str
    folder: Path
    port: int
    list_seconds: int = 30
    env: dict[str, str] = field(default_factory=dict)
    process: subprocess.Popen[bytes] | None = None

    def __post_init__(self) -> None:
        provision(
            self.folder,
            org=self.name,
            agents=[],
            grants=[{"agent_id": "operator", "capability": CAPABILITY}],
            baseline_from_grants=True,
        )
        lines = shlex.split((self.folder / "secure.env").read_text(), comments=True)
        self.env = dict(line.split("=", 1) for line in lines)
        self.env["PV_LOG_ORIGIN"] = self.name
        self.env["PV_REVOCATION_LIST_TTL_SECONDS"] = str(self.list_seconds)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def trust_bundle(self) -> dict[str, Any]:
        return json.loads(Path(self.env["PV_TRUST_BUNDLE"]).read_text())

    def issue_peer_key(self, holder: str) -> str:
        """An API key for another organisation. Call before ``start``."""
        key = generate_key(holder, PEERS_SCOPE)
        path = Path(self.env["PV_API_KEYS_FILE"])
        registry = json.loads(path.read_text())
        registry[key["hash"]] = {"name": holder, "scope": PEERS_SCOPE}
        path.write_text(json.dumps(registry))
        return key["key"]

    def pin_peers(self, *peers: Organisation) -> None:
        path = self.folder / "peers.json"
        pins = {p.name: {"ed25519": [p.env["PV_TRUSTED_PUBLIC_KEYS"]]} for p in peers}
        path.write_text(json.dumps(pins))
        self.env["PV_CHECKPOINT_PEERS_FILE"] = str(path)

    def start(self) -> Organisation:
        env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
        log = (self.folder / "server.log").open("ab")
        self.process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "api.server:app"]
            + ["--port", str(self.port)],
            cwd=ROOT,
            env=env | self.env | {"PV_ALLOW_NO_AUTH": "0"},
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and self.process.poll() is None:
            try:
                if httpx.get(self.url + "/ready").status_code == 200:
                    return self
            except httpx.TransportError:
                time.sleep(0.1)
        text = (self.folder / "server.log").read_text()
        raise AssertionError(f"{self.name} did not start:\n{text[-2000:]}")

    def stop(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.send_signal(signal.SIGKILL)
            self.process.wait()

    def call(
        self, method: str, path: str, key: str, body: Any = None
    ) -> httpx.Response:
        return httpx.request(
            method, self.url + path, headers={"X-API-Key": key}, json=body, timeout=20
        )

    def decide(self, count: int) -> None:
        for i in range(count):
            answer = self.call(
                "POST",
                "/v1/decide",
                self.env["PV_OPERATOR_KEY"],
                {
                    "agent_id": "operator",
                    "capability": CAPABILITY,
                    "execution_id": f"x-{time.time_ns()}",
                    "timestamp": time.time(),
                    "arguments": {"n": i},
                },
            )
            assert answer.status_code == 200, answer.text

    def suspend(self, agent: str) -> None:
        """What an operator's tool does, from outside the API process."""
        store = SQLiteDecisionStore(self.env["PV_DB_PATH"])
        store.suspend(
            "agent",
            agent,
            reason="incident",
            suspended_by="ops",
            suspended_at=datetime.now(UTC).isoformat(),
        )
        store.close()
