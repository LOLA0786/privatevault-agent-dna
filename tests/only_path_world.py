"""A PrivateVault with channels between agents, for the ADR 0065 tests."""

from __future__ import annotations

import importlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from agent_dna.apikeys import generate_key
from agent_dna.channels import CHANNEL_READ, CHANNEL_WRITE
from agent_dna.messages import Messages
from agent_dna.signer_python import generate_keypair

AGENTS = ("planner", "payments", "scout", "outsider")
CAPABILITIES = (CHANNEL_WRITE, CHANNEL_READ)
DESK, ANSWERS, MEMORY = "payments-desk", "payments-answers", "store.memory"

CHANNELS: dict[str, Any] = {
    "channels": {
        DESK: {
            "writers": ["planner"],
            "readers": ["payments"],
            "format": "text",
            "max_bytes": 16384,
        },
        ANSWERS: {
            "writers": ["payments"],
            "readers": ["planner"],
            "format": "text",
            "max_bytes": 65536,
        },
        MEMORY: {
            "writers": ["planner", "scout"],
            "readers": ["planner", "scout"],
            "format": "text",
            "max_bytes": 16384,
        },
    }
}


@dataclass
class World:
    tmp: Path
    keys: dict[str, str]
    public_key: str
    signing_key: str
    channels: Path

    @contextmanager
    def client(self) -> Iterator[TestClient]:
        import api.server as server

        importlib.reload(server)
        with TestClient(server.app) as c:
            yield c

    def messages(self, client: TestClient, agent: str) -> Messages:
        return Messages(
            "http://127.0.0.1", api_key=self.keys[agent], agent_id=agent, client=client
        )


def build_world(tmp_path: Path, monkeypatch: Any) -> World:
    keys = {name: generate_key(name, "full") for name in AGENTS}
    keys["auditor"] = generate_key("auditor", "audit")
    (tmp_path / "keys.json").write_text(
        json.dumps(
            {k["hash"]: {"name": k["name"], "scope": k["scope"]} for k in keys.values()}
        )
    )
    (tmp_path / "grants.json").write_text(
        json.dumps(
            [
                {"agent_id": a, "capability": cap, "granted_by": "test"}
                for a in AGENTS
                for cap in CAPABILITIES
            ]
        )
    )
    channels = tmp_path / "channels.json"
    channels.write_text(json.dumps(CHANNELS))
    signing = generate_keypair()
    monkeypatch.setenv("PV_DB_PATH", str(tmp_path / "pv.db"))
    monkeypatch.setenv("PV_API_KEYS_FILE", str(tmp_path / "keys.json"))
    monkeypatch.setenv("PV_GRANTS_FILE", str(tmp_path / "grants.json"))
    monkeypatch.setenv("PV_BASELINE_CAPABILITIES", ",".join(CAPABILITIES))
    monkeypatch.setenv("PV_RECEIPT_SIGNING_KEY", signing["signing_key"])
    monkeypatch.setenv("PV_TRUSTED_PUBLIC_KEYS", signing["public_key"])
    monkeypatch.setenv("PV_CHANNELS_FILE", str(channels))
    monkeypatch.delenv("PV_ALLOW_NO_AUTH", raising=False)
    monkeypatch.delenv("PV_LINEAGE", raising=False)
    return World(
        tmp=tmp_path,
        keys={n: k["key"] for n, k in keys.items()},
        public_key=signing["public_key"],
        signing_key=signing["signing_key"],
        channels=channels,
    )
