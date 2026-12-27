"""A real server with a memory that agents share, for the ADR 0079 tests."""

from __future__ import annotations

import copy
import importlib
import json
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from agent_dna.apikeys import generate_key
from agent_dna.channels import CHANNEL_READ, CHANNEL_WRITE
from agent_dna.memory.client import Memory
from agent_dna.messages import Messages
from agent_dna.signer_python import generate_keypair
from tests.approval_world import ApproverWorld
from tests.decide_binding import decide_json

ORG = "firm.example"
STORE = "store.memory"
AGENTS = ("planner", "scout", "payer", "outsider")
RULES: dict[str, Any] = {
    "planner/*": {"owner": "planner", "ask": "never"},
    "scout/*": {"owner": "scout", "ask": "never"},
    "limits/*": {"owner": "planner", "ask": "changes"},
    "company/*": {"owner": "planner", "ask": "always"},
}
CHANNEL: dict[str, Any] = {
    "writers": ["planner", "scout"],
    "readers": ["planner", "scout", "payer"],
    "format": "text",
    "max_bytes": 4096,
}
NOTES = {**CHANNEL, "readers": ["scout"]}


class World:
    def __init__(self, folder: Path, monkeypatch: Any, dsn: str | None = None) -> None:
        self.folder, self.dsn = folder, dsn
        keys = {name: generate_key(name, "full") for name in AGENTS}
        keys["auditor"] = generate_key("auditor", "audit")
        keys["privacy"] = generate_key("privacy", "messages")
        self.keys = {name: key["key"] for name, key in keys.items()}
        self.people = ApproverWorld(ORG)
        signing = generate_keypair()
        self.public_key = signing["public_key"]
        self.write(
            "keys.json",
            {
                k["hash"]: {"name": k["name"], "scope": k["scope"]}
                for k in keys.values()
            },
        )
        self.write(
            "grants.json",
            [
                {"agent_id": agent, "capability": capability, "granted_by": "test"}
                for agent in AGENTS
                for capability in (CHANNEL_WRITE, CHANNEL_READ)
            ],
        )
        self.write("approvers.json", self.people.bundle)
        self.entries(RULES)
        for name, value in {
            "PV_API_KEYS_FILE": self.path("keys.json"),
            "PV_GRANTS_FILE": self.path("grants.json"),
            "PV_CHANNELS_FILE": self.path("channels.json"),
            "PV_APPROVER_TRUST_BUNDLE": self.path("approvers.json"),
            "PV_BASELINE_CAPABILITIES": f"{CHANNEL_WRITE},{CHANNEL_READ}",
            "PV_RECEIPT_SIGNING_KEY": signing["signing_key"],
            "PV_TRUSTED_PUBLIC_KEYS": signing["public_key"],
            **({"PV_DATABASE_URL": dsn} if dsn else {"PV_DB_PATH": self.path("pv.db")}),
        }.items():
            monkeypatch.setenv(name, value)
        for name in ("PV_ALLOW_NO_AUTH", "PV_LINEAGE"):
            monkeypatch.delenv(name, raising=False)
        self.client: TestClient | None = None
        self.server: Any = None

    def path(self, name: str) -> str:
        return str(self.folder / name)

    def write(self, name: str, content: Any) -> None:
        (self.folder / name).write_text(json.dumps(content), "utf-8")

    def entries(self, rules: dict[str, Any], **changes: Any) -> None:
        store = {**CHANNEL, "entries": rules, **changes}
        channels = {STORE: store, "store.notes": NOTES}
        self.write("channels.json", {"channels": channels})

    @contextmanager
    def running(self) -> Iterator[World]:
        """A server, started anew."""
        import api.server as server

        importlib.reload(server)
        with TestClient(server.app) as client:
            self.client, self.server = client, server
            yield self

    # ---- an agent ------------------------------------------------------------

    def request(self, agent: str, entry: Any, text: Any, was: Any, **more: Any) -> dict:
        body = {"entry": entry, "text": text, "was": was}
        arguments = {"channel": STORE, "body": body}
        number = f"mem-{uuid.uuid4().hex}"
        return decide_json(
            agent, CHANNEL_WRITE, arguments=arguments, request_id=number, **more
        )

    def post(self, agent: str, payload: dict[str, Any]) -> Any:
        assert self.client is not None
        return self.client.post(
            "/v1/decide", headers={"X-API-Key": self.keys[agent]}, json=payload
        )

    def put(self, agent: str, entry: Any, text: Any, was: Any = None) -> Any:
        return self.post(agent, self.request(agent, entry, text, was))

    def ask(self, agent: str, query: Any) -> Any:
        arguments = {"channel": STORE, "query": query}
        return self.post(agent, decide_json(agent, CHANNEL_READ, arguments=arguments))

    def text(self, entry: str, agent: str = "payer") -> str | None:
        answer = self.ask(agent, {"entry": entry})
        assert answer.status_code == 200, answer.text
        text: str | None = answer.json()["memory"]["text"]
        return text

    def signed(self, payload: dict[str, Any], **how: Any) -> dict[str, Any]:
        """The same request with a person's yes to exactly that."""
        approval = self.people.approve(
            copy.deepcopy(payload["execution_action"]),
            request_id=payload["request_id"],
            **how,
        )
        return {**payload, "approval": approval}

    def memory(self, agent: str) -> Memory:
        """As an agent's own program has it."""
        messages = Messages(
            "http://127.0.0.1",
            api_key=self.keys[agent],
            agent_id=agent,
            client=self.client,  # type: ignore[arg-type]
        )
        return Memory(STORE, messages)

    # ---- people --------------------------------------------------------------

    def events(self) -> list[dict[str, Any]]:
        assert self.client is not None
        answer = self.client.get(
            "/v1/memory/events", headers={"X-API-Key": self.keys["auditor"]}
        )
        assert answer.status_code == 200, answer.text
        events: list[dict[str, Any]] = [e["event"] for e in answer.json()["events"]]
        return events

    def erase(self, entry: str, by: str = "privacy") -> Any:
        assert self.client is not None
        return self.client.delete(
            f"/v1/memory/{STORE}/{entry}", headers={"X-API-Key": self.keys[by]}
        )

    def sql(self, statement: str, *values: Any) -> list[Any]:
        """Somebody who can write to the database."""
        if self.dsn:
            import psycopg

            with psycopg.connect(self.dsn) as conn:
                cursor = conn.execute(statement.replace("?", "%s"), values)
                return cursor.fetchall() if cursor.description else []
        conn = sqlite3.connect(self.path("pv.db"), timeout=30)
        try:
            rows = conn.execute(statement, values).fetchall()
            conn.commit()
        finally:
            conn.close()
        return rows


def codes(answer: Any) -> list[str]:
    return [finding["code"] for finding in answer.json()["channel"]["findings"]]
