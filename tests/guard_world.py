"""A real server with guards, for ``test_guards.py`` and ``test_guard_attacks.py``."""

from __future__ import annotations

import importlib
import json
from typing import Any

import pytest
from fastapi.testclient import TestClient
from nacl.signing import SigningKey

from agent_dna.apikeys import generate_key
from agent_dna.authority_v01 import CANONICALIZATION, TRUST_SPEC, encode_public_key
from agent_dna.guards.gate import clearing
from tests.approval_world import ApproverWorld
from tests.decide_binding import decide_json, dispatch_context_for, execution_action_for
from tests.pg_support import requires_pg
from tests.test_api_approval_bridge import _dispatch
from tests.test_authorize_mint_claim import _authorize_body

ORG = "firm.example"
TEXT = {"type": "string"}


def operation(name: str, fields: dict[str, Any], **more: Any) -> dict[str, Any]:
    return {
        "operation_id": name,
        "capability": f"test.{name}",
        "transport": "https",
        "destination": "bank.example",
        "operation": f"POST /v1/{name}",
        "parameters_schema": {
            "type": "object",
            "properties": fields,
            "additionalProperties": False,
        },
        **more,
    }


OPERATIONS = [
    operation(
        "pay",
        {"account": TEXT, "amount": {"type": "integer"}},
        moves={
            "amount": "amount",
            "unit": "major",
            "currencies": ["INR"],
            "to": ["account"],
            "to_kind": "bank account",
        },
    ),
    operation(  # moves nothing, and decides where money goes
        "add-account",
        {
            "vendor": TEXT,
            "bank": {**operation("", {"number": TEXT})["parameters_schema"]},
        },
        moves=False,
        names={"bank account": ["bank.number"]},
    ),
    operation("read", {"id": TEXT}, moves=False),
]
POLICY = {
    "version": "1.0",
    "policies": [
        {
            "id": name,
            "capability": "test.pay",
            "outcome": outcome,
            "reason": name,
            "condition": {"field": "arguments.amount", "operator": ">", "value": above},
        }
        for name, outcome, above in (
            ("too much", "block", 1_000_000),
            ("large", "require_approval", 100_000),
        )
    ],
}
MAIL_CODES = {
    "ACCOUNT_CAME_BY_MAIL": {
        "about": "bank account",
        "then": "hold",
        "says": "This account came by mail. It is not in the vendor book.",
    },
    "SENDER_NOT_THE_VENDOR": {
        "about": "bank account",
        "then": "stop",
        "says": "The mail with this account was not sent by the vendor.",
    },
}


def guard(guard_id: str = "mail-guard", **changes: Any) -> dict[str, Any]:
    return {
        "id": guard_id,
        "mode": "enforce",
        "covers": ["pay", "add-account"],
        "silent_after_seconds": 900,
        "most_open": 200,
        "codes": MAIL_CODES,
        **changes,
    }


def guards_file(*guards: dict[str, Any]) -> dict[str, Any]:
    return {"spec": "pv-guards/0.1", "guards": list(guards)}


class World:
    def __init__(self, client: TestClient, server: Any, keys: dict[str, str], people):
        self.client, self.server, self.keys, self.people = client, server, keys, people

    @property
    def ledger(self) -> Any:
        return self.server.state["guard_ledger"]

    def post(self, path: str, body: dict[str, Any], key: str) -> Any:
        return self.client.post(path, headers={"X-API-Key": self.keys[key]}, json=body)

    # ---- a guard -------------------------------------------------------------

    def report(self, *findings: Any, by: str = "mail-guard") -> Any:
        """Each finding is a code and the values of an ID."""
        listed = [{"code": code, "about": list(about)} for code, *about in findings]
        return self.post("/v1/guards/findings", {"findings": listed}, by)

    def since_last_report(self, seconds: float) -> None:
        conn = self.ledger._conn
        conn.execute(
            "UPDATE guard_reports SET last_report = last_report - ?", (seconds,)
        )
        conn.commit()

    # ---- an agent ------------------------------------------------------------

    def action(
        self, name: str, arguments: dict[str, Any], agent: str = "payer"
    ) -> dict[str, Any]:
        return execution_action_for(
            agent, f"test.{name}", arguments, resource="book:1", org=ORG
        )

    def ask(
        self, name: str, arguments: dict[str, Any], approval: Any = None, **extra: Any
    ) -> dict[str, Any]:
        body = decide_json(
            "payer",
            f"test.{name}",
            arguments=arguments,
            resource="book:1",
            org=ORG,
            request_id="req-1",
            dispatch_context=dispatch_context_for(
                operation=f"POST /v1/{name}", destination="bank.example"
            ),
            **({"approval": approval} if approval is not None else {}),
            **extra,
        )
        return self.post("/v1/decide", body, "payer").json()

    def pay(
        self, account: Any, amount: int = 5, approval: Any = None, **extra: Any
    ) -> dict[str, Any]:
        return self.ask(
            "pay", {"account": account, "amount": amount}, approval, **extra
        )

    def permit(
        self,
        answer: dict[str, Any],
        account: str,
        amount: int = 5,
        agent: str = "payer",
    ) -> Any:
        record = answer["record"]
        dispatch = {
            **_dispatch(),
            "operation": "POST /v1/pay",
            "destination": "bank.example",
            "credential_audience": "bank.example",
        }
        action = self.action("pay", {"account": account, "amount": amount}, agent)
        body = _authorize_body(
            record,
            wire=json.dumps(
                action["parameters"], sort_keys=True, separators=(",", ":")
            ).encode(),
            dispatch=dispatch,
            action=action,
        )
        body.update(agent_id=agent, organisation_id=ORG)
        if record["triggered_by"] == "approval":
            body["approval_artifact_digest"] = record["approval_ref"]
        for sealed_by_the_server in (
            "authority_receipt_digest",
            "state_snapshot_digest",
            "policy_bundle_digest",
            "obligations_digest",
        ):
            del body[sealed_by_the_server]
        return self.post("/v1/authorize", body, agent)

    # ---- the owner -------------------------------------------------------------

    def approve(
        self, account: str, amount: int = 5, *, held: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """The owner's signature; with ``held``, for the findings in that answer."""
        action = self.action("pay", {"account": account, "amount": amount})
        found = {"findings": held["guard_findings"]["digest"]} if held else {}
        return self.people.approve(action, request_id="req-1", **found)

    def clear(
        self,
        *findings: str,
        because: str = "wrong",
        signed: Any = None,
        by: str = "desk",
    ) -> Any:
        listed = [f for f in self.overview()["findings"] if f["finding_id"] in findings]
        action = clearing(
            "mail-guard", listed, because=because, reader=by, organisation=ORG
        )
        body = {"guard": "mail-guard", "findings": list(findings), "because": because}
        approval = signed or self.people.approve(action, request_id="clear-1")
        return self.post("/v1/guards/clear", {**body, "approval": approval}, by)

    def overview(self) -> dict[str, Any]:
        return self.client.get(
            "/v1/guards/findings", headers={"X-API-Key": self.keys["desk"]}
        ).json()


@pytest.fixture(params=["sqlite", pytest.param("postgresql", marks=requires_pg)])
def start(request, tmp_path, monkeypatch):
    """Start a server on one database; starting again is a restart."""
    import api.server as server

    if request.param == "postgresql":
        monkeypatch.setenv("PV_DATABASE_URL", request.getfixturevalue("dsn"))
    else:
        monkeypatch.delenv("PV_DATABASE_URL", raising=False)

    people = ApproverWorld(ORG)
    named = {
        "payer": "full",
        "payer-2": "full",
        "desk": "guards:read",
        "mail-guard": "guards:report",
        "log-guard": "guards:report",
        "stranger": "guards:report",
    }
    keys = {name: generate_key(name, scope) for name, scope in named.items()}
    signer, receipts = SigningKey.generate(), SigningKey.generate()
    (tmp_path / "exec.key").write_bytes(bytes(signer))
    trust = {
        "spec": TRUST_SPEC,
        "canonicalization": CANONICALIZATION,
        "organisation_id": ORG,
        "bundle_version": 1,
        "pinned_at": "2026-01-01T00:00:00Z",
        "keys": [
            {
                "key_id": "k1",
                "principal": f"runtime@{ORG}",
                "algorithm": "ed25519",
                "public_key": encode_public_key(signer),
                "usages": ["execution_authorization_signer"],
            }
        ],
    }
    running: list[TestClient] = []

    def stop() -> None:
        while running:
            running.pop().__exit__(None, None, None)

    def _start(
        *guards: dict[str, Any],
        operations: Any = None,
        keys_file: dict[str, Any] | None = None,
        grants: Any = ("payer",),
        **env: str,
    ) -> World:
        stop()
        operations = operations or OPERATIONS
        files = {
            "PV_API_KEYS_FILE": keys_file
            or {
                k["hash"]: {"name": k["name"], "scope": k["scope"]}
                for k in keys.values()
            },
            "PV_GRANTS_FILE": [
                {
                    "agent_id": agent,
                    "capability": f"test.{o['operation_id']}",
                    "granted_by": "t",
                }
                for agent in grants
                for o in operations
            ],
            "PV_OPERATIONS_FILE": {
                "spec": "pv-operations/0.1",
                "operations": operations,
            },
            "PV_POLICY_FILE": POLICY,
            "PV_APPROVER_TRUST_BUNDLE": people.bundle,
            "PV_TRUST_BUNDLE": trust,
        }
        monkeypatch.delenv("PV_GUARDS_FILE", raising=False)
        if guards:
            files["PV_GUARDS_FILE"] = guards_file(*guards)
        for name, content in files.items():
            path = tmp_path / f"{name}.json"
            path.write_text(json.dumps(content))
            monkeypatch.setenv(name, str(path))
        for name, value in {
            "PV_DB_PATH": str(tmp_path / "pv.db"),
            "PV_EXECUTION_SIGNER_KEY": str(tmp_path / "exec.key"),
            "PV_RECEIPT_SIGNING_KEY": bytes(receipts).hex(),
            "PV_TRUSTED_PUBLIC_KEYS": bytes(receipts.verify_key).hex(),
            "PV_BASELINE_CAPABILITIES": ",".join(o["capability"] for o in operations),
            **env,
        }.items():
            monkeypatch.setenv(name, value)
        monkeypatch.delenv("PV_ALLOW_NO_AUTH", raising=False)
        importlib.reload(server)
        server._pv_signer_cache.clear()
        client = TestClient(server.app)
        client.__enter__()
        running.append(client)
        return World(client, server, {n: k["key"] for n, k in keys.items()}, people)

    yield _start
    stop()
