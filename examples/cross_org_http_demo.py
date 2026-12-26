"""Run a real loopback HTTP receiver with synthetic organisations and ephemeral keys.

uv run python -m examples.cross_org_http_demo --out ./enterprise-evidence
"""

from __future__ import annotations

import argparse
import json
import secrets
import socket
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import httpx
import uvicorn
from nacl.signing import SigningKey

from agent_dna.api.enterprise import PREFIX, SCOPES, create_app, token_hash
from agent_dna.authority_v01 import canonicalize, encode_public_key, sign_document
from agent_dna.enterprise.audit import verify_export
from agent_dna.enterprise.protocol import Doc, Policy, digest
from agent_dna.enterprise.receiver import Receiver


class World:
    """Test fixture only. In a deployment every participant keeps its own key."""

    def __init__(self, now: int):
        self.now = now
        self.keys: dict[str, SigningKey] = {}
        self.log = SigningKey.generate()
        registry: Doc = {}

        def enrol(kid: str, org: str, role: str, principal: str) -> None:
            key = SigningKey.generate()
            self.keys[kid] = key
            registry[kid] = dict(
                organisation=org,
                principal=principal,
                role=role,
                public_key=encode_public_key(key),
                valid_from=now - 600,
                valid_until=now + 7200,
                status="ACTIVE",
            )

        for org in ("buyer", "bank"):
            for role in ("organisation", "approver", "revoker"):
                kid = f"{org}-{role}"
                enrol(kid, org, role, kid)
        enrol("bank-next", "bank", "organisation", "bank-organisation")
        registry["bank-organisation"].update(status="ROTATING", valid_until=now + 600)
        enrol("settlement", "bank", "executor", "settlement")
        for agent in ("root", "worker", "sub", "sibling"):
            enrol(agent, "buyer" if agent == "root" else "bank", "agent", agent)
        self.policy = Policy.model_validate(
            dict(
                spec="pv-enterprise-policy/1",
                receiver="bank-receiver",
                account="buyer-inr-1",
                currency="INR",
                organisations=["buyer", "bank"],
                root="root",
                registry=registry,
                log_key=encode_public_key(self.log),
                bounds=dict(
                    budget=50000,
                    scope=["pay", "refund"],
                    destinations=["acct-1", "acct-2"],
                    depth=3,
                    expires=now + 3600,
                ),
            )
        )
        self.tokens = {scope: secrets.token_hex(32) for scope in SCOPES}

    def app(self, receiver: Receiver, limit: int = 60) -> Any:
        return create_app(
            receiver,
            {k: token_hash(v) for k, v in self.tokens.items()},
            per_minute=limit,
        )

    def signed(self, kid: str, kind: str, **fields: Any) -> Doc:
        doc = {
            "domain": digest(self.policy),
            "spec": f"pv-enterprise-{kind}/1",
            "key_id": kid,
            "issued": self.now,
            **fields,
        }
        return sign_document(doc, self.keys[kid], signature_field="signature")

    def feed(self, org: str, seq: int = 1, **updates: Any) -> Doc:
        fields = dict(
            organisation=org,
            sequence=seq,
            expires=self.now + 60,
            suspended=False,
            agents=[],
            keys=[],
            permits=[],
            delegations=[],
            approvers=[],
        )
        return self.signed(org + "-revoker", "revocations", **(fields | updates))

    def link(
        self,
        issuer: str = "root",
        child: str = "worker",
        parent: Doc | None = None,
        **changes: Any,
    ) -> Doc:
        bounds = dict(
            scope=["pay"],
            destinations=["acct-1"],
            depth=1 if not parent else 0,
            expires=self.now + 900,
            budget=50000,
        )
        return self.signed(
            issuer,
            "delegation",
            parent=digest(parent or self.policy),
            link_id=f"to-{child}",
            child=child,
            bounds=bounds | changes,
        )

    def permit(
        self,
        pid: str,
        amount: int,
        links: list[Doc] | None = None,
        *,
        bank_key: str = "bank-organisation",
        **changes: Any,
    ) -> Doc:
        if links is None:
            links = [self.link()]
        subject = links[-1]["child"] if links else "root"
        action = (
            dict(
                spec="pv-enterprise-action/1",
                domain=digest(self.policy),
                receiver=self.policy.receiver,
                permit_id=pid,
                chain_tip=digest(links[-1] if links else self.policy),
                subject=subject,
                issued=self.now,
                expires=self.now + 120,
                operation="pay",
                amount=amount,
                currency="INR",
                destination="acct-1",
            )
            | changes
        )
        fingerprint = digest(action)
        approvals = []
        votes = []
        for org in self.policy.organisations:
            human = org + "-approver"
            common = dict(
                organisation=org,
                action_digest=fingerprint,
                expires=action["expires"],
                decision="ALLOW",
                approver=human,
            )
            approval = self.signed(human, "approval", **common)
            issuer = bank_key if org == "bank" else "buyer-organisation"
            votes.append(
                self.signed(issuer, "allow", approval_digest=digest(approval), **common)
            )
            approvals.append(approval)
        return dict(
            action=action,
            links=links,
            approvals=approvals,
            endorsements=votes,
            presenter=self.signed(subject, "present", action_digest=fingerprint),
        )

    def outcome(
        self, p: Doc, status: str, receipt: str = "r1", *, issued: int | None = None
    ) -> Doc:
        return self.signed(
            "settlement",
            "outcome",
            permit_id=p["action"]["permit_id"],
            action_digest=digest(p["action"]),
            receipt_id=receipt,
            issued=self.now if issued is None else issued,
            status=status,
        )


@contextmanager
def _serve(app: Any):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(
            uvicorn.Config(app, log_level="error", access_log=False, ws="none")
        )
        thread = threading.Thread(
            target=server.run, kwargs={"sockets": [sock]}, daemon=True
        )
        thread.start()
        try:
            for _ in range(500):
                if server.started:
                    break
                time.sleep(0.01)
            if not server.started:
                raise RuntimeError("loopback listener did not start")
            with httpx.Client(
                base_url=f"http://127.0.0.1:{sock.getsockname()[1]}{PREFIX}/",
                trust_env=False,
            ) as client:
                yield client
        finally:
            server.should_exit = True
            thread.join(timeout=10)


def _exercise(world: World, client: httpx.Client) -> Doc:
    def call(scope: str, body: Doc | None = None, expected: int = 200) -> Doc:
        response = client.request(
            "POST" if body else "GET",
            scope,
            json=body,
            headers={"X-API-Key": world.tokens[scope]},
        )
        if response.status_code != expected:
            raise RuntimeError(f"{scope} returned {response.status_code}")
        return response.json()

    for org in world.policy.organisations:
        call("revocations", world.feed(org))
    p = world.permit("p1", 30000)
    print("1. VALID PAYMENT: 200", call("admit", p))
    print(
        "   COMMIT OUTCOME: 200",
        call("outcome", world.outcome(p, "EXECUTED", issued=int(time.time()))),
    )
    altered = world.permit("p3", 5000)
    altered["action"]["destination"] = "acct-evil"
    for label, body, reason in [
        ("2. OVER BUDGET", world.permit("p2", 25000), "budget_exceeded"),
        ("3. ALTERED ACTION", altered, "action_digest mismatch"),
        ("4. REVOKED AGENT", world.permit("p4", 5000), "RECEIVER_PERMIT_REVOKED"),
    ]:
        if reason == "RECEIVER_PERMIT_REVOKED":
            call("revocations", world.feed("bank", 2, agents=["worker"]))
        refusal = call("admit", body, 403)
        if refusal["reason"] != reason:
            raise RuntimeError("unexpected refusal")
        print(label + ": 403", refusal)
    return call("audit")


def run_demo(out: Path | None = None) -> None:
    print(
        "DEMO ONLY. Synthetic parties and signed receipts. No customer sandbox or real transfer."
    )
    world = World(int(time.time()))
    with TemporaryDirectory() as temp:
        receiver = Receiver(str(Path(temp) / "ledger.db"), world.policy, world.log)
        with _serve(world.app(receiver)) as client:
            pack = _exercise(world, client)
        receiver.close()
    result = verify_export(world.policy, pack)
    if (
        result["accounts"]["root"]["committed"] != 30000
        or result["accounts"]["root"]["reserved"]
    ):
        raise RuntimeError("unexpected balance")
    if out:
        out.mkdir(parents=True, exist_ok=False)
        (out / "policy.json").write_bytes(canonicalize(world.policy.model_dump()))
        (out / "audit.json").write_bytes(canonicalize(pack))
    print("POLICY SHA256", digest(world.policy))
    print("OFFLINE VERIFIED", json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    run_demo(parser.parse_args().out)
