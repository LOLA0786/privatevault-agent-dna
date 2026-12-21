"""End-to-end HTTP demo for cross-organisation admission (Steps 1-8).

Starts a live local HTTP receiver wired to ``evaluate_admission`` and
``reconcile_outcome``, then runs four real HTTP requests across two
organisations (``org-buyer`` and ``org-bank``):

1. Valid payment -> admitted (200) and committed via /v1/outcome.
2. Over-budget payment on the same shared budget -> denied (403).
3. Altered action after endorsement signing -> denied (403).
4. Revoked agent in org-bank's signed revocation list -> denied (403).
"""

from __future__ import annotations

import base64
import json
import sqlite3
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from nacl.signing import SigningKey

from agent_dna.multi_org_admission import evaluate_admission
from agent_dna.multi_org_budget import TwoPhaseBudgetLedger
from agent_dna.multi_org_policy import (
    MultiOrgTrustStore,
    canonical_action_digest,
    sign_endorsement,
)
from agent_dna.multi_org_revocation import MultiOrgRevocationCache
from agent_dna.outcome_reconciler import reconcile_outcome
from agent_dna.revocation_list import build_revocation_list
from agent_dna.swarm_guard import SwarmGuard


class _RowStore:
    def __init__(self, rows: list[tuple[str, str]]) -> None:
        self._rows = rows

    def revocation_rows(self) -> tuple[list[tuple[str, str]], dict[str, str]]:
        return self._rows, {}


def _org(org_id: str, key_id: str) -> tuple[SigningKey, dict[str, Any]]:
    sk = SigningKey.generate()
    pub_b64 = base64.b64encode(bytes(sk.verify_key)).decode("ascii")
    bundle = {
        "spec": "pv-trust-bundle/0.1-experimental",
        "canonicalization": "RFC8785",
        "organisation_id": org_id,
        "bundle_version": 1,
        "pinned_at": "2026-12-20T00:00:00Z",
        "keys": [
            {
                "key_id": key_id,
                "principal": f"principal:{org_id}",
                "algorithm": "ed25519",
                "public_key": pub_b64,
                "usages": ["execution_authorization_signer"],
            }
        ],
    }
    return sk, bundle


def _post(url: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def run_demo() -> None:
    now = datetime.now(UTC)
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    budget = TwoPhaseBudgetLedger(conn)
    swarm = SwarmGuard(conn)
    swarm.register_cohort(
        cohort_id="cohort-1", max_fanout=5, updated_at=now.isoformat()
    )

    buyer_sk, buyer_b = _org("org-buyer", "buyer-k1")
    bank_sk, bank_b = _org("org-bank", "bank-k1")
    trust = MultiOrgTrustStore([buyer_b, bank_b])
    rev = MultiOrgRevocationCache([buyer_b, bank_b])
    for oid, sk, kid in (
        ("org-buyer", buyer_sk, "buyer-k1"),
        ("org-bank", bank_sk, "bank-k1"),
    ):
        rev.update(
            oid,
            build_revocation_list(
                _RowStore([]),
                organisation_id=oid,
                signing_key=sk,
                signer_key_id=kid,
                validity=timedelta(seconds=60),
                now=now,
            ),
            now=now,
        )

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            if self.path == "/v1/admit":
                dec = evaluate_admission(
                    action=body["action"],
                    decision_id=body["decision_id"],
                    link_hash="shared-link-1",
                    budget=500,
                    amount=body["action"]["amount"],
                    authorization=body["authorization"],
                    trust_store=trust,
                    revocation_cache=rev,
                    budget_ledger=budget,
                    swarm_guard=swarm,
                    cohort_id="cohort-1",
                    sender_id="orch-1",
                    receiver_id=body["authorization"]["action"]["subject_key_id"],
                    authorized_parents={"orch-1"},
                    required_orgs=["org-buyer", "org-bank"],
                    endorsements=body["endorsements"],
                    now=datetime.now(UTC),
                )
                return self._send(
                    200 if dec.admitted else 403,
                    {
                        "admitted": dec.admitted,
                        "stage": dec.stage,
                        "reason": dec.reason,
                        "budget_state": dec.budget_state,
                    },
                )
            if self.path == "/v1/outcome":
                rec = reconcile_outcome(
                    budget_ledger=budget,
                    decision_id=body["decision_id"],
                    receipt_id=body["receipt_id"],
                    status=body["status"],
                )
                return self._send(
                    200 if rec.ok else 400,
                    {
                        "ok": rec.ok,
                        "state": rec.budget_result.state,
                        "reserved": rec.budget_result.reserved,
                        "committed": rec.budget_result.committed,
                    },
                )
            self._send(404, {"error": "not_found"})

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"

    def endorse(action: dict[str, Any]) -> list[dict[str, Any]]:
        digest = canonical_action_digest(action)
        return [
            sign_endorsement(
                action_digest=digest,
                organisation_id="org-buyer",
                policy_version="v1",
                decision="ALLOW",
                constraints={"max_amount": 500},
                issued_at=now,
                expires_at=now + timedelta(minutes=5),
                signing_key=buyer_sk,
                signer_key_id="buyer-k1",
            ),
            sign_endorsement(
                action_digest=digest,
                organisation_id="org-bank",
                policy_version="v2",
                decision="ALLOW",
                constraints={"max_amount": 500},
                issued_at=now,
                expires_at=now + timedelta(minutes=5),
                signing_key=bank_sk,
                signer_key_id="bank-k1",
            ),
        ]

    try:
        # 1. Valid payment -> admitted & committed
        a1 = {"to": "acct-1", "amount": 300}
        code, res = _post(
            f"{base}/v1/admit",
            {
                "decision_id": "d1",
                "action": a1,
                "authorization": {
                    "execution_authorization_id": "auth-1",
                    "action": {"subject_key_id": "agent-1"},
                },
                "endorsements": endorse(a1),
            },
        )
        print("1. VALID PAYMENT:", code, res)
        ocode, ores = _post(
            f"{base}/v1/outcome",
            {"decision_id": "d1", "receipt_id": "rcpt-1", "status": "EXECUTED"},
        )
        print("   COMMIT OUTCOME:", ocode, ores)

        # 2. Shared budget exceeded (300 already committed of 500)
        a2 = {"to": "acct-2", "amount": 250}
        code, res = _post(
            f"{base}/v1/admit",
            {
                "decision_id": "d2",
                "action": a2,
                "authorization": {
                    "execution_authorization_id": "auth-2",
                    "action": {"subject_key_id": "agent-1"},
                },
                "endorsements": endorse(a2),
            },
        )
        print("2. OVER BUDGET:", code, res)

        # 3. Altered action after signing
        a3_signed = {"to": "acct-3", "amount": 50}
        a3_altered = {"to": "acct-evil", "amount": 50}
        code, res = _post(
            f"{base}/v1/admit",
            {
                "decision_id": "d3",
                "action": a3_altered,
                "authorization": {
                    "execution_authorization_id": "auth-3",
                    "action": {"subject_key_id": "agent-1"},
                },
                "endorsements": endorse(a3_signed),
            },
        )
        print("3. ALTERED ACTION:", code, res)

        # 4. Revoked agent in org-bank's signed revocation list
        rev.update(
            "org-bank",
            build_revocation_list(
                _RowStore([("agent", "agent-1")]),
                organisation_id="org-bank",
                signing_key=bank_sk,
                signer_key_id="bank-k1",
                validity=timedelta(seconds=60),
                now=datetime.now(UTC),
            ),
            now=datetime.now(UTC),
        )
        a4 = {"to": "acct-4", "amount": 50}
        code, res = _post(
            f"{base}/v1/admit",
            {
                "decision_id": "d4",
                "action": a4,
                "authorization": {
                    "execution_authorization_id": "auth-4",
                    "action": {"subject_key_id": "agent-1"},
                },
                "endorsements": endorse(a4),
            },
        )
        print("4. REVOKED AGENT:", code, res)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


if __name__ == "__main__":
    run_demo()
