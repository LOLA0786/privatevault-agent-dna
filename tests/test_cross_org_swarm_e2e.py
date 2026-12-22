from __future__ import annotations

import base64
import json
import sqlite3
from datetime import UTC, datetime, timedelta

from nacl.signing import SigningKey

from agent_dna.checkpoint import build_checkpoint
from agent_dna.checkpoint_exchange import CheckpointExchangeStore
from agent_dna.identity_registry import IdentityRegistry
from agent_dna.multi_org_admission import evaluate_admission
from agent_dna.multi_org_budget import TwoPhaseBudgetLedger
from agent_dna.multi_org_policy import (
    MultiOrgTrustStore,
    canonical_action_digest,
    sign_endorsement,
)
from agent_dna.multi_org_revocation import (
    DelegationRevocationStore,
    MultiOrgRevocationCache,
)
from agent_dna.outcome_reconciler import reconcile_outcome
from agent_dna.revocation_list import build_revocation_list
from agent_dna.signer_python import ReceiptSigner, generate_keypair
from agent_dna.swarm_guard import SwarmGuard
from agent_dna.witness import LogPolicy


class _EmptyStore:
    def revocation_rows(self) -> tuple[list[tuple[str, str]], dict[str, str]]:
        return [], {}


def _org(org_id: str, key_id: str):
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
    return sk, pub_b64, bundle


def test_full_cross_org_and_swarm_lifecycle():
    now = datetime(2026, 12, 20, 13, 0, tzinfo=UTC)
    conn = sqlite3.connect(":memory:")

    registry = IdentityRegistry(conn)
    receipts = generate_keypair()
    log_pins = {
        "org-buyer": LogPolicy(
            "org-buyer", frozenset({receipts["public_key"]}), frozenset()
        )
    }
    checkpoints = CheckpointExchangeStore(conn, log_pins)
    delegation_rev = DelegationRevocationStore(conn)
    budget = TwoPhaseBudgetLedger(conn)
    swarm = SwarmGuard(conn)
    swarm.register_cohort(cohort_id="swarm-1", max_fanout=2, updated_at=now.isoformat())

    buyer_sk, buyer_pub, buyer_b = _org("org-buyer", "buyer-k1")
    bank_sk, bank_pub, bank_b = _org("org-bank", "bank-k1")
    for oid, kid, pub in (
        ("org-buyer", "buyer-k1", buyer_pub),
        ("org-bank", "bank-k1", bank_pub),
    ):
        registry.enrol(
            organisation_id=oid,
            key_id=kid,
            principal=f"principal:{oid}",
            public_key=pub,
            role="issuer",
            vendor="PrivateVault",
            owner="sec-ops",
            usages=["execution_authorization_signer"],
            not_before="2026-12-01T00:00:00Z",
            not_after="2027-12-01T00:00:00Z",
        )
    assert len(registry.active_keys("org-buyer")) == 1

    cp = checkpoints.receive(
        build_checkpoint(
            [json.dumps({"record_hash": f"{i:064x}", "agent_id": "a"}) for i in (1, 2)],
            signer=ReceiptSigner(seed_hex=receipts["signing_key"]),
            version=2,
            origin="org-buyer",
        ),
        submitted_by="org-buyer",
        received_at=now.isoformat(),
    )
    assert cp.accepted is True

    trust = MultiOrgTrustStore([buyer_b, bank_b])
    rev = MultiOrgRevocationCache([buyer_b, bank_b])
    for oid, sk, kid in (
        ("org-buyer", buyer_sk, "buyer-k1"),
        ("org-bank", bank_sk, "bank-k1"),
    ):
        rev.update(
            oid,
            build_revocation_list(
                _EmptyStore(),
                organisation_id=oid,
                signing_key=sk,
                signer_key_id=kid,
                validity=timedelta(seconds=30),
                now=now,
            ),
            now=now,
        )
    assert delegation_rev.is_revoked("link", "lnk-1") is False

    action = {"to": "acct-42", "amount": 250}
    digest = canonical_action_digest(action)
    endorsements = [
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
            constraints={"max_amount": 300},
            issued_at=now,
            expires_at=now + timedelta(minutes=2),
            signing_key=bank_sk,
            signer_key_id="bank-k1",
        ),
    ]
    auth = {"execution_authorization_id": "auth-42", "action": {"subject_key_id": "w1"}}

    decision = evaluate_admission(
        action=action,
        decision_id="dec-42",
        link_hash="lnk-1",
        budget=500,
        amount=250,
        authorization=auth,
        trust_store=trust,
        revocation_cache=rev,
        budget_ledger=budget,
        swarm_guard=swarm,
        cohort_id="swarm-1",
        sender_id="orch-1",
        receiver_id="w1",
        authorized_parents={"orch-1"},
        required_orgs=["org-buyer", "org-bank"],
        endorsements=endorsements,
        now=now,
    )
    assert decision.admitted is True and decision.budget_state == "RESERVED"

    reconciled = reconcile_outcome(
        budget_ledger=budget,
        decision_id="dec-42",
        receipt_id="rcpt-42",
        status="EXECUTED",
    )
    assert reconciled.ok and reconciled.budget_result.committed == 25000
    assert reconciled.budget_result.reserved == 0
