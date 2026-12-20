from __future__ import annotations

import base64
import sqlite3
from datetime import UTC, datetime, timedelta

from nacl.signing import SigningKey

from agent_dna.multi_org_admission import evaluate_admission
from agent_dna.multi_org_budget import TwoPhaseBudgetLedger
from agent_dna.multi_org_policy import (
    MultiOrgTrustStore,
    canonical_action_digest,
    sign_endorsement,
)
from agent_dna.multi_org_revocation import MultiOrgRevocationCache
from agent_dna.revocation_list import build_revocation_list
from agent_dna.swarm_guard import SwarmGuard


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
    return sk, bundle


def test_end_to_end_admission_and_short_circuit():
    now = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    conn = sqlite3.connect(":memory:")
    budget = TwoPhaseBudgetLedger(conn)
    swarm = SwarmGuard(conn)
    swarm.register_cohort(cohort_id="c1", max_fanout=4, updated_at=now.isoformat())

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
                _EmptyStore(),
                organisation_id=oid,
                signing_key=sk,
                signer_key_id=kid,
                validity=timedelta(seconds=30),
                now=now,
            ),
            now=now,
        )

    action = {"to": "acct-9", "amount": 500}
    digest = canonical_action_digest(action)
    endorsements = [
        sign_endorsement(
            action_digest=digest,
            organisation_id="org-buyer",
            policy_version="v1",
            decision="ALLOW",
            constraints={"max_amount": 1000},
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
            constraints={"max_amount": 600},
            issued_at=now,
            expires_at=now + timedelta(minutes=2),
            signing_key=bank_sk,
            signer_key_id="bank-k1",
        ),
    ]
    auth = {"execution_authorization_id": "auth-1", "action": {"subject_key_id": "a1"}}

    ok = evaluate_admission(
        action=action,
        decision_id="dec-1",
        link_hash="lnk-1",
        budget=1000,
        amount=500,
        authorization=auth,
        trust_store=trust,
        revocation_cache=rev,
        budget_ledger=budget,
        swarm_guard=swarm,
        cohort_id="c1",
        sender_id="orch-1",
        receiver_id="worker-1",
        authorized_parents={"orch-1"},
        required_orgs=["org-buyer", "org-bank"],
        endorsements=endorsements,
        now=now,
    )
    assert ok.admitted is True and ok.budget_state == "RESERVED"
    assert ok.effective_max_amount == 600

    blocked = evaluate_admission(
        action=action,
        decision_id="dec-2",
        link_hash="lnk-1",
        budget=1000,
        amount=500,
        authorization=auth,
        trust_store=trust,
        revocation_cache=rev,
        budget_ledger=budget,
        swarm_guard=swarm,
        cohort_id="c1",
        sender_id="rogue-peer",
        receiver_id="worker-1",
        authorized_parents={"orch-1"},
        required_orgs=["org-buyer", "org-bank"],
        endorsements=endorsements,
        now=now,
    )
    assert blocked.admitted is False and blocked.stage == "swarm_guard"
