from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

from nacl.signing import SigningKey

from agent_dna.multi_org_policy import (
    MultiOrgTrustStore,
    canonical_action_digest,
    evaluate_policy_intersection,
    sign_endorsement,
)


def _org(org_id: str, key_id: str):
    sk = SigningKey.generate()
    pub_b64 = base64.b64encode(bytes(sk.verify_key)).decode("ascii")
    bundle = {
        "organisation_id": org_id,
        "keys": [
            {
                "key_id": key_id,
                "algorithm": "Ed25519",
                "public_key": pub_b64,
                "usages": ["execution_authorization_signer"],
            }
        ],
    }
    return sk, bundle


def test_intersection_allows_and_narrows_bounds():
    now = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
    buyer_sk, buyer_bundle = _org("org-buyer", "buyer-k1")
    bank_sk, bank_bundle = _org("org-bank", "bank-k1")
    store = MultiOrgTrustStore([buyer_bundle, bank_bundle])
    digest = canonical_action_digest({"to": "acct-9", "amount": 500})

    e1 = sign_endorsement(
        action_digest=digest,
        organisation_id="org-buyer",
        policy_version="v1",
        decision="ALLOW",
        constraints={"max_amount": 1000, "allowed_actions": ["pay", "refund"]},
        issued_at=now,
        expires_at=now + timedelta(minutes=5),
        signing_key=buyer_sk,
        signer_key_id="buyer-k1",
    )
    e2 = sign_endorsement(
        action_digest=digest,
        organisation_id="org-bank",
        policy_version="v3",
        decision="ALLOW",
        constraints={"max_amount": 750, "allowed_actions": ["pay"]},
        issued_at=now,
        expires_at=now + timedelta(minutes=2),
        signing_key=bank_sk,
        signer_key_id="bank-k1",
    )

    result = evaluate_policy_intersection(
        trust_store=store,
        required_orgs=["org-buyer", "org-bank"],
        action_digest=digest,
        endorsements=[e1, e2],
        now=now + timedelta(seconds=10),
    )
    assert result.allowed is True
    assert result.effective_max_amount == 750
    assert result.effective_allowed_actions == frozenset({"pay"})
    assert result.effective_expires_at == now + timedelta(minutes=2)


def test_intersection_fails_closed_on_missing_or_deny():
    now = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
    buyer_sk, buyer_bundle = _org("org-buyer", "buyer-k1")
    bank_sk, bank_bundle = _org("org-bank", "bank-k1")
    store = MultiOrgTrustStore([buyer_bundle, bank_bundle])
    digest = canonical_action_digest({"to": "acct-9", "amount": 500})

    e1 = sign_endorsement(
        action_digest=digest,
        organisation_id="org-buyer",
        policy_version="v1",
        decision="ALLOW",
        constraints={"max_amount": 1000},
        issued_at=now,
        expires_at=now + timedelta(minutes=5),
        signing_key=buyer_sk,
        signer_key_id="buyer-k1",
    )
    missing = evaluate_policy_intersection(
        trust_store=store,
        required_orgs=["org-buyer", "org-bank"],
        action_digest=digest,
        endorsements=[e1],
        now=now,
    )
    assert missing.allowed is False

    e2 = sign_endorsement(
        action_digest=digest,
        organisation_id="org-bank",
        policy_version="v3",
        decision="DENY",
        constraints={},
        issued_at=now,
        expires_at=now + timedelta(minutes=5),
        signing_key=bank_sk,
        signer_key_id="bank-k1",
    )
    denied = evaluate_policy_intersection(
        trust_store=store,
        required_orgs=["org-buyer", "org-bank"],
        action_digest=digest,
        endorsements=[e1, e2],
        now=now,
    )
    assert denied.allowed is False
    assert "DENY" in denied.reason
