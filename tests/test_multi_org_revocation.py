from __future__ import annotations

import base64
import sqlite3
from datetime import UTC, datetime, timedelta

from nacl.signing import SigningKey

from agent_dna.multi_org_revocation import (
    DelegationRevocationStore,
    MultiOrgRevocationCache,
)
from agent_dna.revocation_list import (
    RECEIVER_PERMIT_REVOKED,
    RECEIVER_REVOCATION_LIST_STALE,
    build_revocation_list,
)


class _FakeStore:
    def __init__(self, rows: list[tuple[str, str]]) -> None:
        self._rows = rows

    def revocation_rows(self) -> tuple[list[tuple[str, str]], dict[str, str]]:
        return self._rows, {}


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


def test_multi_org_revocation_cache_fails_closed():
    now = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)
    buyer_sk, buyer_bundle = _org("org-buyer", "buyer-k1")
    bank_sk, bank_bundle = _org("org-bank", "bank-k1")
    cache = MultiOrgRevocationCache([buyer_bundle, bank_bundle])

    buyer_rl = build_revocation_list(
        _FakeStore([]),
        organisation_id="org-buyer",
        signing_key=buyer_sk,
        signer_key_id="buyer-k1",
        validity=timedelta(seconds=30),
        now=now,
    )
    cache.update("org-buyer", buyer_rl, now=now)

    auth = {"execution_authorization_id": "auth-1", "action": {"subject_key_id": "a1"}}
    stale = cache.refusal(["org-buyer", "org-bank"], auth, now=now)
    assert stale is not None and stale[0] == RECEIVER_REVOCATION_LIST_STALE

    bank_rl = build_revocation_list(
        _FakeStore([("authorization", "auth-1")]),
        organisation_id="org-bank",
        signing_key=bank_sk,
        signer_key_id="bank-k1",
        validity=timedelta(seconds=30),
        now=now,
    )
    cache.update("org-bank", bank_rl, now=now)

    revoked = cache.refusal(["org-buyer", "org-bank"], auth, now=now)
    assert revoked is not None and revoked[0] == RECEIVER_PERMIT_REVOKED
    assert "org-bank" in revoked[1]


def test_delegation_revocation_store_persists():
    conn = sqlite3.connect(":memory:")
    store = DelegationRevocationStore(conn)
    assert store.is_revoked("link", "hash-1") is False

    store.revoke(
        kind="link",
        scope_id="hash-1",
        revoked_at="2026-12-20T09:00:00Z",
        reason="compromised",
    )
    assert store.is_revoked("link", "hash-1") is True
    assert store.list_revoked("link") == [("link", "hash-1")]
