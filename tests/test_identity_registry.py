from __future__ import annotations

import sqlite3

from agent_dna.identity_registry import IdentityRegistry


def test_identity_registry_enrol_rotate_and_retire():
    conn = sqlite3.connect(":memory:")
    reg = IdentityRegistry(conn)

    reg.enrol(
        organisation_id="org-bank",
        key_id="bank-k1",
        principal="principal:org-bank",
        public_key="pub-k1",
        role="issuer",
        vendor="PrivateVault",
        owner="treasury-sec",
        usages=["execution_authorization_signer"],
        not_before="2026-12-01T00:00:00Z",
        not_after="2027-12-01T00:00:00Z",
    )
    reg.enrol(
        organisation_id="org-bank",
        key_id="bank-k2",
        principal="principal:org-bank",
        public_key="pub-k2",
        role="issuer",
        vendor="PrivateVault",
        owner="treasury-sec",
        usages=["execution_authorization_signer"],
        not_before="2026-12-20T00:00:00Z",
        not_after="2027-12-20T00:00:00Z",
        status="ROTATING",
    )
    assert [k.key_id for k in reg.active_keys("org-bank")] == ["bank-k1", "bank-k2"]

    reg.set_status(organisation_id="org-bank", key_id="bank-k1", status="RETIRED")
    reg.set_status(organisation_id="org-bank", key_id="bank-k2", status="ACTIVE")
    assert [k.key_id for k in reg.active_keys("org-bank")] == ["bank-k2"]
