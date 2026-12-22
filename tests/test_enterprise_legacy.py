"""Regression coverage for callers still composing ADR 0071 locally."""

import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from agent_dna.multi_org_budget import TwoPhaseBudgetLedger
from agent_dna.multi_org_policy import (
    MultiOrgTrustStore,
    evaluate_policy_intersection,
    sign_endorsement,
)
from tests.test_multi_org_policy import _org


def test_future_endorsement_and_ambiguous_constraints():
    key, bundle = _org("buyer", "k")
    trust = MultiOrgTrustStore([bundle])
    now = datetime.now(UTC)
    for delay, constraints in [
        (60, {}),
        (0, {"max_amount": "NaN"}),
        (0, {"allowed_actions": "pay"}),
        (0, {"max_amount": True}),
        (0, {"destination": "unimplemented"}),
    ]:
        e = sign_endorsement(
            action_digest="f" * 64,
            organisation_id="buyer",
            policy_version="1",
            decision="ALLOW",
            constraints=constraints,
            issued_at=now + timedelta(seconds=delay),
            expires_at=now + timedelta(seconds=120),
            signing_key=key,
            signer_key_id="k",
        )
        assert not evaluate_policy_intersection(
            trust_store=trust,
            required_orgs=["buyer"],
            action_digest="f" * 64,
            endorsements=[e],
            now=now,
        ).allowed


def test_existing_decision_cannot_change_amount_or_budget():
    ledger = TwoPhaseBudgetLedger(sqlite3.connect(":memory:"))
    fields = {"decision_id": "a", "link_hash": "one", "budget": 10, "amount": 1}
    assert ledger.reserve(**fields).ok
    assert ledger.reserve(**fields).reason == "idempotent"
    for override in ({"amount": 5}, {"link_hash": "two"}, {"budget": 200}):
        assert not ledger.reserve(**(fields | override)).ok


@pytest.mark.parametrize("value", [0, -1, 0.001, True, "1", float("nan"), float("inf")])
def test_no_free_or_rounded_reservation(value):
    ledger = TwoPhaseBudgetLedger(sqlite3.connect(":memory:"))
    with pytest.raises(ValueError):
        ledger.reserve(decision_id="d", link_hash="a", amount=value, budget=1)


def test_legacy_admission_burns_permit_and_endorsements_together():
    ledger = TwoPhaseBudgetLedger(sqlite3.connect(":memory:"))
    fields = {
        "decision_id": "a",
        "link_hash": "one",
        "budget": 100,
        "amount": 1,
        "once": ("permit:p", "allow:a"),
    }
    assert ledger.reserve(**fields).ok
    assert ledger.release(decision_id="a", receipt_id="r").ok
    for tokens in (("permit:q", "allow:a"), ("permit:p", "allow:b")):
        assert not ledger.reserve(**(fields | {"decision_id": "b", "once": tokens})).ok
    assert ledger.reserve(
        **(fields | {"decision_id": "b", "once": ("permit:q", "allow:b")})
    ).ok
