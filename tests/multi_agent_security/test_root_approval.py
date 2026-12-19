"""The person a delegation chain acts for approves its held actions (ADR 0067).

An action presented under a verified chain acts for the chain's root: the
pinned name that signed its first link. An approval policy rule with
``root_must_approve`` then needs one approval from someone ``root_approvers``
names for that root, on top of everything the rule asks of other people.

Claims -> tests:
  - The root's approval and the rule's own quorum turn the hold into an
    ALLOW whose reason says who approved for whom; the chain's seal is
    still last -> test_the_person_the_chain_acts_for_approves
  - Role holders alone, however many, are refused with
    APPROVAL_ROOT_REQUIRED and nothing is spent
    -> test_role_holders_alone_cannot_approve_for_the_chain
  - The root's approval does not replace the rule, and one person fills one
    slot -> test_the_root_alone_does_not_replace_the_rule
  - Someone named for the root may stand in; someone named for another root
    may not; the root is the one of the chain presented
    -> test_a_stand_in_may_approve_for_the_root,
       test_the_root_is_that_of_the_chain_presented
  - A chain whose root the policy names no one for cannot be approved
    -> test_a_root_with_no_one_named_cannot_be_approved
  - Without a chain the rule is judged by roles, as before; where the chain
    is mandatory, leaving it out is a BLOCK
    -> test_without_a_chain_the_rule_is_as_before
  - Separation of duties still applies to the person the chain acts for
    -> test_the_root_cannot_approve_their_own_request
  - The flag never makes an approval easier to get: every set it accepts
    holds an approval for the root and a set the rule accepts without it;
    without a chain it changes nothing -> test_the_flag_only_adds_an_approval[*]
  - Whom the chain acts for is read from the seal the record will carry; an
    unreadable seal refuses -> test_the_root_is_read_from_the_seal
  - Malformed policy fields are refused -> test_malformed_root_rules_are_refused[*]
  - The example policy asks for the root on payments
    -> test_the_example_policy_asks_for_the_root
  - HTTP: a held decide names who must approve; the root's approval with the
    rule's quorum allows and mints, role holders alone do not
    -> test_api_hold_names_who_must_approve_and_only_they_can
  - HTTP: a channel hold under a chain needs the root too
    -> test_a_channel_hold_under_a_chain_needs_the_root
  - The runtime manifest names the rules that ask for the root
    -> test_the_manifest_names_the_rules_that_ask_for_the_root
"""

from __future__ import annotations

import itertools
import json
from pathlib import Path

import pytest

from agent_dna.approval_bridge import (
    APPROVAL_MALFORMED,
    APPROVAL_QUORUM_NOT_MET,
    APPROVAL_ROOT_REQUIRED,
    APPROVAL_SEPARATION_OF_DUTIES,
    APPROVAL_SET_SPEC,
    ApprovalBridge,
)
from agent_dna.approval_policy import (
    APPROVAL_POLICY_SPEC,
    ApprovalPolicy,
    ApprovalPolicyError,
)
from agent_dna.approval_v01 import approval_artifact_digest
from agent_dna.authority_v01 import sha256_digest
from agent_dna.consensus.signing import generate_voter_keypair
from agent_dna.decision import Decision
from agent_dna.multi_agent_security import (
    DelegationGate,
    DelegationPolicy,
    delegated_action_id,
    issue_link,
    link_hash,
    sign_presentation,
)
from agent_dna.multi_agent_security.gate import (
    chain_root,
    seal_delegation,
    sealed_delegation,
    sealed_dispatch,
)
from tests.approval_world import ApproverWorld
from tests.decide_binding import decide_json, dispatch_context_for
from tests.test_approval_bridge import AGENT, CAP, ORG, World, _execution_action
from tests.test_channels import world  # noqa: F401 - the channel world fixture

AUDIENCE = "pv-test"
ARGS = {"amount": 18000, "currency": "INR", "payee_id": "V-100"}
ROOTS = ("alice", "dave", "erin")
KEYS = {n: generate_voter_keypair() for n in (*ROOTS, "planner", AGENT)}

POLICY = {
    "spec": APPROVAL_POLICY_SPEC,
    "approvers": {
        "tara@lender.example": {"roles": ["treasury"]},
        "carl@lender.example": {"roles": ["controller"]},
        "bob@lender.example": {"roles": ["treasury"]},
    },
    "rules": [
        {
            "capability": CAP,
            "min_approvals": 1,
            "roles": ["treasury", "controller"],
            "root_must_approve": True,
        }
    ],
    # alice asked bob to stand in for her; dave's approvals come from dana;
    # nobody is named for erin.
    "root_approvers": {
        "alice": ["alice@lender.example", "bob@lender.example"],
        "dave": ["dana@lender.example"],
    },
}


def _policy(document=None) -> ApprovalPolicy:
    return ApprovalPolicy(POLICY if document is None else document, digest="sha256:x")


def _config(**extra):
    return {
        "audience": AUDIENCE,
        "roots": {r: KEYS[r]["public_key"] for r in ROOTS},
        "agents": {n: KEYS[n]["public_key"] for n in ("planner", AGENT)},
        **extra,
    }


def _chain(root: str) -> list[dict]:
    """root -> planner -> the paying agent."""
    first = issue_link(
        KEYS[root]["signing_key"],
        delegator=root,
        delegate="planner",
        capabilities=["payments."],
        max_amount=50_000.0,
        may_delegate=True,
    )
    leaf = issue_link(
        KEYS["planner"]["signing_key"],
        delegator="planner",
        delegate=AGENT,
        capabilities=[CAP],
        max_amount=20_000.0,
        parent=first,
    )
    return [first, leaf]


def _evidence(root: str) -> dict:
    links = _chain(root)
    return {
        "delegation": {
            "chain": links,
            "presentation": sign_presentation(
                KEYS[AGENT]["signing_key"],
                audience=AUDIENCE,
                chain_hash=link_hash(links[-1]),
                action_id=delegated_action_id(AGENT, CAP, ARGS),
            ),
        }
    }


class Delegated:
    """An agent paying for a person through a planner. No grant: the
    authorization level holds every payment for approval."""

    def __init__(self, tmp_path: Path, *, document=None, **config):
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.w = World(tmp_path, bridge=False)
        base = self.w.approver
        self.people = {
            name: base.add_approver(f"{name}@lender.example", f"k-{name}")
            for name in ("alice", "bob", "dana", "tara", "carl")
        }
        self.w.engine.approvals = ApprovalBridge(
            trust_bundle=base.bundle, ledger=self.w.store, policy=_policy(document)
        )
        self.w.engine.delegation = DelegationGate(
            DelegationPolicy.from_dict(_config(**config))
        )

    def approve(self, name: str) -> dict:
        return self.people[name].approve(_execution_action(), request_id="req-inv-1")

    def decide(self, *approvals, root: str | None = "alice", callers=()):
        block = None
        if approvals:
            block = (
                approvals[0] if len(approvals) == 1 else {"approvals": list(approvals)}
            )
        return self.w.engine.decide(
            self.w.action(),
            evidence=None if root is None else _evidence(root),
            approval=block,
            approval_context=self.w.context(_execution_action(), callers=callers),
        )

    def spent(self, approval: dict) -> bool:
        digest = approval_artifact_digest(approval["artifact"])
        return self.w.store.is_approval_consumed(digest)


def _held(result, code: str, fragment: str) -> None:
    assert result.decision is Decision.REQUIRE_APPROVAL, result.reason
    assert code in result.reason, result.reason
    assert fragment in result.reason, result.reason


# ---- the engine ------------------------------------------------------------


def test_the_person_the_chain_acts_for_approves(tmp_path):
    d = Delegated(tmp_path)
    held = d.decide()
    assert held.decision is Decision.REQUIRE_APPROVAL, held.reason

    alice, tara = d.approve("alice"), d.approve("tara")
    result = d.decide(alice, tara)
    assert result.decision is Decision.ALLOW, result.reason
    assert result.triggered_by == "approval"
    assert (
        "alice@lender.example for 'alice', whom the delegation chain acts for, "
        "and 1 of 1 under rule 'payments.pay_invoice'" in result.reason
    )
    assert chain_root(result.reason) == "alice"  # the seal is still last
    assert d.spent(alice) and d.spent(tara)


def test_role_holders_alone_cannot_approve_for_the_chain(tmp_path):
    d = Delegated(tmp_path)
    tara, carl = d.approve("tara"), d.approve("carl")
    _held(
        d.decide(tara, carl),
        APPROVAL_ROOT_REQUIRED,
        "one approval must come from alice@lender.example or bob@lender.example",
    )
    assert not d.spent(tara) and not d.spent(carl)


def test_the_root_alone_does_not_replace_the_rule(tmp_path):
    d = Delegated(tmp_path)
    alice = d.approve("alice")
    _held(
        d.decide(alice),
        APPROVAL_QUORUM_NOT_MET,
        "besides alice@lender.example for 'alice': 0 of 1 required approvals",
    )
    # bob may approve for alice and holds treasury: one person, one slot
    bob = d.approve("bob")
    _held(
        d.decide(bob),
        APPROVAL_QUORUM_NOT_MET,
        "besides bob@lender.example for 'alice': 0 of 1 required approvals",
    )
    assert not d.spent(alice) and not d.spent(bob)


def test_a_stand_in_may_approve_for_the_root(tmp_path):
    d = Delegated(tmp_path)
    result = d.decide(d.approve("bob"), d.approve("carl"))
    assert result.decision is Decision.ALLOW, result.reason
    assert "bob@lender.example for 'alice'" in result.reason


def test_the_root_is_that_of_the_chain_presented(tmp_path):
    d = Delegated(tmp_path)
    dana, tara = d.approve("dana"), d.approve("tara")
    # dana approves for dave, not for alice
    _held(d.decide(dana, tara), APPROVAL_ROOT_REQUIRED, "acts for 'alice'")
    # and alice does not approve for dave
    _held(
        d.decide(d.approve("alice"), tara, root="dave"),
        APPROVAL_ROOT_REQUIRED,
        "one approval must come from dana@lender.example",
    )
    for_dave = d.decide(dana, tara, root="dave")
    assert for_dave.decision is Decision.ALLOW, for_dave.reason
    assert chain_root(for_dave.reason) == "dave"


def test_a_root_with_no_one_named_cannot_be_approved(tmp_path):
    d = Delegated(tmp_path)
    _held(
        d.decide(d.approve("tara"), d.approve("carl"), root="erin"),
        APPROVAL_ROOT_REQUIRED,
        "the delegation chain acts for 'erin', and the approval policy names no "
        "one who may approve for them",
    )


def test_without_a_chain_the_rule_is_as_before(tmp_path):
    d = Delegated(tmp_path / "open")  # this agent need not present a chain
    plain = d.decide(d.approve("tara"), root=None)
    assert plain.decision is Decision.ALLOW, plain.reason
    assert "for 'alice'" not in plain.reason
    _held(
        d.decide(d.approve("alice"), root=None),
        APPROVAL_QUORUM_NOT_MET,
        "alice@lender.example holds none of the roles",
    )
    # where the chain is mandatory, leaving it out is no way around the root
    strict = Delegated(tmp_path / "strict", required_agents=[AGENT])
    tara = strict.approve("tara")
    blocked = strict.decide(tara, root=None)
    assert blocked.decision is Decision.BLOCK
    assert "delegation_required" in blocked.reason
    assert not strict.spent(tara)


def test_the_root_cannot_approve_their_own_request(tmp_path):
    d = Delegated(tmp_path)
    alice, tara = d.approve("alice"), d.approve("tara")
    _held(
        d.decide(alice, tara, callers=("alice@lender.example",)),
        APPROVAL_SEPARATION_OF_DUTIES,
        "the approver is the requesting agent or caller",
    )
    assert not d.spent(tara)


# ---- the policy ------------------------------------------------------------

# Who may approve for alice: alice (no role), bob (treasury too).
PEOPLE = {
    "alice@x": [],
    "bob@x": ["treasury"],
    "tara@x": ["treasury"],
    "carl@x": ["controller"],
    "dana@x": [],
    "zed@x": ["auditor"],
}
FOR_ROOT = {"alice": ["alice@x", "bob@x"], "dave": ["dana@x"]}


def _document(rule: dict, *, flag: bool) -> dict:
    return {
        "spec": APPROVAL_POLICY_SPEC,
        "approvers": {p: {"roles": r} for p, r in PEOPLE.items() if r},
        "rules": [{"capability": CAP, **rule, "root_must_approve": flag}],
        "root_approvers": FOR_ROOT,
    }


@pytest.mark.parametrize(
    "rule",
    [
        {"min_approvals": 1, "roles": ["treasury", "controller"]},
        {"min_approvals": 2, "roles": ["treasury", "controller"]},
        {
            "min_approvals": 2,
            "roles": ["treasury", "controller"],
            "require": {"controller": 1},
        },
    ],
    ids=["one", "two", "two-with-a-controller"],
)
def test_the_flag_only_adds_an_approval(rule):
    plain = _policy(_document(rule, flag=False))
    flagged = _policy(_document(rule, flag=True))
    accepted = narrowed = 0
    for size in range(1, 5):
        for group in itertools.combinations(PEOPLE, size):
            before = plain.evaluate(CAP, group)
            # no chain: the flag changes nothing; no flag: a chain changes nothing
            assert flagged.evaluate(CAP, group).ok is before.ok
            assert plain.evaluate(CAP, group, on_behalf_of="alice").ok is before.ok
            after = flagged.evaluate(CAP, group, on_behalf_of="alice")
            if before.ok and not after.ok:
                narrowed += 1
            if not after.ok:
                continue
            accepted += 1
            assert any(
                p in FOR_ROOT["alice"]
                and plain.evaluate(CAP, [q for q in group if q != p]).ok
                for p in group
            ), group
    assert accepted and narrowed  # not vacuous: it accepts some, refuses others


@pytest.mark.parametrize(
    "change, message",
    [
        (
            lambda d: d["rules"][0].update(root_must_approve="yes"),
            "root_must_approve must be true or false",
        ),
        (lambda d: d.pop("root_approvers"), "root_approvers names no one"),
        (lambda d: d.update(root_approvers=["alice"]), "must map delegation roots"),
        (lambda d: d["root_approvers"].update(alice=[]), "must be a non-empty list"),
        (
            lambda d: d["root_approvers"].update(alice=["a@x", "A@x"]),
            "names the same approver twice",
        ),
        (
            lambda d: d["root_approvers"].update({" alice": ["a@x"]}),
            "is not a delegation root name",
        ),
        (
            lambda d: d["rules"][0].update(min_approvals=10),
            "min_approvals must be 1..9",
        ),
    ],
    ids=[
        "flag-not-boolean",
        "flag-without-anyone-named",
        "not-a-mapping",
        "empty-list",
        "same-person-twice",
        "padded-root-name",
        "no-room-for-the-root",
    ],
)
def test_malformed_root_rules_are_refused(change, message):
    document = json.loads(json.dumps(POLICY))
    change(document)
    with pytest.raises(ApprovalPolicyError, match=message):
        _policy(document)


def test_the_example_policy_asks_for_the_root():
    path = Path(__file__).resolve().parents[2] / "examples/config/approval-policy.json"
    policy = ApprovalPolicy.load(path)
    assert set(policy.root_rules) == {"payments.pay_invoice", "payments.*"}
    two = ["priya.shah@lender.example", "neha.rao@lender.example"]
    assert policy.evaluate("payments.pay_invoice", two).ok
    refused = policy.evaluate("payments.pay_invoice", two, on_behalf_of="operator")
    assert refused.root_missing
    assert policy.evaluate(
        "payments.pay_invoice",
        ["vikram.iyer@lender.example", *two],
        on_behalf_of="operator",
    ).ok


def test_the_root_is_read_from_the_seal(tmp_path):
    links = _chain("dave")
    seal = seal_delegation(
        chain_hash=link_hash(links[-1]),
        depth=2,
        expires_at=links[-1]["expires_at"],
        links=[link_hash(link) for link in links],
        parties=["dave", "planner", AGENT],
    )
    assert chain_root("; delegation chain verified" + seal) == "dave"
    assert chain_root("no chain") is None
    with pytest.raises(ValueError):
        chain_root("x; delegation={not json")

    d = Delegated(tmp_path)
    alice, tara = d.approve("alice"), d.approve("tara")

    def consider(delegation_seal):
        return d.w.engine.approvals.consider(
            {"approvals": [alice, tara]},
            context=d.w.context(_execution_action()),
            agent_id=AGENT,
            capability=CAP,
            delegation_seal=delegation_seal,
        )

    unreadable = consider("; delegation={not json")
    assert not unreadable.ok
    assert unreadable.reason_code == APPROVAL_MALFORMED
    sealed_for_dave = consider(seal)
    assert sealed_for_dave.reason_code == APPROVAL_ROOT_REQUIRED
    assert not d.spent(alice) and not d.spent(tara)


# ---- over HTTP -------------------------------------------------------------


def _write(path: Path, document) -> Path:
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_api_hold_names_who_must_approve_and_only_they_can(tmp_path, monkeypatch):
    from tests.test_api_approval_bridge import PEER, WIRE, _dispatch
    from tests.test_api_approval_bridge import _execution_action as api_action
    from tests.test_authorize_mint_claim import AGENT as PAYER
    from tests.test_authorize_mint_claim import ORG as API_ORG
    from tests.test_authorize_mint_claim import _authorize_body, build_mint_env

    keys = {n: generate_voter_keypair() for n in ("alice", "planner", PAYER)}
    monkeypatch.setenv(
        "PV_DELEGATION_FILE",
        str(
            _write(
                tmp_path / "delegation.json",
                {
                    "audience": AUDIENCE,
                    "roots": {"alice": keys["alice"]["public_key"]},
                    "agents": {n: keys[n]["public_key"] for n in ("planner", PAYER)},
                    "required_agents": [PAYER],
                },
            )
        ),
    )
    approver = ApproverWorld(API_ORG)
    alice = approver.add_approver(f"alice@{API_ORG}", "k-alice")
    tara = approver.add_approver(f"tara@{API_ORG}", "k-tara")
    monkeypatch.setenv(
        "PV_APPROVER_TRUST_BUNDLE",
        str(_write(tmp_path / "approvers.json", approver.bundle)),
    )
    monkeypatch.setenv(
        "PV_APPROVAL_POLICY_FILE",
        str(
            _write(
                tmp_path / "approval-policy.json",
                {
                    "spec": APPROVAL_POLICY_SPEC,
                    "approvers": {f"tara@{API_ORG}": {"roles": ["treasury"]}},
                    "rules": [
                        {
                            "capability": CAP,
                            "min_approvals": 1,
                            "roles": ["treasury"],
                            "root_must_approve": True,
                        }
                    ],
                    "root_approvers": {"alice": [f"alice@{API_ORG}"]},
                },
            )
        ),
    )
    first = issue_link(
        keys["alice"]["signing_key"],
        delegator="alice",
        delegate="planner",
        capabilities=["payments."],
        max_amount=50_000.0,
        may_delegate=True,
    )
    links = [
        first,
        issue_link(
            keys["planner"]["signing_key"],
            delegator="planner",
            delegate=PAYER,
            capabilities=[CAP],
            max_amount=20_000.0,
            parent=first,
        ),
    ]

    def body(approval=None) -> dict:
        request = decide_json(
            PAYER,
            CAP,
            arguments=dict(ARGS),
            resource="vendor:V-100",
            org=API_ORG,
            dispatch_context=dispatch_context_for(
                adapter="https",
                transport="https",
                operation="POST /api/v1/transfers",
                destination="payments.partner.example",
                wire_content_type="application/json",
            ),
        )
        request["execution_action"] = api_action()
        request["request_id"] = "req-inv-1"
        bound = sealed_dispatch(
            request["execution_action"], request["dispatch_context"]
        )
        request["evidence"] = {
            "delegation": {
                "chain": links,
                "presentation": sign_presentation(
                    keys[PAYER]["signing_key"],
                    audience=AUDIENCE,
                    chain_hash=link_hash(links[-1]),
                    action_id=delegated_action_id(PAYER, CAP, ARGS, bound),
                ),
            }
        }
        if approval is not None:
            request["approval"] = approval
        return request

    gen = build_mint_env(tmp_path, monkeypatch)
    env = next(gen)
    try:
        client, key = env["client"], env["key"]

        def decide(request):
            return client.post("/v1/decide", headers={"X-API-Key": key}, json=request)

        held = decide(body())
        assert held.status_code == 202, held.text
        assert held.json()["approval_needed"] == {
            "rule": CAP,
            "on_behalf_of": "alice",
            "root_approvers": [f"alice@{API_ORG}"],
            "min_approvals": 1,
            "roles": ["treasury"],
            "require": {},
        }

        t = tara.approve(api_action(), request_id="req-inv-1")
        role_only = decide(body(t))
        assert role_only.status_code == 202, role_only.text
        assert APPROVAL_ROOT_REQUIRED in role_only.json()["reason"]

        a = alice.approve(api_action(), request_id="req-inv-1")
        approved = decide(body({"approvals": [a, t]}))  # t was not spent above
        assert approved.status_code == 200, approved.text
        assert "approval_needed" not in approved.json()
        record = approved.json()["record"]
        assert record["triggered_by"] == "approval"
        assert f"alice@{API_ORG} for 'alice'" in record["reason"]
        assert sealed_delegation(record["reason"])["parties"][0] == "alice"
        set_digest = sha256_digest(
            {
                "spec": APPROVAL_SET_SPEC,
                "artifacts": sorted(
                    approval_artifact_digest(x["artifact"]) for x in (a, t)
                ),
            }
        )
        assert record["approval_ref"] == set_digest

        mint = _authorize_body(
            record, wire=WIRE, peer=PEER, dispatch=_dispatch(), action=api_action()
        )
        mint["approval_artifact_digest"] = set_digest
        minted = client.post("/v1/authorize", headers={"X-API-Key": key}, json=mint)
        assert minted.status_code == 200, minted.text

        runtime = client.get("/v1/runtime", headers={"X-API-Key": key}).json()
        detail = runtime["composition"]["approvals"]["detail"]
        assert "the person it acts for approves too" in detail
    finally:
        gen.close()


def test_a_channel_hold_under_a_chain_needs_the_root(world):  # noqa: F811
    from agent_dna.channels import CHANNEL_WRITE, TRIGGERED_BY_CHANNEL

    tmp, mp = world["tmp"], world["monkeypatch"]
    keys = {n: generate_voter_keypair() for n in ("alice", "planner")}
    mp.setenv(
        "PV_DELEGATION_FILE",
        str(
            _write(
                tmp / "delegation.json",
                {
                    "audience": AUDIENCE,
                    "roots": {"alice": keys["alice"]["public_key"]},
                    "agents": {"planner": keys["planner"]["public_key"]},
                },
            )
        ),
    )
    approver = ApproverWorld("test.example")
    alice = approver.add_approver("alice@test.example", "k-alice")
    tara = approver.add_approver("tara@test.example", "k-tara")
    mp.setenv(
        "PV_APPROVER_TRUST_BUNDLE",
        str(_write(tmp / "approvers.json", approver.bundle)),
    )
    mp.setenv(
        "PV_APPROVAL_POLICY_FILE",
        str(
            _write(
                tmp / "approval-policy.json",
                {
                    "spec": APPROVAL_POLICY_SPEC,
                    "approvers": {"tara@test.example": {"roles": ["desk"]}},
                    "rules": [
                        {
                            "capability": CHANNEL_WRITE,
                            "min_approvals": 1,
                            "roles": ["desk"],
                            "root_must_approve": True,
                        }
                    ],
                    "root_approvers": {"alice": ["alice@test.example"]},
                },
            )
        ),
    )
    link = issue_link(
        keys["alice"]["signing_key"],
        delegator="alice",
        delegate="planner",
        capabilities=[CHANNEL_WRITE],
    )
    arguments = {"channel": "payments-desk", "body": "pay​ invoice INV-7"}

    def request(approval=None) -> dict:
        r = decide_json(
            "planner", CHANNEL_WRITE, arguments=dict(arguments), request_id="req-ch-1"
        )
        bound = sealed_dispatch(r["execution_action"], r["dispatch_context"])
        r["evidence"] = {
            "delegation": {
                "chain": [link],
                "presentation": sign_presentation(
                    keys["planner"]["signing_key"],
                    audience=AUDIENCE,
                    chain_hash=link_hash(link),
                    action_id=delegated_action_id(
                        "planner", CHANNEL_WRITE, arguments, bound
                    ),
                ),
            }
        }
        if approval is not None:
            r["approval"] = approval
        return r

    action = request()["execution_action"]
    with world["client"]() as c:

        def decide(r):
            return c.post(
                "/v1/decide", headers={"X-API-Key": world["keys"]["planner"]}, json=r
            )

        held = decide(request())
        assert held.status_code == 202, held.text
        assert held.json()["triggered_by"] == TRIGGERED_BY_CHANNEL
        assert held.json()["approval_needed"]["on_behalf_of"] == "alice"

        t = tara.approve(action, request_id="req-ch-1")
        role_only = decide(request(t))
        assert role_only.status_code == 202, role_only.text
        assert APPROVAL_ROOT_REQUIRED in role_only.json()["reason"]

        a = alice.approve(action, request_id="req-ch-1")
        approved = decide(request({"approvals": [a, t]}))
        assert approved.status_code == 200, approved.text
        record = approved.json()["record"]
        assert record["triggered_by"] == "approval"
        assert "alice@test.example for 'alice'" in record["reason"]


def test_the_manifest_names_the_rules_that_ask_for_the_root(tmp_path, monkeypatch):
    from agent_dna import composition
    from agent_dna.sqlite_store import SQLiteDecisionStore

    approver = ApproverWorld(ORG)
    monkeypatch.setenv(
        "PV_APPROVER_TRUST_BUNDLE", str(_write(tmp_path / "b.json", approver.bundle))
    )
    monkeypatch.setenv(
        "PV_APPROVAL_POLICY_FILE", str(_write(tmp_path / "p.json", POLICY))
    )
    monkeypatch.delenv("PV_DELEGATION_FILE", raising=False)
    store = SQLiteDecisionStore(str(tmp_path / "x.db"))

    class Core:
        approvals = None

    def detail() -> str:
        cfg = composition.RuntimeConfig.from_env()
        return composition._attach_approvals(cfg, Core(), store)["detail"]

    without = detail()
    assert f"the person it acts for approves too (rules ['{CAP}'])" in without
    assert "PV_DELEGATION_FILE is unset" in without
    monkeypatch.setenv("PV_DELEGATION_FILE", str(tmp_path / "delegation.json"))
    assert "PV_DELEGATION_FILE is unset" not in detail()
