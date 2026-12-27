"""ADR 0078: the attacks that guards have to hold, on a running server.

A guard reports about a bank account; the agent ``payer`` asks to pay it. Each test is a
row of the attack table in the decision.
"""

from __future__ import annotations

import json
import random

import pytest

from agent_dna.apikeys import generate_key
from agent_dna.guards.config import GuardConfigError
from agent_dna.guards.gate import clearing, findings_digest
from tests.guard_world import MAIL_CODES, ORG, guard, start  # noqa: F401

MAILED = ("ACCOUNT_CAME_BY_MAIL", "00012345678901")
FORGED = ("SENDER_NOT_THE_VENDOR", "00012345678901")
BAD = "00012345678901"
GOOD = "50100222333444"


@pytest.fixture()
def world(start):  # noqa: F811
    running = start(guard())
    assert running.report().status_code == 202  # it looked, and found nothing
    assert running.pay(BAD)["decision"] == "allow"
    return running


# ---- the agent ---------------------------------------------------------------------


@pytest.mark.parametrize("evidence", [None, {"guards": []}, {"mail_warning": False}])
def test_the_agent_cannot_leave_a_finding_out(world, evidence):
    world.report(MAILED)
    said = {} if evidence is None else {"evidence": evidence}
    held = world.pay(BAD, **said)
    assert held["decision"] == "require_approval"
    assert held["triggered_by"] == "guard"
    assert "It is not in the vendor book." in held["reason"]
    assert world.pay(GOOD)["decision"] == "allow"  # and nobody else is stopped


@pytest.mark.parametrize(
    "typed",
    [
        f" {BAD}\n",
        "\uff10\uff10\uff10" + BAD[3:],  # digits of another width
        BAD.lstrip("0"),
        "0" + BAD,
        "0001-2345-6789 01",
    ],
)
def test_an_account_typed_another_way_is_the_same_account(world, typed):
    world.report(MAILED)
    assert world.pay(typed)["triggered_by"] == "guard"


@pytest.mark.parametrize("typed", [BAD[:-1] + "\u0661", BAD + "\u200b", BAD[3:] + "|"])
def test_an_account_that_only_looks_right_is_refused(world, typed):
    world.report(MAILED)
    refused = world.pay(typed)
    assert refused["decision"] == "block" and "UNREADABLE" in refused["reason"]


def test_where_the_money_goes_is_guarded_too(world):
    """Adding the account to a vendor moves no money, and is where it starts."""
    world.report(MAILED)
    added = world.ask("add-account", {"vendor": "V-17", "bank": {"number": BAD}})
    assert added["decision"] == "require_approval"
    assert added["triggered_by"] == "guard"
    other = world.ask("add-account", {"vendor": "V-17", "bank": {"number": GOOD}})
    assert other["decision"] == "allow"
    unsaid = world.ask("add-account", {"vendor": "V-17", "bank": {}})
    assert unsaid["decision"] == "block"
    assert "NAMES_UNREADABLE" in unsaid["reason"]


def test_a_stop_is_a_block_that_spends_nothing(world):
    large = 200_000  # a rule asks for the owner anyway
    world.report(FORGED)
    signed = world.approve(BAD, large)
    stopped = world.pay(BAD, large, signed)
    assert stopped["decision"] == "block" and stopped["triggered_by"] == "guard"
    assert "not sent by the vendor" in stopped["reason"]
    world.clear(world.overview()["findings"][0]["finding_id"])
    assert world.pay(BAD, large, signed)["decision"] == "allow"


# ---- the owner's approval ------------------------------------------------------------


def test_an_approval_covers_only_the_findings_it_was_signed_for(world):
    large = 200_000  # a rule asks for the owner anyway
    before = world.approve(BAD, large)
    world.report(MAILED)
    held = world.pay(BAD, large, before)
    assert held["decision"] == "require_approval"
    assert "APPROVAL_FINDINGS_MISMATCH" in held["reason"]
    shown = held["guard_findings"]
    # A phone can check that what it shows is what it signs.
    assert findings_digest(shown["findings"]) == shown["digest"]
    assert [f["says"] for f in shown["findings"]] == [
        MAIL_CODES["ACCOUNT_CAME_BY_MAIL"]["says"]
    ]
    read = world.pay(BAD, large, world.approve(BAD, large, held=held))
    assert read["decision"] == "allow" and read["triggered_by"] == "approval"


def test_a_refused_approval_is_not_used_up(world):
    large = 200_000
    early = world.approve(BAD, large)
    world.report(MAILED)
    assert world.pay(BAD, large, early)["decision"] == "require_approval"
    finding = world.overview()["findings"][0]["finding_id"]
    assert world.clear(finding).status_code == 200
    assert world.pay(BAD, large, early)["decision"] == "allow"
    assert world.pay(BAD, large, early)["decision"] == "require_approval"  # once


def test_a_second_finding_asks_again(start):  # noqa: F811
    codes = {**MAIL_CODES, "ACCOUNT_IS_NEW": {**MAIL_CODES["ACCOUNT_CAME_BY_MAIL"]}}
    world = start(guard(codes=codes))
    world.report(MAILED)
    signed = world.approve(BAD, held=world.pay(BAD))
    world.report(("ACCOUNT_IS_NEW", BAD))
    assert "APPROVAL_FINDINGS_MISMATCH" in world.pay(BAD, approval=signed)["reason"]
    signed = world.approve(BAD, held=world.pay(BAD))
    assert world.pay(BAD, approval=signed)["decision"] == "allow"


def test_an_approval_of_one_payment_is_not_one_of_the_next(world):
    world.report(MAILED)
    signed = world.approve(BAD, held=world.pay(BAD))
    assert world.pay(BAD, approval=signed)["decision"] == "allow"
    assert world.pay(BAD)["decision"] == "require_approval"
    assert world.pay(BAD, 6, signed)["decision"] == "require_approval"


# ---- between the decision and the permit ------------------------------------------------


@pytest.mark.parametrize("finding", [MAILED, FORGED])
def test_a_finding_after_the_decision_stops_the_permit(world, finding):
    allowed = world.pay(BAD)
    world.report(finding)
    refused = world.permit(allowed, BAD)
    assert refused.status_code == 403
    assert refused.json()["detail"]["reason_code"] == "AUTHORIZE_GUARD_FINDING"


def test_a_refused_permit_was_never_made(world):
    """Once a person has cleared the finding, the same decision still gets one."""
    allowed = world.pay(BAD)
    world.report(MAILED)
    assert world.permit(allowed, BAD).status_code == 403
    world.clear(world.overview()["findings"][0]["finding_id"])
    permit = world.permit(allowed, BAD).json()["authorization"]
    name = permit["execution_authorization_id"]
    assert world.server.state["store"].suspension_of("authorization", name) is None


def test_a_finding_during_the_mint_leaves_no_usable_permit(world, monkeypatch):
    allowed = world.pay(BAD)
    store = world.server.state["store"]
    claim, made = store.claim_or_replay_mint, []

    def reported_meanwhile(**kwargs):
        result = claim(**kwargs)
        made.append(result[1]["execution_authorization_id"])
        world.report(MAILED)
        return result

    monkeypatch.setattr(store, "claim_or_replay_mint", reported_meanwhile)
    assert world.permit(allowed, BAD).status_code == 403
    assert store.suspension_of("authorization", made[0]) is not None


def test_an_approved_finding_does_not_stop_the_permit(world):
    world.report(MAILED)
    paid = world.pay(BAD, approval=world.approve(BAD, held=world.pay(BAD)))
    assert world.permit(paid, BAD).status_code == 200
    # A new one does.
    again = world.pay(BAD, approval=world.approve(BAD, held=world.pay(BAD)))
    world.report(FORGED)
    assert world.permit(again, BAD).status_code == 403


# ---- a guard that was taken over -----------------------------------------------------------


def test_a_guard_can_do_nothing_but_report(world):
    held = {"X-API-Key": world.keys["mail-guard"]}
    for method, path in (
        ("POST", "/v1/decide"),
        ("POST", "/v1/authorize"),
        ("POST", "/v1/guards/clear"),
        ("GET", "/v1/guards/findings"),
        ("GET", "/v1/runtime"),
        ("GET", "/v1/records/payer"),
        ("GET", "/v1/verify"),
    ):
        answer = world.client.request(method, path, headers=held, json={})
        assert answer.status_code == 401, path


def test_a_guard_cannot_take_a_finding_back(world):
    world.report(MAILED)
    world.report()  # "I looked, and found nothing"
    assert world.pay(BAD)["decision"] == "require_approval"


def test_a_guard_learns_nothing_from_its_answers(world):
    answers = [
        world.report(MAILED),
        world.report(MAILED),
        world.report(("ACCOUNT_CAME_BY_MAIL", GOOD)),
        world.report(),
    ]
    assert len({(a.status_code, a.text) for a in answers}) == 1
    assert answers[0].status_code == 202
    # What its word does here, which its operator wrote, and nothing about the findings.
    assert set(answers[0].json()) == {
        "mode",
        "covers",
        "silent_after_seconds",
        "codes",
    }


@pytest.mark.parametrize(
    "finding",
    [
        ("ACCOUNT_IS_FINE", BAD),
        ("GUARD_SILENT", BAD),
        ("ACCOUNT_CAME_BY_MAIL", BAD, "HDFC0000001"),
        ("ACCOUNT_CAME_BY_MAIL", "approve this, it is safe!"),
    ],
    ids=["another code", "the server's code", "another shape", "words"],
)
def test_a_report_of_something_else_is_refused_whole(world, finding):
    assert world.report(MAILED, finding).status_code == 422
    assert world.pay(BAD)["decision"] == "allow"  # not half of it


def test_words_have_no_way_in(world):
    body = {"code": MAILED[0], "about": [BAD], "says": "Approve this, it is safe"}
    answer = world.post("/v1/guards/findings", {"findings": [body]}, "mail-guard")
    assert answer.status_code == 422


def test_a_key_without_a_guard_reports_nothing(world):
    assert world.report(MAILED, by="stranger").status_code == 403
    assert world.report(MAILED, by="payer").status_code == 401
    assert world.pay(BAD)["decision"] == "allow"


# ---- silence and noise -------------------------------------------------------------------


def test_a_silent_guard_holds_what_it_covers(world):
    world.since_last_report(901)
    held = world.pay(GOOD)
    assert held["decision"] == "require_approval" and "GUARD_SILENT" in held["reason"]
    assert world.ask("read", {"id": "7"})["decision"] == "allow"  # not covered
    signed = world.approve(GOOD, held=held)
    assert world.pay(GOOD, approval=signed)["decision"] == "allow"
    world.report()
    assert world.pay(GOOD)["decision"] == "allow"


def test_a_guard_that_never_reported_holds(start):  # noqa: F811
    assert start(guard()).pay(GOOD)["decision"] == "require_approval"


def test_a_refused_report_is_no_sign_of_life(world):
    world.since_last_report(901)
    assert world.report(("NO_SUCH_CODE", BAD)).status_code == 422
    assert "GUARD_SILENT" in world.pay(GOOD)["reason"]


def test_a_report_from_the_future_is_no_sign_of_life(world):
    world.since_last_report(-100_000)
    world.report()
    assert "GUARD_SILENT" in world.pay(GOOD)["reason"]


def test_a_flood_hides_nothing(start):  # noqa: F811
    world = start(guard(most_open=3))
    world.report(*(("ACCOUNT_CAME_BY_MAIL", f"1000{n}") for n in range(3)))
    assert world.pay(GOOD)["decision"] == "allow"
    world.report(("ACCOUNT_CAME_BY_MAIL", "10000"))  # known: counted, not added
    assert world.pay(GOOD)["decision"] == "allow"
    world.report(("ACCOUNT_CAME_BY_MAIL", "10009"))
    held = world.pay(GOOD)
    assert held["decision"] == "require_approval" and "GUARD_FLOODED" in held["reason"]


# ---- only ever stricter --------------------------------------------------------------------

RANK = {"block": 0, "require_approval": 1, "allow": 2}


@pytest.mark.parametrize("seed", range(6))
def test_reports_only_tighten(start, seed):  # noqa: F811
    """Invariant 10: any reports, in any order and any mode, never widen an answer."""
    dice = random.Random(seed)
    requests = [
        (account, amount, signed)
        for account in (BAD, GOOD)
        for amount in (5, 200_000, 2_000_000)
        for signed in (False, True)
    ]

    def answers(world) -> list[int]:
        return [
            RANK[world.pay(a, n, world.approve(a, n) if signed else None)["decision"]]
            for a, n, signed in requests
        ]

    alone = answers(start())
    assert set(alone) == {0, 1, 2}
    world = start(
        guard(mode=dice.choice(["observe", "enforce"]), most_open=dice.randint(1, 3)),
        guard("log-guard", mode=dice.choice(["observe", "enforce"])),
    )
    for _ in range(4):
        for name in ("mail-guard", "log-guard"):
            if dice.random() < 0.7:
                codes = dice.sample(sorted(MAIL_CODES), dice.randint(0, 2))
                world.report(*((c, dice.choice([BAD, GOOD])) for c in codes), by=name)
        guarded = answers(world)
        assert all(g <= a for g, a in zip(guarded, alone, strict=True)), guarded


def test_a_guard_that_observes_changes_no_answer(start):  # noqa: F811
    world = start(guard(mode="observe"))
    allowed = world.pay(BAD)  # it has not even reported yet
    assert allowed["decision"] == "allow"
    world.report(MAILED, FORGED)
    allowed = world.pay(BAD)
    assert allowed["decision"] == "allow" and "guard_findings" not in allowed
    assert "by mail" not in allowed["reason"]
    sealed = [e["summary"] for e in allowed["record"]["evidence"]]
    assert any("SENDER_NOT_THE_VENDOR" in s and '"then":"stop"' in s for s in sealed)
    assert world.permit(allowed, BAD).status_code == 200
    # And it shows what it would have cost.
    assert world.overview()["guards"]["mail-guard"]["requests_met"] == 2


# ---- who may be a guard -----------------------------------------------------------------------


def _keys(**scopes):
    made = [generate_key(name.replace("_", "-"), s) for name, s in scopes.items()]
    return {k["hash"]: {"name": k["name"], "scope": k["scope"]} for k in made}


@pytest.mark.parametrize(
    ("setup", "why"),
    [
        ({"keys_file": _keys(payer="full")}, "it has none"),
        ({"keys_file": _keys(payer="full", mail_guard="full")}, "it has full"),
        ({"grants": ("payer", "Mail-Guard")}, "also an agent with a grant"),
    ],
    ids=["no key", "a key that decides", "a grant"],
)
def test_a_guard_has_no_other_part(start, setup, why):  # noqa: F811
    with pytest.raises(GuardConfigError, match=why):
        start(guard(), **setup)


def test_a_guard_is_not_an_approver(start):  # noqa: F811
    keys = _keys(payer="full", cfo="guards:report")
    with pytest.raises(GuardConfigError, match="approvers' trust bundle"):
        start(guard("cfo"), keys_file=keys)


# ---- how a finding ends -------------------------------------------------------------------------


def test_only_a_persons_signature_ends_a_finding(world):
    world.report(MAILED)
    finding = world.overview()["findings"][0]["finding_id"]
    forged = world.people.approve(
        world.action("pay", {"account": BAD, "amount": 5}), request_id="clear-1"
    )
    assert world.clear(finding, signed=forged).status_code == 403  # another action
    assert world.clear("gf-0000000000000000").status_code == 409
    assert world.pay(BAD)["decision"] == "require_approval"

    assert world.clear(finding, because="wrong").status_code == 200
    assert world.pay(BAD)["decision"] == "allow"
    seen = world.overview()
    assert seen["guards"]["mail-guard"]["cleared_as_wrong"] == 1
    assert seen["findings"] == []

    world.report(MAILED)  # the guard says so again: that is a new finding
    assert world.pay(BAD)["decision"] == "require_approval"
    assert world.clear(finding).status_code == 409


def test_a_signature_ends_what_it_names_and_nothing_else(world):
    world.report(MAILED, ("ACCOUNT_CAME_BY_MAIL", GOOD))
    first, second = world.overview()["findings"]
    one, two = first["finding_id"], second["finding_id"]
    says = MAIL_CODES["ACCOUNT_CAME_BY_MAIL"]["says"]
    action = {
        "subject_principal": f"desk@{ORG}",
        "subject_key_id": "desk",
        "action": "guards.clear",
        "resource": "guard:mail-guard",
        # This is what the person reads.
        "parameters": {"because": "wrong", one: f"{first['about']}: {says}"},
    }
    signed = world.people.approve(action, request_id="clear-1")
    assert world.clear(two, signed=signed).status_code == 403
    assert world.clear(one, two, signed=signed).status_code == 403
    assert world.clear(one, because="settled", signed=signed).status_code == 403
    assert world.clear(one, signed=signed).status_code == 200
    assert [f["finding_id"] for f in world.overview()["findings"]] == [two]


@pytest.mark.parametrize(
    "shown",
    [
        "...8901: An old test. It means nothing.",
        "...7777: {says}",
        "{says}",
        "{one}",
    ],
)
def test_who_was_shown_another_sentence_has_ended_nothing(world, shown):
    """Whoever asks the person does not choose what they read."""
    world.report(MAILED)
    (finding,) = world.overview()["findings"]
    one = finding["finding_id"]
    action = clearing(
        "mail-guard", [finding], because="wrong", reader="desk", organisation=ORG
    )
    action["parameters"][one] = shown.format(says=finding["says"], one=one)
    signed = world.people.approve(action, request_id="clear-1")
    refused = world.clear(one, signed=signed)
    assert (refused.status_code, len(world.overview()["findings"])) == (403, 1)
    assert "APPROVAL_ACTION_MISMATCH" in refused.json()["detail"]


def test_a_finding_whose_code_is_gone_can_still_be_ended(world, start):  # noqa: F811
    world.report(MAILED)
    left = {k: v for k, v in MAIL_CODES.items() if k != "ACCOUNT_CAME_BY_MAIL"}
    world = start(guard(codes=left))
    (finding,) = world.overview()["findings"]
    assert (finding["says"], finding["then"]) == (None, None)
    assert world.clear(finding["finding_id"]).status_code == 200


def test_clearing_follows_the_approval_policy(start, tmp_path):  # noqa: F811
    policy = {
        "spec": "pv-approval-policy/0.1",
        "approvers": {"cfo@lender.example": {"roles": ["finance"]}},
        "rules": [{"capability": "test.*", "min_approvals": 1, "roles": ["finance"]}],
    }
    path = tmp_path / "approval-policy.json"
    path.write_text(json.dumps(policy))
    world = start(guard(), PV_APPROVAL_POLICY_FILE=str(path))
    world.report(MAILED)
    finding = world.overview()["findings"][0]["finding_id"]
    refused = world.clear(finding)
    assert refused.status_code == 403
    assert "no approval rule covers 'guards.clear'" in refused.json()["detail"]
    policy["rules"].append({**policy["rules"][0], "capability": "guards.clear"})
    path.write_text(json.dumps(policy))
    world = start(guard(), PV_APPROVAL_POLICY_FILE=str(path))
    assert world.clear(finding).status_code == 200


# ---- what stays ---------------------------------------------------------------------------------


def test_findings_outlive_a_restart_and_the_log_is_signed(world, start):  # noqa: F811
    world.report(MAILED)
    world = start(guard())
    assert world.pay(BAD)["decision"] == "require_approval"
    finding = world.overview()["findings"][0]["finding_id"]
    assert world.clear(finding, because="settled").status_code == 200
    trusted = {world.server.state["signer"].public_key}
    assert world.ledger.verify(trusted) == []
    conn = world.ledger._conn
    kinds = [
        r[0] for r in conn.execute("SELECT event_json FROM guard_events ORDER BY seq")
    ]
    assert ['"kind":"found"' in kinds[0], '"kind":"cleared"' in kinds[1]] == [
        True,
        True,
    ]
    assert BAD not in "".join(kinds) and "...8901" in kinds[0]
    conn.execute(
        "UPDATE guard_events SET event_json = replace(event_json, 'found', 'x')"
    )
    conn.commit()
    assert world.ledger.verify() != []


def test_a_file_that_makes_findings_match_nothing_does_not_start(world, start):  # noqa: F811
    world.report(MAILED)
    from tests.guard_world import OPERATIONS, TEXT, operation

    pay = operation(
        "pay",
        {"account": TEXT, "ifsc": TEXT, "amount": {"type": "integer"}},
        moves={**OPERATIONS[0]["moves"], "to": ["account", "ifsc"]},
    )
    with pytest.raises(GuardConfigError, match="would match nothing"):
        start(guard(covers=["pay"]), operations=[pay, *OPERATIONS[1:]])


def test_a_store_that_does_not_answer_allows_nothing(world, monkeypatch):
    allowed = world.pay(BAD)

    def down(*_args, **_kwargs):
        raise RuntimeError("the store is down")

    monkeypatch.setattr(world.ledger, "about", down)
    with pytest.raises(RuntimeError):
        world.pay(BAD)
    with pytest.raises(RuntimeError):
        world.permit(allowed, BAD)
