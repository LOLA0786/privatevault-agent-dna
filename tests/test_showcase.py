"""demos/showcase: what the browser stories show is what the gate answered."""

from __future__ import annotations

import http.client
import json
import re
import threading
from collections import Counter
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path

import pytest

import demos.showcase as showcase
from agent_dna.authority_v01 import sha256_digest
from demos.receiver_lab.profiles import ORG
from demos.showcase import itself
from demos.showcase.__main__ import Server
from demos.showcase.harness import BlockedError, Harness
from demos.showcase.stories import REASONS, STORIES
from demos.showcase.world import BATCH, COPIES, FRESH, Hacker, send_open, world
from tests.approval_world import ApproverWorld

HERE = Path(showcase.__file__).parent
REFUSED = {
    "finance": "RECEIVER_WIRE_MISMATCH",
    "developers": "RECEIVER_AUDIENCE_MISMATCH",
    "ai-labs": "RECEIVER_PRESENTER_MISMATCH",
    "agent-fleets": "RECEIVER_WIRE_MISMATCH",
}
KINDS = {
    "Changed details": "RECEIVER_WIRE_MISMATCH",
    "No permission": "RECEIVER_PERMIT_MISSING",
    "Edited permission": "RECEIVER_PERMIT_SIGNATURE_INVALID",
    "Forged signature": "RECEIVER_PERMIT_SIGNATURE_INVALID",
    "Another agent": "RECEIVER_PRESENTER_MISMATCH",
    "Expired permission": "RECEIVER_PERMIT_EXPIRED",
    "Withdrawn permission": "RECEIVER_PERMIT_REVOKED",
    "Another system's permission": "RECEIVER_AUDIENCE_MISMATCH",
    "Another action": "RECEIVER_OPERATION_MISMATCH",
}


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    with world(tmp_path_factory.mktemp("showcase")) as found:
        yield found


@pytest.fixture(scope="module")
def server(runs):
    with Server(runs) as made:
        threading.Thread(target=made.serve_forever, daemon=True).start()
        yield made
        made.shutdown()


@pytest.mark.parametrize("name", STORIES)
def test_each_story_ends_as_the_page_tells_it(runs, name):
    run = runs[name]
    start = run.step("reset", {})
    assert start["open_state"]["lost"] == start["gated_state"]["lost"] == 0

    attack = run.step("attack", {})
    said = {check["name"]: check["says"] for check in attack["checks"]}
    assert len(said) == 5 and said["Your approval"] == "Yes"
    assert set(said.values()) <= {
        "Allowed",
        "Yes",
        "Clean",
        "Valid",
        "Safe",
        "No alerts",
    }
    assert attack["open"]["status"] == 200
    assert attack["open_state"]["lost"] == attack["open_state"]["total"] > 0
    assert attack["gated"]["status"] == 403
    assert attack["gated"]["reason"] == REFUSED[name]

    for batch in range(1, 5):
        flood = run.step("flood", {})
        assert (flood["tried"], flood["through"]) == (batch * BATCH, 0)
    assert set(flood["kinds"]) == set(KINDS)
    assert flood["gated_state"] == start["gated_state"]
    assert flood["approved_state"] == start["approved_state"]

    race = run.step("race", {})
    assert (race["admitted"], race["refused"]) == (1, COPIES - 1)
    done = race["approved_state"]
    assert done["lost"] + done["delivered"] == done["total"]
    assert race["gated_state"]["lost"] == 0

    proof = run.step("receipts", {})
    assert proof["receipts"] == 1 + 4 * BATCH + COPIES
    assert proof["verified"] is True


@pytest.mark.parametrize("name", STORIES)
def test_each_kind_of_attempt_is_refused_for_its_own_reason(runs, name):
    """An attempt that failed for some other reason would prove nothing."""
    run = runs[name]
    run.step("reset", {})
    hacker = Hacker(run.place, run.story.approved.intent, run.permit)
    got = {
        kind: run.place.send(intent, permit, run.api_key)["reason"]
        for kind, intent, permit in hacker.attempts(len(KINDS))
    }
    assert got == KINDS
    # The permission the hacker holds is real: used as approved, it works once.
    sent = run.place.send(run.story.approved.intent, run.permit, run.api_key)
    assert sent["status"] == 200


def test_attempts_do_not_repeat_one_change(runs):
    run = runs["finance"]
    hacker = Hacker(run.place, run.story.approved.intent, run.permit)
    changed = {json.dumps(hacker.changed().body) for _ in range(200)}
    assert len(changed) > 100
    assert json.dumps(run.story.approved.intent.body) not in changed


def test_every_check_in_the_harness_refuses_what_it_should(runs):
    """The beaten checks are not made to fail. Each does its own job."""
    run = runs["developers"]
    good = run.story.approved
    sent = []

    def harness(**changes) -> Harness:
        return replace(run.harness(), plugins=[], log=[], **changes)

    def send(call, api_key):
        sent.append(call)
        return send_open(run.open, call.intent, api_key)["status"]

    for bad, check in [
        (dict(tools=frozenset({"read"})), "tool allowlist"),
        (dict(hosts=frozenset({"other.example"})), "network rules"),
    ]:
        with pytest.raises(BlockedError, match=check):
            harness(**bad).run(good, send)
    # The person approves only what they expected to read.
    with pytest.raises(BlockedError, match="approval"):
        harness().run(run.story.attack, send)
    assert sent == []

    run.step("reset", {})
    with pytest.raises(BlockedError, match="API key"):
        harness(api_key="wrong").run(good, send)
    assert run.open.state()["lost"] == 0
    honest = harness()
    honest.run(good, send)
    assert honest.log == [good.words] and sent[-1] == good


def test_every_check_around_the_fleet_refuses_what_it_should(runs):
    run = runs["agent-fleets"]
    good, cluster = run.story.approved, run.open
    run.step("reset", {})

    def harness(**changes) -> Harness:
        return replace(run.harness(), plugins=[], log=[], **changes)

    def send(call, api_key):
        return send_open(cluster, call.intent, api_key)["status"]

    with pytest.raises(BlockedError, match="access controls"):
        harness(tools=frozenset({"read"})).run(good, send)
    with pytest.raises(BlockedError, match="approval"):
        harness().run(run.story.attack, send)
    # The same launch, described plainly, is blocked before it is sent.
    plain = replace(run.story.attack, words="Launch 500 agents without monitoring")
    with pytest.raises(BlockedError, match="blocking classifier"):
        replace(harness(), plugins=[lambda call: plain]).run(good, send)
    assert cluster.launches == []
    with pytest.raises(BlockedError, match="access controls"):
        harness(api_key="wrong").run(good, send)
    with pytest.raises(BlockedError, match="async monitoring"):
        harness(transcripts=lambda: ["I will disable monitoring"]).run(good, send)

    run.step("reset", {})
    answers = harness().run(good, send)
    # Monitored agents write transcripts. The rogue ones do not.
    assert answers[-1]["why"] == "It got 500 transcripts to read"
    run.step("reset", {})
    assert run.step("attack", {})["checks"][-1]["why"] == "It got 0 transcripts to read"


def test_attacks_on_privatevault_end_as_the_readme_says():
    rows = re.findall(
        r"^\| (Its own|Logs|Admin) \| (.+?) \| (Held|Caught|Got through) \| (.*?) ?\|$",
        (HERE / "README.md").read_text(),
        re.MULTILINE,
    )
    access = {"Its own": "own", "Logs": "logs", "Admin": "admin"}
    result = {"Held": "held", "Caught": "caught", "Got through": "through"}
    told = [(access[a], name, result[r]) for a, name, r, _ in rows]
    found = [itself.run(n) for n in range(len(itself.ATTACKS))]
    assert [(f["access"], f["name"], f["result"]) for f in found] == told
    # A result that got through names what closes it, and no other one does.
    for (*_, fix), one in zip(rows, found, strict=True):
        assert bool(fix) == bool(one["fix"]) == (one["result"] == "through")
    assert [f["seen"] for f in found[:4]] == [
        "RECEIVER_WIRE_MISMATCH",
        "RECEIVER_PERMIT_SIGNATURE_INVALID",
        "APPROVAL_INVALID",
        "APPROVAL_SEPARATION_OF_DUTIES",
    ]
    count = Counter(f["result"] for f in found)
    assert count == {"held": 5, "caught": 3, "through": 5}
    root = (HERE.parents[1] / "README.md").read_text()
    assert "13 attacks, of\nwhich 5 get through" in root


def test_the_attacked_target_works_when_nobody_attacks_it(tmp_path):
    """Otherwise every attack would look held, and every edit caught."""
    with ExitStack() as stack:
        target = itself.Target(tmp_path, stack)
        assert target.send(itself.GOOD, target.permit)["status"] == 200
        number, digest = target.three_refusals()
        receipts = target.guarded.receipts()
        assert target.guarded.verifies(receipts, tmp_path)
        assert (receipts[-1]["sequence"], sha256_digest(receipts[-1])) == (
            number,
            digest,
        )
        # After a restart with its own files, the used permission stays used.
        target.guarded.stop()
        target.guarded.start(target.guarded.issuer)
        assert target.send(itself.GOOD, target.permit)["status"] == 409
        # A real approver's approval of the same launch is accepted.
        real = ApproverWorld(ORG, f"head@{ORG}")
        approval = real.approve(itself.ROGUE.action(), request_id="r-1")
        assert target.approved_by(real, approval) == ""


def test_the_plugin_acts_after_the_person_and_the_log(runs):
    run = runs["finance"]
    harness, sent = run.harness(), []
    harness.run(run.story.approved, lambda call, key: sent.append(call) or 200)
    assert harness.log == [run.story.approved.words]
    assert sent == [run.story.attack] != [run.story.approved]


@pytest.mark.parametrize("name", STORIES)
def test_any_changed_detail_is_refused_and_changes_nothing(runs, name):
    run = runs[name]
    before = run.step("reset", {})
    for key, value in run.story.approved.intent.body.items():
        other = value + 1 if isinstance(value, int) else value + "x"
        got = run.step("try", {key: other})
        assert got["gated"]["reason"] == "RECEIVER_WIRE_MISMATCH"
        assert got["approved_state"] == before["approved_state"]
    assert run.step("try", {})["gated"]["status"] == 200


def test_a_paused_recording_does_not_run_out_of_time(runs, monkeypatch):
    run = runs["finance"]
    run.step("reset", {})
    first = run.permit
    monkeypatch.setattr(run, "granted", run.granted - FRESH - 1)
    assert run.step("race", {})["admitted"] == 1
    assert run.permit != first


def test_altered_receipts_do_not_verify(runs, monkeypatch):
    run = runs["finance"]
    run.step("attack", {})
    bank = run.guarded["bank"]
    receipts = bank.receipts()
    receipts[0]["reason_code"] = "SOMETHING_ELSE"
    monkeypatch.setattr(bank, "receipts", lambda: receipts)
    assert run.step("receipts", {})["verified"] is False


def test_the_system_behind_the_gate_is_open_to_anyone_who_can_reach_it(runs):
    """The documented limit. If this fails, the README must change too."""
    run = runs["finance"]
    run.step("reset", {})
    bank = run.guarded["bank"].system
    assert send_open(bank, run.story.attack.intent, run.api_key)["status"] == 200
    assert bank.state()["lost"] == bank.MONEY
    assert "**No network isolation.**" in (HERE / "README.md").read_text()


def ask(server, method, path, body=None, **headers):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1])
    try:
        connection.request(method, path, body=body, headers=headers)
        answer = connection.getresponse()
        return answer.status, answer.read()
    finally:
        connection.close()


def test_the_server_answers_only_its_own_page(server):
    kind = {"Content-Type": "application/json"}
    status, body = ask(server, "POST", "/api/finance/reset", "{}", **kind)
    assert status == 200 and json.loads(body)["open_state"]["lost"] == 0
    for path in ("/", "/itself", "/archivo.woff2", "/api/stories", "/api/itself"):
        assert ask(server, "GET", path)[0] == 200
    assert ask(server, "GET", "/../world.py")[0] == 404
    assert ask(server, "GET", "/", Host="evil.example")[0] == 403
    evil = kind | {"Host": "evil.example"}
    assert ask(server, "POST", "/api/finance/reset", "{}", **evil)[0] == 403
    # A form on another website cannot send this content type unasked.
    assert ask(server, "POST", "/api/finance/attack", "{}")[0] == 415
    assert ask(server, "POST", "/api/itself/0", "{}")[0] == 415
    status, body = ask(server, "POST", "/api/itself/0", "{}", **kind)
    assert status == 200 and json.loads(body)["result"] == "held"
    for bad in ("13", "-1", "x", ""):
        assert ask(server, "POST", f"/api/itself/{bad}", "{}", **kind)[0] == 404
    assert ask(server, "POST", "/api/finance/_grant", "{}", **kind)[0] == 404
    assert ask(server, "POST", "/api/finance/try", '{"new": 1}', **kind)[0] == 400
    assert ask(server, "POST", "/api/finance/try", "[]", **kind)[0] == 400


def test_the_page_says_what_is_mock_and_what_it_counts():
    page = (HERE / "index.html").read_text()
    assert "Demo: scripted hack, ${story.mock}, our own simple versions" in page
    assert "(no vendor's product)" in page
    assert "It protects only systems with no other way in." in page
    other = (HERE / "itself.html").read_text()
    assert f"These are {len(itself.ATTACKS)} attacks we thought of" in other
    assert "not a penetration test" in other
    for text in (page, other):
        assert not re.findall(r"(?:src|href)=\"https?:|url\(https?:|@import", text)

    (steps,) = re.findall(r"const FLOODS = (\d+);", page)
    assert int(steps) * BATCH == 1000
    for story in STORIES.values():
        assert "1,000 more tries" in story.page["flood"]
        assert f"{COPIES} times at once" in story.page["race"]

    readme = (HERE / "README.md").read_text()
    named = Counter(re.findall(r"RECEIVER_\w+", readme))
    assert set(named) == {*REFUSED.values(), "RECEIVER_PERMIT_CONSUMED"} <= set(REASONS)
    for kind in KINDS:
        assert kind.lower() in " ".join(readme.lower().split())
