"""Negative controls for the signed demo. No external service or money movement."""

from __future__ import annotations

import copy
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from fastapi.testclient import TestClient
from nacl.exceptions import BadSignatureError

from agent_dna.authority_v01 import sign_document
from agent_dna.checkpoint_exchange import CheckpointExchangeStore, dispute_problem
from agent_dna.enterprise.audit import decode_checkpoint, log_policy, verify_export
from agent_dna.enterprise.protocol import Policy, digest
from agent_dna.enterprise.receiver import Receiver
from api.enterprise import PREFIX, create_app
from examples.cross_org_http_demo import World
from tests.pg_support import requires_pg

NOW = 1_798_000_000


def setup_feeds(w, r):
    for org in w.policy.organisations:
        assert r.submit("revocations", w.feed(org))["ok"]


def open_receiver(w, path):
    return Receiver(str(path), w.policy, w.log, clock=lambda: w.now)


@pytest.fixture()
def lab(tmp_path):
    w = World(NOW)
    r = open_receiver(w, tmp_path / "one.db")
    setup_feeds(w, r)
    return w, r


def resign(w, doc, **updates):
    return sign_document(
        doc | updates, w.keys[doc["key_id"]], signature_field="signature"
    )


@pytest.mark.parametrize(
    ("field", "bad"),
    [
        ("amount", 99),
        ("destination", "acct-2"),
        ("receiver", "other"),
        ("currency", "USD"),
        ("permit_id", "different"),
        ("subject", "sub"),
        ("operation", "refund"),
    ],
)
def test_altered_field_cannot_use_valid_signatures(lab, field, bad):
    w, r = lab
    p = w.permit("p", 100)
    p["action"][field] = bad
    assert not r.submit("admit", p)["admitted"]
    assert r.submit("admit", w.permit("p", 50000))["admitted"]


@pytest.mark.parametrize("bad", [1.0, 1.5, -1, 0, True, "25", 2**53])
def test_no_numeric_coercion_or_unsigned_budget(lab, bad):
    w, r = lab
    p = w.permit("p", 100)
    p["action"]["amount"] = bad
    with pytest.raises(ValueError):
        r.submit("admit", p)
    p = w.permit("p", 100)
    with pytest.raises(ValueError):
        r.submit("admit", p | {"required_orgs": ["buyer"], "budget": 999999})


@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "clone",
        "no human",
        "forged",
        "future",
        "expired",
        "deny",
        "swap",
        "presenter",
    ],
)
def test_quorum(lab, case):
    w, r = lab
    p = w.permit("p", 100)
    votes = p["endorsements"]
    if case == "missing":
        votes.pop()
    elif case == "clone":
        votes[1] = votes[0]
    elif case == "no human":
        p["approvals"].pop()
    elif case == "forged":
        votes[1]["signature"] = votes[0]["signature"]
    elif case == "future":
        votes[1] = resign(w, votes[1], issued=NOW + 1)
    elif case == "expired":
        votes[1] = resign(w, votes[1], expires=NOW)
    elif case == "deny":
        votes[1] = resign(w, votes[1], decision="DENY")
    elif case == "swap":
        p["approvals"][1] = w.permit("other", 100)["approvals"][1]
    else:
        p["presenter"] = w.signed(
            "sibling", "present", action_digest=digest(p["action"])
        )
    assert not r.submit("admit", p)["ok"]


@pytest.mark.parametrize("field", ["principal", "public_key"])
def test_registry_rejects_cloned_human_or_key(field):
    w = World(NOW)
    cfg = w.policy.model_dump()
    reg = cfg["registry"]
    reg["bank-approver"][field] = reg["buyer-approver"][field]
    with pytest.raises(ValueError):
        Policy.model_validate(cfg)


def test_replay_even_after_release_restart_or_other_org(lab, tmp_path):
    w, r = lab
    p = w.permit("p", 100)
    assert r.submit("admit", p)["admitted"]
    assert r.submit("outcome", w.outcome(p, "NOT_EXECUTED"))["state"] == "RELEASED"
    again = open_receiver(w, tmp_path / "one.db")
    assert again.submit("admit", p)["stage"] == "replay"
    w.policy = w.policy.model_copy(update={"receiver": "different-org"})
    with pytest.raises(RuntimeError, match="policy mismatch"):
        open_receiver(w, tmp_path / "one.db")
    other = open_receiver(w, tmp_path / "two.db")
    setup_feeds(w, other)
    assert not other.submit("admit", p)["admitted"]


@pytest.mark.parametrize(
    "change",
    [
        {"scope": ["pay", "refund"]},
        {"budget": 2001},
        {"destinations": ["acct-1", "acct-2"]},
        {"expires": NOW + 901},
        {"depth": 1},
    ],
)
def test_each_child_limit_is_monotone_even_with_all_signatures(lab, change):
    w, r = lab
    first = w.link(budget=2000)
    second = w.link("worker", "sub", first, **({"budget": 1500} | change))
    assert (
        r.submit("admit", w.permit("p", 500, [first, second]))["stage"] == "delegation"
    )


def test_parent_chain_cannot_be_skipped_or_rewritten(lab):
    w, r = lab
    first = w.link(budget=3000)
    child = w.link("worker", "sub", first, budget=2000)
    for links in [
        [child],
        [w.link(budget=4000), child],
        [first, w.link("worker", "root", first, budget=1000)],
    ]:
        assert r.submit("admit", w.permit("p", 1000, links))["stage"] == "delegation"
    assert r.submit("admit", w.permit("p", 2000, [first, child]))["ok"]
    assert not r.submit("admit", w.permit("again", 1, [first, child]))["ok"]
    assert r.submit("admit", w.permit("direct", 1000, [first]))["ok"]
    assert r.submit("admit", w.permit("one-more", 1, [first]))["stage"] == "budget"
    assert r.submit("admit", w.permit("rebind", 1, [w.link()]))["stage"] == "delegation"


@pytest.mark.parametrize(
    "change",
    [
        {"agents": ["root"]},
        {"agents": ["worker"]},
        {"agents": ["sub"]},
        {"delegations": ["to-worker"]},
        {"delegations": ["to-sub"]},
        {"keys": ["buyer-organisation"]},
        {"keys": ["bank-approver"]},
        {"keys": ["root"]},
        {"approvers": ["bank-approver"]},
        {"permits": ["p"]},
        {"suspended": True},
    ],
)
def test_one_revoking_org_stops_the_whole_chain_across_replicas(lab, tmp_path, change):
    w, r = lab
    other = open_receiver(w, tmp_path / "one.db")
    first = w.link()
    p = w.permit("p", 500, [first, w.link("worker", "sub", first)])
    assert r.submit("revocations", w.feed("buyer", 2, **change))["ok"]
    assert other.submit("admit", p)["stage"] == "revocation"
    for seq in (1, 2, 3):
        assert not r.submit("revocations", w.feed("buyer", seq))["ok"]
    assert not r.submit("admit", p)["ok"]


def test_stale_missing_rollback_and_wrong_publisher(tmp_path):
    w = World(NOW)
    r = open_receiver(w, tmp_path / "one.db")
    p = w.permit("p", 500)
    assert r.submit("revocations", w.feed("buyer"))["ok"]
    assert r.submit("admit", p)["stage"] == "revocation"
    wrong = w.feed("bank")
    wrong["key_id"] = "buyer-revoker"
    assert not r.submit("revocations", resign(w, wrong))["ok"]
    assert not r.submit("revocations", w.feed("bank", expires=NOW + 61))["ok"]
    assert r.submit("revocations", w.feed("bank"))["ok"]
    w.now += 60
    assert r.submit("revocations", w.feed("buyer", 2))["ok"]
    assert r.submit("admit", p)["reason"] == "RECEIVER_REVOCATION_LIST_STALE"
    assert r.submit("revocations", w.feed("bank", 2))["ok"]
    assert r.submit("admit", p)["ok"]


def test_rotation_overlap_and_cutoff(lab):
    w, r = lab
    link = w.link()
    assert r.submit("admit", w.permit("old", 100, [link]))["ok"]
    assert r.submit("admit", w.permit("new", 100, [link], bank_key="bank-next"))["ok"]
    w.now += 600
    for org in w.policy.organisations:
        assert r.submit("revocations", w.feed(org, 2))["ok"]
    assert not r.submit("admit", w.permit("cutoff", 100, [link]))["ok"]
    assert r.submit("admit", w.permit("still-ok", 100, [link], bank_key="bank-next"))[
        "ok"
    ]


def test_deactivated_human_key_cannot_approve(tmp_path):
    w = World(NOW)
    cfg = w.policy.model_dump()
    cfg["registry"]["bank-approver"]["status"] = "DEACTIVATED"
    w.policy = Policy.model_validate(cfg)
    r = open_receiver(w, tmp_path / "one.db")
    setup_feeds(w, r)
    assert r.submit("admit", w.permit("p", 1))["stage"] == "identity"


def test_unknown_holds_funds_until_bound_signed_receipt(lab):
    w, r = lab
    p = w.permit("p", 49000)
    assert r.submit("admit", p)["ok"]
    assert r.submit("outcome", w.outcome(p, "INDETERMINATE"))["ok"]
    assert not r.submit("admit", w.permit("p2", 1001))["ok"]
    receipt = w.outcome(p, "NOT_EXECUTED", "r2")
    for bad in [
        receipt | {"status": "EXECUTED"},
        resign(w, receipt, action_digest="a" * 64),
        resign(w, receipt, receipt_id="r1"),
    ]:
        assert not r.submit("outcome", bad)["ok"]
    assert not r.submit("admit", w.permit("p2", 1001))["ok"]
    assert r.submit("outcome", receipt)["state"] == "RELEASED"
    assert r.submit("outcome", receipt)["idempotent"]
    assert not r.submit("outcome", w.outcome(p, "EXECUTED", "r3"))["ok"]
    assert r.submit("admit", w.permit("p2", 50000))["ok"]


@pytest.mark.parametrize("db", ["sqlite", pytest.param("postgres", marks=requires_pg)])
def test_competing_replicas_and_split_payments(request, db, tmp_path):
    w = World(NOW)
    path = request.getfixturevalue("dsn") if db == "postgres" else tmp_path / "test.db"
    replicas = [open_receiver(w, path) for _ in range(2)]
    try:
        setup_feeds(w, replicas[0])

        def race(operation, docs):
            barrier = Barrier(len(docs))

            def go(i):
                barrier.wait(timeout=10)
                return replicas[i % 2].submit(operation, docs[i])

            with ThreadPoolExecutor(len(docs)) as pool:
                return list(pool.map(go, range(len(docs))))

        p = w.permit("p", 10000)
        assert sum(x["ok"] for x in race("admit", [p] * 6)) == 1
        final = race(
            "outcome",
            [w.outcome(p, "EXECUTED", "rc"), w.outcome(p, "NOT_EXECUTED", "rn")],
        )
        assert sum(x["ok"] for x in final) == 1
        committed = 10000 if final[0]["ok"] else 0
        docs = [
            w.permit(f"p{i}", 5000, [w.link(child="sibling" if i % 2 else "worker")])
            for i in range(16)
        ]
        assert sum(x["ok"] for x in race("admit", docs)) * 5000 == 50000 - committed
        report = verify_export(w.policy, replicas[1].export()[0])
        account = report["accounts"]["root"]
        assert (
            account["committed"] == committed
            and account["reserved"] == 50000 - committed
        )
    finally:
        for r in replicas:
            r.close()


def test_export_and_fork_evidence(lab, tmp_path):
    w, r = lab
    p = w.permit("p", 150)
    assert r.submit("admit", p)["ok"]
    pack = r.export()[0]
    assert pack["events"][-1]["result"]["approvers"] == [
        "bank-approver",
        "buyer-approver",
    ]
    head = verify_export(w.policy, pack)["checkpoint"]
    with pytest.raises(ValueError):
        verify_export(w.policy, pack, expected_head="0" * 64)
    for kind in ("changed", "truncated", "reordered", "resigned"):
        bad = copy.deepcopy(pack)
        events = bad["events"]
        if kind == "changed":
            events[-1]["request"]["action"]["amount"] = 1000
        elif kind == "truncated":
            events.pop()
        elif kind == "resigned":
            events[-1]["result"]["admitted"] = False
            events[-1] = sign_document(events[-1], w.log, signature_field="signature")
        else:
            events.reverse()
        with pytest.raises((BadSignatureError, ValueError)):
            verify_export(w.policy, bad, expected_head=head)
    fork = open_receiver(w, tmp_path / "fork.db")
    setup_feeds(w, fork)
    assert fork.submit("admit", w.permit("other", 1))["ok"]
    policies = {w.policy.receiver: log_policy(w.policy)}
    exchange = CheckpointExchangeStore(tmp_path / "peers.db", policies)

    def receive(export):
        return exchange.receive(
            decode_checkpoint(export["checkpoint_json"]),
            submitted_by="bank",
            received_at="2026-12-22T00:00:00Z",
        )

    assert receive(pack).accepted
    assert receive(fork.export()[0]).equivocation
    dispute = exchange.list_disputes()[0]
    assert dispute["state"] == "OPEN"
    assert dispute_problem(dispute["checkpoints"], policies) is None


def test_dirty_state_and_failed_append_never_reserve(lab, tmp_path):
    w, r = lab
    p = w.permit("p", 50000)
    with sqlite3.connect(tmp_path / "one.db") as conn:
        conn.execute(
            "CREATE TRIGGER stop BEFORE UPDATE ON enterprise_state BEGIN SELECT RAISE(ABORT,'no'); END"
        )
        with pytest.raises(sqlite3.IntegrityError):
            r.submit("admit", p)
        conn.execute("DROP TRIGGER stop")
        assert len(r.export()[0]["events"]) == 2
        assert r.submit("admit", p)["ok"]
        conn.execute("UPDATE enterprise_state SET snapshot='{}'")
    with pytest.raises(RuntimeError):
        r.submit("admit", p)


def test_http_scopes_limits_and_ambiguous_json(lab, tmp_path):
    w, r = lab
    other = open_receiver(w, tmp_path / "one.db")

    def headers(scope):
        return {"X-API-Key": w.tokens[scope], "Content-Type": "application/json"}

    with pytest.raises(ValueError):
        create_app(r, {})
    with TestClient(w.app(r, 2)) as c, TestClient(w.app(other, 2)) as c2:
        url = PREFIX + "/admit"
        assert c.post(url).status_code == 401
        assert c.post(url, headers=headers("audit")).status_code == 401
        assert c.get(PREFIX + "/audit", headers=headers("admit")).status_code == 401
        assert (
            c.post(url, headers=headers("admit"), content=b'{"x":1,"x":2}').status_code
            == 400
        )
        admitted = c.post(url, headers=headers("admit"), json=w.permit("p", 500))
        assert (
            admitted.status_code == 200
            and admitted.headers["X-PrivateVault-Status"] == "demo"
        )
        assert (
            c2.post(
                url, headers=headers("admit"), json=w.permit("other", 1)
            ).status_code
            == 429
        )
        assert c.post(PREFIX + "/outcome", headers=headers("admit")).status_code == 401
        assert (
            c.post(
                PREFIX + "/outcome",
                headers=headers("outcome"),
                json={"status": "NOT_EXECUTED"},
            ).status_code
            == 400
        )
        assert (
            c.post(
                PREFIX + "/revocations",
                headers=headers("revocations"),
                content=b"a" * 65537,
            ).status_code
            == 413
        )
        assert c.get(PREFIX + "/audit", headers=headers("audit")).status_code == 200
        packet = c.get(
            PREFIX + "/checkpoint?since=2", headers=headers("checkpoint")
        ).json()
        assert packet["checkpoint"]["record_count"] == 3 and packet["consistency_proof"]


def test_expiry_during_reservation_rolls_back_and_does_not_consume(lab, tmp_path):
    w, r = lab
    p = w.permit("p", 100)
    times = iter([NOW, NOW + 60])
    slow = Receiver(
        str(tmp_path / "one.db"), w.policy, w.log, clock=lambda: next(times)
    )
    with pytest.raises(RuntimeError, match="expired"):
        slow.submit("admit", p)
    assert r.submit("admit", p)["valid_before"] == NOW + 60


def test_missing_history_fails_restart(lab, tmp_path):
    w, r = lab
    assert r.submit("admit", w.permit("p", 50000))["ok"]
    with sqlite3.connect(tmp_path / "one.db") as conn:
        conn.execute("DELETE FROM enterprise_events WHERE number=1")
    with pytest.raises(ValueError):
        open_receiver(w, tmp_path / "one.db")


def test_standalone_auditor_and_external_pins(lab, tmp_path):
    import subprocess
    import sys
    from pathlib import Path

    from agent_dna.authority_v01 import canonicalize

    w, r = lab
    p = w.permit("p", 500)
    assert r.submit("admit", p)["ok"]
    assert r.submit("outcome", w.outcome(p, "EXECUTED"))["ok"]
    assert not r.submit("admit", p)["ok"]
    pack = r.export()[0]
    policy = tmp_path / "trusted.json"
    evidence = tmp_path / "evidence.json"
    policy.write_bytes(canonicalize(w.policy.model_dump()))
    evidence.write_bytes(canonicalize(pack))
    head = verify_export(w.policy, pack)["checkpoint"]

    def run(pin=head):
        return subprocess.run(
            [
                sys.executable,
                "-I",
                str(Path("tools/verify_enterprise.py").resolve()),
                str(policy),
                str(evidence),
                "--policy-sha256",
                digest(w.policy),
                "--head",
                pin,
            ],
            cwd=tmp_path,
            capture_output=True,
            check=False,
            timeout=20,
        )

    assert run().returncode == 0
    assert run("a" * 64).returncode == 1
    policy.write_bytes(canonicalize(World(NOW).policy.model_dump()))
    assert run().returncode == 1
    policy.write_bytes(canonicalize(w.policy.model_dump()))
    pack["events"][2]["request"]["action"]["amount"] = 1
    evidence.write_bytes(canonicalize(pack))
    assert run().returncode == 1
    pack["events"] = pack["events"][:2]
    evidence.write_bytes(canonicalize(pack))
    assert run().returncode == 1
