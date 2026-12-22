"""Checkpoint exchange over HTTP between two real API processes (ADR 0072)."""

from __future__ import annotations

import httpx
import pytest

from tests.cross_org_world import Organisation
from tests.multi_instance.cluster import _free_ports


@pytest.fixture
def world(tmp_path):
    ports = _free_ports(2)
    buyer = Organisation("org-buyer", tmp_path / "buyer", ports[0])
    bank = Organisation("org-bank", tmp_path / "bank", ports[1])
    buyer.pin_peers(bank)
    bank.pin_peers(buyer)
    keys = {
        "bank at buyer": buyer.issue_peer_key("org-bank"),
        "buyer at bank": bank.issue_peer_key("org-buyer"),
        "seller at bank": bank.issue_peer_key("org-seller"),
    }
    try:
        yield buyer.start(), bank.start(), keys
    finally:
        buyer.stop()
        bank.stop()


def _own(org: Organisation, key: str, since: int = 0) -> dict:
    answer = org.call("GET", f"/v1/peers/checkpoint?since={since}", key)
    assert answer.status_code == 200, answer.text
    return answer.json()


def _heads(org: Organisation) -> dict:
    answer = org.call("GET", "/v1/peers/checkpoints", org.env["PV_AUDITOR_KEY"])
    return {peer["origin"]: peer for peer in answer.json()["peers"]}


def _give(org: Organisation, key: str, body: dict) -> httpx.Response:
    return org.call("POST", "/v1/peers/checkpoints", key, body)


def test_each_side_holds_the_others_growing_log(world):
    buyer, bank, keys = world
    for giver, taker, read, write in (
        (buyer, bank, "bank at buyer", "buyer at bank"),
        (bank, buyer, "buyer at bank", "bank at buyer"),
    ):
        giver.decide(3)
        first = _give(taker, keys[write], _own(giver, keys[read]))
        assert first.json() == {"status": "accepted", "tree_size": 3}, first.text
        giver.decide(4)
        # Without the proof the growth is refused, and the answer says from
        # which size to ask again.
        grown = _own(giver, keys[read])
        refused = _give(taker, keys[write], grown)
        assert refused.status_code == 409
        held = refused.json()["detail"]["held_tree_size"]
        assert held == 3
        again = _give(taker, keys[write], _own(giver, keys[read], since=held))
        assert again.json() == {"status": "accepted", "tree_size": 7}, again.text
        assert _heads(taker)[giver.name]["tree_size"] == 7


def test_a_log_restarted_with_another_history_is_caught(world):
    buyer, bank, keys = world
    buyer.decide(3)
    kept = _give(bank, keys["buyer at bank"], _own(buyer, keys["bank at buyer"]))
    assert kept.status_code == 200, kept.text
    # The buyer shows somebody else another ledger, under the same keys. That
    # party hands the checkpoint to the bank.
    buyer.stop()
    buyer.env["PV_DB_PATH"] = str(buyer.folder / "other.db")
    buyer.start().decide(3)
    shown_to_seller = _own(buyer, keys["bank at buyer"])
    caught = _give(bank, keys["seller at bank"], shown_to_seller)
    assert caught.status_code == 409
    dispute_id = caught.json()["detail"]["dispute_id"]

    auditor, operator = bank.env["PV_AUDITOR_KEY"], bank.env["PV_OPERATOR_KEY"]
    listing = bank.call("GET", "/v1/peers/disputes?state=OPEN", auditor).json()
    (dispute,) = listing["disputes"]
    assert dispute["dispute_id"] == dispute_id
    assert {c["origin"] for c in dispute["checkpoints"]} == {"org-buyer"}
    assert _heads(bank)["org-buyer"]["disputed"] is True

    path = f"/v1/peers/disputes/{dispute_id}"
    update = {"state": "ACKNOWLEDGED", "note": "asked the buyer"}
    assert bank.call("POST", path, auditor, update).status_code == 401
    assert bank.call("POST", path, operator, update).status_code == 200
    assert bank.call("POST", path, operator, update).status_code == 409
    unknown = "/v1/peers/disputes/disp-unknown"
    assert bank.call("POST", unknown, operator, update).status_code == 404


def test_a_peer_key_opens_nothing_else(world):
    buyer, bank, keys = world
    peer = keys["buyer at bank"]
    for method, path in (
        ("GET", "/v1/audit/export"),
        ("GET", "/v1/audit/checkpoint"),
        ("GET", "/v1/revocations"),
        ("GET", "/v1/records/operator"),
        ("GET", "/v1/peers/checkpoints"),
        ("GET", "/v1/peers/disputes"),
        ("POST", "/v1/peers/disputes/x"),
    ):
        body = {"state": "RESOLVED", "note": "n"} if method == "POST" else None
        assert bank.call(method, path, peer, body).status_code == 401, path
    # And the exchange takes no other key, so the holder is always named.
    for key in (bank.env["PV_OPERATOR_KEY"], bank.env["PV_AUDITOR_KEY"], "wrong"):
        assert bank.call("GET", "/v1/peers/checkpoint", key).status_code == 401
        body = _own(buyer, keys["bank at buyer"])
        assert _give(bank, key, body).status_code == 401
    for since in (-1, 10**9):
        path = f"/v1/peers/checkpoint?since={since}"
        assert bank.call("GET", path, peer).status_code == 400


def test_a_log_nobody_pinned_is_refused(world):
    buyer, bank, keys = world
    own_goal = _own(bank, keys["buyer at bank"])  # the bank does not pin itself
    refused = _give(bank, keys["buyer at bank"], own_goal)
    assert refused.status_code == 409 and "org-bank" in refused.text
    assert _give(bank, keys["buyer at bank"], {"checkpoint": {}}).status_code == 409
    assert _give(bank, keys["buyer at bank"], {}).status_code == 422


def test_off_unless_configured_and_refuses_an_unclear_name(tmp_path):
    port, other = _free_ports(2)
    org = Organisation("org-solo", tmp_path / "solo", port)
    peer = Organisation("org-peer", tmp_path / "peer", other)
    key = org.issue_peer_key("org-peer")
    try:
        org.start()
        assert org.call("GET", "/v1/peers/checkpoint", key).status_code == 404
    finally:
        org.stop()
    org.pin_peers(peer)
    for name in ("org-peer", "privatevault"):  # a peer's name, and the default
        org.env["PV_LOG_ORIGIN"] = name
        with pytest.raises(AssertionError, match="PV_LOG_ORIGIN"):
            org.start()
