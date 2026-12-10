"""Did every message go through PrivateVault? (ADR 0065, part 6)

Claims -> tests:
  - Every delivery a receiver admitted is matched to an allowed decision in
    the signed channel chain, for the same channel, agent and bytes; the
    report counts delivered, decided, went around and refused at the door
    -> test_every_delivery_is_matched_to_its_decision
  - A delivery the chain does not hold went around; an edited receipt, an
    unsigned or foreign-signed chain is not verified
    -> test_what_the_chain_does_not_hold_went_around
  - A receiver ledger belongs to one key; pv channels receipts exports it
    read-only and pv channels coverage exits non-zero unless everything is
    accounted for -> test_the_cli_reports_and_fails_closed
"""

from __future__ import annotations

import copy
import json

import pytest

from agent_dna.cli import main as pv
from agent_dna.coverage import coverage, headline, render_html
from agent_dna.message_permits import (
    MessageReceiver,
    MessageRefusedError,
    export_receipts,
)
from agent_dna.signer_python import generate_keypair
from tests.only_path_world import ANSWERS, DESK, build_world


@pytest.fixture()
def world(tmp_path, monkeypatch):
    return build_world(tmp_path, monkeypatch)


def _receiver(world, path, key=None) -> MessageReceiver:
    return MessageReceiver(
        receiver_id="payments",
        accept_channels={DESK},
        answer_channels={ANSWERS},
        trusted_keys=[world.public_key],
        receipt_key=key or generate_keypair()["signing_key"],
        ledger_path=path,
    )


def _traffic(world, receiver):
    """Three messages and a read decided; two messages and the read
    delivered; one attempt without a permit and one replay refused."""
    with world.client() as c:
        planner = world.messages(c, "planner")
        sent = [planner.send(DESK, {"text": f"invoice {n}"}) for n in (1, 2, 3)]
        read = world.messages(c, "planner").read(ANSWERS, {"task": "t-1"})
        events = c.get(
            "/v1/channels/events", headers={"X-API-Key": world.keys["auditor"]}
        ).json()["events"]
    receiver.accept_message(sent[0].to_dict())
    receiver.accept_message(sent[1].to_dict())
    receiver.accept(ANSWERS, read.body, read.permit, reading=True)
    for attempt in ({"channel": DESK, "body": {"text": "x"}}, sent[0].to_dict()):
        with pytest.raises(MessageRefusedError):
            receiver.accept_message(attempt)
    return events


def test_every_delivery_is_matched_to_its_decision(world, tmp_path):
    receiver = _receiver(world, tmp_path / "payments.db")
    events = _traffic(world, receiver)
    report = coverage(
        events,
        [receiver.export()],
        trusted_keys=[world.public_key],
        receiver_keys={"payments": receiver.public_key},
    )
    assert report["verified"], report["problems"]
    assert (report["delivered"], report["decided"], report["went_around"]) == (3, 3, 0)
    assert report["refused_at_the_door"] == {
        "message_no_permit": 1,
        "message_replayed": 1,
    }
    assert report["allowed_not_yet_delivered"] == 1
    assert report["receivers"] == [
        {"receiver": "payments", "receipts": 5, "key_pinned": True}
    ]
    assert headline(report) == (
        "3 delivered, 3 decided, 0 went around; 2 refused at the door"
    )
    page = render_html(report)
    assert "3 delivered, 3 decided, 0 went around" in page
    assert "message_replayed" in page


def test_what_the_chain_does_not_hold_went_around(world, tmp_path):
    receiver = _receiver(world, tmp_path / "payments.db")
    events = _traffic(world, receiver)
    exported = receiver.export()
    pins = {"payments": receiver.public_key}

    partial = coverage(
        events[:1], [exported], trusted_keys=[world.public_key], receiver_keys=pins
    )
    assert partial["verified"]  # a prefix of the chain still verifies
    assert partial["went_around"] == 2
    assert {d["why"] for d in partial["went_around_details"]} == {
        "no decision with this record hash in the channel chain"
    }

    edited = copy.deepcopy(exported)
    edited["receipts"][2]["receipt"]["outcome"] = "REFUSED"
    report = coverage(
        events, [edited], trusted_keys=[world.public_key], receiver_keys=pins
    )
    assert not report["verified"]
    assert any("receiver payments" in p for p in report["problems"])

    stranger = generate_keypair()["public_key"]
    report = coverage(events, [exported], trusted_keys=[stranger], receiver_keys=pins)
    assert not report["verified"]
    assert any("not signed by a PrivateVault key" in p for p in report["problems"])

    unpinned = coverage(events, [exported], trusted_keys=[world.public_key])
    assert unpinned["verified"]
    assert unpinned["receivers"][0]["key_pinned"] is False
    wrong_pin = coverage(
        events,
        [exported],
        trusted_keys=[world.public_key],
        receiver_keys={"payments": stranger},
    )
    assert not wrong_pin["verified"]


def test_the_cli_reports_and_fails_closed(world, tmp_path, capsys):
    ledger = tmp_path / "payments.db"
    seed = generate_keypair()["signing_key"]
    receiver = _receiver(world, ledger, key=seed)
    events = _traffic(world, receiver)
    public = receiver.public_key
    receiver.close()
    with pytest.raises(ValueError, match="belongs to receiver"):
        _receiver(world, ledger)  # another key
    _receiver(world, ledger, key=seed).close()  # the same key reopens it

    assert pv(["channels", "receipts", "--db", str(ledger)]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed == export_receipts(ledger)
    receipts, events_file = tmp_path / "receipts.json", tmp_path / "events.json"
    receipts.write_text(json.dumps(printed))
    events_file.write_text(json.dumps({"events": events}))
    out_json, out_html = tmp_path / "report.json", tmp_path / "report.html"
    args = [
        "channels",
        "coverage",
        "--events",
        str(events_file),
        "--receipts",
        str(receipts),
        "--trusted-key",
        world.public_key,
        "--receiver-key",
        f"payments={public}",
    ]
    assert pv([*args, "--json", str(out_json), "--html", str(out_html)]) == 0
    assert capsys.readouterr().out.startswith("3 delivered, 3 decided, 0 went around")
    assert json.loads(out_json.read_text())["decided"] == 3
    assert "<h1>" in out_html.read_text()

    events_file.write_text(json.dumps({"events": events[:1]}))
    assert pv(args) == 1
    assert "went around: payments receipt" in capsys.readouterr().out
    assert pv(["channels", "receipts", "--db", str(tmp_path / "none.db")]) == 2
    assert (
        pv(["channels", "coverage", "--receipts", str(receipts), "--trusted-key", "00"])
        == 2
    )
