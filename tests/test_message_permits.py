"""A message carries its decision, and the receiver checks it (ADR 0065).

Claims -> tests:
  - An allowed write comes back with a permit the receiver accepts once,
    for exactly that channel and body -> test_a_permit_admits_its_message_once
  - A missing, altered, foreign, old or unsigned permit is refused, and
    every refusal is a signed receipt too
    -> test_a_permit_for_other_bytes_is_refused
  - Held and refused writes raise; nothing is sent unchecked
    -> test_held_and_refused_messages_raise
  - The receipt chain is signed with the receiver's own key and any edit
    shows -> test_receipts_are_a_signed_chain
  - channel.read: only a reader the channel names may read, and the read is
    an event -> test_only_a_named_reader_may_read_a_channel
"""

from __future__ import annotations

import copy
import time

import pytest

from agent_dna.channels import (
    CHANNEL_MALFORMED,
    CHANNEL_READER_NOT_PINNED,
    CHANNEL_TOO_LARGE,
    verify_events,
)
from agent_dna.message_permits import (
    ADMITTED,
    BODY_CHANGED,
    CHANNEL_NOT_ACCEPTED,
    NO_PERMIT,
    NOT_ALLOWED,
    PERMIT_STALE,
    PERMIT_TAMPERED,
    PERMIT_UNTRUSTED,
    REFUSED,
    REPLAYED,
    MessageReceiver,
    MessageRefusedError,
    Refused,
    verify_message_receipts,
)
from agent_dna.messages import (
    MESSAGE_SPEC,
    MessageBlockedError,
    MessageHeldError,
    Messages,
    PrivateVaultUnavailableError,
    url_is_trustworthy,
)
from agent_dna.signer_python import generate_keypair
from tests.only_path_world import ANSWERS, DESK, MEMORY, build_world


@pytest.fixture()
def world(tmp_path, monkeypatch):
    return build_world(tmp_path, monkeypatch)


def _receiver(world, tmp_path, **extra) -> MessageReceiver:
    return MessageReceiver(
        receiver_id="payments",
        accept_channels={DESK},
        answer_channels={ANSWERS},
        trusted_keys=[world.public_key],
        receipt_key=generate_keypair()["signing_key"],
        ledger_path=tmp_path / "receiver.db",
        **extra,
    )


def _refused(receiver, *args, **kwargs) -> MessageRefusedError:
    with pytest.raises(MessageRefusedError) as caught:
        receiver.accept(*args, **kwargs)
    assert caught.value.receipt is not None
    assert caught.value.receipt["receipt"]["outcome"] == REFUSED
    return caught.value


def test_a_permit_admits_its_message_once(world, tmp_path):
    receiver = _receiver(world, tmp_path)
    with world.client() as c:
        sent = world.messages(c, "planner").send(DESK, {"text": "refund order 1182"})
    message = sent.to_dict()
    assert message["spec"] == MESSAGE_SPEC
    assert message["permit"]["record"]["capability"] == "channel.write"

    accepted = receiver.accept_message(message)
    assert (accepted.writer, accepted.channel) == ("planner", DESK)
    assert accepted.record_hash == sent.record_hash
    assert accepted.receipt["receipt"]["outcome"] == ADMITTED

    again = pytest.raises(MessageRefusedError, receiver.accept_message, message)
    assert again.value.code == REPLAYED


def test_a_permit_for_other_bytes_is_refused(world, tmp_path):
    receiver = _receiver(world, tmp_path)
    with world.client() as c:
        planner = world.messages(c, "planner")
        sent = planner.send(DESK, {"text": "pay invoice 7"})
        other = planner.send(MEMORY, {"text": "pay invoice 7"})
    permit = sent.permit

    assert _refused(receiver, DESK, sent.body, None).code == NO_PERMIT
    assert _refused(receiver, DESK, {"text": "pay invoice 70"}, permit).code == (
        BODY_CHANGED
    )
    assert _refused(receiver, MEMORY, other.body, other.permit).code == (
        CHANNEL_NOT_ACCEPTED
    )

    tampered = copy.deepcopy(permit)
    tampered["record"]["agent_id"] = "payments"
    assert _refused(receiver, DESK, sent.body, tampered).code == PERMIT_TAMPERED

    stranger = generate_keypair()
    untrusted = copy.deepcopy(permit)
    untrusted["envelope"]["public_key"] = stranger["public_key"]
    assert _refused(receiver, DESK, sent.body, untrusted).code == PERMIT_UNTRUSTED
    broken = copy.deepcopy(permit)
    broken["envelope"]["signature"] = 7
    assert _refused(receiver, DESK, sent.body, broken).code == PERMIT_UNTRUSTED

    later = time.time() + 301
    assert _refused(receiver, DESK, sent.body, permit, now=later).code == (PERMIT_STALE)
    # A write permit does not open a read.
    assert _refused(receiver, DESK, sent.body, permit, reading=True).code == (
        NOT_ALLOWED
    )

    receiver.accept(DESK, sent.body, permit)  # still unused: every refusal kept it
    again = receiver.examine(DESK, sent.body, permit)  # the same, without raising
    assert isinstance(again, Refused) and again.code == REPLAYED
    assert again.receipt["receipt"]["outcome"] == REFUSED
    kinds = [r["receipt"]["code"] for r in receiver.receipts()]
    assert kinds[-2:] == [None, REPLAYED] and kinds.count(None) == 1


def test_held_and_refused_messages_raise(world, tmp_path):
    with world.client() as c:
        planner = world.messages(c, "planner")
        with pytest.raises(MessageHeldError) as held:
            planner.send(DESK, {"text": "pa​y now"})
        assert held.value.status == 202 and held.value.record_hash
        with pytest.raises(MessageBlockedError) as blocked:
            world.messages(c, "outsider").send(DESK, {"text": "hello"})
        assert blocked.value.status == 403
        with pytest.raises(PrivateVaultUnavailableError):
            Messages(
                "http://127.0.0.1",
                api_key=world.keys["planner"],
                agent_id="payments",
                client=c,
            ).send(DESK, {"text": "not my name"})
        # A held write is not a permit, even in a receiver's hands.
        record = held.value.response["record"]
        envelope = held.value.response.get("envelope")
    receiver = _receiver(world, tmp_path)
    refusal = _refused(
        receiver, DESK, {"text": "pa​y now"}, {"record": record, "envelope": envelope}
    )
    assert refusal.code == NOT_ALLOWED

    assert not url_is_trustworthy("http://pv.example.com")
    assert url_is_trustworthy("https://pv.example.com")
    assert url_is_trustworthy("http://127.0.0.1:8000")
    with pytest.raises(ValueError):
        Messages("http://pv.example.com", api_key="k", agent_id="a")


def test_receipts_are_a_signed_chain(world, tmp_path):
    receiver = _receiver(world, tmp_path)
    with world.client() as c:
        sent = world.messages(c, "planner").send(DESK, {"text": "one"})
    receiver.accept_message(sent.to_dict())
    _refused(receiver, DESK, {"text": "two"}, None)
    exported = receiver.receipts()
    assert [r["receipt"]["seq"] for r in exported] == [1, 2]
    assert verify_message_receipts(exported, public_key=receiver.public_key) == []
    assert (
        exported[0]["receipt"]["message_digest"]
        == (sent.permit["record"]["arguments_digest"])
    )

    edited = copy.deepcopy(exported)
    edited[1]["receipt"]["outcome"] = ADMITTED
    assert verify_message_receipts(edited, public_key=receiver.public_key)
    other = generate_keypair()["public_key"]
    assert verify_message_receipts(exported, public_key=other)

    with pytest.raises(ValueError, match="receiver's own word"):
        MessageReceiver(
            receiver_id="x",
            accept_channels={DESK},
            trusted_keys=[world.public_key],
            receipt_key=world.signing_key,
        )


def test_only_a_named_reader_may_read_a_channel(world):
    with world.client() as c:
        record = world.messages(c, "scout").read(MEMORY, {"search": "invoice"})
        assert record.permit["record"]["capability"] == "channel.read"
        assert record.permit["record"]["decision"] == "allow"
        with pytest.raises(MessageBlockedError) as stranger:
            world.messages(c, "outsider").read(MEMORY, {"search": "invoice"})
        codes = [f["code"] for f in stranger.value.response["channel"]["findings"]]
        assert codes == [CHANNEL_READER_NOT_PINNED]
        with pytest.raises(MessageBlockedError) as large:
            world.messages(c, "scout").read(MEMORY, {"search": "x" * 20000})
        codes = [f["code"] for f in large.value.response["channel"]["findings"]]
        assert codes == [CHANNEL_TOO_LARGE]
        shaped = c.post(
            "/v1/decide",
            headers={"X-API-Key": world.keys["scout"]},
            json={
                "agent_id": "scout",
                "capability": "channel.read",
                "timestamp": time.time(),
                "arguments": {"channel": MEMORY, "body": "x"},
            },
        )
        assert shaped.status_code == 403
        assert shaped.json()["channel"]["findings"][0]["code"] == CHANNEL_MALFORMED

        events = c.get(
            "/v1/channels/events", headers={"X-API-Key": world.keys["auditor"]}
        ).json()["events"]
    reads = [e["event"] for e in events if e["event"]["kind"] == "channel_read"]
    assert [(r["reader"], r["decision"]) for r in reads] == [
        ("scout", "allow"),
        ("outsider", "block"),
        ("scout", "block"),
        ("scout", "block"),
    ]
    assert verify_events(events) == []
