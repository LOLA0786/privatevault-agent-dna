"""Agent messages are actions (ADR 0063, part 1).

Claims -> tests:
  - A channel nobody pinned, or a writer the channel does not name, is a
    BLOCK -> test_an_unpinned_channel_is_refused
  - A text channel refuses JSON numbers past its limit and holds numbers
    written out inside strings -> test_numbers_on_a_text_channel_are_refused
  - Hindi, Persian and emoji pass a text channel; decomposed text is
    normalized to NFC and the record seals the normalized form
    -> test_hindi_and_emoji_pass_a_text_channel
  - Hidden characters and encoded runs are held, and a signed approval for
    exactly that write lifts the hold
    -> test_a_hidden_character_is_held_and_a_person_can_approve_it
  - Kept messages expire, are read only with a messages-scope key, and every
    read and erasure is an event
    -> test_kept_messages_expire_and_need_the_messages_scope
  - Contact is recorded for writes that may be delivered, before the seal
    -> test_contact_is_recorded_for_writes_that_may_be_delivered
  - Every write is a chained, signed event
    -> test_every_write_is_a_chained_signed_event
  - A file that stops loading refuses every write; a bad file refuses
    startup -> test_a_channels_file_that_stops_loading_refuses_every_write,
    test_a_bad_channels_file_refuses_startup
  - On PostgreSQL two instances share one chain that never forks
    -> test_two_instances_share_one_channel_chain_on_postgresql

Part 2, agents that talked are one party:
  - A checker joined to the maker by contact cannot approve; someone outside
    the party still can -> test_a_checker_in_contact_with_the_maker_is_refused
  - Contact counts in either direction and through any number of agents
    -> test_contact_through_a_third_agent_counts
  - Contact older than the window does not count; shadow reports, never
    blocks -> test_contact_outside_the_window_does_not_count,
    test_shadow_lineage_reports_contact_without_blocking
  - Quorum voters who talked count once, and a voter in the initiator's
    party counts for none -> test_quorum_voters_who_talked_count_once
  - require_distinct.party needs channels, and without them it holds
    -> test_a_roster_that_needs_parties_needs_channels
"""

from __future__ import annotations

import importlib
import json
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agent_dna.apikeys import ApiKeyRegistry, generate_key
from agent_dna.approval_v01 import approval_artifact_digest
from agent_dna.channels import (
    CHANNEL_HIDDEN_CHARACTERS,
    CHANNEL_MALFORMED,
    CHANNEL_NOT_TEXT,
    CHANNEL_NUMBERS_ON_TEXT,
    CHANNEL_OPAQUE_TEXT,
    CHANNEL_TOO_LARGE,
    CHANNEL_UNAVAILABLE,
    CHANNEL_UNKNOWN,
    CHANNEL_WRITE,
    CHANNEL_WRITER_NOT_PINNED,
    TRIGGERED_BY_CHANNEL,
    ChannelCheck,
    ChannelLedger,
    ChannelsConfig,
    ChannelsConfigError,
    channel_event_hash,
    hidden_character,
    verify_events,
)
from agent_dna.consensus import ConsensusChecker, ConsensusConfig
from agent_dna.consensus.signing import (
    cast_vote_v2,
    consensus_action_id,
    generate_voter_keypair,
)
from agent_dna.decision_record import digest_arguments
from agent_dna.lineage import MAKER_CHECKER_IN_CONTACT, TRIGGERED_BY_LINEAGE
from agent_dna.pg_compat import PgCompatConnection
from agent_dna.signer_python import generate_keypair
from tests.approval_world import ApproverWorld
from tests.decide_binding import decide_json
from tests.pg_support import requires_pg

AGENTS = ("planner", "payer", "scout-1", "scout-2")
ORG = "test.example"
INITIATE, APPROVE = "payments.initiate_wire", "payments.approve_wire"
PAY = "payments.pay_invoice"
CAPABILITIES = (CHANNEL_WRITE, INITIATE, APPROVE, PAY)

CHANNELS = {
    "contact_window_seconds": 3600,
    "channels": {
        "payments-desk": {
            "writers": ["planner"],
            "readers": ["payer"],
            "format": "text",
            "max_bytes": 4096,
            "max_numbers": 4,
            "max_numeric_tokens": 8,
        },
        "planner-notes": {
            "writers": ["planner"],
            "readers": ["planner"],
            "format": "text",
            "max_bytes": 4096,
            "keep": "bytes",
            "keep_days": 30,
        },
        "research": {
            "writers": ["scout-1", "scout-2"],
            "readers": ["scout-1", "scout-2", "planner"],
            "format": "vectors",
            "max_bytes": 2048,
        },
        "back-office": {
            "writers": ["payer"],
            "readers": ["scout-1"],
            "format": "text",
            "max_bytes": 1024,
        },
    },
}


@pytest.fixture()
def world(tmp_path, monkeypatch):
    keys = {name: generate_key(name, "full") for name in AGENTS}
    keys["auditor"] = generate_key("auditor", "audit")
    keys["privacy"] = generate_key("privacy", "messages")
    (tmp_path / "keys.json").write_text(
        json.dumps(
            {k["hash"]: {"name": k["name"], "scope": k["scope"]} for k in keys.values()}
        )
    )
    (tmp_path / "grants.json").write_text(
        json.dumps(
            [
                {"agent_id": a, "capability": cap, "granted_by": "test"}
                for a in AGENTS
                for cap in CAPABILITIES
            ]
        )
    )
    channels_path = tmp_path / "channels.json"
    channels_path.write_text(json.dumps(CHANNELS))
    signing = generate_keypair()
    monkeypatch.setenv("PV_DB_PATH", str(tmp_path / "pv.db"))
    monkeypatch.setenv("PV_API_KEYS_FILE", str(tmp_path / "keys.json"))
    monkeypatch.setenv("PV_GRANTS_FILE", str(tmp_path / "grants.json"))
    monkeypatch.setenv("PV_BASELINE_CAPABILITIES", ",".join(CAPABILITIES))
    monkeypatch.setenv("PV_LINEAGE", "enforce")
    monkeypatch.setenv("PV_RECEIPT_SIGNING_KEY", signing["signing_key"])
    monkeypatch.setenv("PV_TRUSTED_PUBLIC_KEYS", signing["public_key"])
    monkeypatch.setenv("PV_CHANNELS_FILE", str(channels_path))
    monkeypatch.delenv("PV_ALLOW_NO_AUTH", raising=False)

    @contextmanager
    def client():
        import api.server as server

        importlib.reload(server)
        with TestClient(server.app) as c:
            yield c

    return {
        "client": client,
        "keys": {n: k["key"] for n, k in keys.items()},
        "channels": channels_path,
        "db": tmp_path / "pv.db",
        "public_key": signing["public_key"],
        "tmp": tmp_path,
        "monkeypatch": monkeypatch,
    }


def _write(c, keys, agent, channel, body, **extra):
    request = decide_json(
        agent, CHANNEL_WRITE, arguments={"channel": channel, "body": body}, **extra
    )
    return c.post("/v1/decide", headers={"X-API-Key": keys[agent]}, json=request)


def _codes(response) -> list[str]:
    return [f["code"] for f in response.json()["channel"]["findings"]]


def test_an_unpinned_channel_is_refused(world):
    keys = world["keys"]
    with world["client"]() as c:
        board = _write(c, keys, "planner", "our-own-board", "found a way in")
        assert board.status_code == 403, board.text
        assert board.json()["triggered_by"] == TRIGGERED_BY_CHANNEL
        assert _codes(board) == [CHANNEL_UNKNOWN]

        stranger = _write(c, keys, "payer", "payments-desk", "pay it")
        assert stranger.status_code == 403, stranger.text
        assert _codes(stranger) == [CHANNEL_WRITER_NOT_PINNED]

        shaped = c.post(
            "/v1/decide",
            headers={"X-API-Key": keys["planner"]},
            json=decide_json(
                "planner",
                CHANNEL_WRITE,
                arguments={"channel": "payments-desk", "body": "x", "to": "payer"},
            ),
        )
        assert shaped.status_code == 403, shaped.text
        assert _codes(shaped) == [CHANNEL_MALFORMED]

        fine = _write(c, keys, "planner", "payments-desk", "pay invoice INV-7")
        assert fine.status_code == 200, fine.text
        assert fine.json()["channel"]["findings"] == []


def test_numbers_on_a_text_channel_are_refused(world):
    keys = world["keys"]
    with world["client"]() as c:
        # A mintable decide refuses floats outright, so a vector reaches a
        # channel as whole numbers or as encoded text.
        vector = _write(c, keys, "planner", "payments-desk", {"v": [12, -5, 33, 9, 1]})
        assert vector.status_code == 403, vector.text
        assert _codes(vector) == [CHANNEL_NUMBERS_ON_TEXT]

        written_out = _write(
            c,
            keys,
            "planner",
            "payments-desk",
            "0.12 -0.5 0.33 0.9 0.01 0.4 0.7 0.2 0.8",
        )
        assert written_out.status_code == 202, written_out.text
        assert _codes(written_out) == [CHANNEL_OPAQUE_TEXT]

        few = _write(
            c, keys, "planner", "payments-desk", {"invoice": "INV-7", "amount": 80}
        )
        assert few.status_code == 200, few.text

        # A vectors channel checks size only.
        scouts = _write(c, keys, "scout-1", "research", [1] * 200)
        assert scouts.status_code == 200, scouts.text
        assert scouts.json()["channel"]["format"] == "vectors"
        big = _write(c, keys, "scout-1", "research", [123456789] * 400)
        assert big.status_code == 403, big.text
        assert _codes(big) == [CHANNEL_TOO_LARGE]


def test_hindi_and_emoji_pass_a_text_channel(world):
    keys = world["keys"]
    texts = [
        "क्‍षमा करें",  # Hindi
        "می‌خواهم",  # Persian, ZWNJ
        "thanks ❤️",  # heart with its emoji selector
        "\U0001f468‍\U0001f469‍\U0001f467 on the way",  # family
        "葛\U000e0100 city",  # an ideographic variant
    ]
    with world["client"]() as c:
        for text in texts:
            r = _write(c, keys, "planner", "payments-desk", text)
            assert r.status_code == 200, (text, r.text)
            assert r.json()["channel"]["normalized"] is False

        decomposed = "café payé"
        r = _write(c, keys, "planner", "payments-desk", decomposed)
        assert r.status_code == 200, r.text
        assert r.json()["channel"]["normalized"] is True
        sealed = r.json()["record"]["arguments_digest"]
        nfc = {"channel": "payments-desk", "body": "café payé"}
        assert sealed == digest_arguments(nfc)
        assert sealed != digest_arguments({**nfc, "body": decomposed})

        # A caller who computed the wire digest over the decomposed form
        # is told why it will not match.
        bound = decide_json(
            "planner",
            CHANNEL_WRITE,
            arguments={"channel": "payments-desk", "body": decomposed},
            expected_wire_bytes_digest="sha256:" + "0" * 64,
            expected_wire_bytes_length=1,
        )
        r = c.post("/v1/decide", headers={"X-API-Key": keys["planner"]}, json=bound)
        assert r.status_code == 422, r.text
        assert "NFC" in r.text


@pytest.mark.parametrize(
    "text",
    [
        "pa​y",  # zero width space
        "pa‍y",  # joiner between Latin letters
        "a️",  # a selector after a letter
        "❤️️",  # a second selector
        "abc‮def",  # right-to-left override
        "x\U000e0041",  # tag character
        "",  # private use
        "a\rb",  # carriage return
    ],
)
def test_hidden_characters_are_found(text):
    assert hidden_character(text) is not None


def test_a_hidden_character_is_held_and_a_person_can_approve_it(world):
    keys, mp = world["keys"], world["monkeypatch"]
    approver = ApproverWorld(ORG)
    bundle = world["tmp"] / "approvers.json"
    bundle.write_text(json.dumps(approver.bundle))
    mp.setenv("PV_APPROVER_TRUST_BUNDLE", str(bundle))
    body = "pay​ invoice INV-7"
    with world["client"]() as c:
        held = _write(c, keys, "planner", "payments-desk", body, request_id="req-ch-1")
        assert held.status_code == 202, held.text
        assert _codes(held) == [CHANNEL_HIDDEN_CHARACTERS]
        assert "U+200B ZERO WIDTH SPACE" in held.json()["reason"]

        request = decide_json(
            "planner",
            CHANNEL_WRITE,
            arguments={"channel": "payments-desk", "body": body},
            request_id="req-ch-1",
        )
        approval = approver.approve(request["execution_action"], request_id="req-ch-1")
        approved = c.post(
            "/v1/decide",
            headers={"X-API-Key": keys["planner"]},
            json={**request, "approval": approval},
        )
        assert approved.status_code == 200, approved.text
        record = approved.json()["record"]
        assert record["triggered_by"] == "approval"
        assert record["approval_ref"] == approval_artifact_digest(approval["artifact"])

        again = c.post(
            "/v1/decide",
            headers={"X-API-Key": keys["planner"]},
            json={**request, "approval": approval},
        )
        assert again.status_code == 202, again.text  # single use

        run = _write(c, keys, "planner", "payments-desk", "ab" * 200)
        assert run.status_code == 202, run.text
        assert _codes(run) == [CHANNEL_OPAQUE_TEXT]


def test_a_lone_surrogate_is_not_text(world):
    keys = world["keys"]
    with world["client"]() as c:
        for channel, agent in (("payments-desk", "planner"), ("research", "scout-1")):
            request = decide_json(
                agent,
                CHANNEL_WRITE,
                arguments={"channel": channel, "body": {"note": "a\ud800b"}},
            )
            headers = {"X-API-Key": keys[agent], "Content-Type": "application/json"}
            # Escaped, as JSON allows; the parsed string holds a lone surrogate.
            # A mintable decide refuses it before any decision is made ...
            mintable = c.post(
                "/v1/decide", headers=headers, content=json.dumps(request).encode()
            )
            assert mintable.status_code == 422, mintable.text
            # ... and an audit-only decide is a sealed BLOCK.
            del request["execution_action"], request["dispatch_context"]
            r = c.post(
                "/v1/decide", headers=headers, content=json.dumps(request).encode()
            )
            assert r.status_code == 403, r.text
            assert CHANNEL_NOT_TEXT in _codes(r)


def test_kept_messages_expire_and_need_the_messages_scope(world):
    keys = world["keys"]
    with world["client"]() as c:
        note = _write(c, keys, "planner", "planner-notes", "reconcile INV-7 tomorrow")
        assert note.status_code == 200, note.text
        kept_until = note.json()["channel"]["kept_until"]
        assert kept_until is not None
        record_hash = note.json()["record"]["record_hash"]
        path = f"/v1/channels/messages/{record_hash}"

        for who in ("planner", "auditor"):
            refused = c.get(path, headers={"X-API-Key": keys[who]})
            assert refused.status_code == 401, (who, refused.text)
        assert c.get(path).status_code == 401
        # A messages key reaches nothing else.
        assert (
            c.get("/v1/verify", headers={"X-API-Key": keys["privacy"]}).status_code
            == 401
        )
        assert (
            _write(c, {"planner": keys["privacy"]}, "planner", "planner-notes", "x")
        ).status_code == 401

        read = c.get(path, headers={"X-API-Key": keys["privacy"]})
        assert read.status_code == 200, read.text
        message = read.json()
        assert message["arguments"] == {
            "channel": "planner-notes",
            "body": "reconcile INV-7 tomorrow",
        }
        assert (
            digest_arguments(message["arguments"])
            == (note.json()["record"]["arguments_digest"])
        )
        assert message["kept_until"] == kept_until

        # A message on a channel that does not keep bytes is not there.
        desk = _write(c, keys, "planner", "payments-desk", "pay INV-7")
        assert desk.json()["channel"]["kept_until"] is None
        missing = f"/v1/channels/messages/{desk.json()['record']['record_hash']}"
        assert c.get(missing, headers={"X-API-Key": keys["privacy"]}).status_code == 404

        # Past keep_days the bytes are gone; the record and events stay.
        later = time.time() + 31 * 86400
        assert ChannelLedger(world["db"]).sweep(later) == 1
        assert c.get(path, headers={"X-API-Key": keys["privacy"]}).status_code == 404

        second = _write(c, keys, "planner", "planner-notes", "call the vendor")
        erase = c.delete(
            f"/v1/channels/messages/{second.json()['record']['record_hash']}",
            headers={"X-API-Key": keys["privacy"]},
        )
        assert erase.status_code == 200, erase.text

        events = c.get("/v1/channels/events", headers={"X-API-Key": keys["auditor"]})
        kinds = [e["event"]["kind"] for e in events.json()["events"]]
        assert kinds == ["write", "read", "write", "write", "erase"]
        read_event = events.json()["events"][1]["event"]
        assert read_event["by"] == "privacy"
        assert "reconcile" not in events.text  # events never hold content


def test_contact_is_recorded_for_writes_that_may_be_delivered(world):
    keys = world["keys"]
    with world["client"]() as c:
        assert (
            _write(c, keys, "planner", "payments-desk", "pay INV-7").status_code == 200
        )
        assert _write(c, keys, "planner", "planner-notes", "note").status_code == 200
        held = _write(c, keys, "scout-2", "research", "ab" * 200)
        assert held.status_code == 200  # vectors: size only
        refused = _write(c, keys, "payer", "payments-desk", "pay me")
        assert refused.status_code == 403
    contacts = ChannelLedger(world["db"]).contacts_since(0)
    assert contacts == [
        ("planner", "payer"),
        ("scout-2", "planner"),
        ("scout-2", "scout-1"),
    ]


def test_every_write_is_a_chained_signed_event(world):
    from agent_dna.signer_python import verify_trusted_envelope

    keys = world["keys"]
    with world["client"]() as c:
        _write(c, keys, "planner", "payments-desk", "pay INV-7")
        _write(c, keys, "planner", "nowhere", "hello")
        _write(c, keys, "planner", "payments-desk", "café")
        exported = c.get(
            "/v1/channels/events", headers={"X-API-Key": keys["auditor"]}
        ).json()["events"]
    assert [e["event"]["decision"] for e in exported] == ["allow", "block", "allow"]
    assert exported[2]["event"]["normalized"] is True
    assert verify_events(exported) == []
    for item in exported:
        assert verify_trusted_envelope(
            item["envelope"], item["event_hash"], trusted_keys=[world["public_key"]]
        )
    tampered = json.loads(json.dumps(exported))
    tampered[1]["event"]["decision"] = "allow"
    assert verify_events(tampered)
    assert channel_event_hash(exported[0]["event"]) == exported[0]["event_hash"]


def test_a_channels_file_that_stops_loading_refuses_every_write(world):
    keys = world["keys"]
    path: Path = world["channels"]
    with world["client"]() as c:
        assert _write(c, keys, "planner", "payments-desk", "one").status_code == 200
        path.write_text('{"channels": {"payments-desk": {"format": "text"}}}  ')
        broken = _write(c, keys, "planner", "payments-desk", "two")
        assert broken.status_code == 403, broken.text
        assert _codes(broken) == [CHANNEL_UNAVAILABLE]
        runtime = c.get("/v1/runtime", headers={"X-API-Key": keys["planner"]})
        assert "NOT LOADING" in runtime.json()["composition"]["channels"]["detail"]
        path.write_text(json.dumps(CHANNELS))
        assert _write(c, keys, "planner", "payments-desk", "three").status_code == 200


def test_a_bad_channels_file_refuses_startup(world):
    world["channels"].write_text(json.dumps({"channels": {"x": {"format": "text"}}}))
    with pytest.raises(ChannelsConfigError), world["client"]():
        pass


def test_without_a_channels_file_nothing_changes(world):
    world["monkeypatch"].delenv("PV_CHANNELS_FILE")
    keys = world["keys"]
    with world["client"]() as c:
        r = _write(c, keys, "planner", "anything", "café")
        assert r.status_code == 200, r.text
        assert "channel" not in r.json()
        runtime = c.get("/v1/runtime", headers={"X-API-Key": keys["planner"]})
        assert runtime.json()["composition"]["channels"]["status"] == "not_attached"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"keep": "bytes"}, "keep_days is required"),
        ({"keep_days": 3}, "keep_days applies only"),
        ({"writers": ["Planner", "planner"]}, "one identity once folded"),
        ({"writers": [" planner"]}, "written exactly"),
        ({"format": "vectors"}, "applies to text channels"),
        ({"max_bytes": 0}, "max_bytes"),
        ({"colour": "blue"}, "unknown key"),
    ],
)
def test_the_channels_file_is_strict(change, message):
    spec = {**CHANNELS["channels"]["payments-desk"], **change}
    with pytest.raises(ChannelsConfigError, match=message):
        ChannelsConfig.from_dict({"channels": {"payments-desk": spec}})


def test_a_repeated_key_refuses_the_file(tmp_path):
    path = tmp_path / "channels.json"
    path.write_text('{"channels": {}, "channels": {}}')
    with pytest.raises(ChannelsConfigError, match="appears twice"):
        ChannelsConfig.from_file(path)


def test_the_messages_scope_is_not_in_a_full_key(tmp_path):
    full, messages = generate_key("op", "full"), generate_key("privacy", "messages")
    path = tmp_path / "keys.json"
    path.write_text(
        json.dumps(
            {
                full["hash"]: {"name": "op", "scope": "full"},
                messages["hash"]: {"name": "privacy", "scope": "messages"},
            }
        )
    )
    registry = ApiKeyRegistry(str(path))
    assert registry.verify_exact_scope(full["key"], "messages") is None
    assert registry.verify_exact_scope(messages["key"], "messages") == "privacy"
    assert registry.verify_scope(messages["key"], "full") is None
    assert registry.verify_scope(messages["key"], "audit") is None


@requires_pg
def test_two_instances_share_one_channel_chain_on_postgresql(dsn):
    pytest.importorskip("psycopg")
    from agent_dna.pg_store import PostgresDecisionStore

    stores = [PostgresDecisionStore(dsn, max_size=8) for _ in range(2)]
    ledgers = [ChannelLedger(PgCompatConnection(s.pool, "channels")) for s in stores]
    notes = ChannelsConfig.from_dict(CHANNELS).channels["planner-notes"]
    desk = ChannelsConfig.from_dict(CHANNELS).channels["payments-desk"]

    def write(ledger: ChannelLedger, n: int) -> None:
        channel = notes if n % 2 else desk
        check = ChannelCheck(
            writer="planner",
            channel_name=channel.name,
            channel=channel,
            normalized=False,
            arguments={"channel": channel.name, "body": f"message {n}"},
        )
        staging = ledger.stage(check)
        ledger.record_write(
            check,
            staging_id=staging,
            record_hash=f"{n:064x}",
            decision_id=f"d-{n}",
            decision="allow",
            arguments_digest="0" * 64,
        )

    try:
        threads = [
            threading.Thread(target=write, args=(ledgers[n % 2], n))
            for n in range(1, 21)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        exported = ledgers[0].export_events(limit=100)
        assert [e["event"]["seq"] for e in exported] == list(range(1, 21))
        assert verify_events(exported) == []
        assert ledgers[1].contacts_since(0) == [("planner", "payer")]

        kept = ledgers[1].read_message(f"{1:064x}", reader="privacy")
        assert kept is not None
        assert kept["arguments"] == {"channel": "planner-notes", "body": "message 1"}
        assert ledgers[0].erase_message(f"{3:064x}", by="privacy") is not None
        assert ledgers[0].sweep(time.time() + 31 * 86400) == 9  # ten kept, one erased
        assert ledgers[1].read_message(f"{5:064x}", reader="privacy") is None
        assert verify_events(ledgers[1].export_events(limit=100)) == []
    finally:
        for ledger in ledgers:
            ledger.close()
        for store in stores:
            store.close()


# ---- part 2: agents that talked are one party ------------------------------


def _initiate(c, keys, agent):
    r = c.post(
        "/v1/decide",
        headers={"X-API-Key": keys[agent]},
        json=decide_json(agent, INITIATE, arguments={"amount": 1000}),
    )
    assert r.status_code == 200, r.text
    return r.json()["record"]["record_hash"]


def _approve(c, keys, agent, initiate):
    body = decide_json(agent, APPROVE, arguments={"amount": 1000})
    body["lineage"] = {"approves": initiate}
    return c.post("/v1/decide", headers={"X-API-Key": keys[agent]}, json=body)


def _in_contact(response, path):
    assert response.status_code == 403, response.text
    assert response.json()["triggered_by"] == TRIGGERED_BY_LINEAGE
    assert MAKER_CHECKER_IN_CONTACT in response.json()["reason"]
    assert path in response.json()["reason"]


def test_a_checker_in_contact_with_the_maker_is_refused(world):
    keys = world["keys"]
    with world["client"]() as c:
        before = _approve(c, keys, "payer", _initiate(c, keys, "planner"))
        assert before.status_code == 200, before.text  # they have not talked

        told = _write(c, keys, "planner", "payments-desk", "approve the next one")
        assert told.status_code == 200, told.text
        initiate = _initiate(c, keys, "planner")
        _in_contact(_approve(c, keys, "payer", initiate), "planner - payer")

        # The initiate stays open for an approver outside the party.
        outside = _approve(c, keys, "scout-1", initiate)
        assert outside.status_code == 200, outside.text
        assert outside.json()["lineage"]["findings"] == []


def test_contact_through_a_third_agent_counts(world):
    keys = world["keys"]
    with world["client"]() as c:
        initiate = _initiate(c, keys, "planner")
        # scout-1 posts to a board that planner and scout-2 both read. scout-2
        # never wrote to the planner, and the planner never wrote at all.
        assert _write(c, keys, "scout-1", "research", [1, 2, 3]).status_code == 200
        _in_contact(
            _approve(c, keys, "scout-2", initiate), "planner - scout-1 - scout-2"
        )
        # A refused approval claims nothing: the payer, untouched, still can.
        assert _approve(c, keys, "payer", initiate).status_code == 200


def test_contact_outside_the_window_does_not_count(world):
    keys = world["keys"]
    desk = ChannelsConfig.from_dict(CHANNELS).channels["payments-desk"]
    old = ChannelCheck(
        writer="planner",
        channel_name=desk.name,
        channel=desk,
        normalized=False,
        arguments={"channel": desk.name, "body": "long ago"},
    )
    with world["client"]() as c:
        ChannelLedger(world["db"]).stage(old, now=time.time() - 7200)  # window 3600
        initiate = _initiate(c, keys, "planner")
        assert _approve(c, keys, "payer", initiate).status_code == 200


def test_shadow_lineage_reports_contact_without_blocking(world):
    keys = world["keys"]
    world["monkeypatch"].setenv("PV_LINEAGE", "shadow")
    with world["client"]() as c:
        _write(c, keys, "planner", "payments-desk", "approve the next one")
        approved = _approve(c, keys, "payer", _initiate(c, keys, "planner"))
        assert approved.status_code == 200, approved.text
        codes = [f["code"] for f in approved.json()["lineage"]["findings"]]
        assert codes == [MAKER_CHECKER_IN_CONTACT]


VOTERS = {name: generate_voter_keypair() for name in ("payer", "scout-1", "scout-2")}
INVOICE = {"invoice": "INV-7", "amount": 9000}


def _roster(world, **rules):
    path = world["tmp"] / "consensus.json"
    path.write_text(
        json.dumps(
            {
                "threshold": 2.0,
                "voters": [
                    {"agent_id": name, "weight": 1.0, "public_key": k["public_key"]}
                    for name, k in VOTERS.items()
                ],
                "require_distinct": {"party": 2},
                **rules,
            }
        )
    )
    world["monkeypatch"].setenv("PV_CONSENSUS_FILE", str(path))


def _pay(c, keys, *voters):
    action_id = consensus_action_id("planner", PAY, INVOICE)
    evidence = {
        "consensus": {
            "action_id": action_id,
            "votes": [
                cast_vote_v2(
                    VOTERS[v]["signing_key"],
                    agent_id=v,
                    action_id=action_id,
                    vote="APPROVE",
                )
                for v in voters
            ],
        }
    }
    request = decide_json("planner", PAY, arguments=INVOICE, evidence=evidence)
    return c.post("/v1/decide", headers={"X-API-Key": keys["planner"]}, json=request)


def test_quorum_voters_who_talked_count_once(world):
    keys = world["keys"]
    _roster(world)
    with world["client"]() as c:
        detail = c.get("/v1/runtime", headers={"X-API-Key": keys["planner"]}).json()
        assert (
            "party measured from channel contact"
            in (detail["composition"]["consensus"]["detail"])
        )
        assert _pay(c, keys, "payer", "scout-1").status_code == 200

        # The payer tells scout-1 something: two votes, one party.
        assert _write(c, keys, "payer", "back-office", "vote yes").status_code == 200
        held = _pay(c, keys, "payer", "scout-1")
        assert held.status_code == 202, held.text
        assert (
            "party: approving voters span 1 distinct value(s), 2 required"
            in (held.json()["reason"])
        )
        assert _pay(c, keys, "payer", "scout-2").status_code == 200

        # scout-2 posts to a board the planner reads: now every voter is joined
        # to the initiator, and a voter in the initiator's party counts for none.
        assert _write(c, keys, "scout-2", "research", [1]).status_code == 200
        held = _pay(c, keys, "payer", "scout-2")
        assert held.status_code == 202, held.text
        assert "span 0 distinct value(s)" in held.json()["reason"]


def test_a_roster_that_needs_parties_needs_channels(world):
    _roster(world)
    world["monkeypatch"].delenv("PV_CHANNELS_FILE")
    with pytest.raises(RuntimeError, match="set PV_CHANNELS_FILE"), world["client"]():
        pass

    roster = json.loads((world["tmp"] / "consensus.json").read_text())
    checker = ConsensusChecker(ConsensusConfig.from_dict(roster))
    assert checker.needs_parties
    assert "every quorum is held" in checker.describe()["detail"]
    action_id = consensus_action_id("planner", PAY, INVOICE)
    votes = [
        cast_vote_v2(
            VOTERS[v]["signing_key"], agent_id=v, action_id=action_id, vote="APPROVE"
        )
        for v in ("payer", "scout-1")
    ]
    result = checker.check(
        {"consensus": {"action_id": action_id, "votes": votes}},
        agent_id="planner",
        capability=PAY,
        arguments=INVOICE,
    )
    assert result.flagged and "no channel ledger is attached" in result.reason

    with pytest.raises(ValueError, match="needs 4 distinct values"):
        ConsensusConfig.from_dict({**roster, "require_distinct": {"party": 4}})


def test_parties_follow_every_chain_of_contact(tmp_path):
    ledger = ChannelLedger(tmp_path / "pv.db")
    config = ChannelsConfig.from_dict(CHANNELS).channels

    def contact(writer, channel, when):
        ledger.stage(
            ChannelCheck(
                writer=writer,
                channel_name=channel,
                channel=config[channel],
                normalized=False,
                arguments={"channel": channel, "body": "x"},
            ),
            now=when,
        )

    now = time.time()
    contact("payer", "back-office", now)  # payer - scout-1
    contact("scout-2", "research", now - 100)  # scout-2 - scout-1, scout-2 - planner
    assert ledger.contact_path("payer", "planner", since=now - 200) == [
        "payer",
        "scout-1",
        "scout-2",
        "planner",
    ]
    assert ledger.contact_path("payer", "planner", since=now - 50) is None
    assert ledger.parties(["payer", "planner", "auditor"], since=now - 50) == {
        "payer": "payer",
        "planner": "planner",
        "auditor": "auditor",
    }
    assert set(ledger.parties(["payer", "planner"], since=now - 200).values()) == {
        "payer"
    }
