"""The attacks of ADR 0079, each through a real server, on SQLite and on PostgreSQL."""

from __future__ import annotations

import json
import random
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from agent_dna.memory import ledger as memory_ledger
from agent_dna.memory.ledger import MemoryLedger, MemoryTamperedError, text_digest
from agent_dna.signer_python import ReceiptSigner, generate_keypair
from tests.memory_world import RULES, STORE, World, codes
from tests.pg_support import requires_pg

ACCOUNT = "company/gupta-account"
OLD, NEW = "HDFC 5010", "WXYZ 9120"


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=requires_pg)])
def built(request, tmp_path, monkeypatch):
    dsn = request.getfixturevalue("dsn") if request.param == "postgres" else None
    return World(tmp_path, monkeypatch, dsn)


@pytest.fixture()
def world(built):
    with built.running():
        yield built


@pytest.fixture()
def known(world):
    """The account is OLD, and a person has approved that."""
    answer = world.post(
        "planner", world.signed(world.request("planner", ACCOUNT, OLD, None))
    )
    assert answer.status_code == 200, answer.text
    return world


# ------------------------------------------------------------ somebody else's entry


@pytest.mark.parametrize(
    ("entry", "code"),
    [
        ("planner/today", "memory_not_the_owner"),
        (ACCOUNT, "memory_not_the_owner"),
        ("planner", "memory_no_owner"),
        ("nobody/x", "memory_no_owner"),
        # The same name for an eye, or for a file system.
        ("Planner/today", "memory_malformed"),
        ("planner/today ", "memory_malformed"),
        ("planner//today", "memory_malformed"),
        ("./planner/today", "memory_malformed"),
        ("scout/../planner/today", "memory_malformed"),
        ("planner/today/", "memory_malformed"),
        ("planner\u200b/today", "memory_malformed"),
        ("pl\u0430nner/today", "memory_malformed"),
        ("\uff50lanner/today", "memory_malformed"),
        ("planner/today\n", "memory_malformed"),
        ("a" * 129, "memory_malformed"),
        ("", "memory_malformed"),
        (["planner/today"], "memory_malformed"),
        (None, "memory_malformed"),
    ],
)
def test_nobody_writes_into_another_agents_entry(world, entry, code):
    world.put("planner", "planner/today", "mine")
    answer = world.put("scout", entry, "yours", "mine")
    assert answer.status_code == 403, answer.text
    assert code in codes(answer)
    assert world.text("planner/today") == "mine"
    assert len(world.events()) == 1


def test_an_agent_that_only_reads_or_is_a_stranger(world):
    world.put("planner", "planner/today", "mine")
    assert codes(world.put("payer", "planner/today", "x", "mine")) == [
        "channel_writer_not_pinned"
    ]
    stranger = world.ask("outsider", {"entry": "planner/today"})
    assert stranger.status_code == 403 and "mine" not in stranger.text
    # Another agent's name in the request does not help: the key says who it is.
    payload = world.request("planner", "planner/today", "x", "mine")
    assert world.post("scout", payload).status_code == 403
    assert world.text("planner/today") == "mine"


# ------------------------------------------------------------- what it says was there


@pytest.mark.parametrize("was", [None, "one ", "One", "two", text_digest("one")])
def test_a_write_over_something_else_is_refused(world, was):
    world.put("planner", "planner/today", "one")
    answer = world.put("planner", "planner/today", "three", was)
    assert (answer.status_code, codes(answer)) == (403, ["memory_changed"])
    assert world.text("planner/today") == "one"


@pytest.mark.parametrize(
    "body",
    [
        {"entry": "planner/today", "text": "x"},
        {"entry": "planner/today", "text": "x", "was": None, "force": True},
        {"entry": "planner/today", "text": 5, "was": None},
        {"entry": "planner/today", "text": "", "was": None},
        {"entry": "planner/today", "text": {"a": "b"}, "was": None},
        {"entry": "planner/today", "text": "x", "was": ""},
        {"entry": "planner/today", "text": "x", "was": False},
        "planner/today",
        ["planner/today", "x", None],
        None,
    ],
)
def test_a_write_that_leaves_something_out(world, body):
    from tests.decide_binding import decide_json

    arguments = {"channel": STORE, "body": body}
    answer = world.post(
        "planner", decide_json("planner", "channel.write", arguments=arguments)
    )
    assert (answer.status_code, codes(answer)) == (403, ["memory_malformed"])
    assert world.events() == []


@pytest.mark.parametrize(
    "query",
    ["planner/today", {}, {"entry": 5}, {"entry": "a", "list": ""}, {"list": 5}, None],
)
def test_a_read_of_something_else(world, query):
    answer = world.ask("payer", query)
    assert (answer.status_code, codes(answer)) == (403, ["memory_malformed"])


def test_a_write_that_changes_nothing(world):
    world.put("planner", "planner/today", "one")
    assert codes(world.put("planner", "planner/today", "one", "one")) == [
        "memory_same_text"
    ]
    assert codes(world.put("planner", "planner/never", None)) == ["memory_same_text"]


# ----------------------------------------------------------------- a person's approval


def test_company_facts_need_a_person_each_time(known):
    held = known.put("planner", ACCOUNT, NEW, OLD)
    assert (held.status_code, codes(held)) == (202, ["memory_needs_a_person"])
    gone = known.put("planner", ACCOUNT, None, OLD)
    assert (gone.status_code, codes(gone)) == (202, ["memory_needs_a_person"])
    assert known.text(ACCOUNT) == OLD
    approved = known.signed(known.request("planner", ACCOUNT, NEW, OLD))
    assert known.post("planner", approved).status_code == 200
    assert known.text(ACCOUNT) == NEW


def test_the_first_write_is_free_only_once(world):
    """`changes`: to delete it and write it anew is a change too."""
    assert world.put("planner", "limits/day", "5 lakh").is_success
    assert world.put("planner", "limits/day", "50 lakh", "5 lakh").status_code == 202
    gone = world.request("planner", "limits/day", None, "5 lakh")
    assert world.post("planner", gone).status_code == 202
    assert world.post("planner", world.signed(gone)).is_success
    anew = world.put("planner", "limits/day", "50 lakh")
    assert (anew.status_code, codes(anew)) == (202, ["memory_needs_a_person"])
    # Nor after somebody erased it.
    world.put("planner", "limits/week", "9")
    assert world.erase("limits/week").is_success
    assert world.put("planner", "limits/week", "90").status_code == 202


def test_an_approval_is_good_once(known):
    there = known.signed(known.request("planner", ACCOUNT, NEW, OLD))
    assert known.post("planner", there).is_success
    assert codes(known.post("planner", there)) == ["memory_changed"]
    # Also when the old text is there again, and the same words would fit.
    back = known.signed(known.request("planner", ACCOUNT, OLD, NEW))
    assert known.post("planner", back).is_success
    again = known.post("planner", there)
    assert again.status_code == 202, again.text
    assert "APPROVAL_ALREADY_USED" in again.json()["reason"]
    assert known.text(ACCOUNT) == OLD


@pytest.mark.parametrize(
    "change",
    [
        {"entry": "company/verma-account", "was": None},
        {"text": "WXYZ 9121"},
        {"text": None},
        {"entry": "company/gupta-accounts", "was": None},
    ],
)
def test_an_approval_is_for_this_place_and_these_words(known, change):
    payload = known.signed(known.request("planner", ACCOUNT, NEW, OLD))
    for arguments in (payload["arguments"], payload["execution_action"]["parameters"]):
        arguments["body"] = {**arguments["body"], **change}
    answer = known.post("planner", payload)
    assert answer.status_code == 202, answer.text
    assert "APPROVAL_ACTION_MISMATCH" in answer.json()["reason"]
    assert known.text(ACCOUNT) == OLD and len(known.events()) == 1


def test_the_person_cannot_be_shown_another_old_text(known):
    """'It says HDFC 5011 today' would make the same change look harmless."""
    lie = known.signed(known.request("planner", ACCOUNT, NEW, "HDFC 5011"))
    answer = known.post("planner", lie)
    assert (answer.status_code, codes(answer)) == (403, ["memory_changed"])
    assert known.text(ACCOUNT) == OLD


def test_it_changed_between_the_yes_and_the_write(known):
    late = known.signed(known.request("planner", ACCOUNT, NEW, OLD))
    first = known.signed(known.request("planner", ACCOUNT, "ABCD 1", OLD))
    assert known.post("planner", first).is_success
    assert codes(known.post("planner", late)) == ["memory_changed"]
    assert known.text(ACCOUNT) == "ABCD 1"


def test_who_may_not_approve(known):
    from nacl.signing import SigningKey

    request = known.request("planner", ACCOUNT, NEW, OLD)
    forged = known.signed(request, signing_key=SigningKey.generate())
    refused = known.post("planner", forged)
    assert refused.status_code == 202 and "APPROVAL_INVALID" in refused.json()["reason"]
    no = known.signed(request, decision="DENY")
    assert known.post("planner", no).status_code == 202
    assert known.text(ACCOUNT) == OLD


def test_hidden_characters_in_a_text_are_shown_to_a_person(world):
    answer = world.put("planner", "planner/today", "HDFC\u202e 0105")
    assert answer.status_code == 202
    assert codes(answer) == ["channel_hidden_characters"]
    assert "U+202E" in answer.json()["reason"]
    assert world.text("planner/today") is None


# ------------------------------------------------------------------- the same moment


def test_two_who_write_at_the_same_moment(world):
    world.put("planner", "planner/today", "one")
    start = threading.Barrier(8)

    def write(number):
        start.wait()
        return world.put("planner", "planner/today", f"n{number}", "one")

    with ThreadPoolExecutor(8) as pool:
        answers = list(pool.map(write, range(8)))
    won = [n for n, answer in enumerate(answers) if answer.status_code == 200]
    assert len(won) == 1, [a.status_code for a in answers]
    assert {a.status_code for a in answers} == {200, 403}
    assert world.text("planner/today") == f"n{won[0]}"
    assert len(world.events()) == 2


def test_two_servers_with_one_memory(world):
    """A second server on the same database, as with several instances."""
    first = world.server.state["memory"].ledger
    second = MemoryLedger(
        first._pg or first.path, signer=first.signer, trusted_keys=first.trusted_keys
    )
    now = memory_ledger.time.time()
    world.put("planner", "planner/today", "one")
    assert second.current(STORE, "planner/today", now).text == "one"

    def claim(ledger, holder, version):
        return ledger.claim(
            STORE, "planner/today", version=version, holder=holder, now=now
        )

    def write(ledger, holder, text):
        return ledger.write(
            STORE,
            "planner/today",
            text,
            by="planner",
            holder=holder,
            record_hash="r",
            approvers=(),
            keep_days=None,
            now=now,
        )

    assert claim(second, "b", 1)
    # The first server sees the claim, and refuses.
    refused = world.put("planner", "planner/today", "two", "one")
    assert refused.status_code == 403
    assert "another write to 'planner/today' came first" in refused.json()["reason"]
    write(second, "b", "from the second")
    assert world.text("planner/today") == "from the second"
    assert not claim(first, "a", 1)
    # A server that died with a claim blocks for half a minute, and then writes nothing.
    assert claim(second, "dead", 2)
    now += memory_ledger.CLAIM_SECONDS + 1
    assert claim(first, "a", 2)
    with pytest.raises(MemoryTamperedError, match="was not written"):
        write(second, "dead", "too late")
    write(first, "a", "in time")
    assert world.text("planner/today") == "in time"


# ------------------------------------------------------------- behind PrivateVault's back


def test_a_text_changed_in_the_database_is_given_to_nobody(known):
    known.sql("UPDATE memory_texts SET content = ?", NEW)
    read = known.ask("payer", {"entry": ACCOUNT})
    assert (read.status_code, codes(read)) == (403, ["memory_tampered"])
    assert NEW not in read.text and "is not what was written on" in read.text
    # It cannot be written over either: a person has to look.
    over = known.put("planner", ACCOUNT, "x", NEW)
    assert codes(over) == ["memory_tampered"]
    assert known.erase(ACCOUNT).is_success
    assert known.text(ACCOUNT) is None


def test_an_older_text_put_back(known):
    known.post("planner", known.signed(known.request("planner", ACCOUNT, NEW, OLD)))
    known.sql("UPDATE memory_texts SET content = ?", OLD)
    assert codes(known.ask("payer", {"entry": ACCOUNT})) == ["memory_tampered"]
    known.sql("DELETE FROM memory_texts")
    assert codes(known.ask("payer", {"entry": ACCOUNT})) == ["memory_tampered"]


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize(
    "attack",
    ["edit", "edit and hash", "cut the end", "cut the middle", "add", "nonsense"],
)
def test_a_changed_log_ends_the_memory_and_nothing_else(built, attack, restart):
    with built.running():
        for text, was in (("one", None), ("two", "one"), ("three", "two")):
            assert built.put("planner", "planner/today", text, was).is_success
        if not restart:
            _change_the_log(built, attack)
            _is_refused(built)
    if restart and attack != "cut the end":  # a shorter log is valid: see the guide
        _change_the_log(built, attack)
        with built.running():
            _is_refused(built)


def _change_the_log(world, attack):
    rows = world.sql("SELECT seq, event_json, event_hash FROM memory_events ORDER BY 1")
    seq, body, digest = rows[-1]
    event = json.loads(body)
    event["text_digest"] = text_digest("four")
    changed = memory_ledger._canonical(event).decode()
    if attack in ("edit", "edit and hash"):
        if attack == "edit and hash":
            digest = memory_ledger.event_hash(event)
        world.sql(
            "UPDATE memory_events SET event_json = ?, event_hash = ? WHERE seq = ?",
            changed,
            digest,
            seq,
        )
    elif attack == "cut the end":
        world.sql("DELETE FROM memory_events WHERE seq = ?", seq)
    elif attack == "cut the middle":
        world.sql("DELETE FROM memory_events WHERE seq = 2")
        world.sql("DELETE FROM memory_events WHERE seq = 3")
        world.sql(
            "INSERT INTO memory_events (seq, event_hash, prev_event_hash, event_json) "
            "VALUES (2, ?, ?, ?)",
            digest,
            rows[0][2],
            body,
        )
    else:
        event.update(seq=4, prev_event_hash=digest, version=4)
        body = memory_ledger._canonical(event).decode() if attack == "add" else "{"
        world.sql(
            "INSERT INTO memory_events (seq, event_hash, prev_event_hash, event_json) "
            "VALUES (4, ?, ?, ?)",
            memory_ledger.event_hash(event),
            digest,
            body,
        )
    world.sql("UPDATE memory_texts SET content = 'four'")


def _is_refused(world):
    read = world.ask("payer", {"entry": "planner/today"})
    if codes(read) != ["memory_tampered"] or "the memory's log" not in read.text:
        # An event before the last one was changed under a running server: it still
        # knows the truth, and the text is not that.
        assert codes(read) == ["memory_tampered"], read.text
    assert "four" not in read.json()["reason"]
    assert codes(world.put("planner", "planner/x", "new")) in (["memory_tampered"], [])
    # Other channels go on.
    from tests.decide_binding import decide_json

    arguments = {"channel": "store.notes", "body": "hello"}
    other = decide_json("planner", "channel.write", arguments=arguments)
    assert world.post("planner", other).status_code == 200


def test_an_event_of_another_log_with_the_same_key(tmp_path):
    """Signed, and with the right number: from a copy of the database, for example."""
    signing = generate_keypair()
    signer = ReceiptSigner(signing["signing_key"])
    logs = [MemoryLedger(tmp_path / f"{n}.db", signer=signer) for n in range(2)]
    for ledger, texts in zip(logs, (("one", "two"), ("ONE", "TWO")), strict=True):
        for version, text in enumerate(texts):
            assert ledger.claim(STORE, "a", version=version, holder="h", now=1.0)
            ledger.write(
                STORE,
                "a",
                text,
                by="planner",
                holder="h",
                record_hash="r",
                approvers=(),
                keep_days=None,
                now=1.0,
            )
    other = logs[1].export(after=1, limit=1)[0]
    with sqlite3.connect(tmp_path / "0.db") as db:
        db.execute(
            "UPDATE memory_events SET event_hash = ?, event_json = ?, envelope_json = ? "
            "WHERE seq = 2",
            (
                other["event_hash"],
                json.dumps(other["event"]),
                json.dumps(other["envelope"]),
            ),
        )
        db.execute("UPDATE memory_texts SET content = 'TWO'")
    again = MemoryLedger(tmp_path / "0.db", signer=signer)
    with pytest.raises(MemoryTamperedError, match="event 2 does not follow"):
        again.current(STORE, "a", 2.0)


def test_a_key_that_signed_before_has_to_stay_trusted(built, monkeypatch):
    with built.running():
        built.put("planner", "planner/today", "one")
    new = generate_keypair()
    monkeypatch.setenv("PV_RECEIPT_SIGNING_KEY", new["signing_key"])
    monkeypatch.setenv("PV_TRUSTED_PUBLIC_KEYS", new["public_key"])
    with built.running():
        answer = built.ask("payer", {"entry": "planner/today"})
        assert (
            "is not signed by a key that this server trusts" in answer.json()["reason"]
        )
    both = f"{new['public_key']},{built.public_key}"
    monkeypatch.setenv("PV_TRUSTED_PUBLIC_KEYS", both)
    with built.running():
        assert built.text("planner/today") == "one"


# ----------------------------------------------------------------- floods and faults


def test_a_thousand_entries_to_hide_one(built):
    built.entries({**RULES, "scout/*": {"owner": "scout", "ask": "never", "most": 3}})
    with built.running():
        for number in range(3):
            assert built.put("scout", f"scout/{number}", "x").is_success
        full = built.put("scout", "scout/3", "x")
        assert (full.status_code, codes(full)) == (403, ["memory_full"])
        # What is there can be changed, and a deleted one makes room.
        assert built.put("scout", "scout/0", "y", "x").is_success
        assert built.put("scout", "scout/1", None, "x").is_success
        assert built.put("scout", "scout/3", "x").is_success
        assert built.put("planner", "planner/today", "mine").is_success


@pytest.mark.parametrize("when", ["seal", "text"])
def test_a_server_that_stops_in_the_middle(built, monkeypatch, when):
    with built.running():
        assert built.put("planner", "planner/today", "one").is_success

        def broken(*args, **more):
            raise RuntimeError("the power went off")

        with monkeypatch.context() as patch:
            if when == "seal":
                patch.setattr(built.server.state["recorder"], "record", broken)
            else:
                patch.setattr(MemoryLedger, "_change", broken)
            with pytest.raises(RuntimeError):
                built.put("planner", "planner/today", "two", "one")
        assert built.text("planner/today") == "one"
        assert len(built.events()) == 1
        if when == "seal":  # its claim was given back
            assert built.put("planner", "planner/today", "two", "one").is_success
    with built.running():
        assert built.text("planner/today") == ("two" if when == "seal" else "one")


def test_a_file_that_takes_the_owner_away(world):
    """The file is read again when it changes, and the new owner counts at once."""
    world.put("planner", "planner/today", "mine")
    world.entries({"planner/*": {"owner": "scout", "ask": "never"}})
    assert codes(world.put("planner", "planner/today", "x", "mine")) == [
        "memory_not_the_owner"
    ]
    world.write("channels.json", {"channels": {STORE: {"writers": []}}})
    refused = world.ask("payer", {"entry": "planner/today"})
    assert codes(refused) == ["channel_config_unavailable"]


def test_whatever_agents_try_an_entry_holds_what_its_owner_wrote(world):
    """Random writes by everybody against a plain model of the rules."""
    dice = random.Random(79)
    names = ["planner/a", "planner/b", "scout/a", "limits/a", ACCOUNT, "nobody/a"]
    owners = {"planner": "planner", "scout": "scout", "limits": "planner"}
    truth: dict[str, str] = {}
    touched: set[str] = set()
    for turn in range(500):
        agent = dice.choice(["planner", "scout", "payer", "outsider"])
        name = dice.choice(names)
        text = dice.choice([None, "x", "y", f"n{turn}"])
        was = dice.choice([truth.get(name), truth.get(name), None, "x"])
        part = name.partition("/")[0]
        allowed = (
            agent in ("planner", "scout")
            and owners.get(part) == agent
            and was == truth.get(name)
            and text != was
            and not (part == "limits" and name in touched)
        )
        answer = world.put(agent, name, text, was)
        assert (answer.status_code == 200) is allowed, (agent, name, text, was)
        if allowed:
            touched.add(name)
            truth.pop(name, None)
            if text is not None:
                truth[name] = text
    for name in names:
        assert world.text(name) == truth.get(name)
    assert len(world.events()) > 25
