"""ADR 0080: whoever wants the data does not break the gate, he asks it.

Each test is a row of the attack table in the decision. The database gives the whole record
every time, and the permits are real ones, also those that should never have been issued.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import Counter

import anyio
import pytest
from fastapi.testclient import TestClient
from nacl.signing import SigningKey

from agent_dna.authority_v01 import encode_public_key, sha256_digest
from agent_dna.data_gate import codes
from agent_dna.data_gate.ledger import DataLedger, DataLogError, Event
from agent_dna.data_gate.people import People
from agent_dna.data_gate.rules import DataFileError
from agent_dna.receiver.gate import ReceiverDecision
from agent_dna.receiver.permit_header import PERMIT_HEADER, encode_permit_header
from tests.data_world import (
    MEENA,
    PATH,
    SUPPORT,
    SWIFT,
    TAXES,
    World,
    other,
    ours,
)
from tests.pg_support import requires_pg
from tests.receiver._world import wire_for

NOBODY_SIGNED = {"approval_artifact_digest": None}
SECRETS = (MEENA["name"], "1990-01-01", "ABCDE1234F", "9820012345", "C-7")


@pytest.fixture(params=["sqlite", pytest.param("postgresql", marks=requires_pg)])
def world(request, tmp_path):
    dsn = request.getfixturevalue("dsn") if request.param == "postgresql" else None
    running = World(tmp_path, dsn)
    yield running
    running.close()


# ---- the wrong question ------------------------------------------------------------


def test_only_what_was_named_goes_out(world):
    """The database answers with everything it has."""
    assert world.ask("swift-1", "address") == {"address": "12 MG Road, Pune"}
    assert world.ask("swift-1", "name", "phone") == {
        "name": "Meena Kumari",
        "phone": "9820012345",
    }


def test_one_wrong_field_and_nothing_goes_out(world):
    """The permit names it, so a person or a rule let it pass. This gate does not."""
    assert world.ask("swift-1", "address", "date_of_birth") is None
    assert world.why() == codes.FIELD_NOT_ALLOWED
    assert world.database.asked == []  # and the database was not even asked
    assert not world.gate.ledger.tally.about([world.people.person("customer", "C-7")])


@pytest.mark.parametrize(
    "fields",
    [
        ["Address"],
        ["addr"],
        ["address.dob"],
        ["contact.address"],
        ["contact"],
        ["*"],
        [""],
        ["address\u200b"],
        ["notes"],
        ["address", "address"],
        [],
        "address",
        ["address", 7],
        [["address"]],
        None,
    ],
    ids=str,
)
def test_a_field_by_another_name(world, fields):
    said = {"customer_id": "C-7", "fields": fields}
    assert world.ask("swift-1", parameters=said) is None
    assert world.why() in (codes.FIELD_NOT_ALLOWED, codes.MALFORMED)
    assert world.database.asked == []


def test_a_second_question_beside_the_first(world):
    said = {"customer_id": "C-7", "fields": ["address"], "also": "C-8"}
    assert world.ask("swift-1", parameters=said) is None
    assert world.why() == codes.MALFORMED


@pytest.mark.parametrize(
    "number",
    ["c-7", " C-7", "C-7 ", "C-7\n", "C-7/../C-8", "C-7?all=1", "..", "", "*", 7, None]
    + ["9820012345", "C-\u0667", "born on 1990-01-01"],
    ids=str,
)
def test_a_person_by_something_else_than_the_number(world, number):
    """A search by phone or birthday would name people."""
    assert world.ask("swift-1", "address", of=number) is None
    assert world.why() == codes.MALFORMED
    assert world.database.asked == []


@pytest.mark.parametrize("found", ["C-7", 7, None, "c-007"])
def test_a_database_that_finds_the_same_person_under_another_number(world, found):
    """It ignores leading zeros or the case: one person, and a count for each spelling."""
    world.database.people["C-007"] = {**MEENA, "customer_id": found}
    assert world.ask("swift-1", "address", of="C-007") is None
    assert world.why() == codes.ANOTHER_RECORD


# ---- a little at a time --------------------------------------------------------------


def test_one_field_more_each_time(world):
    """The slow thief: a name today, a phone next month. No time ends the count."""
    world.file["receivers"][SWIFT] = other(
        ["swift-1"], "name", "address", "phone", most=2
    )
    assert world.ask("swift-1", "name")
    year_later = world.gate.ledger
    year_later._latest += 400 * 86_400
    assert world.ask("swift-1", "phone")
    year_later._latest += 400 * 86_400
    assert world.ask("swift-1", "address") is None
    assert world.why() == codes.TOO_MANY_FIELDS
    assert world.ask("swift-1", "name", "phone")  # what it knows it may ask again
    world.start()
    assert world.ask("swift-1", "address") is None  # and a restart forgets nothing


def test_half_for_each_of_its_agents(world):
    world.file["receivers"][SWIFT] = other(
        ["swift-1", "swift-2"], "name", "address", "phone", most=2
    )
    assert world.ask("swift-1", "name", "address")
    assert world.ask("swift-2", "phone") is None
    assert world.why() == codes.TOO_MANY_FIELDS
    assert world.ask("SWIFT-2", "phone") is None  # nor under another spelling


def test_an_agent_of_no_company(world):
    assert world.ask("swift-3", "name") is None
    assert world.why() == codes.UNKNOWN_AGENT


def test_eight_at_the_same_moment(world):
    """Two gates on one log, and each request asks for one field."""
    world.file["receivers"][SWIFT] = other(
        ["swift-1", "swift-2"], "name", "address", "phone", most=2
    )
    gates = [world.start(), world.start()]
    asked = [
        (gates[n % 2], f"swift-{n % 2 + 1}", ("name", "address", "phone")[n % 3])
        for n in range(8)
    ]
    sent = [
        (g, a, world.permit(a, {"customer_id": "C-7", "fields": [f]}), f)
        for g, a, f in asked
    ]
    got: list[dict] = []
    start = threading.Barrier(len(sent))

    def ask(gate, permit, field):
        said = {"customer_id": "C-7", "fields": [field]}
        start.wait()
        got.append(world.send(gate, permit, said) or {})

    threads = [threading.Thread(target=ask, args=(g, p, f)) for g, _, p, f in sent]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(got) == 8
    assert len({name for one in got for name in one}) == 2


@pytest.mark.parametrize("together", [["name", "phone"], ["name", "phone", "address"]])
def test_fields_that_never_go_together(world, together):
    """Two make a person findable, and so do three of which any two are harmless."""
    world.kind["never_together"] = [together]
    *first, last = together
    for name in first:
        assert world.ask("swift-1", name)
    assert world.ask("swift-2", last) is None
    assert world.why() == codes.NEVER_TOGETHER
    world.database.add("C-8")
    assert world.ask("swift-1", *together, of="C-8") is None
    assert world.ask("swift-1", last, of="C-8")


def test_the_honest_company_that_takes_everybody(world):
    """Each request is right, and the sum is the theft. A day's limit alone would let
    73,000 addresses go in a year."""
    people = [f"C-{n}" for n in range(10, 26)]
    for number in people:
        world.database.add(number)
    limits = {"most_people_a_day": 2, "most_people_a_year": 5}
    world.file["receivers"][SWIFT] = other(["swift-1"], "address", **limits)
    ledger, given = world.gate.ledger, []
    for day in range(5):
        for number in people[3 * day : 3 * day + 3]:
            if world.ask("swift-1", "address", of=number):
                given.append(day)
        assert world.why() in (codes.PEOPLE_TODAY, codes.PEOPLE_THIS_YEAR)
        ledger._latest += 86_400
    assert Counter(given) == {0: 2, 1: 2, 2: 1}
    assert world.ask("swift-1", "address", of=people[0])  # somebody it knows already
    world.start()
    assert world.ask("swift-1", "address", of=people[-1]) is None
    world.gate.ledger._latest += 366 * 86_400
    assert world.ask("swift-1", "address", of=people[-1])


def test_no_new_day_begins_at_midnight(world):
    """200 before midnight and 200 after it would be 400 in an hour."""
    for n in (10, 11, 12):
        world.database.add(f"C-{n}")
    world.file["receivers"][SWIFT] = other(["swift-1"], "address", most_people_a_day=1)
    ledger = world.gate.ledger
    ledger._latest = (int(time.time()) // 86_400 + 1) * 86_400 - 60  # 23:59
    assert world.ask("swift-1", "address", of="C-10")
    ledger._latest += 120
    assert world.ask("swift-1", "address", of="C-11") is None
    ledger._latest += 86_400
    assert world.ask("swift-1", "address", of="C-11")


def test_a_clock_that_is_put_back_or_forward(world, monkeypatch):
    world.database.add("C-8")
    world.file["receivers"][SWIFT] = other(["swift-1"], "address", most_people_a_day=1)
    assert world.ask("swift-1", "address")
    today = time.time()
    monkeypatch.setattr("agent_dna.data_gate.gate.time.time", lambda: today - 90_000)
    assert world.ask("swift-1", "address", of="C-8") is None
    assert world.why() == codes.PEOPLE_TODAY


def test_trying_numbers_until_one_is_somebody(world):
    """Nobody there counts as somebody asked about, and an empty field too."""
    world.file["receivers"][SWIFT] = other(["swift-1"], "address", most_people_a_day=3)
    world.database.add("C-9", contact={"address": " "})
    assert world.ask("swift-1", "address", of="C-1") is None
    assert world.ask("swift-1", "address", of="C-2") is None
    assert world.ask("swift-1", "address", of="C-9") is None
    assert world.why() == codes.FIELD_EMPTY
    assert world.ask("swift-1", "address", of="C-7") is None
    assert world.why() == codes.PEOPLE_TODAY


# ---- several companies, and several numbers --------------------------------------------


def test_what_all_outside_have_together(world):
    """An address here, a PAN there. Nobody can see that two companies talk. The sum of
    what is outside can be seen."""
    world.kind["outside"] = {"most_fields": 3}
    assert world.ask("swift-1", "name", "address")
    assert world.ask("taxes-1", "name", "pan")
    assert world.ask("swift-1", "phone") is None
    assert world.why() == codes.TOO_MUCH_OUTSIDE
    assert world.ask("support-agent", "date_of_birth")  # stays with us
    world.database.add("C-8")
    assert world.ask("swift-1", "phone", of="C-8")


def test_what_stays_with_us_is_not_outside(world):
    world.kind["outside"] = {"most_fields": 1}
    assert world.ask("support-agent", "date_of_birth")
    assert world.ask("swift-1", "name")
    assert world.ask("swift-1", "phone") is None
    assert world.why() == codes.TOO_MUCH_OUTSIDE


def test_a_limit_that_is_lowered_takes_nothing_back(world):
    """What it has, it may ask again. Something new it does not get."""
    assert world.ask("swift-1", "name", "address")
    receiver = other(["swift-1"], "name", "address", "phone", most=1)
    world.file["receivers"][SWIFT] = receiver
    world.start()
    assert world.ask("swift-1", "address")
    assert world.ask("swift-1", "phone") is None


def test_never_outside_together(world):
    world.kind["outside"]["never_together"] = [["address", "pan"]]
    assert world.ask("taxes-1", "pan")
    assert world.ask("swift-1", "address") is None
    assert world.why() == codes.NEVER_TOGETHER_OUTSIDE


def test_the_provider_of_the_model_is_outside(world):
    world.file["receivers"][SUPPORT] = ours(
        ["support-agent"], "name", "date_of_birth", model="a model provider"
    )
    world.kind["outside"]["never_together"] = [["date_of_birth", "address"]]
    assert world.ask("support-agent", "date_of_birth")
    assert world.ask("swift-1", "address") is None
    assert world.why() == codes.NEVER_TOGETHER_OUTSIDE
    assert world.events()[1]["model"] == "a model provider"


def test_the_same_person_under_a_new_number(world):
    """Closed the account, opened another one: the PAN is the same."""
    world.file["receivers"][SWIFT] = other(
        ["swift-1"], "name", "address", "phone", most=2
    )
    world.database.add("C-99", pan=" abcde1234f")
    world.kind["fields"]["pan"].pop("pattern")
    world.kind["fields"]["pan"]["most"] = 20
    assert world.ask("swift-1", "name", "address")
    assert world.ask("swift-1", "phone", of="C-99") is None
    assert world.why() == codes.TOO_MANY_FIELDS
    world.start()
    assert world.ask("swift-1", "phone", of="C-99") is None


def test_two_numbers_that_turn_out_to_be_one_person_later(world):
    """Half was given under each. From the moment that is known they count together."""
    world.kind["never_together"] = [["name", "phone"]]
    world.database.add("C-8")
    assert world.ask("swift-1", "name") and world.ask("swift-1", "phone", of="C-8")
    world.database.add("C-8", pan=MEENA["pan"])
    assert world.ask("swift-1", "address", of="C-8") is None
    assert world.why() == codes.NEVER_TOGETHER


# ---- the no ------------------------------------------------------------------------


def _all_kinds_of_no(world):
    """Name of the attack, and what is sent."""
    world.database.add("C-9", contact={"address": None, "phone": "1"})
    world.file["receivers"][SWIFT] = other(["swift-1"], "address", "phone", most=1)
    ask = {
        "nobody there": ("swift-1", {"customer_id": "C-404", "fields": ["address"]}),
        "empty": ("swift-1", {"customer_id": "C-9", "fields": ["address"]}),
        "not allowed": ("swift-1", {"customer_id": "C-7", "fields": ["pan"]}),
        "half allowed": (
            "swift-1",
            {"customer_id": "C-7", "fields": ["address", "pan"]},
        ),
        "no such field": ("swift-1", {"customer_id": "C-7", "fields": ["salary"]}),
        "over the limit": (
            "swift-1",
            {"customer_id": "C-7", "fields": ["address", "phone"]},
        ),
        "no such agent": ("thief", {"customer_id": "C-7", "fields": ["address"]}),
    }
    return {
        name: (world.permit(agent, said), wire_for(said))
        for name, (agent, said) in ask.items()
    }


def test_every_no_is_the_same_no_at_the_same_moment(world):
    """A reason would teach which field to try next. A quick no and a slow no would too,
    and so would a longer one."""
    world.file["answer_after_ms"] = 1000
    sent = {
        name: {
            "content": body,
            "headers": {PERMIT_HEADER: encode_permit_header(permit)},
        }
        for name, (permit, body) in _all_kinds_of_no(world).items()
    }
    said = {"customer_id": "C-7", "fields": ["address"]}
    good = world.permit("swift-1", said)
    yes = {
        "content": wire_for(said),
        "headers": {PERMIT_HEADER: encode_permit_header(good)},
    }
    sent |= {
        "no permit": {"content": wire_for(said)},
        "not a permit": {"content": b"{}", "headers": {PERMIT_HEADER: "x"}},
        "another body": {**yes, "content": b"{}"},
        "too long": {"content": b"x" * 2_000_000},
        "given": yes,
        "the same again": yes,
        "a slow database": {
            "content": wire_for(said),
            "headers": {
                PERMIT_HEADER: encode_permit_header(world.permit("swift-1", said))
            },
        },
    }
    took, answers = {}, {}
    with TestClient(world.app()) as client:
        for name, request in sent.items():
            world.database.waits = 5 if name == "a slow database" else 0
            begin = time.monotonic()
            answers[name] = client.post(PATH, **request)
            took[name] = time.monotonic() - begin
        begin = time.monotonic()
        answers["another address"] = client.get("/admin")
        took["another address"] = time.monotonic() - begin
    given = answers.pop("given")
    assert given.status_code == 200
    assert given.json()["fields"] == {"address": "12 MG Road, Pune"}
    seen = {
        (
            answer.status_code,
            answer.json()["answer"],
            frozenset(answer.json()),
            frozenset(answer.headers.items()),
        )
        for answer in answers.values()
    }
    assert len(seen) == 1, seen
    assert next(iter(seen))[:3] == (403, "no", {"answer", "ref"})
    assert (
        "set-cookie" not in given.headers and "x-total-customers" not in given.headers
    )
    refs = [a.json()["ref"] for a in (*answers.values(), given)]
    assert len(set(refs)) == len(refs) and {len(r) for r in refs} == {16}
    assert min(took.values()) >= 1
    assert max(took.values()) - min(took.values()) < 0.4, took


def test_a_gate_that_hangs_says_no_in_time(world, monkeypatch):
    """The time is over when it stops waiting, so less than none is left. anyio 4.16
    raises for that, and an error is an answer of its own."""
    world.file["answer_after_ms"] = 300
    app, slept, sleep = world.app(), [], anyio.sleep

    async def noted(seconds: float) -> None:
        slept.append(seconds)
        await sleep(seconds)

    monkeypatch.setattr("agent_dna.data_gate.asgi.anyio.sleep", noted)
    monkeypatch.setattr(app.gate, "hand_out", lambda *_, **__: time.sleep(2))
    with TestClient(app) as client:
        begin = time.monotonic()
        answer = client.post(PATH, content=b"{}")
        assert 0.3 <= time.monotonic() - begin < 1.5
    assert answer.status_code == 403 and len(answer.json()["ref"]) == 16
    assert slept and min(slept) >= 0


@pytest.mark.parametrize("part", ["check", "refuse_unread_body"])
def test_a_fault_before_the_permit_is_read_is_the_same_no(world, monkeypatch, part):
    world.file["answer_after_ms"] = 200
    app = world.app()

    def fault(**_):
        raise RuntimeError("a fault of ours")

    monkeypatch.setattr(app.gate.gate, part, fault)
    body = b"x" * 2_000_000 if part == "refuse_unread_body" else b"{}"
    with TestClient(app) as client:
        answer = client.post(PATH, content=body)
    assert (answer.status_code, answer.json()["answer"]) == (403, "no")


def test_too_late_to_answer_is_too_late_to_count(world, monkeypatch):
    """The log was busy. The caller has his no already, and the owner no wrong count."""
    left = world.gate._left
    monkeypatch.setattr(
        world.gate,
        "_left",
        lambda begin, part: left(begin, part) if part == 0.5 else -1,
    )
    assert world.ask("swift-1", "address") is None
    assert world.why() == codes.TOO_LATE
    assert not world.gate.ledger.tally.about([world.people.person("customer", "C-7")])


def test_the_owner_finds_the_reason_that_the_caller_is_not_told(world):
    world.file["answer_after_ms"] = 200
    said = {"customer_id": "C-404", "fields": ["address"]}
    header = {PERMIT_HEADER: encode_permit_header(world.permit("swift-1", said))}
    with TestClient(world.app()) as client:
        ref = client.post(PATH, content=wire_for(said), headers=header).json()["ref"]
    (event,) = [e for e in world.events() if e["ref"] == ref]
    assert event["why"] in (codes.NO_RECORD, codes.TOO_LATE)


# ---- the signature -----------------------------------------------------------------


def test_another_company_without_a_signature(world):
    """Its agent has a permit, and no person has said yes."""
    for nothing in (None, "sha256:" + "0" * 64):
        got = world.ask("swift-1", "address", approval_artifact_digest=nothing)
        assert got is None
        assert world.why() == codes.NOT_SIGNED


def test_our_agent_and_a_field_that_always_needs_a_person(world):
    assert world.ask("support-agent", "name", **NOBODY_SIGNED)
    assert world.ask("support-agent", "date_of_birth", **NOBODY_SIGNED) is None
    assert world.why() == codes.NOT_SIGNED
    assert world.ask("support-agent", "date_of_birth")


def test_the_same_permit_or_the_same_signature_twice(world):
    said = {"customer_id": "C-7", "fields": ["address"]}
    signature = "sha256:" + "a" * 64
    permit = world.permit("swift-1", said, approval_artifact_digest=signature)
    assert world.send(world.gate, permit, said)
    assert world.send(world.gate, permit, said) is None
    again = world.permit("swift-1", said, approval_artifact_digest=signature)
    assert world.send(world.gate, again, said) is None


def test_a_permit_for_a_part_that_is_sent_with_more(world):
    said = {"customer_id": "C-7", "fields": ["address"]}
    permit = world.permit("swift-1", said)
    assert (
        world.send(world.gate, permit, {**said, "fields": ["address", "name"]}) is None
    )
    assert world.database.asked == []


def test_a_permit_shown_by_another_company(world):
    """The certificate is Swift's, the permit was made for the tax advisers."""
    swift, taxes = "sha256:" + "1" * 64, "sha256:" + "2" * 64
    world.file["receivers"][SWIFT]["presenters"] = [swift]
    world.file["receivers"][TAXES]["presenters"] = [taxes]
    said = {"customer_id": "C-7", "fields": ["name"]}
    for bound, why in ((swift, codes.OTHER_PRESENTER), (None, codes.OTHER_PRESENTER)):
        permit = world.permit("taxes-1", said, presenter=bound)
        admitted = _admitted(permit)
        assert world.gate.hand_out(admitted, PATH, begin=time.monotonic()) is None
        assert world.why() == why
    permit = world.permit("taxes-1", said, presenter=taxes)
    assert world.gate.hand_out(_admitted(permit), PATH, begin=time.monotonic())


def _admitted(permit):
    """As the receiver gate says it after it has checked the certificate (ADR 0022)."""
    return ReceiverDecision(True, None, None, 200, {"spec": "a receipt"}, permit)


# ---- our own agent -------------------------------------------------------------------


def test_our_agents_words_are_held_before_it_reads(world):
    """From the first day. All agents of a receiver tell each other what they know."""
    world.file["receivers"][SUPPORT]["agents"] = ["support-agent", "support-two"]
    assert world.ask("support-agent", "name")
    assert world.held.told == [("support-agent", "support-two")]
    assert world.ask("support-agent", "is_adult")  # a yes tells nobody a birthday
    assert world.ask("swift-1", "address")  # and Swift's words are not ours to hold
    assert len(world.held.told) == 1


def test_nothing_to_our_agent_while_its_words_are_free(world):
    world.held.says = "PrivateVault took no report"
    assert world.ask("support-agent", "name") is None
    given, kept = world.events()[-2:]
    assert (given["kind"], kept["kind"]) == ("given", "kept")  # counted all the same
    assert kept["why"] == codes.TEXT_NOT_HELD
    assert world.ask("support-agent", "is_adult") == {"is_adult": True}


# ---- the log is the count --------------------------------------------------------------


_MADE_BY_THE_GATE = re.compile(
    r"\d|sha256:[0-9a-f]{64}|[0-9a-f]{32}|[0-9a-f]{16}|eauth-[0-9a-f-]{36}"
    r"|ed25519:[A-Za-z0-9+/]{86}==|20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ"
)


def _single(value):
    """Each single thing that an event says."""
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        return [one for inner in value for one in _single(inner)]
    return [value]


def test_no_value_and_no_number_is_in_the_log(world):
    """Not even one that the agent sent as the name of a field."""
    world.ask("swift-1", "address")
    world.ask("taxes-1", "pan", "date_of_birth")
    world.ask("swift-1", "born 1990-01-01, PAN ABCDE1234F")
    world.ask("swift-1", "address", of="C-7 is Meena")
    world.ask("swift-1", parameters={"customer_id": "C-7", "fields": [], "Meena": 1})
    events = world.events()
    # Not a search for "1990": one digest in a few hundred has that in it by chance.
    names = {None, True, False, "RFC8785", "pv-data-event/0.1", "customer"}
    names |= {"opened", "given", "refused", codes.FIELD_NOT_ALLOWED, codes.MALFORMED}
    names |= {SWIFT, TAXES, "swift-1", "taxes-1", *world.kind["fields"]}
    said = {one for event in events for one in _single(event)}
    assert {s for s in said - names if not _MADE_BY_THE_GATE.fullmatch(str(s))} == set()
    log = json.dumps(events)
    for secret in SECRETS:  # nor its digest: a birthday is found by trying them all
        assert hashlib.sha256(secret.encode()).hexdigest()[:16] not in log
    assert world.people.person("customer", "C-7") in log
    assert world.people.person("customer", "C-7") != world.people.person(
        "employee", "C-7"
    )


@pytest.mark.parametrize(
    "tampering",
    [
        "DELETE FROM data_events WHERE seq = 2",
        "UPDATE data_events SET event_json = replace(event_json, 'address', 'name')",
        "UPDATE data_events SET event_digest = 'x' WHERE seq = 3",
    ],
)
def test_somebody_lowers_the_count_in_the_database(world, tampering):
    """A running gate has the count in its own memory. One that starts reads the log, and
    does not start on this one."""
    world.file["receivers"][SWIFT] = other(
        ["swift-1"], "name", "address", "phone", most=2
    )
    assert world.ask("swift-1", "name") and world.ask("swift-1", "address")
    world.sql(tampering)
    for _ in range(2):
        try:
            assert world.ask("swift-1", "phone") is None
        except DataLogError:
            pass
    with pytest.raises(DataLogError):
        world.start()


def test_a_log_that_was_wrong_once(world):
    """Putting the row back is not an answer to who had changed it."""
    assert world.ask("swift-1", "name")
    world.sql("UPDATE data_events SET event_digest = 'x' WHERE seq = 2")
    with pytest.raises(DataLogError):
        world.ask("swift-1", "name")
    good = world.gate.ledger.head()["event_digest"]
    world.sql(f"UPDATE data_events SET event_digest = '{good}' WHERE seq = 2")
    with pytest.raises(DataLogError):
        world.ask("swift-1", "name")
    world.start()
    assert world.ask("swift-1", "name")


def test_an_event_is_rewritten_and_its_digest_too(world):
    """Only the last event's signature is checked. It has to cover this one."""
    assert world.ask("swift-1", "name") and world.ask("swift-1", "address")
    forged = {**world.events()[1], "fields": []}
    text = json.dumps(forged, sort_keys=True)
    digest = sha256_digest(forged)
    world.sql(
        f"UPDATE data_events SET event_json = '{text}', event_digest = '{digest}' "
        "WHERE seq = 2"
    )
    with pytest.raises(DataLogError, match="event 3 does not follow"):
        world.start()


@pytest.mark.parametrize("cut", ["seq > 1", "seq > 0"])
def test_the_newest_events_are_cut_off(world, cut):
    """A running gate notices. For one that starts it is a good, shorter log: that is why
    ``head`` belongs somewhere else too."""
    assert world.ask("swift-1", "name")
    head = world.gate.ledger.head()
    world.sql(f"DELETE FROM data_events WHERE {cut}")
    with pytest.raises(DataLogError, match="is gone"):
        world.ask("swift-1", "phone")
    assert world.start().ledger.head()["seq"] < head["seq"]


def test_a_log_of_many_pages(world, monkeypatch):
    monkeypatch.setattr("agent_dna.data_gate.ledger._PAGE", 2)
    world.file["receivers"][SWIFT] = other(
        ["swift-1"], "name", "address", "phone", most=2
    )
    for _ in range(3):
        assert world.ask("swift-1", "name") and world.ask("swift-1", "address")
    started = world.start().ledger
    assert started.head()["seq"] == 7
    assert world.ask("swift-1", "phone") is None
    world.sql("UPDATE data_events SET event_digest = 'x' WHERE seq = 4")
    with pytest.raises(DataLogError, match="event 4 was changed"):
        world.start()


def test_a_log_that_somebody_else_has_signed(world):
    assert world.ask("swift-1", "name")
    thief = SigningKey.generate()
    world.sql("DELETE FROM data_events")
    forged = DataLedger(
        world.log, public_key=encode_public_key(thief), signing_key=thief
    )
    forged.add(
        lambda _t, _n: Event(kind="opened", rules="x", person_key="x"), now=time.time()
    )
    forged.close()
    with pytest.raises(DataLogError, match="not signed by this gate"):
        world.start()


def test_a_key_or_a_name_with_which_the_count_would_start_again(world):
    world.file["receivers"][SWIFT] = other(
        ["swift-1"], "name", "address", "phone", most=2
    )
    assert world.ask("swift-1", "name", "address")
    key, world.people = world.people, People(b"q" * 32)
    with pytest.raises(DataFileError, match="another person key"):
        world.start()
    world.people = key

    receivers = world.file["receivers"]
    receivers["swift-new"] = receivers.pop(SWIFT)
    with pytest.raises(DataFileError, match='"was": \\["swift-couriers"\\]'):
        world.start()
    receivers["swift-new"]["was"] = [SWIFT]
    world.start()
    assert world.ask("swift-1", "phone") is None
    assert world.why() == codes.TOO_MANY_FIELDS

    fields = world.kind["fields"]
    fields["street"] = fields.pop("address")
    receivers["swift-new"]["may_have"]["customer"]["fields"] = [
        "name",
        "street",
        "phone",
    ]
    with pytest.raises(DataFileError, match="address went out before"):
        world.start()


def test_a_gate_that_stops_between_counting_and_answering(world, monkeypatch):
    """Counted as given: the caller may ask again, and it is not counted twice."""
    world.file["receivers"][SWIFT] = other(["swift-1"], "name", "address", most=1)
    gate = world.gate
    monkeypatch.setattr(
        gate, "_words_are_held", lambda *_: (_ for _ in ()).throw(KeyboardInterrupt)
    )
    with pytest.raises(KeyboardInterrupt):
        world.ask("swift-1", "name")
    world.start()
    assert world.ask("swift-1", "address") is None
    assert world.ask("swift-1", "name")


def test_a_log_that_cannot_be_written(world, monkeypatch):
    """Not counted, not given."""
    world.file["answer_after_ms"] = 200
    app = world.app()

    def full(*_args, **_more):
        raise OSError("no space left on device")

    monkeypatch.setattr(world.gate.ledger, "add", full)
    said = {"customer_id": "C-7", "fields": ["address"]}
    header = {PERMIT_HEADER: encode_permit_header(world.permit("swift-1", said))}
    with TestClient(app) as client:
        answer = client.post(PATH, content=wire_for(said), headers=header)
    assert (answer.status_code, answer.json()["answer"]) == (403, "no")
