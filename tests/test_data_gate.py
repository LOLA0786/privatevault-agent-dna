"""ADR 0080: the file, the calls, the command, and all of it as programs."""

from __future__ import annotations

import http.client
import json
import os
import ssl
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from nacl.signing import SigningKey

from agent_dna.cli import main as pv
from agent_dna.data_gate import codes
from agent_dna.data_gate.calls import HAS_READ_DATA, Records, not_held
from agent_dna.data_gate.ledger import Event
from agent_dna.data_gate.people import People, PersonKeyError, load_people, make_key
from agent_dna.data_gate.rules import (
    DataFileError,
    Field,
    load_data_rules,
    parse_data_rules,
)
from agent_dna.presenter_identity import (
    certificate_der_from_file,
    presenter_identity_digest,
)
from agent_dna.receiver.permit_header import PERMIT_HEADER, encode_permit_header
from network.receiver_kit import config, keygen
from tests.data_world import MEENA, PATH, SUPPORT, SWIFT, TAXES, World, other, ours
from tests.guard_world import ORG, operation, start  # noqa: F401
from tests.network.test_receiver_kit import _env
from tests.receiver._pki import Pki
from tests.receiver._world import DESTINATION, RECEIVER, wire_for
from tests.test_api_approval_bridge import _dispatch
from tests.test_authorize_mint_claim import _authorize_body
from tests.test_stores import _free_port

ROOT = Path(__file__).resolve().parents[1]
TODAY = date(2026, 12, 27)


@pytest.fixture()
def world(tmp_path):
    running = World(tmp_path)
    yield running
    running.close()


# ---- the file ----------------------------------------------------------------------


def _at(document: Any, path: str) -> tuple[Any, str]:
    *way, last = path.split("/")
    for step in way:
        document = document[step]
    return document, last


CUSTOMER = "kinds/customer"
MAY = f"receivers/{SWIFT}/may_have/customer"


@pytest.mark.parametrize(
    "path, value, why",
    [
        ("spec", "pv-data/9", "spec is"),
        ("receivers", {}, "at least one"),
        ("also", 1, "unknown also"),
        ("answer_after_ms", 0, "from 200 to 30000"),
        (f"{CUSTOMER}/outside", None, "is an object"),
        (f"{CUSTOMER}/outside", {"most_fields": 99}, "from 0 to 7"),
        (f"{CUSTOMER}/never_together", [["pan"]], "2 or more"),
        (f"{CUSTOMER}/never_together", [["pan", "salary"]], "2 or more"),
        (f"{CUSTOMER}/never_together", [["pan", "pan"]], "2 or more"),
        (f"{CUSTOMER}/same_person_by", ["date_of_birth"], "only one person has"),
        (f"{CUSTOMER}/operation", "GET /v1/customer", "POST /path"),
        (f"{CUSTOMER}/read", "http://crm.example/{id}", "https://host/path"),
        (f"{CUSTOMER}/read", "https://crm.example/customers", "https://host/path"),
        (f"{CUSTOMER}/read", "https://crm.example/c?id={id}", "https://host/path"),
        (f"{CUSTOMER}/read", "https://u:p@crm.example/{id}", "https://host/path"),
        (f"{CUSTOMER}/read", "http://localhost.evil.example/{id}", "https://host/path"),
        (f"{CUSTOMER}/token_file", "/nowhere", "is not a file"),
        (f"{CUSTOMER}/id/pattern", "C-[", "is not a pattern"),
        (f"{CUSTOMER}/id/name", "fields", "the request's field"),
        (f"{CUSTOMER}/fields/name/is", "words", "is one of"),
        (f"{CUSTOMER}/fields/name/most", True, "from 1 to 500"),
        (f"{CUSTOMER}/fields/name/ask", "never", 'is "always"'),
        (f"{CUSTOMER}/fields/name/text_may_follow", "yes", "true or false"),
        (f"{CUSTOMER}/fields/is_adult/of", "name", "names a date field"),
        (f"{CUSTOMER}/fields/is_adult/at", "x", "unknown at"),
        (f"{CUSTOMER}/fields/Full Name", {"is": "date"}, "like_this"),
        (f"{MAY}/fields", ["salary"], "1 or more of"),
        (f"{MAY}/most_fields", 4, "from 1 to 3"),
        (f"{MAY}/most_people_a_year", 10, "is less than"),
        (f"receivers/{SWIFT}/company", "friends", '"ours" or "other"'),
        (f"receivers/{SWIFT}/model", "x", "unknown model"),
        (f"receivers/{SWIFT}/agents", [], "at least one agent"),
        (f"receivers/{SWIFT}/agents", ["swift-1", "Taxes-1"], "there twice"),
        (f"receivers/{SWIFT}/agents", ["swift-1", "SWIFT-1"], "there twice"),
        (f"receivers/{SWIFT}/presenters", ["abc"], "sha256"),
        (f"receivers/{SWIFT}/was", [TAXES], "there twice"),
        (f"receivers/{SWIFT}/may_have", {"employee": {}}, "1 or more of"),
        ("receivers/Swift Couriers", {"company": "other"}, "like-this"),
    ],
)
def test_bad_files_do_not_start(world, path, value, why):
    place, last = _at(world.file, path)
    place[last] = value
    with pytest.raises(DataFileError, match=why):
        parse_data_rules(world.file)


@pytest.mark.parametrize(
    "path",
    [f"{MAY}/{limit}" for limit in ("most_fields", "most_people_a_day")]
    + [f"{MAY}/most_people_a_year", f"{CUSTOMER}/outside", f"{CUSTOMER}/never_together"]
    + [f"receivers/{SUPPORT}/model"],
)
def test_a_limit_that_nobody_wrote_down_is_not_endless(world, path):
    place, last = _at(world.file, path)
    del place[last]
    with pytest.raises(DataFileError, match=f"missing {last}"):
        parse_data_rules(world.file)


def test_two_ages_of_one_date(world):
    """Older than 30, and older than 31?"""
    fields = world.kind["fields"]
    fields["is_senior"] = {**fields["is_adult"], "years": 60}
    world.file["receivers"][SWIFT] = other(["swift-1"], "is_adult", "is_senior")
    with pytest.raises(DataFileError, match="narrow it down"):
        parse_data_rules(world.file)


def test_a_number_that_is_there_twice_in_the_file(tmp_path):
    path = tmp_path / "data.json"
    path.write_text('{"spec": "pv-data/0.1", "spec": "pv-data/0.1"}')
    with pytest.raises(DataFileError, match="duplicate"):
        load_data_rules(path)


@pytest.mark.parametrize(
    "how, value, read",
    [
        ({"kind": "text", "most": 5}, "Meena", "Meena"),
        ({"kind": "text", "most": 4}, "Meena", None),
        ({"kind": "text", "most": 9}, " ", None),
        ({"kind": "text", "most": 9}, 7, None),
        ({"kind": "text", "most": 9}, "a\u200bb", None),
        ({"kind": "text", "most": 9}, "a\ud800", None),
        ({"kind": "text", "most": 9}, ["Meena"], None),
        ({"kind": "digits", "most": 5}, "00123", "00123"),
        ({"kind": "digits", "most": 5}, 123, "123"),
        ({"kind": "digits", "most": 5}, True, None),
        ({"kind": "digits", "most": 5}, "12a", None),
        ({"kind": "digits", "most": 5}, "\u0661\u0662", None),
        ({"kind": "date"}, "1990-01-01", "1990-01-01"),
        ({"kind": "date"}, "1990-13-01", None),
        ({"kind": "date"}, "1990-01-01T00:00", None),
        ({"kind": "date"}, "19900101", None),
        ({"kind": "yes_no"}, False, False),
        ({"kind": "yes_no"}, "no", None),
        ({"kind": "yes_no"}, 0, None),
        ({"kind": "at_least_years", "years": 18}, "2008-12-27", True),
        ({"kind": "at_least_years", "years": 18}, "2008-12-28", False),
        ({"kind": "at_least_years", "years": 18}, "2008", None),
    ],
)
def test_a_value_is_what_the_file_says_or_nothing(how, value, read):
    field = Field(name="x", at=("in", "x"), **how)
    assert field.read({"in": {"x": value}}, TODAY) == read
    assert field.read({"in": "x"}, TODAY) is None


# ---- the calls ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "says, status",
    [
        (b"not json", 200),
        (b"[" * 5000, 200),
        (b'["C-7"]', 200),
        (json.dumps({**MEENA, "photo": "x" * 1_100_000}).encode(), 200),
        (b'{"customer_id": "C-7", "customer_id": "C-8"}', 200),
        (None, 500),
        (None, 302),
        (None, 201),
    ],
    ids=["no json", "deep", "a list", "long", "twice", "error", "elsewhere", "created"],
)
def test_a_database_that_answers_something_else(world, says, status):
    world.database.says, world.database.status = says, status
    assert world.ask("swift-1", "address") is None
    assert world.why() == codes.NO_ANSWER
    assert world.database.asked == ["C-7"]  # and nobody followed it elsewhere


def test_a_database_that_is_not_there(world):
    rules = parse_data_rules(world.file)
    world.database.server.shutdown()
    world.database.server.server_close()
    got = Records(rules).read(rules.kinds["customer"], "C-7", 1)
    assert got == codes.NO_ANSWER


GOOD = {
    "mode": "enforce",
    "covers": "text",
    "codes": {HAS_READ_DATA: {"about": "agent", "then": "hold"}},
}


@pytest.mark.parametrize(
    "changes, why",
    [
        ({}, None),
        ({"covers": "*"}, None),
        ({"mode": "observe"}, '"mode"'),
        ({"covers": ["send-mail"]}, '"covers"'),
        ({"codes": {}}, HAS_READ_DATA),
        ({"codes": {HAS_READ_DATA: {"about": "bank account"}}}, "about"),
    ],
)
def test_words_count_as_held_only_when_all_are(changes, why):
    problem = not_held({**GOOD, **changes})
    assert (problem is None) if why is None else (problem and why in problem)
    assert not_held({}) is not None


def test_our_agents_need_somebody_who_holds_their_words(world):
    world.held = None
    with pytest.raises(DataFileError, match="PV_DATA_GUARD_URL"):
        world.start()
    world.file["receivers"][SUPPORT] = ours(["support-agent"], "is_adult")
    assert world.start()


# ---- the key ---------------------------------------------------------------------------


def test_the_person_key(tmp_path):
    path = tmp_path / "person.key"
    assert pv(["data", "key", str(path)]) == 0
    assert path.stat().st_mode & 0o777 == 0o600
    people = load_people(path)
    assert people.person("customer", "C-7") != People(b"x" * 32).person(
        "customer", "C-7"
    )
    assert pv(["data", "key", str(path)]) == 2  # never over another one
    path.chmod(0o644)
    with pytest.raises(PersonKeyError, match="chmod 600"):
        load_people(path)
    path.write_text("abcd")
    path.chmod(0o600)
    with pytest.raises(PersonKeyError, match="32 bytes"):
        load_people(path)


# ---- the owner's command ---------------------------------------------------------------


def test_who_has_what_about_whom(world, tmp_path, capsys):
    world.file["receivers"][SUPPORT]["model"] = "a model provider"
    world.database.add("C-8", pan=MEENA["pan"])
    world.ask("swift-1", "name", "address")
    world.ask("support-agent", "name", approval_artifact_digest=None)
    world.ask("swift-2", "phone", of="C-8")
    world.held.says = "no answer"
    world.ask("support-agent", "date_of_birth")
    world.ask("swift-1", "pan")
    key, receipt = tmp_path / "person.key", tmp_path / "receipt.key"
    key.write_text((b"p" * 32).hex())
    key.chmod(0o600)
    keygen.write_key(world.receiver.receipt_key, receipt)
    log = ["--ledger", str(world.log)]
    log += ["--public-key", world.receiver.gate.receipt_public_key]

    def run(*args: str) -> tuple[int, str]:
        done = pv(["data", *args])
        out = capsys.readouterr()
        return done, out.out + out.err

    done, said = run("who", "customer", "C-7", "--person-key", str(key), *log)
    assert done == 0, said
    lines = said.splitlines()
    assert "swift-couriers (swift-1): address, name; signed for: approval" in lines[0]
    assert lines[1].endswith("(support-agent): name; read along by a model provider")
    assert lines[2].endswith("under another number")
    assert lines[3].endswith("not handed out")
    assert "swift-couriers has: address, name, phone" in lines
    outside = "Outside our company, all together: address, date_of_birth, name, phone"
    assert outside in lines
    secrets = ("Meena", "MG Road", "1990-01-01", "ABCDE1234F", "C-7")
    assert not [secret for secret in secrets if secret in said]

    refused = world.events()[-1]
    done, said = run("log", "--ref", refused["ref"], *log)
    assert done == 0 and codes.FIELD_NOT_ALLOWED in said
    assert "The log is good: 7 signed events" in said
    done, said = run("log", *log)
    assert "opened: the file" in said and "(counted, and not handed out)" in said

    world.database.add("C-9")
    done, _ = run(
        *["same", "customer", "C-9", "C-7", "--by", "Asha", "--receipt-key"],
        *[str(receipt), "--person-key", str(key), *log],
    )
    assert done == 0
    done, said = run("who", "customer", "C-9", "--person-key", str(key), *log)
    assert "swift-couriers has: address, name, phone" in said
    assert run("log", *log)[1].count("two numbers are one person, says Asha") == 1
    world.kind["never_together"] = [["address", "phone", "name"]]

    world.sql("UPDATE data_events SET event_json = '{}' WHERE seq = 2")
    done, said = run("log", *log)
    assert done == 2 and "an event after 0 cannot be read" in said
    done, said = run("log", "--ledger", str(tmp_path / "none.db"), *log[2:])
    assert done == 2 and not (tmp_path / "none.db").exists()


def test_same_person_said_by_hand_joins_the_counts(world):
    world.file["receivers"][SWIFT] = other(["swift-1"], "name", "address", most=1)
    world.database.add("C-8")
    assert world.ask("swift-1", "name")
    numbers = tuple(world.people.person("customer", n) for n in ("C-8", "C-7"))
    world.gate.ledger.add(
        lambda _t, _n: Event(kind="same", about="customer", people=numbers, by="Asha"),
        now=time.time(),
    )
    assert world.ask("swift-1", "address", of="C-8") is None
    assert world.why() == codes.TOO_MANY_FIELDS


def _of_the_guide(spec: str) -> dict[str, Any]:
    text = (ROOT / "docs" / "DATA-GATE.md").read_text()
    blocks = [part.split("```")[0] for part in text.split("```json\n")[1:]]
    (found,) = [json.loads(b) for b in blocks if spec in b]
    return found


def test_the_files_of_the_guide_start(start):  # noqa: F811
    """What people copy."""
    assert parse_data_rules(_of_the_guide("pv-data/0.1")).text_is_held
    (guard,) = _of_the_guide("pv-guards/0.1")["guards"]
    server = start({**guard, "id": "log-guard"})
    assert not_held(server.report(by="log-guard").json()) is None


def test_the_file_in_words(world, tmp_path, capsys):
    world.file["receivers"][SUPPORT]["model"] = "a model provider"
    world.kind["never_together"] = [["pan", "date_of_birth"]]
    path = tmp_path / "data.json"
    path.write_text(json.dumps(world.file))
    assert pv(["data", "check", str(path)]) == 0
    said = capsys.readouterr().out
    for line in (
        "swift-couriers (another company: swift-1, swift-2)",
        "a person signs for each request",
        "What they read, a model provider sees too. It counts as outside.",
        "a person signs for date_of_birth",
        "after date_of_birth, name its words are held for a person",
        "One receiver never has date_of_birth and pan of one person.",
    ):
        assert line in said
    path.write_text("{}")
    assert pv(["data", "check", str(path)]) == 2


# ---- as programs -------------------------------------------------------------------------


@contextmanager
def _program(env: dict[str, str]):
    """The receiver kit as the image runs it."""
    port = _free_port()
    process = subprocess.Popen(
        [sys.executable, "-m", "network.receiver_kit.serve"],
        cwd=ROOT,
        env={
            "PATH": os.environ["PATH"],
            "PV_RECEIVER_HOST": "127.0.0.1",
            "PV_RECEIVER_PORT": str(port),
            **env,
        },
        stderr=subprocess.PIPE,
        text=True,
    )
    lines: list[str] = []
    assert process.stderr is not None
    reader = threading.Thread(target=lines.extend, args=(process.stderr,), daemon=True)
    reader.start()
    end = time.monotonic() + 30
    while not any("Uvicorn running" in line for line in lines):
        assert process.poll() is None and time.monotonic() < end, "".join(lines)
        time.sleep(0.05)
    try:
        yield port, lines
    finally:
        process.terminate()
        process.wait(timeout=10)


def _files(world: World, folder: Path) -> dict[str, str]:
    """What the kit needs, from this world."""
    world.file["answer_after_ms"] = 1500
    keygen.write_key(world.receiver.receipt_key, folder / "receipt.key")
    make_key(folder / "person.key")
    (folder / "trust.json").write_text(json.dumps(world.receiver.bundle))
    (folder / "data.json").write_text(json.dumps(world.file))
    return {
        "PV_RECEIVER_ID": RECEIVER,
        "PV_RECEIVER_DESTINATIONS": DESTINATION,
        "PV_TRUST_BUNDLE_FILE": str(folder / "trust.json"),
        "PV_RECEIPT_KEY_FILE": str(folder / "receipt.key"),
        "PV_RECEIPT_KEY_ID": "crm-01",
        "PV_LEDGER_PATH": str(folder / "kit.db"),
        "PV_RECEIVER_ALLOW_NO_REVOCATION": "1",
        "PV_DATA_FILE": str(folder / "data.json"),
        "PV_DATA_PERSON_KEY_FILE": str(folder / "person.key"),
    }


def _post(connection: http.client.HTTPConnection, permit: Any, said: Any) -> Any:
    try:
        connection.request(
            "POST",
            PATH,
            body=wire_for(said),
            headers={
                PERMIT_HEADER: encode_permit_header(permit),
                "Content-Type": "application/json",
            },
        )
        answer = connection.getresponse()
        return answer.status, json.loads(answer.read())
    finally:
        connection.close()


def test_two_companies_with_their_certificates(world, tmp_path):
    """The hardened kit: mutual TLS, and a certificate for each company."""
    pki = Pki(tmp_path / "pki")
    gate, swift, taxes = pki.leaf("gate", server=True), pki.leaf("a"), pki.leaf("b")
    digest = {
        name: presenter_identity_digest(certificate_der_from_file(leaf.cert))
        for name, leaf in ((SWIFT, swift), (TAXES, taxes))
    }
    del world.file["receivers"][SUPPORT]
    for name in (SWIFT, TAXES):
        world.file["receivers"][name]["presenters"] = [digest[name]]
    env = {
        **_files(world, tmp_path),
        "PV_RECEIVER_TLS_CERT": str(gate.cert),
        "PV_RECEIVER_TLS_KEY": str(gate.key),
        "PV_RECEIVER_CLIENT_CA": str(pki.ca_cert),
    }
    said = {"customer_id": "C-7", "fields": ["name"]}

    with _program(env) as (port, lines):

        def ask(leaf: Any, agent: str, bound: str | None) -> Any:
            tls = ssl.create_default_context(cafile=str(pki.ca_cert))
            tls.load_cert_chain(str(leaf.cert), str(leaf.key))
            connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls)
            return _post(connection, world.permit(agent, said, presenter=bound), said)

        assert ask(swift, "swift-1", digest[SWIFT])[1]["fields"] == {
            "name": "Meena Kumari"
        }
        for leaf, agent, bound in (
            (taxes, "swift-1", digest[SWIFT]),  # Swift's permit, in other hands
            (
                swift,
                "taxes-1",
                digest[SWIFT],
            ),  # a permit in the name of another company
            (swift, "swift-1", None),  # one that anybody may show
        ):
            status, answer = ask(leaf, agent, bound)
            assert (status, answer["answer"]) == (403, "no"), (agent, bound)
    assert any("may have of a customer: address, name, phone" in one for one in lines)

    world.file["receivers"][TAXES]["presenters"] = []
    (tmp_path / "data.json").write_text(json.dumps(world.file))
    with pytest.raises(config.ConfigError, match="without presenters: tax-advisers"):
        config.build_app(config.settings_from_env(env))


@pytest.mark.parametrize(
    "changes, why",
    [
        ({"PV_UPSTREAM": "https://crm.example"}, "unset PV_UPSTREAM"),
        ({"PV_UNPROTECTED_OPERATIONS": "GET /health"}, "unset PV_UNPROTECTED"),
        ({"PV_RECEIVER_ENDS_LATER": "POST /v1/pay"}, "unset PV_RECEIVER_ENDS_LATER"),
        ({"PV_STATEMENTS_FILE": "/etc/roles"}, "unset PV_STATEMENTS_FILE"),
        ({"PV_DATA_PERSON_KEY_FILE": ""}, "PV_DATA_PERSON_KEY_FILE is required"),
        ({"PV_DATA_PERSON_KEY_FILE": "/nowhere"}, "is not a file"),
        ({"PV_DATA_FILE": "/nowhere"}, "PV_DATA_FILE: /nowhere is not a file"),
        ({"PV_DATA_GUARD_URL": "http://localhost.evil.example"}, "is https://"),
        ({"PV_DATA_GUARD_URL": "https://pv.example"}, "PV_DATA_GUARD_KEY_FILE"),
    ],
)
def test_settings_that_do_not_start(world, tmp_path, changes, why):
    env = {**_files(world, tmp_path), "PV_RECEIVER_ALLOW_PLAINTEXT": "1", **changes}
    with pytest.raises(config.ConfigError, match=why):
        config.settings_from_env(env)


READ = operation(
    "read-customer",
    {
        "customer_id": {"type": "string", "maxLength": 12},
        "fields": {"type": "array", "items": {"enum": ["name", "date_of_birth"]}},
    },
    moves=False,
)
MAIL = operation(
    "mail",
    {"to": {"type": "string", "maxLength": 20}, "text": {"type": "string"}},
    moves=False,
)
DATA_GUARD = {
    "id": "log-guard",
    "mode": "enforce",
    "covers": "text",
    "silent_after_seconds": 900,
    "most_open": 200,
    "codes": {
        HAS_READ_DATA: {
            "about": "agent",
            "then": "hold",
            "says": "This agent has read personal data. Read its text before it leaves.",
        }
    },
}
BIRTHDAYS_NEED_THE_OWNER = {
    "version": "1.0",
    "policies": [
        {
            "id": "date of birth",
            "capability": "test.read-customer",
            "outcome": "require_approval",
            "reason": "a date of birth needs the owner",
            "condition": {
                "field": "arguments.fields",
                "operator": "any_in",
                "value": ["date_of_birth"],
            },
        }
    ],
}


def test_privatevault_and_the_data_gate_as_two_programs(world, start, tmp_path):  # noqa: F811
    """An agent of ours asks PrivateVault, shows the permit to the data gate, gets a name,
    and cannot write it to anybody without the owner."""
    here = [READ, MAIL]
    grants = [
        {"agent_id": "payer", "capability": o["capability"], "granted_by": "t"}
        for o in here
    ]
    (tmp_path / "data-grants.json").write_text(json.dumps(grants))
    (tmp_path / "data-policy.json").write_text(json.dumps(BIRTHDAYS_NEED_THE_OWNER))
    server = start(
        DATA_GUARD,
        operations=here,
        PV_GRANTS_FILE=str(tmp_path / "data-grants.json"),
        PV_POLICY_FILE=str(tmp_path / "data-policy.json"),
        PV_BASELINE_CAPABILITIES=",".join(o["capability"] for o in here),
    )
    port = _free_port()
    running = uvicorn.Server(
        uvicorn.Config(server.server.app, port=port, log_level="error", lifespan="off")
    )
    thread = threading.Thread(target=running.run, daemon=True)
    thread.start()
    while not running.started:
        thread.join(0.05)
    (tmp_path / "guard.key").write_text(server.keys["log-guard"])
    world.file["receivers"][SUPPORT]["agents"] = ["payer"]
    world.kind["operation"] = "POST /v1/read-customer"
    env = {
        **_files(world, tmp_path),
        "PV_RECEIVER_ID": "bank.example",
        "PV_RECEIVER_DESTINATIONS": "bank.example",
        "PV_TRUST_BUNDLE_FILE": str(tmp_path / "PV_TRUST_BUNDLE.json"),
        "PV_RECEIVER_ALLOW_PLAINTEXT": "1",
        "PV_DATA_GUARD_URL": f"http://127.0.0.1:{port}",
        "PV_DATA_GUARD_KEY_FILE": str(tmp_path / "guard.key"),
    }
    words = {"to": "swift", "text": "Meena Kumari"}

    def ask(*fields: str, approval: Any = None) -> tuple[dict[str, Any], Any]:
        said = {"customer_id": "C-7", "fields": list(fields)}
        answer = server.ask("read-customer", said, approval)
        if answer["decision"] != "allow":
            return answer, None
        action = server.action("read-customer", said)
        dispatch = {
            **_dispatch(),
            "operation": "POST /v1/read-customer",
            "destination": "bank.example",
            "credential_audience": "bank.example",
        }
        record = answer["record"]
        body = _authorize_body(
            record, wire=wire_for(said), dispatch=dispatch, action=action
        )
        body.update(agent_id="payer", organisation_id=ORG)
        if record["triggered_by"] == "approval":
            body["approval_artifact_digest"] = record["approval_ref"]
        for sealed in ("authority_receipt_digest", "state_snapshot_digest"):
            del body[sealed]
        for sealed in ("policy_bundle_digest", "obligations_digest"):
            del body[sealed]
        permit = server.post("/v1/authorize", body, "payer")
        assert permit.status_code == 200, permit.text
        return answer, (permit.json()["authorization"], said)

    try:
        with _program(env) as (gate_port, lines):

            def show(permit: Any, said: Any) -> Any:
                connection = http.client.HTTPConnection("127.0.0.1", gate_port)
                connection.request(
                    "POST",
                    "/v1/read-customer",
                    body=wire_for(said),
                    headers={
                        PERMIT_HEADER: encode_permit_header(permit),
                        "Content-Type": "application/json",
                    },
                )
                answer = connection.getresponse()
                return answer.status, json.loads(answer.read())

            assert server.ask("mail", words)["decision"] == "allow"
            _, shown = ask("name")
            status, answer = show(*shown)
            assert (status, answer.get("fields")) == (200, {"name": "Meena Kumari"}), (
                lines
            )
            held = server.ask("mail", words)
            assert held["decision"] == "require_approval"
            assert "has read personal data" in held["reason"]
            assert server.ask("mail", words | {"text": "ok"})["decision"] != "allow"

            asked, nothing = ask("date_of_birth")
            assert asked["decision"] == "require_approval" and nothing is None
            said = {"customer_id": "C-7", "fields": ["date_of_birth"]}
            signed = server.people.approve(
                server.action("read-customer", said), request_id="req-1"
            )
            _, shown = ask("date_of_birth", approval=signed)
            status, answer = show(*shown)
            assert answer.get("fields") == {"date_of_birth": "1990-01-01"}, lines

            running.should_exit = True  # PrivateVault is gone, and a permit is left
            _, shown = ask("name")
            thread.join(timeout=10)
            assert show(*shown)[1]["answer"] == "no"
    finally:
        running.should_exit = True
        thread.join(timeout=10)


def test_the_kit_sends_the_reference_that_it_was_told_to(tmp_path):
    """PV_RECEIVER_IDEMPOTENCY_HEADER was read, shown at start-up, and not used by the
    program that the image runs."""
    env = _env(tmp_path, SigningKey.generate(), SigningKey.generate())
    env["PV_RECEIVER_IDEMPOTENCY_HEADER"] = "Idempotency-Key"
    settings = config.settings_from_env(env)
    assert config.build_app(settings).idempotency_header == "Idempotency-Key"
    for program in ("serve.py", "app.py"):
        text = (ROOT / "network" / "receiver_kit" / program).read_text()
        assert "build_app(settings, gate)" in text
