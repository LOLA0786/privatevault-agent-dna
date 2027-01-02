"""Agents of other companies at our gate (ADR 0087, step 1). In each of these the server of the
other company signs whatever it likes. What gets in is what we have agreed to."""

from __future__ import annotations

import json
import re
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from nacl.signing import SigningKey
from starlette.testclient import TestClient

from agent_dna.authority_v01 import sign_document
from agent_dna.receiver.asgi import ReceiverGateMiddleware, ReceiverGateProxy
from agent_dna.receiver.gate import ReceiverGate
from agent_dna.receiver.guests import GuestsFileError, load_guests
from agent_dna.receiver.ledger import ReceiverLedger
from agent_dna.receiver.permit_header import PERMIT_HEADER, encode_permit_header
from agent_dna.revocation_list import REVOCATION_LIST_SPEC
from tests.guests_world import House, may
from tests.pg_support import requires_pg
from tests.receiver._world import (
    DESTINATION,
    NOW,
    OPERATION,
    ORG,
    PARAMETERS,
    RECEIVER,
    World,
    wire_for,
)
from tools import receiver_transactions

ROOT = Path(__file__).resolve().parents[2]
LAPTOP, LAPTOP_8, PAYMENTS = "a7" * 20, "a8" * 20, "c4" * 20
NOT_AGREED = "RECEIVER_ORDER_NOT_AGREED"
DUPLICATE = "RECEIVER_DUPLICATE_TRANSACTION"


# ---- a bank, and two companies that watch its computers -------------------------

ISOLATE = may(
    "endpoint.isolate",
    "POST /api/machines/{computer}/isolate",
    "machine:{computer}",
    where={"computer": {"pattern": "[0-9a-fA-F]{40}", "not": [PAYMENTS]}},
    body={
        "Comment": {"type": "string"},
        "IsolationType": {"type": "string", "const": "Full"},
    },
)
WHY = {"Comment": "case 311", "IsolationType": "Full"}


def isolate(computer: str) -> tuple[str, str, str, dict[str, str]]:
    return (
        "endpoint.isolate",
        f"POST /api/machines/{computer}/isolate",
        f"machine:{computer}",
        dict(WHY),
    )


@pytest.fixture
def bank(tmp_path):
    return House(
        tmp_path,
        "bank.example",
        {"soc-one.example": [ISOLATE], "soc-two.example": [ISOLATE]},
    )


def test_one_entry_is_enough_for_every_laptop_of_both_vendors(bank):
    for number in range(50):
        for vendor in ("soc-one.example", "soc-two.example"):
            said = bank.send(vendor, *isolate(f"{number:040x}"))
            assert said.admitted, said.detail
            assert said.receipt["organisation_id"] == vendor


def test_a_hacked_vendor_gets_in_with_nothing_that_was_not_agreed(bank):
    does, address, resource, why = isolate(LAPTOP_8)
    attempts = {
        "the payment server": isolate(PAYMENTS),
        "the payment server, in capitals": isolate(PAYMENTS.upper()),
        "its c written as %63": isolate("%63" + PAYMENTS[1:]),
        "the folder above": isolate(".."),
        "two computers": isolate(f"{LAPTOP},{LAPTOP_8}"),
        "signed for laptop 7": (does, address, f"machine:{LAPTOP}", why),
        "signed for something else": ("endpoint.scan", address, resource, why),
        "another order": (does, address.replace("isolate", "wipe"), resource, why),
        "a word behind the address": (does, f"{address}?all=true", resource, why),
        "a softer kind": (does, address, resource, why | {"IsolationType": "None"}),
        "a field more": (does, address, resource, why | {"MachineIds": ["all"]}),
        "a field less": (does, address, resource, {"Comment": "case 311"}),
    }
    for what, order in attempts.items():
        said = bank.send("soc-one.example", *order)
        assert said.reason_code == NOT_AGREED, what
        assert said.receipt["organisation_id"] == "soc-one.example"
        assert said.receipt["reason_code"] == NOT_AGREED
    assert bank.send("soc-one.example", *isolate(LAPTOP_8)).admitted


def test_no_company_speaks_for_another(bank):
    """Both call their key ``ea-signer``, so its name says nothing."""
    order = isolate(LAPTOP)
    permit = bank.permit("soc-two.example", *order)
    bank.keys["soc-two.example"], own = (
        bank.keys["soc-one.example"],
        bank.keys["soc-two.example"],
    )
    forged = bank.permit("soc-two.example", *order)
    bank.keys["soc-two.example"] = own
    assert bank.bring(forged).reason_code == "RECEIVER_PERMIT_SIGNATURE_INVALID"

    bank.keys["nobody.example"] = SigningKey.generate()
    unknown = bank.permit("nobody.example", *order)
    assert bank.bring(unknown).reason_code == "RECEIVER_ORGANISATION_MISMATCH"
    for other in ("soc-one.example", "my-soc-two.example"):
        of_another = bank.send("soc-two.example", *order, agent_of=other)
        assert of_another.reason_code == NOT_AGREED
    other_keys = bank.send(
        "soc-two.example", *order, trust_bundle_digest=f"sha256:{1:064}"
    )
    assert other_keys.reason_code == "RECEIVER_TRUST_BUNDLE_MISMATCH"
    assert bank.bring(permit).admitted


def test_an_agreement_has_an_end(bank):
    bank.file["guests"]["soc-one.example"]["until"] = "2026-10-08T12:00:30Z"
    bank.open()
    order = isolate(LAPTOP)
    before = bank.permit("soc-one.example", *order)
    assert bank.bring(before, NOW - timedelta(seconds=1)).admitted
    said = bank.send("soc-one.example", *order)
    assert said.reason_code == "RECEIVER_GUEST_ENDED"
    assert bank.send("soc-two.example", *order).admitted


def test_two_entries_that_both_fit_are_a_question_and_not_a_yes(bank):
    wider = may(
        "endpoint.isolate",
        ISOLATE["operation"],
        ISOLATE["resource"],
        where={"computer": {"one_of": [LAPTOP, PAYMENTS]}},
        body=ISOLATE["parameters_schema"]["properties"],
    )
    bank.file["guests"]["soc-one.example"]["may"] = [ISOLATE, wider]
    bank.open()
    said = bank.send("soc-one.example", *isolate(LAPTOP))
    assert said.reason_code == "RECEIVER_ORDER_AMBIGUOUS"
    assert bank.send("soc-one.example", *isolate(PAYMENTS)).admitted
    assert bank.send("soc-one.example", *isolate(LAPTOP_8)).admitted


def _list(key: SigningKey, company: str, at: datetime, **stopped: Any) -> dict:
    return sign_document(
        {
            "spec": REVOCATION_LIST_SPEC,
            "organisation_id": company,
            "list_id": "rl-1",
            "issued_at": f"{at:%Y-%m-%dT%H:%M:%SZ}",
            "next_update": f"{at + timedelta(seconds=30):%Y-%m-%dT%H:%M:%SZ}",
            "revoked_authorizations": [],
            "suspended_agents": [],
            "organisation_suspended": False,
            "signer_key_id": "ea-signer",
        }
        | stopped,
        key,
        signature_field="signature",
    )


def test_each_company_stops_its_own_agents_and_only_waits_for_itself(bank):
    for company, entry in bank.file["guests"].items():
        (bank.folder / f"{company}.key").write_text("x")
        entry["revocations"] = {
            "url": f"https://{company}/v1/revocations",
            "api_key_file": f"{company}.key",
        }
    gate = bank.open()
    one, two = (gate.guests.companies[f"soc-{n}.example"] for n in ("one", "two"))
    order = isolate(LAPTOP)
    nothing_yet = bank.send(one.company, *order)
    assert nothing_yet.reason_code == "RECEIVER_REVOCATION_LIST_STALE"
    assert nothing_yet.http_status == 503

    key = bank.keys[one.company]
    stopped = _list(key, one.company, NOW, suspended_agents=["servicing-agent"])
    with pytest.raises(ValueError, match="another organisation"):
        two.revocations.update(stopped)
    two.revocations.update(_list(bank.keys[two.company], two.company, NOW))
    assert bank.send(two.company, *order).admitted
    assert not bank.send(one.company, *order).admitted

    one.revocations.update(stopped)
    assert bank.send(one.company, *order).reason_code == "RECEIVER_PERMIT_REVOKED"
    assert bank.send(two.company, *order).admitted


# ---- a container terminal, and two forwarders with the same customer ------------

RELEASE = may(
    "container.release",
    "POST /api/containers/{container}/release",
    "container:{container}",
    where={"container": {"pattern": "[A-Za-z]{4}[0-9]{7}"}},
    body={"truck": {"type": "string", "maxLength": 12}},
    once="release of container {container}",
)


def release(container: str, truck: str = "MH04AB1234") -> tuple[Any, ...]:
    return (
        "container.release",
        f"POST /api/containers/{container}/release",
        f"container:{container}",
        {"truck": truck},
    )


@pytest.fixture(params=["sqlite", pytest.param("postgresql", marks=requires_pg)])
def terminal(tmp_path, request):
    house = House(
        tmp_path,
        "terminal.example",
        {"forwarder-a.example": [RELEASE], "forwarder-b.example": [RELEASE]},
    )
    if request.param == "postgresql":
        house.ledger_path = request.getfixturevalue("dsn")
        house.open()
    return house


def test_a_container_goes_out_once_whoever_asks(terminal):
    first = terminal.send("forwarder-a.example", *release("MSKU4711001"))
    assert first.admitted
    for forwarder, container in (
        ("forwarder-b.example", "MSKU4711001"),
        ("forwarder-b.example", "msku4711001"),
        ("forwarder-a.example", "MSKU4711001"),
    ):
        again = terminal.send(forwarder, *release(container, "GJ01ZZ9"))
        assert again.reason_code == DUPLICATE, (forwarder, container)
    terminal.open(terminal.ledger_path)  # and after a restart
    again = terminal.send("forwarder-b.example", *release("MSKU4711001"))
    assert again.reason_code == DUPLICATE
    assert terminal.send("forwarder-b.example", *release("MSKU4711002")).admitted


def test_a_container_that_did_not_go_out_can_be_asked_for_again(terminal):
    first = terminal.send("forwarder-a.example", *release("MSKU4711001"))
    assert terminal.gate.record_outcome(first, 404, at=NOW) == "NOT_EXECUTED"
    second = terminal.send("forwarder-b.example", *release("MSKU4711001"))
    assert second.admitted
    # For the system behind the gate it is the same thing, whoever brings it.
    assert first.transaction_reference == second.transaction_reference
    assert terminal.gate.record_outcome(second, 503, at=NOW) == "INDETERMINATE"
    third = terminal.send("forwarder-a.example", *release("MSKU4711001"))
    assert third.reason_code == DUPLICATE


def test_a_person_says_how_a_release_without_an_answer_ended(tmp_path, capsys):
    house = House(tmp_path, "terminal.example", {"forwarder-a.example": [RELEASE]})
    said = house.send("forwarder-a.example", *release("MSKU4711001"))
    assert house.gate.record_outcome(said, None, at=NOW) == "INDETERMINATE"
    ledger = ["--ledger", str(house.ledger_path)]
    assert receiver_transactions.main([*ledger, "list", "--open"]) == 1
    [open_one] = capsys.readouterr().out.splitlines()
    assert json.loads(open_one)["transaction_key"] == "RELEASE OF CONTAINER MSKU4711001"
    it = ["--org", "house", "--operation", "once"]
    it += ["--key", "RELEASE OF CONTAINER MSKU4711001"]
    how = ["--as", "not-executed", "--by", "yard desk", "--note", "still on row 7"]
    assert receiver_transactions.main([*ledger, "resolve", *it, *how]) == 0
    assert house.send("forwarder-a.example", *release("MSKU4711001")).admitted


def test_a_forwarder_cannot_free_what_the_other_one_holds(terminal):
    """It makes up permits with the ID of the other one's, and has them fail."""
    held = terminal.permit("forwarder-a.example", *release("MSKU4711001"))
    assert terminal.bring(held).admitted
    same_id = held["execution_authorization_id"]
    for name in (same_id, f"forwarder-a.example/{same_id}"):
        other = release(f"CMAU000000{len(name) % 10}")
        permit = terminal.permit("forwarder-b.example", *other, ea_id=name)
        said = terminal.bring(permit)
        assert said.admitted
        assert terminal.gate.record_outcome(said, 404, at=NOW) == "NOT_EXECUTED"
    again = terminal.send("forwarder-b.example", *release("MSKU4711001"))
    assert again.reason_code == DUPLICATE
    _, answer = terminal.gate.permit_outcome(
        headers={PERMIT_HEADER: encode_permit_header(held)}, asked_at=NOW
    )
    assert answer["state"] == "CLAIMED"


def test_a_forwarder_cannot_use_up_the_yes_of_the_other_one(terminal):
    """A permit names the approval that it comes from, and each gets in once."""
    yes = "sha256:" + "ab" * 32
    stolen = terminal.send(
        "forwarder-b.example",
        *release("CMAU0000001"),
        approval_artifact_digest=yes,
        decision_receipt_digest="sha256:" + "cd" * 32,
    )
    assert stolen.admitted
    own = terminal.send(
        "forwarder-a.example",
        *release("MSKU4711001"),
        approval_artifact_digest=yes,
        decision_receipt_digest="sha256:" + "cd" * 32,
    )
    assert own.admitted


# ---- a factory, and the companies that deliver to it ----------------------------


def _moves(supplier: str) -> dict[str, Any]:
    """Each supplier may move the date of its own orders, once each."""
    return may(
        "delivery.move",
        "PUT /erp/orders/delivery",
        "orders of " + supplier,
        body={
            "order": {"type": "string", "pattern": f"^PO-{supplier}-[0-9]+$"},
            "day": {"type": "string", "pattern": "^2027-[0-9]{2}-[0-9]{2}$"},
        },
        once="new date for order {body.order}",
    )


def test_a_supplier_moves_its_own_orders_and_no_others(tmp_path):
    factory = House(
        tmp_path,
        "factory.example",
        {"steel.example": [_moves("steel")], "paint.example": [_moves("paint")]},
    )

    def move(company: str, order: str, day: str = "2027-01-20") -> str | None:
        body = {"order": order, "day": day}
        name = "orders of " + company.partition(".")[0]
        return factory.send(
            company, "delivery.move", "PUT /erp/orders/delivery", name, body
        ).reason_code

    assert move("steel.example", "PO-steel-77") is None
    assert move("steel.example", "PO-paint-12") == NOT_AGREED
    assert move("paint.example", "PO-paint-12", "2028-01-20") == NOT_AGREED
    assert move("paint.example", "PO-paint-12") is None
    assert move("steel.example", "PO-steel-77", "2027-02-20") == DUPLICATE


@pytest.mark.parametrize("again", ["bk 77", "BK  77", "BK 0077", "\uff22\uff2b 77"])
def test_what_happens_once_is_written_in_many_ways(tmp_path, again):
    entry = may(
        "booking.change",
        "POST /bookings",
        "bookings",
        body={"id": {"type": "string"}},
        once="change of booking {body.id}",
    )
    house = House(tmp_path, "hotel.example", {"agency.example": [entry]})
    order = ("booking.change", "POST /bookings", "bookings")
    assert house.send("agency.example", *order, {"id": "BK 77"}).admitted
    assert house.send("agency.example", *order, {"id": again}).reason_code == DUPLICATE
    for other in ("BK 770", "BK", "BK 0"):
        assert house.send("agency.example", *order, {"id": other}).admitted


def test_what_should_happen_once_has_to_be_named(tmp_path):
    entry = may(
        "booking.change",
        "POST /bookings",
        "bookings",
        body={"id": {"type": ["string", "boolean"]}},
        once="change of booking {body.id}",
    )
    house = House(tmp_path, "hotel.example", {"agency.example": [entry]})
    order = ("booking.change", "POST /bookings", "bookings")
    for body in ({"id": True}, {"id": ""}, {"id": "x" * 250}, {"id": "B\u00d3K 77"}):
        said = house.send("agency.example", *order, body)
        assert said.reason_code == "RECEIVER_TRANSACTION_KEY_INVALID", body


# ---- a hospital, and an insurer that asks for papers -----------------------------


def test_an_insurer_gets_the_papers_that_were_agreed(tmp_path):
    ask = may(
        "papers.ask",
        "POST /claims/{claim}/papers",
        "claim:{claim}",
        where={"claim": {"pattern": "CL-[0-9]{6}"}},
        body={"paper": {"type": "string", "enum": ["final bill", "discharge summary"]}},
    )
    hospital = House(tmp_path, "hospital.example", {"insurer.example": [ask]})

    def asks(claim: str, paper: str) -> str | None:
        order = ("papers.ask", f"POST /claims/{claim}/papers", f"claim:{claim}")
        return hospital.send("insurer.example", *order, {"paper": paper}).reason_code

    assert asks("CL-004711", "final bill") is None
    assert asks("CL-004711", "final bill") is None  # as often as it likes
    assert asks("CL-004711", "HIV test") == NOT_AGREED
    assert asks("all", "final bill") == NOT_AGREED


def test_a_company_has_the_name_that_its_server_has(tmp_path):
    house = House(tmp_path, "Bank & Sons Ltd", {"Soc One Pvt Ltd": [ISOLATE]})
    assert house.send("Soc One Pvt Ltd", *isolate(LAPTOP)).admitted


# ---- our own agents -------------------------------------------------------------


def test_our_own_server_is_believed_no_more_than_any_other(tmp_path):
    house = House(tmp_path, "bank.example", {"bank.example": [ISOLATE]})
    del house.file["guests"]["bank.example"]["until"]
    house.open()
    assert house.send("bank.example", *isolate(LAPTOP)).admitted
    assert house.send("bank.example", *isolate(PAYMENTS)).reason_code == NOT_AGREED


# ---- the gate itself --------------------------------------------------------------


def test_what_was_used_before_the_gate_had_guests_stays_used(tmp_path):
    before = World(tmp_path)
    used, new = before.permit(), before.permit()
    entry = may(
        "loan.disburse_transfer",
        OPERATION,
        f"account:{PARAMETERS['fromAccountId']}",
        body={name: {"type": ["string", "integer"]} for name in PARAMETERS},
    )
    house = House(tmp_path, "bank.example", {ORG: [entry]})
    house.gate = before.gate
    assert house.bring(used).admitted
    house.keys[ORG], house.ledger_path = before.signer, before.ledger_path
    house.open()
    assert house.bring(used).reason_code == "RECEIVER_PERMIT_CONSUMED"
    assert house.bring(new).admitted


def test_a_gate_is_for_one_company_or_for_guests(bank, tmp_path):
    world = World(tmp_path)
    guests = load_guests(bank.write())
    settings: dict[str, Any] = {
        "receiver_id": RECEIVER,
        "destinations": frozenset({DESTINATION}),
        "receipt_signing_key": SigningKey.generate(),
        "receipt_key_id": "k",
    }
    several = ReceiverLedger(tmp_path / "s.db", several_companies=True)
    one = ReceiverLedger(tmp_path / "o.db")
    for wrong in (
        {"trust_bundle": None, "ledger": one},
        {"trust_bundle": None, "ledger": one, "guests": guests},
        {"trust_bundle": world.bundle, "ledger": several},
        {"trust_bundle": world.bundle, "ledger": several, "guests": guests},
        {
            "trust_bundle": None,
            "ledger": several,
            "guests": guests,
            "transaction_keys": {"POST /x": "id"},
        },
    ):
        with pytest.raises(ValueError, match="guests"):
            ReceiverGate(**settings, **wrong)
    with pytest.raises(ValueError, match="independent key"):
        ReceiverGate(
            **settings | {"receipt_signing_key": bank.keys["soc-two.example"]},
            trust_bundle=None,
            ledger=several,
            guests=guests,
        )


# ---- what goes on to the system behind the gate -----------------------------------


class _Computers(BaseHTTPRequestHandler):
    """It believes whoever the headers name, because only the gate can reach it."""

    def do_POST(self) -> None:  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.seen.append({k.lower(): v for k, v in self.headers.items()})
        self.send_response(204)
        self.end_headers()

    do_GET = do_POST  # noqa: N815

    def log_message(self, *_: Any) -> None:
        return


@pytest.fixture(params=["an app", "a server"])
def behind(request):
    """Both ways to put a gate in front of something. What arrives there is in ``seen``."""
    seen: list[dict[str, str]] = []
    if request.param == "an app":

        async def app(scope: Any, _receive: Any, send: Any) -> None:
            names = [name for name, _ in scope["headers"]]
            assert len(names) == len(set(names)), "one of them counts, and which one?"
            seen.append({k.decode().lower(): v.decode() for k, v in scope["headers"]})
            await send({"type": "http.response.start", "status": 204, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        yield lambda gate: TestClient(ReceiverGateMiddleware(app, gate)), seen
        return
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Computers)
    server.seen = seen
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    yield (
        lambda gate: TestClient(ReceiverGateProxy(gate, url, allow_http_upstream=True)),
        seen,
    )
    server.shutdown()
    server.server_close()


ALWAYS = {"not_before": "2026-01-01T00:00:00Z", "expires_at": "2099-01-01T00:00:00Z"}


def _post(client: TestClient, permit: dict[str, Any], headers: dict[str, Any]) -> Any:
    sent = {
        "Content-Type": permit["dispatch"]["wire_content_type"],
        PERMIT_HEADER: encode_permit_header(permit),
        **headers,
    }
    return client.post(
        permit["dispatch"]["operation"].partition(" ")[2],
        content=wire_for(permit["action"]["parameters"]),
        headers={name: said for name, said in sent.items() if said is not None},
    )


OF_THE_CONNECTION = {"host", "content-length", "connection"}
LIES = {"X-User": "admin", "X_User": "admin", "X-PV-Guest": "bank.example"}


def test_what_a_guest_says_about_itself_goes_no_further(tmp_path, behind):
    open_gate, seen = behind
    company = "Soc & S\u00f6hne"
    entry = {**ISOLATE, "headers": ["X-Case"]}
    bank = House(tmp_path, "bank.example", {company: [entry]})
    sent = LIES | {
        "X-Forwarded-For": "10.0.0.1",
        "Authorization": "Basic YWRtaW46YWRtaW4=",
        "Cookie": "session=1",
        "x-case": "311",
        "User-Agent": "executor/2",
    }
    permit = bank.permit(company, *isolate(LAPTOP), **ALWAYS)
    assert _post(open_gate(bank.gate), permit, sent).status_code == 204
    [arrived] = seen
    assert set(arrived) - OF_THE_CONNECTION == {
        "accept",
        "accept-encoding",
        "content-type",
        "user-agent",
        "x-case",
        "x-pv-guest",
    }
    assert arrived["x-pv-guest"] == "Soc & S%C3%B6hne"
    assert (arrived["x-case"], arrived["user-agent"]) == ("311", "executor/2")


@pytest.mark.parametrize(
    "named",
    ["application/x-www-form-urlencoded", "application/json; charset=utf-7", None],
)
def test_a_guest_cannot_have_its_body_read_as_something_else(tmp_path, behind, named):
    """As a form, ``{"Comment": "x&computer=all"}`` has a field ``computer``."""
    open_gate, seen = behind
    bank = House(tmp_path, "bank.example", {"soc-one.example": [ISOLATE]})
    does, address, name, why = isolate(LAPTOP)
    body = why | {"Comment": "x&computer=all&y="}
    permit = bank.permit(
        *("soc-one.example", does, address, name, body),
        content_type=named or "application/json",
        **ALWAYS,
    )
    headers = {"Content-Type": named}
    assert _post(open_gate(bank.gate), permit, headers).status_code == 204
    assert seen[0]["content-type"] == "application/json"


def test_a_read_without_a_permit_has_no_name(tmp_path, behind):
    open_gate, seen = behind
    bank = House(tmp_path, "bank.example", {"soc-one.example": [ISOLATE]})
    gate = bank.open(unprotected_operations=frozenset({"GET /api/status"}))
    assert open_gate(gate).get("/api/status", headers=LIES).status_code == 204
    plain = {"accept", "accept-encoding", "user-agent"}
    assert set(seen[0]) - OF_THE_CONNECTION == plain


def test_a_gate_for_one_company_passes_headers_on_as_before(tmp_path, behind):
    open_gate, seen = behind
    world = World(tmp_path)
    permit = world.permit(**ALWAYS)
    _post(open_gate(world.gate), permit, LIES)
    assert (seen[0]["x-user"], seen[0]["x-pv-guest"]) == ("admin", "bank.example")
    assert PERMIT_HEADER.lower() not in seen[0]


# ---- the file --------------------------------------------------------------------

V = "soc-one.example"


def _change(**changes: Any):
    def change(file: dict[str, Any]) -> None:
        file["guests"][V]["may"][0] |= changes

    return change


def _guest(**changes: Any):
    return lambda file: file["guests"][V].update(changes)


def _two_addresses(file: dict[str, Any]) -> None:
    second = {**ISOLATE, "operation": "POST /v2/machines/{computer}/isolate"}
    file["guests"][V]["may"].append(second)


OPEN = {"type": "object", "properties": {"Comment": {"type": "string"}}}
INNER = {
    "type": "object",
    "properties": {"many": {"type": "array", "items": OPEN}},
    "additionalProperties": False,
}


@pytest.mark.parametrize(
    "change, says",
    [
        (lambda f: f.update(spec="pv-guests/9"), "spec is 'pv-guests/0.1'"),
        (lambda f: f.update(house=" "), "house: ' ' is no name of a company"),
        (lambda f: f.update(guests={}), "at least one company"),
        (lambda f: f.update(extra=1), "extra unknown"),
        (lambda f: f["guests"].update({"": {}}), "'' is no name of a company"),
        (lambda f: f["guests"].update({"a\nb": {}}), "is no name of a company"),
        (lambda f: f["guests"].update({"a" * 201: {}}), "is no name of a company"),
        (lambda f: f["guests"].update({"a/b": {}}), "'a/b' is no name of a company"),
        (lambda f: f["guests"].update({"x@b": {}}), "'x@b' is no name of a company"),
        (lambda f: f["guests"][V].pop("until"), '"until" says when the agreement'),
        (_guest(until="next year"), "until"),
        (_guest(trust_bundle="soc-two.example.json"), "is of 'soc-two.example'"),
        (_guest(trust_bundle="nothing.json"), "cannot read"),
        (_guest(may=[]), "at least one order"),
        (_guest(revocations={"url": "https://x"}), "api_key_file missing"),
        (_guest(revocations={"url": "ftp://x", "api_key_file": "k"}), "https://"),
        (_guest(revocations={"url": "https://x", "api_key_file": "k"}), "cannot read"),
        (_change(once=None), 'such as "release of container'),
        (_change(once=True), 'such as "release of container'),
        (_change(once="all of them"), 'such as "release of container'),
        (_change(once="isolation of {machine}"), "no part of the address"),
        (_change(once="case {body.case}"), "no field 'case'"),
        (_change(where={}), '"where" says for each part'),
        (_change(resource="machines"), "resource has each part that varies once"),
        (_change(operation="isolate"), "METHOD /path"),
        (_change(action=" "), "action is a text"),
        (_change(parameters_schema={}), '"type": "object"'),
        (_change(parameters_schema={"type": "object", "required": 1}), "type 'array'"),
        (_change(parameters_schema=OPEN), '"additionalProperties": false'),
        (_change(parameters_schema=INNER), "parameters_schema.many[]: an order of a"),
        (_change(approval=1), "approval unknown"),
        (_change(headers="X-Case"), "headers lists names of headers"),
        (_change(headers=["X-PV-Guest"]), "those are the gate's own"),
        (_change(headers=["Content-Type"]), "those are the gate's own"),
        (_change(headers=["X Case"]), "headers lists names of headers"),
        (_two_addresses, "has two addresses"),
    ],
)
def test_a_file_that_is_not_clear_opens_no_gate(bank, change, says):
    change(bank.file)
    with pytest.raises(GuestsFileError, match=re.escape(says)):
        load_guests(bank.write())


def test_the_example_opens_a_gate(tmp_path):
    """And the guide shows the same one."""
    example = json.loads((ROOT / "examples/config/guests.example.json").read_text())
    guide = (ROOT / "docs/GUESTS.md").read_text()
    shown = re.findall(r"```json\n(.*?)```", guide, re.DOTALL)
    assert [json.loads(one) for one in shown if "pv-guests/" in one] == [example]
    house = House(tmp_path, "terminal.example", {"forwarder-a.example": [RELEASE]})
    (tmp_path / "forwarder-a.json").write_text(
        json.dumps(house.bundle("forwarder-a.example"))
    )
    (tmp_path / "forwarder-a.key").write_text("x")
    house.file = example
    guests = load_guests(house.write())
    [order] = guests.companies["forwarder-a.example"].may
    for container, covered in (("MSKU4711001", True), ("MSKU4719999", False)):
        _, address, name, body = release(container)
        action = order.names(address, body)
        assert (order.why_not(action, address) is None) is covered
        assert action["resource"] == (name if covered else None)


def test_two_companies_do_not_share_a_key(bank):
    bank.keys["soc-two.example"] = bank.keys["soc-one.example"]
    with pytest.raises(GuestsFileError, match="have the same key"):
        load_guests(bank.write())


def test_a_bundle_has_to_have_the_key_that_signs_permits(bank):
    bundle = bank.bundle(V)
    bundle["keys"][0]["usages"] = ["approval_signer"]
    path = bank.write()
    (bank.folder / f"{V}.json").write_text(json.dumps(bundle))
    with pytest.raises(GuestsFileError, match="no execution_authorization_signer key"):
        load_guests(path)


def test_the_digest_covers_the_keys(bank):
    before = load_guests(bank.write()).digest
    assert load_guests(bank.write()).digest == before
    bank.keys["soc-two.example"] = SigningKey.generate()
    assert load_guests(bank.write()).digest != before


def test_the_gate_says_which_headers_go_on(bank):
    bank.file["guests"][V]["may"][0]["headers"] = ["X-Case", "If-Match"]
    said = load_guests(bank.write()).summary()
    assert [line for line in said if line.endswith("; headers if-match, x-case")]


def test_the_end_is_a_moment_in_utc(bank):
    guests = load_guests(bank.write())
    assert guests.companies[V].until == datetime(2099, 6, 30, 18, 30, tzinfo=UTC)
