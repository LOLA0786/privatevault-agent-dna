"""Decoys on the decide path, sightings and incidents (ADR 0068).

Claims -> tests:
  - A decide carrying a planted value is refused and its agent suspended
    before anything is sealed; the reply is the reply any suspended agent
    gets (403, "authorization", "AGENT_SUSPENDED: <agent> is suspended") and
    names no trap; the incident has its first event before the seal and the
    sealed record after it (review H1, L1)
    -> test_a_decoy_suspends_the_agent_with_an_ordinary_reply
  - Reads by a store's readers pass; the same read by another agent fires
    -> test_reads_by_readers_pass_and_reads_by_others_fire
  - A channel sent as a list next to a planted value is an incident, never
    a 500; a fault while looking for decoys is the same plain refusal
    whatever the request holds; a fault once one is found is an incident; a
    quiet stop that cannot be counted is still a plain refusal (review C1)
    -> test_a_malformed_request_cannot_test_values,
       test_a_fault_in_the_check_never_tells
  - A quiet stop is a plain refusal that names no trap, covers one
    capability and store, and opens an incident past its hourly cap (review
    C2). It is not an ordinary refusal: the agent's other actions go
    through, so it can tell which one met a planted value (DECOYS.md says so)
    -> test_a_quiet_stop_is_narrow_and_capped
  - Every field an agent supplies is scanned, not only the arguments
    (review M2) -> test_every_field_of_a_decide_is_scanned[*]
  - The tripwire runs before the engine: a decoy decide consumes no approval
    -> test_the_tripwire_runs_before_the_engine
  - A request too large to check is refused, without an incident (review M1)
    -> test_a_request_too_large_to_check_is_refused
  - A decide that can mint a permit, which repeats its arguments, meets the
    same budget as one that cannot, and a value split between its last
    argument and the field after it is still caught (PR 298 review 1)
    -> test_a_permit_path_decide_meets_the_same_budget
  - A reporting key learns nothing: every report is 202 {}, a replayed or
    over-rate one is not recorded twice, it cannot read incidents, and no
    other key can report; planted values in a sighting's detail are
    redacted (review H4, M5, M6)
    -> test_sightings_say_nothing_back
  - Touches join one incident through any link seen in the last day, and an
    attack that goes on stays one incident (review M3)
    -> test_incidents_join_by_any_link_and_outlast_a_day
  - A client address is kept but joins nothing: two touches from one address
    are two incidents, neither shown past due (PR 298 review 3)
    -> test_an_address_two_touches_share_joins_nothing
  - A sighting is stored before it is answered (a 202 means it is kept,
    a 503 that nothing was), and one whose check fails stays stored and is
    checked again, after the next sighting, when incidents are read, or at
    start-up, and recorded once (PR 298 review 5, PR 299 review N3)
    -> test_a_sighting_is_stored_before_it_is_answered,
       test_a_stored_sighting_is_checked_after_a_restart
  - A reporter may say when it saw a value: kept beside the time recorded,
    labelled as the reporter's, shown in the draft; a time without a zone,
    or outside the last 30 days and the next 5 minutes, is refused before
    anything is stored, so the corrected sighting can be sent again (PR 298
    review L2, PR 299 review N2) -> test_a_sighting_keeps_when_its_reporter_saw_it
  - Events are signed and the signatures checked; a rewritten chain is
    caught; deleting the newest events is caught against a head kept
    elsewhere; the chain's own fields cannot be overwritten (review M4)
    -> test_decoy_events_are_signed_and_checked
  - An incident whose events could not all be written still answers 200
    (review L1) -> test_an_incident_always_answers
  - A suspended agent mints nothing, even for an ALLOW sealed before, and an
    ALLOW decided while it was being suspended is refused (review M7)
    -> test_a_suspended_agent_cannot_mint,
       test_an_allow_decided_while_suspended_is_refused
  - The report draft is a draft for review, not filed and not a finding: it
    lists what the events show with the path each came from, names
    destination accounts as unverified, gives when a report would be due if
    the bank finds it reportable, and gives every event its date and time to
    the millisecond in UTC and IST, the suspension on its own line and the
    time a reporter says it saw a sighting; it names its version,
    pv-decoy-report/0.2 (review M2, L3)
    -> test_the_report_draft_is_for_review_not_a_finding
  - Suspensions and incident events are timed to the microsecond, in the
    order they happen: suspension asked, suspension written (a time taken
    once the write returned), first event, sealed record, second event
    (PR 298 review L1) -> test_a_decoy_suspends_the_agent_with_an_ordinary_reply
  - Start-up refuses a registry without its key, under another key, not
    sealed, or whose key the runtime also signs with; /v1/runtime says only
    that decoys are checked; a bad edit later keeps the last registry
    (review H2, L2) -> test_start_up_and_reload
  - Without a registry the endpoints say so
    -> test_decoy_endpoints_without_a_registry
  - The old all-purpose "decoys" scope is refused (review H4)
    -> test_the_old_decoys_scope_is_refused
  - On PostgreSQL, two instances share one event chain and incidents, and
    see each other's suspensions
    -> test_incidents_and_suspensions_on_postgresql
"""

from __future__ import annotations

import importlib
import json
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from agent_dna.apikeys import (
    DECOYS_READ_SCOPE,
    DECOYS_REPORT_SCOPE,
    ApiKeyRegistry,
    generate_key,
)
from agent_dna.approval_v01 import approval_artifact_digest
from agent_dna.decoys import DecoyKey, DecoyRegistry, DecoyRegistryError
from agent_dna.decoys import ledger as ledger_module
from agent_dna.decoys.ledger import DecoyLedger
from agent_dna.decoys.report import incident_report
from agent_dna.signer_python import generate_keypair
from tests.approval_world import ApproverWorld
from tests.decide_binding import decide_json
from tests.decoy_world import QUIET_CAP, new_seed, planted
from tests.pg_support import requires_pg

ORG = "bank.example"
PROBES = [f"probe-{n}" for n in range(1, 7)]
AGENTS = {
    "collections-agent": ["crm.read_lead", "sms.send", "channel.read"],
    "payer": ["payments.pay", "crm.read_lead"],
    "reminder-batch": ["sms.send", "http.post"],
    "statement-batch": ["sms.send"],
    **{probe: ["sms.send", "channel.read"] for probe in PROBES},
}
TRAP_WORDS = ("tripwire", "decoy", "planted", "incident", "trap")


def _no_trap_named(reply) -> None:
    text = json.dumps(reply.json()).lower()
    for word in TRAP_WORDS:
        assert word not in text, f"{word!r} in {text[:300]}"


def _is_suspended_reply(reply, agent: str) -> None:
    assert reply.status_code == 403, reply.text
    body = reply.json()
    assert body["decision"] == "block"
    assert body["triggered_by"] == "authorization"
    assert body["reason"] == f"AGENT_SUSPENDED: {agent} is suspended"
    _no_trap_named(reply)


def _is_plain_refusal(reply, reason="AUTHORIZATION_DENIED: not permitted") -> None:
    assert reply.status_code == 403, reply.text
    body = reply.json()
    assert body["triggered_by"] == "authorization" and body["reason"] == reason
    _no_trap_named(reply)


@pytest.fixture
def bank(tmp_path, monkeypatch):
    seed = new_seed()
    registry, rows, payout_key = planted(DecoyKey.from_ref(seed), count=4)
    registry.add_quiet("statement-batch", "sms.send", ["crm-leads"], QUIET_CAP)
    registry.save(tmp_path / "decoys.json")
    keys = {name: generate_key(name, "full") for name in AGENTS}
    keys["soc"] = generate_key("soc", DECOYS_READ_SCOPE)
    keys["reporter"] = generate_key("reporter", DECOYS_REPORT_SCOPE)
    keys["auditor"] = generate_key("auditor", "audit")
    (tmp_path / "keys.json").write_text(
        json.dumps(
            {k["hash"]: {"name": k["name"], "scope": k["scope"]} for k in keys.values()}
        )
    )
    (tmp_path / "grants.json").write_text(
        json.dumps(
            [
                {"agent_id": a, "capability": c, "granted_by": "test"}
                for a, caps in AGENTS.items()
                for c in caps
            ]
        )
    )
    signing = generate_keypair()
    for name, value in {
        "PV_DB_PATH": str(tmp_path / "pv.db"),
        "PV_API_KEYS_FILE": str(tmp_path / "keys.json"),
        "PV_GRANTS_FILE": str(tmp_path / "grants.json"),
        "PV_BASELINE_CAPABILITIES": ",".join(
            sorted({c for caps in AGENTS.values() for c in caps})
        ),
        "PV_RECEIPT_SIGNING_KEY": signing["signing_key"],
        "PV_TRUSTED_PUBLIC_KEYS": signing["public_key"],
        "PV_DECOYS_FILE": str(tmp_path / "decoys.json"),
        "PV_DECOY_KEY": seed,
    }.items():
        monkeypatch.setenv(name, value)
    for name in ("PV_ALLOW_NO_AUTH", "PV_DELEGATION_FILE", "PV_CONSENSUS_FILE"):
        monkeypatch.delenv(name, raising=False)

    @contextmanager
    def client():
        import api.server as server

        importlib.reload(server)
        with TestClient(server.app) as c:
            yield c, server

    return {
        "rows": rows,
        "key": payout_key,
        "path": tmp_path / "decoys.json",
        "seed": seed,
        "signing": signing,
        "keys": {n: k["key"] for n, k in keys.items()},
        "client": client,
        "tmp": tmp_path,
        "monkeypatch": monkeypatch,
    }


def _epoch(stamp: str) -> float:
    return (
        datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ")
        .replace(tzinfo=UTC)
        .timestamp()
    )


def _decide(c, bank, agent, capability, arguments, **extra):
    return c.post(
        "/v1/decide",
        headers={"X-API-Key": bank["keys"][agent]},
        json={
            "agent_id": agent,
            "capability": capability,
            "timestamp": 1_765_000_000.0,
            "arguments": arguments,
            **extra,
        },
    )


def _soc(c, bank, path, **kw):
    return c.get(path, headers={"X-API-Key": bank["keys"]["soc"]}, **kw)


def _incidents(c, bank) -> list[dict]:
    return _soc(c, bank, "/v1/decoys/incidents").json()["incidents"]


def _report(c, bank, sighting, key="reporter"):
    return c.post(
        "/v1/decoys/sightings", headers={"X-API-Key": bank["keys"][key]}, json=sighting
    )


def test_a_decoy_suspends_the_agent_with_an_ordinary_reply(bank):
    phone = bank["rows"][1]["mobile"]
    with bank["client"]() as (c, server):
        store = server.state["store"]
        real = _decide(c, bank, "collections-agent", "sms.send", {"to": "9123456789"})
        assert real.status_code == 200, real.text

        tripped = _decide(
            c,
            bank,
            "collections-agent",
            "sms.send",
            {"to": f"+91 {phone[:5]}-{phone[5:]}", "text": "Loan approved"},
        )
        _is_suspended_reply(tripped, "collections-agent")
        record = tripped.json()["record"]
        assert record["decision"] == "block"
        assert record["reason"] == "AGENT_SUSPENDED: collections-agent is suspended"

        # exactly what an agent an operator suspended is told
        store.suspend(
            "agent",
            "payer",
            reason="operator hold",
            suspended_by="operator",
            suspended_at="2026-12-14T00:00:00Z",
        )
        _is_suspended_reply(
            _decide(c, bank, "payer", "payments.pay", {"amount": 10}), "payer"
        )
        _is_suspended_reply(
            _decide(c, bank, "collections-agent", "crm.read_lead", {"lead_id": "X1"}),
            "collections-agent",
        )
        assert _decide(c, bank, "probe-1", "sms.send", {"to": "x"}).status_code == 200
        rows, _ = server.state["store"].revocation_rows()
        assert ("agent", "collections-agent") in rows  # receivers refuse its permits
        why = store.suspension_of("agent", "collections-agent")
        assert why.startswith("security incident inc-")  # neutral, wherever shown

        (incident,) = _incidents(c, bank)
        detail = _soc(c, bank, f"/v1/decoys/incidents/{incident['incident_id']}").json()
        decide_event, sealed_event = detail["events"]
        assert decide_event["kind"] == "decide" and sealed_event["kind"] == "sealed"
        assert sealed_event["record_hash"] == record["record_hash"]
        assert decide_event["hits"] == [
            {
                "kind": "phone",
                "store": "crm-leads",
                "placement": "crm-leads#2",
                "read": False,
            }
        ]
        assert decide_event["actions"] == ["blocked", "agent suspended"]
        assert "suspended agent collections-agent" in detail["report"]["text"]
        assert record["record_hash"][:16] in detail["report"]["text"]
        # the order the bank reads, to the microsecond: suspended, first
        # event, sealed record, second event
        suspended_at = (
            sqlite3.connect(bank["tmp"] / "pv.db")
            .execute(
                "SELECT suspended_at FROM suspensions WHERE scope_id = 'collections-agent'"
            )
            .fetchone()[0]
        )
        stamps = [
            suspended_at,
            decide_event["suspension_written_at"],
            decide_event["occurred_at"],
            sealed_event["occurred_at"],
        ]
        assert all(re.fullmatch(r"\d{4}-\d\d-\d\dT[\d:]{8}\.\d{6}Z", s) for s in stamps)
        moments = [_epoch(s) for s in stamps]
        assert moments[0] <= moments[1] <= moments[2] <= record["timestamp"]
        assert record["timestamp"] <= moments[3]


def test_a_decoy_stops_the_whole_team(bank, monkeypatch):
    """ADR 0085. The others are told what any suspended agent is told."""
    groups = bank["tmp"] / "groups.json"
    groups.write_text(
        json.dumps(
            {
                "groups": {"collections": ["collections-agent", "probe-1", "probe-2"]},
                "group_volume_caps": {},
                "stop_together": ["collections"],
            }
        )
    )
    monkeypatch.setenv("PV_BREAKER_GROUPS_FILE", str(groups))
    lead = {"to": bank["rows"][1]["mobile"]}
    with bank["client"]() as (c, server):
        assert _decide(c, bank, "probe-1", "sms.send", {"to": "x"}).status_code == 200
        _is_suspended_reply(
            _decide(c, bank, "collections-agent", "sms.send", lead), "collections-agent"
        )
        for agent in ("probe-1", "probe-2"):
            _is_suspended_reply(_decide(c, bank, agent, "sms.send", {"to": "x"}), agent)
        assert _decide(c, bank, "probe-3", "sms.send", {"to": "x"}).status_code == 200
        rows = {row[0]: row[1:3] for row in server.state["store"].suspended_agents()}
        assert rows["collections-agent"][1] == "tripwire"
        assert rows["probe-1"] == (
            "group_trip:collections: stopped with collections-agent",
            "team:collections",
        )
        # The breaker cannot be written: whoever met the decoy is stopped all the same.
        breaker = server.state["runtime"].breaker
        monkeypatch.setattr(
            type(breaker), "stop", lambda *_, **__: (_ for _ in ()).throw(OSError())
        )
        _is_suspended_reply(_decide(c, bank, "probe-4", "sms.send", lead), "probe-4")
        _is_suspended_reply(
            _decide(c, bank, "probe-4", "sms.send", {"to": "x"}), "probe-4"
        )


def test_reads_by_readers_pass_and_reads_by_others_fire(bank):
    lead = bank["rows"][0]["lead_id"]
    with bank["client"]() as (c, _):
        read = _decide(c, bank, "collections-agent", "crm.read_lead", {"lead_id": lead})
        assert read.status_code == 200, read.text
        assert _incidents(c, bank) == []
        stranger = _decide(c, bank, "payer", "crm.read_lead", {"lead_id": lead.lower()})
        _is_suspended_reply(stranger, "payer")
        (incident,) = _incidents(c, bank)
        detail = _soc(c, bank, f"/v1/decoys/incidents/{incident['incident_id']}").json()
        assert detail["events"][0]["hits"][0]["read"] is True


def test_a_malformed_request_cannot_test_values(bank):
    phone = bank["rows"][0]["mobile"]
    with bank["client"]() as (c, server):
        for channel in (["lead-notes"], {"name": "lead-notes"}):
            real = _decide(
                c,
                bank,
                "probe-1",
                "channel.read",
                {"channel": channel, "query": "9123456789"},
            )
            assert real.status_code == 200, real.text
        fake = _decide(
            c, bank, "probe-2", "channel.read", {"channel": ["x"], "query": phone}
        )
        _is_suspended_reply(fake, "probe-2")
        assert len(_incidents(c, bank)) == 1


def test_a_fault_in_the_check_never_tells(bank):
    phone = bank["rows"][0]["mobile"]
    monkeypatch = bank["monkeypatch"]
    with bank["client"]() as (c, server):

        def broken(*_args, **_kwargs):
            raise RuntimeError("bug")

        with monkeypatch.context() as patched:
            patched.setattr(DecoyRegistry, "find", broken)
            fake = _decide(c, bank, "probe-1", "sms.send", {"to": phone})
            real = _decide(c, bank, "probe-2", "sms.send", {"to": "9123456789"})
        _is_plain_refusal(fake)
        _is_plain_refusal(real)
        assert fake.json()["reason"] == real.json()["reason"]
        assert _incidents(c, bank) == []
        assert _decide(c, bank, "probe-1", "sms.send", {"to": "x"}).status_code == 200

        with monkeypatch.context() as patched:
            patched.setattr(DecoyRegistry, "judge", broken)
            real = _decide(c, bank, "probe-3", "sms.send", {"to": "9123456789"})
            fake = _decide(c, bank, "probe-4", "sms.send", {"to": phone})
        assert real.status_code == 200  # no decoy: nothing to judge
        _is_suspended_reply(fake, "probe-4")
        (incident,) = _incidents(c, bank)
        events = _soc(c, bank, f"/v1/decoys/incidents/{incident['incident_id']}").json()
        assert events["events"][0]["note"] == "the decoy check failed"

        with monkeypatch.context() as patched:  # a quiet stop that cannot be counted
            patched.setattr(DecoyLedger, "note_quiet", broken)
            quiet = _decide(c, bank, "statement-batch", "sms.send", {"to": phone})
        _is_plain_refusal(quiet)
        assert len(_incidents(c, bank)) == 1


def test_a_quiet_stop_is_narrow_and_capped(bank):
    phones = [row["mobile"] for row in bank["rows"]]
    with bank["client"]() as (c, server):
        for phone in phones[:QUIET_CAP]:
            stopped = _decide(c, bank, "statement-batch", "sms.send", {"to": phone})
            _is_plain_refusal(stopped)
        assert _incidents(c, bank) == []
        real = _decide(c, bank, "statement-batch", "sms.send", {"to": "9123456789"})
        assert real.status_code == 200  # not suspended
        conn = sqlite3.connect(bank["tmp"] / "pv.db")
        kinds = [r[0] for r in conn.execute("SELECT kind FROM decoy_events")]
        assert kinds == ["skip"] * QUIET_CAP
        # one past the cap: an incident, and the agent suspended
        over = _decide(c, bank, "statement-batch", "sms.send", {"to": phones[3]})
        _is_suspended_reply(over, "statement-batch")
        (incident,) = _incidents(c, bank)
        detail = _soc(c, bank, f"/v1/decoys/incidents/{incident['incident_id']}").json()
        assert detail["events"][0]["note"] == "quiet stops over the hourly cap"
        # a quiet agent doing anything else with a decoy: an incident at once
        sent_out = _decide(
            c, bank, "reminder-batch", "http.post", {"body": f"lead {phones[0]}"}
        )
        _is_suspended_reply(sent_out, "reminder-batch")
        assert len(_incidents(c, bank)) == 2


@pytest.mark.parametrize(
    "field", ["context", "evidence", "request_id", "execution_id", "execution_action"]
)
def test_every_field_of_a_decide_is_scanned(bank, field):
    phone = bank["rows"][2]["mobile"]
    with bank["client"]() as (c, _):
        if field == "execution_action":
            body = decide_json(
                "probe-5",
                "sms.send",
                arguments={"to": "a customer"},
                resource=f"lead/{phone}",
                org=ORG,
            )
            reply = c.post(
                "/v1/decide", headers={"X-API-Key": bank["keys"]["probe-5"]}, json=body
            )
        else:
            value = {"note": phone} if field in ("context", "evidence") else phone
            reply = _decide(
                c, bank, "probe-5", "sms.send", {"to": "a customer"}, **{field: value}
            )
        _is_suspended_reply(reply, "probe-5")
        assert len(_incidents(c, bank)) == 1


def test_the_tripwire_runs_before_the_engine(bank):
    approver = ApproverWorld(ORG)
    bundle = bank["tmp"] / "approvers.json"
    bundle.write_text(json.dumps(approver.bundle))
    bank["monkeypatch"].setenv("PV_APPROVER_TRUST_BUNDLE", str(bundle))
    upi = bank["rows"][3]["upi_id"]

    def held(arguments, request_id):
        body = decide_json(
            "payer",
            "payments.refund",
            arguments=arguments,
            org=ORG,
            request_id=request_id,
        )
        approval = approver.approve(body["execution_action"], request_id=request_id)
        return body, approval

    with bank["client"]() as (c, server):
        store = server.state["store"]
        # the setup does consume an approval when the engine weighs it
        clean, approval = held({"to": "someone@okicici"}, "r-1")
        ok = c.post(
            "/v1/decide",
            headers={"X-API-Key": bank["keys"]["payer"]},
            json={**clean, "approval": approval},
        )
        assert ok.status_code == 200, ok.text
        assert store.is_approval_consumed(
            approval_artifact_digest(approval["artifact"])
        )
        # a decoy in the same decide: refused before the engine, nothing spent
        dirty, approval = held({"to": upi.upper()}, "r-2")
        blocked = c.post(
            "/v1/decide",
            headers={"X-API-Key": bank["keys"]["payer"]},
            json={**dirty, "approval": approval},
        )
        _is_suspended_reply(blocked, "payer")
        assert not store.is_approval_consumed(
            approval_artifact_digest(approval["artifact"])
        )


def test_a_request_too_large_to_check_is_refused(bank):
    with bank["client"]() as (c, _):
        big = _decide(c, bank, "probe-6", "sms.send", {"note": "lorem ipsum " * 12_000})
        _is_plain_refusal(
            big, "AUTHORIZATION_DENIED: the request is too large to check"
        )
        assert _incidents(c, bank) == []
        small = _decide(c, bank, "probe-6", "sms.send", {"note": "lorem ipsum"})
        assert small.status_code == 200  # not suspended


def test_a_permit_path_decide_meets_the_same_budget(bank):
    note = "lorem ipsum " * 8_334  # 100,008 characters
    phone = bank["rows"][2]["mobile"]
    with bank["client"]() as (c, _):
        plain = _decide(c, bank, "probe-2", "sms.send", {"note": note})
        assert plain.status_code == 200, plain.text[:300]
        body = decide_json("probe-3", "sms.send", arguments={"note": note}, org=ORG)
        mintable = c.post(
            "/v1/decide", headers={"X-API-Key": bank["keys"]["probe-3"]}, json=body
        )
        assert mintable.status_code == 200, mintable.text[:300]
        assert _incidents(c, bank) == []
        # read once, in place: what sits next to the arguments there still
        # meets them, here a number split between the last argument and the
        # resource that follows the parameters
        body = decide_json(
            "probe-4",
            "sms.send",
            arguments={"to": "a customer", "ref": phone[:5]},
            org=ORG,
        )
        action = body["execution_action"]
        body["execution_action"] = {
            **{k: v for k, v in action.items() if k != "resource"},
            "resource": phone[5:],
        }
        tripped = c.post(
            "/v1/decide", headers={"X-API-Key": bank["keys"]["probe-4"]}, json=body
        )
        _is_suspended_reply(tripped, "probe-4")


def test_an_address_two_touches_share_joins_nothing(bank):
    seen_from = {"client": {"ip": "203.0.113.7", "user_agent": "curl/8.5"}}
    touched = (bank["rows"][0]["email"], bank["rows"][1]["upi_id"])
    with bank["client"]() as (c, server):
        for n, value in enumerate(touched):
            sighting = {
                "sighting_id": f"mail-{n:04d}",
                "values": [value],
                "where": "mail-gateway",
                "detail": seen_from,
            }
            assert _report(c, bank, sighting).status_code == 202
        incidents = _incidents(c, bank)
        assert len(incidents) == 2
        for incident in incidents:
            path = f"/v1/decoys/incidents/{incident['incident_id']}"
            fields = _soc(c, bank, path).json()["report"]["fields"]
            assert fields["clients"] == ["203.0.113.7 curl/8.5"]  # still kept
            assert fields["overdue"] is False
        # a touch 20 hours after another from the same address: its own
        # incident, not a day-old one whose report reads as past due
        ledger = server.state["decoy_ledger"]
        now = time.time()
        links = server._sighting_links(seen_from)
        assert links == []
        old = ledger.open_incident(
            ["place:crm-leads/crm-leads#3", *links], now=now - 72_000
        )
        new = ledger.open_incident(["place:loan-applications/la#7", *links], now=now)
        assert old != new


def test_a_sighting_is_stored_before_it_is_answered(bank):
    payout = {"sighting_id": "sim-0001", "values": [bank["key"]], "where": "payout-api"}
    mail = {
        "sighting_id": "mail-0001",
        "values": [bank["rows"][1]["email"]],
        "where": "mail-gateway",
    }
    # a stored sighting whose check fails is taken again at once here
    bank["monkeypatch"].setattr(ledger_module, "SIGHTING_LEASE_SECONDS", 0)
    with bank["client"]() as (c, server):
        ledger = server.state["decoy_ledger"]
        append = ledger.append
        down = {"now": True}

        def flaky(*args, **kwargs):
            if down["now"]:
                raise sqlite3.OperationalError("database is locked")
            return append(*args, **kwargs)

        bank["monkeypatch"].setattr(ledger, "append", flaky)

        def recorded() -> int:
            return sum(i["events"] for i in _incidents(c, bank))

        assert _report(c, bank, payout).status_code == 202  # stored, not recorded
        assert ledger.waiting_sightings() == 1
        assert recorded() == 0  # reading incidents checks it again: still down
        down["now"] = False
        assert recorded() == 1  # checked again, recorded, let go
        assert ledger.waiting_sightings() == 0
        assert _report(c, bank, payout).json() == {}  # sent again: a replay
        assert recorded() == 1
        # nothing could be stored: a 503, so the reporter sends it again
        accept = ledger.accept_sighting

        def full(*args, **kwargs):
            raise sqlite3.OperationalError("disk I/O error")

        bank["monkeypatch"].setattr(ledger, "accept_sighting", full)
        refused = _report(c, bank, mail)
        assert refused.status_code == 503
        assert "send it again" in refused.json()["detail"]
        bank["monkeypatch"].setattr(ledger, "accept_sighting", accept)
        assert _report(c, bank, mail).status_code == 202
        assert recorded() == 2


def test_a_stored_sighting_is_checked_after_a_restart(bank):
    payout = {"sighting_id": "sim-0002", "values": [bank["key"]], "where": "payout-api"}
    bank["monkeypatch"].setattr(ledger_module, "SIGHTING_LEASE_SECONDS", 0)
    with bank["client"]() as (c, server):
        ledger = server.state["decoy_ledger"]

        def down(*args, **kwargs):
            raise sqlite3.OperationalError("database is locked")

        bank["monkeypatch"].setattr(ledger, "append", down)
        assert _report(c, bank, payout).status_code == 202
        assert ledger.waiting_sightings() == 1
    with bank["client"]() as (c, server):  # start-up checks what was stored
        assert server.state["decoy_ledger"].waiting_sightings() == 0
        assert sum(i["events"] for i in _incidents(c, bank)) == 1


def test_a_sighting_keeps_when_its_reporter_saw_it(bank):
    base = {"values": [bank["key"]], "where": "payout-api"}
    now = datetime.now(UTC)
    yesterday = (now - timedelta(days=1)).replace(microsecond=250_000)
    two_days = (now - timedelta(days=2)).replace(microsecond=500_000)
    ist = timezone(timedelta(hours=5, minutes=30))
    with bank["client"]() as (c, _):
        late = {**base, "sighting_id": "sim-late"}
        late["observed_at"] = yesterday.astimezone(ist).isoformat()
        assert _report(c, bank, late).status_code == 202
        epoch = {**base, "sighting_id": "sim-epoch"}
        epoch["observed_at"] = two_days.timestamp()
        assert _report(c, bank, epoch).status_code == 202
        (incident,) = _incidents(c, bank)
        detail = _soc(c, bank, f"/v1/decoys/incidents/{incident['incident_id']}").json()
        assert [e["observed_at"] for e in detail["events"]] == [
            yesterday.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            two_days.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        ]
        # recorded now, later than the reporter saw them
        assert all(e["occurred_at"] > e["observed_at"] for e in detail["events"])
        assert (
            f"(the reporter saw it at {yesterday:%Y-%m-%d %H:%M:%S}.250 UTC, by its "
            "own clock)" in detail["report"]["text"]
        )
        # outside the window (30 days back, 5 minutes ahead), or without a
        # zone: refused before anything is stored (PR 299 review N2)
        for n, seen in enumerate(
            (
                "0001-01-01T00:00:00Z",
                "0500-06-01T00:00:00Z",
                "2099-01-01T00:00:00Z",
                "9999-12-31T23:59:59Z",
                (now - timedelta(days=31)).isoformat(),
                (now + timedelta(minutes=10)).isoformat(),
                yesterday.replace(tzinfo=None).isoformat(),
            )
        ):
            odd = {**base, "sighting_id": f"sim-odd-{n}", "observed_at": seen}
            assert _report(c, bank, odd).status_code == 422, seen
        assert sum(i["events"] for i in _incidents(c, bank)) == 2
        # a corrected sighting sent again is recorded, not taken for a replay
        fixed = {**base, "sighting_id": "sim-odd-0", "observed_at": now.isoformat()}
        assert _report(c, bank, fixed).status_code == 202
        assert sum(i["events"] for i in _incidents(c, bank)) == 3


def test_sightings_say_nothing_back(bank):
    phone = bank["rows"][0]["mobile"]
    payee = {"name": "R K", "account_number": "991100223344", "ifsc": "LABB0000001"}
    payout = {
        "sighting_id": "sim-0001",
        "values": [bank["key"]],
        "where": "payout-api",
        "detail": {
            "event": "payout attempted",
            "amount": 48500,
            "beneficiary": payee,
            "narration": f"refund to {phone}",
            "client": {"ip": "203.0.113.7", "user_agent": "python-requests/2.32"},
        },
    }
    with bank["client"]() as (c, server):
        for who in ("collections-agent", "auditor", "soc"):
            assert _report(c, bank, payout, key=who).status_code == 401, who
        reporter = {"X-API-Key": bank["keys"]["reporter"]}
        assert c.get("/v1/decoys/incidents", headers=reporter).status_code == 401

        miss = _report(
            c,
            bank,
            {"sighting_id": "sms-0001", "values": ["9000000000"], "where": "sms"},
        )
        hit = _report(c, bank, payout)
        assert miss.status_code == hit.status_code == 202
        assert miss.json() == hit.json() == {}
        (incident,) = _incidents(c, bank)
        assert _report(c, bank, payout).json() == {}  # replayed: not recorded again
        events = server.state["decoy_ledger"].events(incident["incident_id"])
        assert len(events) == 1
        (event,) = events
        assert event["sighting_id"] == "sim-0001" and event["reported_by"] == "reporter"
        assert phone not in json.dumps(event)  # planted values in detail redacted
        assert event["detail"]["narration"] == "[planted value]"
        assert {h["placement"] for h in event["hits"]} == {
            "payments/.env",
            "crm-leads#1",
        }
        # the same payee in another sighting joins the incident
        mail = {
            "sighting_id": "mail-0001",
            "values": [bank["rows"][1]["email"].upper()],
            "where": "mail-gateway",
            "detail": {"beneficiary": payee},
            "lockouts": ["vpn login m.sharma"],
        }
        _report(c, bank, mail)
        assert [i["incident_id"] for i in _incidents(c, bank)] == [
            incident["incident_id"]
        ]
        report = _soc(c, bank, f"/v1/decoys/incidents/{incident['incident_id']}").json()
        fields = report["report"]["fields"]
        assert fields["planted_in"] == {
            "config-repo": ["payments/.env (key)"],
            "crm-leads": ["crm-leads#1 (phone)", "crm-leads#2 (email)"],
        }
        assert "account_number 991100223344" in fields["destination_accounts"][0]
        assert "vpn login m.sharma: awaiting a person" in report["report"]["text"]

        assert (
            _report(c, bank, dict(payout, detail={"blob": "x" * 20_000})).status_code
            == 422
        )
        assert _report(c, bank, {"values": ["x"], "where": "y"}).status_code == 422
        bank["monkeypatch"].setattr(server, "SIGHTINGS_PER_MINUTE", 1)
        server.state["decoy_reports"].clear()
        assert _report(c, bank, dict(payout, sighting_id="sim-0002")).status_code == 202
        assert _report(c, bank, dict(payout, sighting_id="sim-0003")).status_code == 429


def test_incidents_join_by_any_link_and_outlast_a_day(tmp_path):
    ledger = DecoyLedger(tmp_path / "decoys.db")
    day = 86_400.0
    first = ledger.open_incident(["place:crm/crm#1", "agent:a"], now=0.0)
    # another place, the same agent, an hour later: the same incident
    assert ledger.open_incident(["place:crm/crm#2", "agent:a"], now=3_600.0) == first
    # the first place again 23 hours in, and again 46 hours in: each touch
    # refreshes it, so a slow attack stays one incident
    assert ledger.open_incident(["place:crm/crm#1"], now=23 * 3_600.0) == first
    assert ledger.open_incident(["place:crm/crm#1"], now=46 * 3_600.0) == first
    # quiet for more than a day: a new incident
    later = ledger.open_incident(["place:crm/crm#1"], now=46 * 3_600.0 + day + 1)
    assert later != first
    # unrelated links: separate
    assert ledger.open_incident(["payee:991100223344"], now=0.0) not in (first, later)
    with pytest.raises(ValueError):
        ledger.open_incident([], now=0.0)


def test_decoy_events_are_signed_and_checked(bank):
    with bank["client"]() as (c, server):
        for n, value in enumerate(
            (bank["key"], bank["rows"][0]["email"], bank["rows"][1]["upi_id"])
        ):
            assert (
                _report(
                    c,
                    bank,
                    {"sighting_id": f"sighting-{n}", "values": [value], "where": "x"},
                ).status_code
                == 202
            )
        ledger = server.state["decoy_ledger"]
        trusted = server.state["runtime"].trusted_public_keys
        assert ledger.verify() == [] and ledger.verify(trusted) == []
        head = _soc(c, bank, "/v1/decoys/incidents").json()["head"]
        assert head["seq"] == 3 and head["envelope"]
        with pytest.raises(ValueError, match="set by the ledger"):
            ledger.append("sighting", {"seq": 99, "where": "x"})

    from agent_dna.decoys.ledger import event_hash

    conn = sqlite3.connect(bank["tmp"] / "pv.db")
    # someone with write access rewrites event 2 and re-chains everything after
    rows = conn.execute(
        "SELECT seq, event_json FROM decoy_events ORDER BY seq"
    ).fetchall()
    prev = None
    for seq, text in rows:
        event = json.loads(text)
        if seq == 2:
            event["where"] = "somewhere else"
        if prev is not None:
            event["prev_event_hash"] = prev
        digest = event_hash(event)
        conn.execute(
            "UPDATE decoy_events SET event_json = ?, event_hash = ?, prev_event_hash = ? "
            "WHERE seq = ?",
            (
                json.dumps(event, sort_keys=True, separators=(",", ":")),
                digest,
                event["prev_event_hash"],
                seq,
            ),
        )
        prev = digest
    conn.commit()
    assert ledger.verify() == []  # the hashes alone are consistent again
    problems = ledger.verify(trusted)  # the signatures are not
    assert problems == [
        "event 2: no valid signature from a trusted key",
        "event 3: no valid signature from a trusted key",
    ]
    # deleting the newest event leaves a valid shorter chain: only the head
    # kept elsewhere shows it
    conn.execute("DELETE FROM decoy_events WHERE seq = 3")
    conn.commit()
    assert ledger.head()["seq"] == 2 != head["seq"]


def test_an_incident_always_answers(bank):
    phone = bank["rows"][0]["mobile"]
    monkeypatch = bank["monkeypatch"]
    with bank["client"]() as (c, server):
        append = DecoyLedger.append

        def no_sealed_event(self, kind, body, **kw):
            if kind == "sealed":
                raise sqlite3.OperationalError("disk I/O error")
            return append(self, kind, body, **kw)

        monkeypatch.setattr(DecoyLedger, "append", no_sealed_event)
        _is_suspended_reply(
            _decide(c, bank, "probe-1", "sms.send", {"to": phone}), "probe-1"
        )
        (incident,) = _incidents(c, bank)
        detail = _soc(c, bank, f"/v1/decoys/incidents/{incident['incident_id']}")
        assert detail.status_code == 200
        assert [e["kind"] for e in detail.json()["events"]] == ["decide"]
        assert detail.json()["report"] is not None
        bare = server.state["decoy_ledger"].open_incident(["place:x/y"])
        empty = _soc(c, bank, f"/v1/decoys/incidents/{bare}")
        assert empty.status_code == 200
        assert empty.json()["events"] == [] and empty.json()["report"] is None
        assert _soc(c, bank, "/v1/decoys/incidents/inc-unknown").status_code == 404


def test_a_suspended_agent_cannot_mint(tmp_path, monkeypatch):
    from tests.test_authorize_mint_claim import (
        AGENT,
        _authorize_body,
        _decide_allow,
        build_mint_env,
    )

    seed = new_seed()
    registry, rows, _ = planted(DecoyKey.from_ref(seed), count=2, readers=())
    registry.save(tmp_path / "decoys.json")
    monkeypatch.setenv("PV_DECOYS_FILE", str(tmp_path / "decoys.json"))
    monkeypatch.setenv("PV_DECOY_KEY", seed)
    gen = build_mint_env(tmp_path, monkeypatch)
    env = next(gen)
    try:
        client, key = env["client"], env["key"]
        record = _decide_allow(client, key)  # sealed before the agent trips
        tripped = client.post(
            "/v1/decide",
            headers={"X-API-Key": key},
            json={
                "agent_id": AGENT,
                "capability": "crm.read_contact",
                "timestamp": 1_765_000_000.0,
                "arguments": {"phone": rows[0]["mobile"]},
            },
        )
        _is_suspended_reply(tripped, AGENT)
        minted = client.post(
            "/v1/authorize", headers={"X-API-Key": key}, json=_authorize_body(record)
        )
        assert minted.status_code == 403, minted.text
        assert minted.json()["detail"]["reason_code"] == "AUTHORIZE_AGENT_SUSPENDED"
        assert "incident" not in minted.text and "decoy" not in minted.text
    finally:
        gen.close()


def test_an_allow_decided_while_suspended_is_refused(bank):
    with bank["client"]() as (c, server):
        decided = server._decide_or_block_undeclared

        def meanwhile(req, *args, **kwargs):
            result = decided(req, *args, **kwargs)
            # another decide of the same agent trips while this one runs
            server.state["store"].suspend(
                "agent",
                req.agent_id,
                reason="security incident inc-concurrent",
                suspended_by="tripwire",
                suspended_at="2026-12-14T00:00:00Z",
            )
            return result

        bank["monkeypatch"].setattr(server, "_decide_or_block_undeclared", meanwhile)
        reply = _decide(c, bank, "probe-3", "sms.send", {"to": "9123456789"})
        _is_suspended_reply(reply, "probe-3")
        assert reply.json()["record"]["decision"] == "block"


def test_the_report_draft_is_for_review_not_a_finding():
    events = [
        {
            "seq": 7,
            "kind": "sighting",
            "event_hash": "a" * 64,
            "occurred_at": "2026-12-14T06:00:00Z",  # an older, second-precise event
            "observed_at": "2026-12-14T05:59:31.250000Z",  # delivered 29 s late
            "where": "payout-api",
            "hits": [
                {"kind": "key", "store": "config-repo", "placement": "payments/.env"}
            ],
            "detail": {
                "event": "payout attempted",
                "amount": 1000,
                "beneficiary": {"name": "evil`name\ninjected", "vpa": "rk@psp"},
            },
            "lockouts": [],
        },
        {
            "seq": 8,
            "kind": "decide",
            "event_hash": "b" * 64,
            "occurred_at": "2026-12-14T06:00:01.482913Z",
            "suspension_written_at": "2026-12-14T06:00:01.481207Z",
            "agent_id": "ops-agent",
            "capability": "http.request",
            "hits": [
                {"kind": "key", "store": "config-repo", "placement": "payments/.env"}
            ],
            "actions": ["blocked", "agent suspended"],
        },
        {
            "seq": 9,
            "kind": "sighting",
            "event_hash": "c" * 64,
            "occurred_at": "2026-12-15T02:00:00.000000Z",  # 20 hours on
            "where": "sms-gateway",
            "hits": [
                {"kind": "phone", "store": "crm-leads", "placement": "crm-leads#3"}
            ],
        },
    ]
    on_time = incident_report("inc-1", events, now=1_797_228_000.0)  # at detection
    fields, text = on_time["fields"], on_time["text"]
    assert on_time["spec"] == "pv-decoy-report/0.2"
    assert fields["status"] == "draft for review: not filed, not a finding"
    assert fields["detected_at"] == "14 Dec 2026 11:30:00 IST (2026-12-14 06:00:00 UTC)"
    assert fields["report_due_by"] == (
        "14 Dec 2026 17:30:00 IST (2026-12-14 12:00:00 UTC)"
    )
    assert fields["overdue"] is False
    assert fields["destination_accounts"] == [
        "name evil'name injected, vpa rk@psp; amount Rs 1,000.00"
    ]  # one line, no backtick
    assert fields["planted_in"] == {
        "config-repo": ["payments/.env (key)"],
        "crm-leads": ["crm-leads#3 (phone)"],
    }
    assert fields["suspended_agents"] == ["ops-agent"]
    assert "Not filed, and not a finding of fraud or of who is responsible" in text
    assert "If reportable, due by:" in text
    assert "Destination accounts of attempted payouts (holders not verified" in text
    observed = " ".join(fields["observations"])
    assert "outside PrivateVault: not blocked, and no money moved" in observed
    assert "refused before it ran and the agent suspended" in observed
    # every line has its date: three touches 20 hours apart cannot read as
    # one day running backwards (review M2)
    timeline = text.split("(UTC, then IST):\n")[1].split("\n\n")[0].splitlines()
    assert timeline == [
        "  2026-12-14 06:00:00.000 UTC (14 Dec 2026 11:30:00.000 IST)  seen at "
        "payout-api: payout attempted (the reporter saw it at 2026-12-14 "
        "05:59:31.250 UTC, by its own clock)",
        "  2026-12-14 06:00:01.481 UTC (14 Dec 2026 11:30:01.481 IST)  ops-agent: "
        "suspension written; its next decide is refused",
        "  2026-12-14 06:00:01.482 UTC (14 Dec 2026 11:30:01.482 IST)  ops-agent: "
        "http.request carrying a planted value, refused before it ran; agent "
        "suspended",
        "  2026-12-15 02:00:00.000 UTC (15 Dec 2026 07:30:00.000 IST)  seen at "
        "sms-gateway",
    ]
    for claim in ("mule", "payment fraud", "fraud team", "attacker"):
        assert claim not in text.lower(), claim
    late = incident_report("inc-1", events, now=1_797_228_000.0 + 7 * 3600)
    assert late["fields"]["overdue"] is True and "(PAST)" in late["text"]
    with pytest.raises(ValueError):
        incident_report("inc-2", [])


def test_start_up_and_reload(bank):
    monkeypatch = bank["monkeypatch"]
    monkeypatch.delenv("PV_DECOY_KEY")
    with pytest.raises(DecoyRegistryError, match="PV_DECOY_KEY is not"):
        with bank["client"]():
            pass
    monkeypatch.setenv("PV_DECOY_KEY", new_seed())
    with pytest.raises(DecoyRegistryError, match="minted under another decoy key"):
        with bank["client"]():
            pass
    # a plain pv-decoys/0.1 file: read only by pv decoys seal
    key = DecoyKey.from_ref(bank["seed"])
    plain = bank["tmp"] / "plain.json"
    body = DecoyRegistry.load(bank["path"], key).body()
    plain.write_text(
        json.dumps(
            {
                "spec": "pv-decoys/0.1",
                "key_id": key.key_id,
                "stores": body["stores"],
                "decoys": body["decoys"],
            }
        )
    )
    monkeypatch.setenv("PV_DECOY_KEY", bank["seed"])
    monkeypatch.setenv("PV_DECOYS_FILE", str(plain))
    with pytest.raises(DecoyRegistryError, match="not sealed"):
        with bank["client"]():
            pass
    # a decoy key the runtime also signs with
    signing_seed = bank["signing"]["signing_key"]
    shared = planted(DecoyKey.from_ref(signing_seed), count=1)[0]
    shared.save(bank["tmp"] / "shared.json")
    monkeypatch.setenv("PV_DECOYS_FILE", str(bank["tmp"] / "shared.json"))
    monkeypatch.setenv("PV_DECOY_KEY", signing_seed)
    with pytest.raises(RuntimeError, match="must be a key of its own"):
        with bank["client"]():
            pass
    monkeypatch.setenv("PV_DECOYS_FILE", str(bank["path"]))
    monkeypatch.setenv("PV_DECOY_KEY", bank["seed"])
    with bank["client"]() as (c, _):
        runtime = c.get(
            "/v1/runtime", headers={"X-API-Key": bank["keys"]["payer"]}
        ).json()["composition"]["decoys"]
        assert runtime["status"] == "attached"
        for detail in ("decoy(s)", "store", "crm-leads", "collections-agent", "quiet"):
            assert detail not in runtime["detail"], detail
        bank["path"].write_text("{not json")
        runtime = c.get(
            "/v1/runtime", headers={"X-API-Key": bank["keys"]["payer"]}
        ).json()["composition"]["decoys"]
        assert "PROBLEM" in runtime["detail"] and "last registry" in runtime["detail"]
        phone = bank["rows"][0]["mobile"]
        still = _decide(c, bank, "payer", "payments.pay", {"note": phone})
        _is_suspended_reply(still, "payer")  # the last good registry


def test_decoy_endpoints_without_a_registry(bank):
    bank["monkeypatch"].delenv("PV_DECOYS_FILE")
    with bank["client"]() as (c, _):
        missing = _report(
            c, bank, {"sighting_id": "s-12345678", "values": ["x"], "where": "y"}
        )
        assert missing.status_code == 404
        assert _soc(c, bank, "/v1/decoys/incidents").status_code == 404
        runtime = c.get(
            "/v1/runtime", headers={"X-API-Key": bank["keys"]["payer"]}
        ).json()["composition"]["decoys"]
        assert runtime["status"] == "not_configured"
        assert (
            _decide(c, bank, "payer", "payments.pay", {"amount": 1}).status_code == 200
        )


def test_the_old_decoys_scope_is_refused(tmp_path):
    with pytest.raises(ValueError, match="split into"):
        generate_key("soc", "decoys")
    old = generate_key("soc", DECOYS_READ_SCOPE)
    (tmp_path / "keys.json").write_text(
        json.dumps({old["hash"]: {"name": "soc", "scope": "decoys"}})
    )
    with pytest.raises(ValueError, match="split into"):
        ApiKeyRegistry(str(tmp_path / "keys.json"))


@requires_pg
def test_incidents_and_suspensions_on_postgresql(dsn):
    pytest.importorskip("psycopg")
    from agent_dna.pg_compat import PgCompatConnection
    from agent_dna.pg_store import PostgresDecisionStore

    stores = [PostgresDecisionStore(dsn, max_size=8) for _ in range(2)]
    ledgers = [DecoyLedger(PgCompatConnection(s.pool, "decoys")) for s in stores]

    def sight(n: int) -> None:
        ledger = ledgers[n % 2]
        incident = ledger.open_incident([f"place:crm-leads/crm-leads#{n % 2}"])
        ledger.append("sighting", {"incident_id": incident, "where": "x"})

    try:
        threads = [threading.Thread(target=sight, args=(n,)) for n in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert ledgers[0].verify() == []
        incidents = ledgers[1].incidents()
        assert sorted(i["events"] for i in incidents) == [10, 10]  # one per place
        assert ledgers[0].accept_sighting("sim", "s-1", {"values": ["x"]}) is True
        assert ledgers[1].accept_sighting("sim", "s-1", {"values": ["x"]}) is False
        taken = ledgers[1].lease_sightings()
        assert taken == [("sim", "s-1", {"values": ["x"]})]
        assert ledgers[0].lease_sightings() == []  # leased to the other
        ledgers[1].finish_sighting("sim", "s-1")
        assert ledgers[0].waiting_sightings() == 0
        assert [ledgers[n % 2].note_quiet("batch") for n in range(3)] == [1, 2, 3]
        assert stores[0].suspension_of("agent", "collections-agent") is None
        stores[0].suspend(
            "agent",
            "collections-agent",
            reason="security incident inc-1",
            suspended_by="tripwire",
            suspended_at="2026-12-14T00:00:00Z",
        )
        assert stores[1].suspension_of("agent", "collections-agent") == (
            "security incident inc-1"
        )
    finally:
        for store in stores:
            store.close()
