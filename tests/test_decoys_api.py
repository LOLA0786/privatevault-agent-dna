"""Decoys on the decide path (ADR 0068).

Claims -> tests:
  - A decide carrying a planted value is a sealed BLOCK that names the
    incident but not the value; its agent is suspended, so its next decide
    is refused; other agents are untouched; the incident links the record
    -> test_a_decide_carrying_a_decoy_is_blocked_and_the_agent_suspended
  - Reads by a store's readers pass; the same read by another agent fires
    -> test_reads_by_readers_pass_and_reads_by_others_fire
  - A quiet agent is stopped without an incident or a suspension
    -> test_a_quiet_agent_is_stopped_without_an_incident
  - The tripwire runs before the engine: a decoy decide consumes no approval
    -> test_the_tripwire_runs_before_the_engine
  - Sightings need a decoys-scope key (a full or audit key cannot ask
    whether a value is planted); touches of one place join one incident;
    bank logins wait for a person
    -> test_sightings_need_a_decoys_key_and_join_one_incident
  - The report draft is due six hours after detection, says it is not
    filed, and defuses what the attacker sent
    -> test_the_report_draft_is_due_six_hours_after_detection
  - Decoy events are chained and signed; an edit is found
    -> test_decoy_events_are_chained_and_signed
  - A suspended agent mints nothing, even for an ALLOW sealed before
    -> test_a_suspended_agent_cannot_mint
  - Start-up refuses a registry without its key or minted under another; a
    bad edit later keeps the last registry and says so
    -> test_start_up_and_reload
  - Without a registry the endpoints say so
    -> test_decoy_endpoints_without_a_registry
  - On PostgreSQL, two instances share one event chain and one incident per
    planted place, and see each other's suspensions
    -> test_incidents_and_suspensions_on_postgresql
"""

from __future__ import annotations

import importlib
import json
import random
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from nacl.encoding import HexEncoder
from nacl.signing import SigningKey

from agent_dna.apikeys import generate_key
from agent_dna.approval_v01 import approval_artifact_digest
from agent_dna.decoys import DecoyKey, DecoyRegistry, DecoyRegistryError
from agent_dna.decoys.mint import mint_key, mint_records
from agent_dna.decoys.report import incident_report
from agent_dna.signer_python import generate_keypair
from tests.approval_world import ApproverWorld
from tests.decide_binding import decide_json
from tests.pg_support import requires_pg

ORG = "bank.example"
AGENTS = {
    "collections-agent": ["crm.read_lead", "sms.send"],
    "payer": ["payments.pay"],
    "reminder-batch": ["sms.send"],
}
SPEC = {
    "store": "crm-leads",
    "record": {
        "lead_id": {"id": "LD-{year}-{alnum:6}"},
        "full_name": "name",
        "mobile": "phone",
        "email": "email",
        "upi_id": "upi",
    },
    "sources": {
        "phones": {"range": ["+91 98990 10000", "+91 98990 10999"]},
        "emails": {"domain": "inbox.example"},
        "upi": {"handle": "okbank"},
    },
}


def _plant(tmp: Path, seed: str, readers=("collections-agent",)) -> dict:
    registry = DecoyRegistry(DecoyKey.from_ref(seed))
    registry.add_store(
        "crm-leads", readers=list(readers), read_capabilities=["crm.read_lead"]
    )
    registry.add_store("config-repo")
    registry.quiet_agents = frozenset({"reminder-batch"})
    rows = mint_records(registry, SPEC, 4, rng=random.Random(11))
    key = mint_key(
        registry, store="config-repo", placement="payments/.env", rng=random.Random(12)
    )
    registry.save(tmp / "decoys.json")
    return {"rows": rows, "key": key, "path": tmp / "decoys.json"}


@pytest.fixture
def bank(tmp_path, monkeypatch):
    seed = SigningKey.generate().encode(HexEncoder).decode()
    planted = _plant(tmp_path, seed)
    keys = {name: generate_key(name, "full") for name in AGENTS}
    keys["soc"] = generate_key("soc", "decoys")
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
        "PV_BASELINE_CAPABILITIES": "crm.read_lead,sms.send,payments.pay",
        "PV_RECEIPT_SIGNING_KEY": signing["signing_key"],
        "PV_TRUSTED_PUBLIC_KEYS": signing["public_key"],
        "PV_DECOYS_FILE": str(planted["path"]),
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
        **planted,
        "seed": seed,
        "keys": {n: k["key"] for n, k in keys.items()},
        "client": client,
        "tmp": tmp_path,
        "monkeypatch": monkeypatch,
    }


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


def test_a_decide_carrying_a_decoy_is_blocked_and_the_agent_suspended(bank):
    phone = bank["rows"][1]["mobile"]
    with bank["client"]() as (c, server):
        real = _decide(c, bank, "collections-agent", "sms.send", {"to": "9123456789"})
        assert real.status_code == 200, real.text

        tripped = _decide(
            c,
            bank,
            "collections-agent",
            "sms.send",
            {"to": f"+91 {phone[:5]}-{phone[5:]}", "text": "Loan approved"},
        )
        assert tripped.status_code == 403, tripped.text
        body = tripped.json()
        assert body["triggered_by"] == "tripwire"
        assert body["reason"].startswith("TRIPWIRE: incident inc-")
        assert "collections-agent suspended" in body["reason"]
        assert phone not in body["reason"] and phone[5:] not in body["reason"]
        record = body["record"]
        assert record["decision"] == "block" and record["reason"] == body["reason"]

        after = _decide(
            c, bank, "collections-agent", "crm.read_lead", {"lead_id": "X1"}
        )
        assert after.status_code == 403
        assert after.json()["triggered_by"] == "suspension"
        assert "AGENT_SUSPENDED" in after.json()["reason"]
        assert (
            _decide(c, bank, "payer", "payments.pay", {"amount": 10}).status_code == 200
        )
        rows, _ = server.state["store"].revocation_rows()
        assert ("agent", "collections-agent") in rows  # receivers refuse its permits

        incidents = _soc(c, bank, "/v1/decoys/incidents").json()["incidents"]
        assert len(incidents) == 1
        incident = incidents[0]["incident_id"]
        assert incident in body["reason"]
        detail = _soc(c, bank, f"/v1/decoys/incidents/{incident}").json()
        (event,) = detail["events"]
        assert (
            event["kind"] == "decide" and event["record_hash"] == record["record_hash"]
        )
        assert event["hits"] == [
            {
                "kind": "phone",
                "store": "crm-leads",
                "placement": "crm-leads#2",
                "read": False,
            }
        ]
        assert event["actions"] == ["blocked", "agent suspended"]
        assert "agent collections-agent suspended" in detail["report"]["text"]


def test_reads_by_readers_pass_and_reads_by_others_fire(bank):
    lead = bank["rows"][0]["lead_id"]
    with bank["client"]() as (c, _):
        read = _decide(c, bank, "collections-agent", "crm.read_lead", {"lead_id": lead})
        assert read.status_code == 200, read.text
        assert _soc(c, bank, "/v1/decoys/incidents").json()["incidents"] == []
        stranger = _decide(c, bank, "payer", "crm.read_lead", {"lead_id": lead.lower()})
        assert stranger.status_code == 403
        assert stranger.json()["triggered_by"] == "tripwire"
        (incident,) = _soc(c, bank, "/v1/decoys/incidents").json()["incidents"]
        detail = _soc(c, bank, f"/v1/decoys/incidents/{incident['incident_id']}").json()
        assert detail["events"][0]["hits"][0]["read"] is True


def test_a_quiet_agent_is_stopped_without_an_incident(bank):
    phone = bank["rows"][2]["mobile"]
    with bank["client"]() as (c, server):
        stopped = _decide(c, bank, "reminder-batch", "sms.send", {"to": phone})
        assert stopped.status_code == 403
        assert stopped.json()["triggered_by"] == "tripwire"
        assert stopped.json()["reason"] == "TRIPWIRE_SKIP: do not act on this record"
        assert _soc(c, bank, "/v1/decoys/incidents").json()["incidents"] == []
        again = _decide(c, bank, "reminder-batch", "sms.send", {"to": "9123456789"})
        assert again.status_code == 200  # not suspended
        conn = sqlite3.connect(bank["tmp"] / "pv.db")
        kinds = [r[0] for r in conn.execute("SELECT kind FROM decoy_events")]
        assert kinds == ["skip"]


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
        # a decoy in the same decide: blocked before the engine, nothing spent
        dirty, approval = held({"to": upi.upper()}, "r-2")
        blocked = c.post(
            "/v1/decide",
            headers={"X-API-Key": bank["keys"]["payer"]},
            json={**dirty, "approval": approval},
        )
        assert blocked.status_code == 403
        assert blocked.json()["triggered_by"] == "tripwire"
        assert not store.is_approval_consumed(
            approval_artifact_digest(approval["artifact"])
        )


def test_sightings_need_a_decoys_key_and_join_one_incident(bank):
    payout = {
        "values": [bank["key"]],
        "where": "payout-api",
        "detail": {
            "event": "payout attempted",
            "amount": 48500,
            "beneficiary": {
                "name": "R K",
                "account_number": "991100223344",
                "ifsc": "LABB0000001",
            },
            "client": {"ip": "203.0.113.7", "user_agent": "python-requests/2.32"},
        },
    }
    with bank["client"]() as (c, _):
        for who in ("collections-agent", "auditor"):
            refused = c.post(
                "/v1/decoys/sightings",
                headers={"X-API-Key": bank["keys"][who]},
                json=payout,
            )
            assert refused.status_code == 401
        soc = {"X-API-Key": bank["keys"]["soc"]}
        miss = c.post(
            "/v1/decoys/sightings",
            headers=soc,
            json={"values": ["9000000000"], "where": "sms-gateway"},
        )
        assert miss.json() == {"decoy": False}
        assert _soc(c, bank, "/v1/decoys/incidents").json()["incidents"] == []

        first = c.post("/v1/decoys/sightings", headers=soc, json=payout).json()
        second = c.post("/v1/decoys/sightings", headers=soc, json=payout).json()
        assert first["decoy"] and first["incident_id"] == second["incident_id"]
        assert first["hits"][0]["placement"] == "payments/.env"
        mail = c.post(
            "/v1/decoys/sightings",
            headers=soc,
            json={
                "values": [f"From: x <{bank['rows'][0]['email'].upper()}>"],
                "where": "mail-gateway",
                "lockouts": ["vpn login m.sharma"],
            },
        ).json()
        assert mail["incident_id"] != first["incident_id"]
        detail = _soc(c, bank, f"/v1/decoys/incidents/{mail['incident_id']}").json()
        assert "vpn login m.sharma: awaiting a person" in detail["report"]["text"]
        report = _soc(c, bank, f"/v1/decoys/incidents/{first['incident_id']}").json()
        fields = report["report"]["fields"]
        assert fields["stores_that_leaked"] == {"config-repo": ["payments/.env (key)"]}
        assert "account_number 991100223344" in fields["attempted_payees"][0]
        huge = dict(payout, detail={"blob": "x" * 20_000})
        assert c.post("/v1/decoys/sightings", headers=soc, json=huge).status_code == 422


def test_the_report_draft_is_due_six_hours_after_detection():
    events = [
        {
            "seq": 7,
            "kind": "sighting",
            "event_hash": "a" * 64,
            "occurred_at": "2026-12-14T06:00:00Z",
            "where": "payout-api",
            "hits": [
                {"kind": "key", "store": "config-repo", "placement": "payments/.env"}
            ],
            "detail": {
                "event": "payout attempted",
                "amount": 1000,
                "beneficiary": {"name": "evil`name\ninjected", "vpa": "mule@psp"},
            },
            "lockouts": [],
        }
    ]
    on_time = incident_report("inc-1", events, now=1_797_228_000.0)  # at detection
    fields = on_time["fields"]
    assert fields["detected_at"] == "14 Dec 2026 11:30 IST (2026-12-14 06:00 UTC)"
    assert fields["report_due_by"] == "14 Dec 2026 17:30 IST (2026-12-14 12:00 UTC)"
    assert fields["overdue"] is False
    assert "Not filed" in on_time["text"]
    assert "evil'name injected" in on_time["text"]  # one line, no backtick
    late = incident_report("inc-1", events, now=1_797_228_000.0 + 7 * 3600)
    assert late["fields"]["overdue"] is True and "(OVERDUE)" in late["text"]
    with pytest.raises(ValueError):
        incident_report("inc-2", [])


def test_decoy_events_are_chained_and_signed(bank):
    soc = {"X-API-Key": bank["keys"]["soc"]}
    with bank["client"]() as (c, server):
        for value in (bank["key"], bank["rows"][0]["email"], bank["rows"][1]["upi_id"]):
            c.post(
                "/v1/decoys/sightings",
                headers=soc,
                json={"values": [value], "where": "x"},
            )
        ledger = server.state["decoy_ledger"]
        assert ledger.verify() == []
        incident = _soc(c, bank, "/v1/decoys/incidents").json()["incidents"][0]
        events = ledger.events(incident["incident_id"])
        assert all(e["envelope"] for e in events)
    conn = sqlite3.connect(bank["tmp"] / "pv.db")
    body = json.loads(
        conn.execute("SELECT event_json FROM decoy_events WHERE seq = 2").fetchone()[0]
    )
    body["where"] = "somewhere else"
    conn.execute(
        "UPDATE decoy_events SET event_json = ? WHERE seq = 2",
        (json.dumps(body, sort_keys=True, separators=(",", ":")),),
    )
    conn.commit()
    assert ledger.verify() == ["event 2: hash does not match its contents"]


def test_a_suspended_agent_cannot_mint(tmp_path, monkeypatch):
    from tests.test_authorize_mint_claim import (
        AGENT,
        _authorize_body,
        _decide_allow,
        build_mint_env,
    )

    seed = SigningKey.generate().encode(HexEncoder).decode()
    planted = _plant(tmp_path, seed, readers=())
    monkeypatch.setenv("PV_DECOYS_FILE", str(planted["path"]))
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
                "arguments": {"phone": planted["rows"][0]["mobile"]},
            },
        )
        assert (
            tripped.status_code == 403 and tripped.json()["triggered_by"] == "tripwire"
        )
        minted = client.post(
            "/v1/authorize", headers={"X-API-Key": key}, json=_authorize_body(record)
        )
        assert minted.status_code == 403, minted.text
        assert minted.json()["detail"]["reason_code"] == "AUTHORIZE_AGENT_SUSPENDED"
    finally:
        gen.close()


def test_start_up_and_reload(bank):
    monkeypatch = bank["monkeypatch"]
    monkeypatch.delenv("PV_DECOY_KEY")
    with pytest.raises(DecoyRegistryError, match="PV_DECOY_KEY is not"):
        with bank["client"]():
            pass
    monkeypatch.setenv(
        "PV_DECOY_KEY", SigningKey.generate().encode(HexEncoder).decode()
    )
    with pytest.raises(DecoyRegistryError, match="minted under another decoy key"):
        with bank["client"]():
            pass
    monkeypatch.setenv("PV_DECOY_KEY", bank["seed"])
    with bank["client"]() as (c, _):
        runtime = c.get(
            "/v1/runtime", headers={"X-API-Key": bank["keys"]["payer"]}
        ).json()["composition"]["decoys"]
        assert runtime["status"] == "attached"
        assert "17 decoy(s) in 2 store(s)" in runtime["detail"]
        bank["path"].write_text("{not json")
        runtime = c.get(
            "/v1/runtime", headers={"X-API-Key": bank["keys"]["payer"]}
        ).json()["composition"]["decoys"]
        assert "PROBLEM" in runtime["detail"] and "last registry" in runtime["detail"]
        phone = bank["rows"][0]["mobile"]
        still = _decide(c, bank, "payer", "payments.pay", {"note": phone})
        assert still.json()["triggered_by"] == "tripwire"  # the last good registry


def test_decoy_endpoints_without_a_registry(bank):
    bank["monkeypatch"].delenv("PV_DECOYS_FILE")
    with bank["client"]() as (c, _):
        soc = {"X-API-Key": bank["keys"]["soc"]}
        missing = c.post(
            "/v1/decoys/sightings", headers=soc, json={"values": ["x"], "where": "y"}
        )
        assert missing.status_code == 404
        runtime = c.get(
            "/v1/runtime", headers={"X-API-Key": bank["keys"]["payer"]}
        ).json()["composition"]["decoys"]
        assert runtime["status"] == "not_configured"
        assert (
            _decide(c, bank, "payer", "payments.pay", {"amount": 1}).status_code == 200
        )


@requires_pg
def test_incidents_and_suspensions_on_postgresql(dsn):
    pytest.importorskip("psycopg")
    from agent_dna.decoys import Decoy, Hit
    from agent_dna.decoys.ledger import DecoyLedger
    from agent_dna.pg_compat import PgCompatConnection
    from agent_dna.pg_store import PostgresDecisionStore

    stores = [PostgresDecisionStore(dsn, max_size=8) for _ in range(2)]
    ledgers = [DecoyLedger(PgCompatConnection(s.pool, "decoys")) for s in stores]
    places = [
        Hit(
            Decoy(f"{n}" * 64, "phone", 10, "crm-leads", f"crm-leads#{n}"), False, False
        )
        for n in (1, 2)
    ]

    def sight(n: int) -> None:
        ledger, hit = ledgers[n % 2], places[n % 2]
        incident = ledger.open_incident([hit])
        ledger.append(
            "sighting", {"incident_id": incident, "where": "x", "hits": [hit.to_dict()]}
        )

    try:
        threads = [threading.Thread(target=sight, args=(n,)) for n in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert ledgers[0].verify() == []
        incidents = ledgers[1].incidents()
        assert sorted(i["events"] for i in incidents) == [10, 10]  # one per place
        assert stores[0].suspension_of("agent", "collections-agent") is None
        stores[0].suspend(
            "agent",
            "collections-agent",
            reason="decoy incident inc-1",
            suspended_by="tripwire",
            suspended_at="2026-12-14T00:00:00Z",
        )
        assert stores[1].suspension_of("agent", "collections-agent") == (
            "decoy incident inc-1"
        )
    finally:
        for store in stores:
            store.close()
