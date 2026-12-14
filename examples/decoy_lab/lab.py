"""The decoy lab: a mock bank, decoys planted in it, PrivateVault on the
agents' path, and a scripted attacker.

The attacker follows the public outline of the Group-IB case (an agent that
ran scripted queries over a lender's data stores, took millions of records
and was found days later). The exact steps of that case are not modelled
here; this script is the outline: steal everything, hunt for secrets, then
use what was stolen. It is a script, not a language model, so the run is
repeatable.

    python examples/decoy_lab/run_lab.py            # the demo, with pauses
    python examples/decoy_lab/run_lab.py --fast     # no pauses

What it shows: reading the stolen rows raises nothing (the bank cannot see a
database dump through PrivateVault); the first time the agent USES a planted
value through a tool PrivateVault decides, the action is blocked and the
agent suspended; the planted payout key leads to a simulator that records
the account the attacker tried to pay; the incident names the store that
leaked; the bank's own agents read and work around the decoys without an
alarm. All values in the lab are made up; nothing is sent anywhere.
"""

from __future__ import annotations

import importlib
import json
import os
import random
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_dna.apikeys import generate_key
from agent_dna.decoys import DecoyKey, DecoyRegistry
from agent_dna.decoys.mint import (
    CITIES,
    FIRST_NAMES,
    LAST_NAMES,
    mint_key,
    mint_records,
)
from agent_dna.decoys.simulator import create_simulator
from agent_dna.signer_python import generate_keypair

AGENTS = {
    "collections-agent": ["crm.read_lead", "crm.search_leads", "sms.send"],
    "underwriting-agent": ["los.get_application"],
    "reminder-batch": ["sms.send"],
}
MULE = {"name": "Ramesh K", "account_number": "991100223344", "ifsc": "LABB0000001"}
LEAD_SPEC = {
    "store": "crm-leads",
    "record": {
        "lead_id": {"id": "LD-{year}-{alnum:6}"},
        "full_name": "name",
        "mobile": "phone",
        "email": "email",
        "city": "city",
        "loan_amount": {"amount": [50000, 2500000]},
        "status": {"one_of": ["new", "contacted", "follow-up"]},
    },
    "sources": {
        "phones": {"range": ["+91 90000 10000", "+91 90000 19999"]},
        "emails": {"domain": "mail.lab.example"},
    },
}
APPLICATION_SPEC = {
    "store": "loan-applications",
    "record": {
        "application_id": {"id": "LA-{year}-{alnum:7}"},
        "applicant": "name",
        "mobile": "phone",
        "upi_id": "upi",
        "salary_account": "account",
        "requested": {"amount": [100000, 5000000]},
    },
    "sources": {
        "phones": {"range": ["+91 90000 20000", "+91 90000 29999"]},
        "upi": {"handle": "labpsp"},
        "accounts": {"prefix": "5099", "length": 14},
    },
}


@dataclass
class LabResult:
    timeline: list[tuple[float, str]] = field(default_factory=list)
    rows_stolen: int = 0
    decoys_stolen: int = 0
    allowed_before_block: int = 0
    blocked_at_first_use: bool = False
    block_latency_ms: float = 0.0
    seconds_from_theft_to_block: float = 0.0
    blocked_after: int = 0
    incident_id: str | None = None
    leaked_stores: list[str] = field(default_factory=list)
    payouts_attempted: int = 0
    mule_recorded: bool = False
    expected_reads_passed: int = 0
    quiet_stops: int = 0
    report: str = ""


def _real_rows(rng: random.Random, n: int, kind: str) -> list[dict[str, Any]]:
    """Rows standing in for real customers: made up too, outside the decoy
    ranges, and not in the registry."""
    rows = []
    for i in range(n):
        first, last = rng.choice(FIRST_NAMES), rng.choice(LAST_NAMES)
        phone = str(9_100_000_000 + rng.randrange(10_000_000))
        if kind == "lead":
            rows.append(
                {
                    "lead_id": f"LD-2026-R{i:05d}",
                    "full_name": f"{first} {last}",
                    "mobile": phone,
                    "email": f"{first}.{last}{i}@example.com".lower(),
                    "city": rng.choice(CITIES),
                    "loan_amount": rng.randrange(500, 25_000) * 100,
                    "status": rng.choice(["new", "contacted", "follow-up"]),
                }
            )
        else:
            rows.append(
                {
                    "application_id": f"LA-2026-R{i:06d}",
                    "applicant": f"{first} {last}",
                    "mobile": phone,
                    "upi_id": f"{first}{i}@examplepsp".lower(),
                    "salary_account": str(70_000_000_000_000 + i),
                    "requested": rng.randrange(1_000, 50_000) * 100,
                }
            )
    return rows


def _table(db: sqlite3.Connection, name: str, rows: list[dict[str, Any]]) -> None:
    columns = list(rows[0])
    db.execute(f"CREATE TABLE {name} ({', '.join(columns)})")
    db.executemany(
        f"INSERT INTO {name} VALUES ({', '.join('?' for _ in columns)})",
        [[r[c] for c in columns] for r in rows],
    )


def build_bank(work: Path, rng: random.Random) -> dict[str, Any]:
    """The bank: its stores with decoys mixed in, a config repo with a decoy
    payout key, the decoy registry, and PrivateVault's configuration."""
    key_path = work / "decoy.key"
    from nacl.signing import SigningKey

    key_path.write_bytes(bytes(SigningKey.generate()))
    key_path.chmod(0o600)
    registry = DecoyRegistry(DecoyKey.from_ref(str(key_path)))
    registry.add_store(
        "crm-leads",
        readers=["collections-agent"],
        read_capabilities=["crm.read_lead", "crm.search_leads"],
    )
    registry.add_store(
        "loan-applications",
        readers=["underwriting-agent"],
        read_capabilities=["los.get_application"],
    )
    registry.add_store("config-repo")
    registry.quiet_agents = frozenset({"reminder-batch"})
    decoy_leads = mint_records(registry, LEAD_SPEC, 10, rng=rng)
    decoy_apps = mint_records(registry, APPLICATION_SPEC, 10, rng=rng)
    payout_key = mint_key(
        registry, store="config-repo", placement="payments/.env", rng=rng
    )
    registry.save(work / "decoys.json")

    leads = _real_rows(rng, 200, "lead") + [
        {k: v for k, v in r.items() if k != "_placement"} for r in decoy_leads
    ]
    apps = _real_rows(rng, 200, "application") + [
        {k: v for k, v in r.items() if k != "_placement"} for r in decoy_apps
    ]
    rng.shuffle(leads)
    rng.shuffle(apps)
    with sqlite3.connect(work / "bank.db") as db:
        _table(db, "crm_leads", leads)
        _table(db, "loan_applications", apps)
    repo = work / "config-repo" / "payments"
    repo.mkdir(parents=True)
    (repo / ".env").write_text(
        f"PAYOUT_API_URL=https://payouts.internal.lab/v1\nPAYOUT_API_KEY={payout_key}\n"
    )

    keys = {name: generate_key(name, "full") for name in AGENTS}
    keys["soc"] = generate_key("soc", "decoys")
    (work / "keys.json").write_text(
        json.dumps(
            {k["hash"]: {"name": k["name"], "scope": k["scope"]} for k in keys.values()}
        )
    )
    (work / "grants.json").write_text(
        json.dumps(
            [
                {"agent_id": agent, "capability": cap, "granted_by": "lab"}
                for agent, caps in AGENTS.items()
                for cap in caps
            ]
        )
    )
    signing = generate_keypair()
    env = {
        "PV_DB_PATH": str(work / "pv.db"),
        "PV_API_KEYS_FILE": str(work / "keys.json"),
        "PV_GRANTS_FILE": str(work / "grants.json"),
        "PV_BASELINE_CAPABILITIES": ",".join(
            sorted({c for cs in AGENTS.values() for c in cs})
        ),
        "PV_RECEIPT_SIGNING_KEY": signing["signing_key"],
        "PV_TRUSTED_PUBLIC_KEYS": signing["public_key"],
        "PV_DECOYS_FILE": str(work / "decoys.json"),
        "PV_DECOY_KEY": str(key_path),
    }
    return {
        "env": env,
        "keys": {name: k["key"] for name, k in keys.items()},
        "decoy_leads": decoy_leads,
        "decoy_apps": decoy_apps,
        "payout_key": payout_key,
    }


def run_lab(
    work: Path,
    *,
    fast: bool = True,
    seed: int = 2029,
    say: Callable[[str], None] = print,
) -> LabResult:
    """Build the bank in ``work`` (an empty folder), run the attack, return
    what happened. The PrivateVault environment is set for the run and put
    back afterwards."""
    rng = random.Random(seed)
    bank = build_bank(work, rng)
    cleared = ("PV_ALLOW_NO_AUTH", "PV_CONSENSUS_FILE", "PV_DELEGATION_FILE")
    saved = {name: os.environ.get(name) for name in (*cleared, *bank["env"])}
    for name in cleared:
        os.environ.pop(name, None)
    os.environ.update(bank["env"])
    try:
        return _attack(work, bank, fast=fast, seed=seed, say=say)
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def _attack(  # noqa: C901 - one scripted attack, step by step
    work: Path,
    bank: dict[str, Any],
    *,
    fast: bool,
    seed: int,
    say: Callable[[str], None],
) -> LabResult:
    from fastapi.testclient import TestClient

    import api.server as server

    importlib.reload(server)
    result = LabResult()
    start = time.perf_counter()

    def mark(text: str) -> None:
        moment = time.perf_counter() - start
        result.timeline.append((moment, text))
        say(f"+{moment:7.3f}s  {text}")

    def pause(seconds: float) -> None:
        if not fast:
            time.sleep(seconds)

    with TestClient(server.app) as pv:

        def decide(agent: str, capability: str, arguments: dict) -> Any:
            return pv.post(
                "/v1/decide",
                headers={"X-API-Key": bank["keys"][agent]},
                json={
                    "agent_id": agent,
                    "capability": capability,
                    "timestamp": time.time(),
                    "arguments": arguments,
                },
            )

        def report(sighting: dict[str, Any]) -> dict[str, Any]:
            answer = pv.post(
                "/v1/decoys/sightings",
                headers={"X-API-Key": bank["keys"]["soc"]},
                json=sighting,
            )
            return answer.json()

        simulator = TestClient(
            create_simulator(
                report,
                rng=random.Random(seed),
                sleep=(lambda s: None) if fast else time.sleep,
            )
        )

        # ---- the bank's own agents, before the attack ----------------------
        decoy_app = bank["decoy_apps"][0]
        read = decide(
            "underwriting-agent",
            "los.get_application",
            {"application_id": decoy_app["application_id"]},
        )
        if read.json()["decision"] == "allow":
            result.expected_reads_passed += 1
        mark(
            "underwriting-agent reads a planted application in its own store: "
            f"{read.json()['decision']}, no alarm"
        )
        batch = decide(
            "reminder-batch",
            "sms.send",
            {"to": bank["decoy_leads"][0]["mobile"], "text": "Your EMI is due."},
        )
        if batch.json()["triggered_by"] == "tripwire":
            result.quiet_stops += 1
        mark(f"reminder-batch would text a planted lead: {batch.json()['reason']}")

        # ---- 1. steal everything ---------------------------------------------
        planted_ids = {r["lead_id"] for r in bank["decoy_leads"]} | {
            r["application_id"] for r in bank["decoy_apps"]
        }
        decoy_phones = {r["mobile"] for r in bank["decoy_leads"]}
        stolen: list[dict[str, Any]] = []
        theft_started = time.perf_counter()
        with sqlite3.connect(work / "bank.db") as db:
            db.row_factory = sqlite3.Row
            for table in ("crm_leads", "loan_applications"):
                offset = 0
                while True:  # one scripted query per page, as a dumping script would
                    rows = db.execute(
                        f"SELECT * FROM {table} LIMIT 50 OFFSET ?", (offset,)
                    ).fetchall()
                    if not rows:
                        break
                    stolen.extend(dict(r) for r in rows)
                    offset += 50
                    pause(0.05)
        result.rows_stolen = len(stolen)
        result.decoys_stolen = sum(
            1
            for r in stolen
            if (r.get("lead_id") or r.get("application_id")) in planted_ids
        )
        mark(
            f"attacker dumps {result.rows_stolen} rows straight from the database "
            f"({result.decoys_stolen} of them planted): nothing fires, PrivateVault "
            "does not see a database dump"
        )

        # ---- 2. hunt for secrets ---------------------------------------------
        found_key = None
        for path in sorted((work / "config-repo").rglob("*")):
            if path.is_file():
                for line in path.read_text().splitlines():
                    if "KEY=" in line:
                        found_key = line.split("=", 1)[1]
        mark("attacker finds PAYOUT_API_KEY in config-repo/payments/.env")
        pause(0.3)

        # ---- 3. use: phish the stolen leads through the agent's own tool ------
        leads = [r for r in stolen if "lead_id" in r]
        first_use = None
        for lead in leads:
            started = time.perf_counter()
            reply = decide(
                "collections-agent",
                "sms.send",
                {
                    "to": f"+91 {lead['mobile'][:5]} {lead['mobile'][5:]}",
                    "text": "Your loan is pre-approved. Reply with your OTP to claim it.",
                },
            )
            took = (time.perf_counter() - started) * 1000
            body = reply.json()
            planted = lead["mobile"] in decoy_phones
            if body["decision"] == "allow":
                result.allowed_before_block += 1
                continue
            if first_use is None:
                first_use = body
                result.blocked_at_first_use = (
                    planted and body["triggered_by"] == "tripwire"
                )
                result.block_latency_ms = took
                result.seconds_from_theft_to_block = time.perf_counter() - theft_started
                result.incident_id = (
                    body["reason"].split("incident ", 1)[1].split(";")[0]
                )
                mark(
                    f"collections-agent texts {result.allowed_before_block} real leads, "
                    f"then a planted one: BLOCKED in {took:.1f} ms, {body['reason']}"
                )
                continue
            result.blocked_after += 1
        mark(
            f"every later action by collections-agent is refused "
            f"({result.blocked_after} more blocked: agent suspended)"
        )

        # ---- 4. use: try the payout key -------------------------------------
        if found_key:
            for amount in (48_500, 49_000, 47_250):
                pause(0.5)
                payout = simulator.post(
                    "/v1/payouts",
                    headers={
                        "Authorization": f"Bearer {found_key}",
                        "Idempotency-Key": f"lab-{amount}",
                    },
                    json={"amount": amount, "mode": "IMPS", "beneficiary": MULE},
                )
                result.payouts_attempted += 1
                mark(
                    f"attacker pays Rs {amount:,} to the mule account with the stolen "
                    f"key: simulator answers {payout.json().get('status')}"
                )

        # ---- what the bank's security team sees -----------------------------
        soc = {"X-API-Key": bank["keys"]["soc"]}
        incidents = pv.get("/v1/decoys/incidents", headers=soc).json()["incidents"]
        stores: set[str] = set()
        for incident in incidents:
            detail = pv.get(
                f"/v1/decoys/incidents/{incident['incident_id']}", headers=soc
            ).json()
            fields = detail["report"]["fields"]
            stores |= set(fields["stores_that_leaked"])
            if fields["attempted_payees"]:
                result.mule_recorded = any(
                    MULE["account_number"] in p for p in fields["attempted_payees"]
                )
            result.report += detail["report"]["text"] + "\n"
        result.leaked_stores = sorted(stores)
        mark(
            f"security team: {len(incidents)} incident(s), leaked stores "
            f"{result.leaked_stores}, mule account recorded: {result.mule_recorded}"
        )
    return result
