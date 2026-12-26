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

The planted rows are drawn the way the bank's real rows are: the same
names, cities, email and UPI formats and domains, IDs and account numbers
from gaps in the real sequences, phone numbers the bank holds that look
like anyone's. An attacker that filters out rows that look unusual before
using them does no better than chance (``filtering_attacker``), measured
on 2,000 real and 100 planted rows per store (``blend_in``); the same
attacker picks out fakes that are drawn differently.

What it shows, as separate events with separate responses:

* dumping the database and reading the key file: no event. PrivateVault
  does not see a database dump or a file read it does not decide;
* using a planted value in a tool call the agent asks PrivateVault to
  decide (``POST /v1/decide``): the call is refused before it runs and the
  agent is suspended in the same request, with the reply any suspended
  agent gets;
* using the planted payout key directly against the payout API, outside
  PrivateVault: not blocked. The payout simulator answers like a real API,
  moves no money (it holds none) and records the destination account;
* the bank's own agents reading and working around the decoys: no alarm.

``payout_demo.py`` shows one attempted payout through PrivateVault on its
own, with the time of every step. All values in the lab are made up;
nothing is sent anywhere.
"""

from __future__ import annotations

import importlib
import json
import math
import os
import random
import re
import secrets
import sqlite3
import time
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from agent_dna.apikeys import DECOYS_READ_SCOPE, DECOYS_REPORT_SCOPE, generate_key
from agent_dna.decoys import DecoyKey, DecoyRegistry
from agent_dna.decoys.mint import local_part, mint_key, mint_records
from agent_dna.decoys.simulator import (
    REFUSED_FOR_GOOD,
    KeyFile,
    SightingRefusedError,
    create_simulator,
)
from agent_dna.signer_python import generate_keypair

AGENTS = {
    "collections-agent": ["crm.read_lead", "crm.search_leads", "sms.send"],
    "underwriting-agent": ["los.get_application"],
    "reminder-batch": ["sms.send"],
    "ops-agent": ["http.request"],  # payout_demo.py: its HTTP tool, decided
}
# The account the attempted payouts name. Made up; in a real incident, who
# holds it is for the bank to establish.
DESTINATION = {
    "name": "Ramesh K",
    "account_number": "991100223344",
    "ifsc": "LABB0000001",
}

# The bank's own customers, as a sample the decoys are drawn from too.
FIRST = (
    "Aarav", "Aditi", "Akash", "Amrita", "Ananya", "Anil", "Arjun", "Ayesha",
    "Bhavna", "Chirag", "Deepak", "Divya", "Farhan", "Gaurav", "Geeta", "Harish",
    "Imran", "Isha", "Jaspreet", "Kabir", "Kavya", "Kiran", "Lakshmi", "Manoj",
    "Meera", "Mohit", "Nandini", "Neha", "Nikhil", "Pooja", "Pradeep", "Priya",
    "Rahul", "Rajesh", "Ritika", "Rohan", "Sakshi", "Sandeep", "Shreya", "Suresh",
)  # fmt: skip
LAST = (
    "Agarwal", "Bhatt", "Chatterjee", "Das", "Desai", "Fernandes", "Ghosh", "Gupta",
    "Iyer", "Jain", "Joshi", "Kapoor", "Khan", "Kulkarni", "Kumar", "Mehta",
    "Menon", "Mishra", "Nair", "Pandey", "Patel", "Pillai", "Rao", "Reddy",
    "Saxena", "Shah", "Sharma", "Shetty", "Singh", "Somvanshi", "Thakur", "Verma",
)  # fmt: skip
CITIES = (
    "Ahmedabad", "Bengaluru", "Bhopal", "Chennai", "Coimbatore", "Delhi",
    "Hyderabad", "Indore", "Jaipur", "Kochi", "Kolkata", "Lucknow", "Mumbai",
    "Nagpur", "Patna", "Pune", "Surat", "Vadodara",
)  # fmt: skip
EMAIL_DOMAINS = ("mail.lab.example", "inbox.lab.example", "post.lab.example")
EMAIL_FORMATS = (
    "{first}.{last}{digits:2}",
    "{first}{last}",
    "{f}{last}{year2}",
    "{first}_{l}{digits:3}",
    "{first}{digits:4}",
)
UPI_HANDLES = ("labpsp", "okexample", "paylab")
UPI_FORMATS = ("{first}{l}{digits:2}", "{mobile}", "{first}.{last}")
BRANCHES = ("5099", "5107", "5124", "5133", "5150", "5162", "5178", "5191")
STATUSES = ("new", "contacted", "follow-up")
APPLIED = (date(2025, 1, 1), date(2026, 11, 30))


@dataclass
class LabResult:
    timeline: list[tuple[float, str]] = field(default_factory=list)
    rows_stolen: int = 0
    decoys_stolen: int = 0
    planted_leads_stolen: int = 0
    filtered_decoys_kept: int = 0
    # The filtering attacker's AUC per store on 2,000 real and 100 planted
    # rows (``blend_in``), well and badly planted, and the band a filter that
    # cannot tell them apart lands in at that size (0.50 plus or minus it).
    blend_in_auc: dict[str, float] = field(default_factory=dict)
    badly_planted_auc: dict[str, float] = field(default_factory=dict)
    coin_flip_band: float = 0.0
    allowed_before_block: int = 0
    blocked_at_first_use: bool = False
    block_latency_ms: float = 0.0
    blocked_after: int = 0
    incident_id: str | None = None
    leaked_stores: list[str] = field(default_factory=list)
    payouts_attempted: int = 0
    destination_recorded: bool = False
    expected_reads_passed: int = 0
    quiet_stops: int = 0
    replies_named_the_trap: bool = False
    report: str = ""


# ---- the bank's data, real and planted, drawn the same way -------------------


def _person(rng: random.Random) -> dict[str, str]:
    first, last = rng.choice(FIRST), rng.choice(LAST)
    return {
        "name": f"{first} {last}",
        "first": first.lower(),
        "last": last.lower(),
        "f": first[0].lower(),
        "l": last[0].lower(),
    }


def _phone(rng: random.Random) -> str:
    return str(rng.choice("6789")) + "".join(rng.choice("0123456789") for _ in range(9))


def _day(rng: random.Random) -> str:
    start, end = APPLIED
    return (start + timedelta(days=rng.randint(0, (end - start).days))).isoformat()


def _address(rng: random.Random, formats, places, person) -> str:
    return (
        local_part(rng.choice(formats), rng, person).lower() + "@" + rng.choice(places)
    )


def _real_lead(rng: random.Random, lead_id: str) -> dict[str, Any]:
    person = _person(rng)
    return {
        "lead_id": lead_id,
        "full_name": person["name"],
        "mobile": _phone(rng),
        "email": _address(rng, EMAIL_FORMATS, EMAIL_DOMAINS, person),
        "city": rng.choice(CITIES),
        "loan_amount": rng.randrange(500, 25_001) * 100,
        "status": rng.choice(STATUSES),
        "applied_on": _day(rng),
    }


def _real_application(
    rng: random.Random, application_id: str, account: str
) -> dict[str, Any]:
    person = _person(rng)
    person["mobile"] = _phone(rng)
    return {
        "application_id": application_id,
        "applicant": person["name"],
        "mobile": person["mobile"],
        "upi_id": _address(rng, UPI_FORMATS, UPI_HANDLES, person),
        "salary_account": account,
        "requested": rng.randrange(1_000, 50_001) * 100,
        "applied_on": _day(rng),
    }


def _spec(store: str, gaps: dict[str, list[str]], phones: list[str]) -> dict[str, Any]:
    sources: dict[str, Any] = {
        "names": {"first": list(FIRST), "last": list(LAST)},
        "cities": list(CITIES),
        "phones": {"pool": phones, "owned": True},
        "emails": {
            "formats": list(EMAIL_FORMATS),
            "domains": list(EMAIL_DOMAINS),
            "owned": True,
        },
        "upi": {
            "formats": list(UPI_FORMATS),
            "handles": list(UPI_HANDLES),
            "owned": True,
        },
    }
    dated = {"date": [d.isoformat() for d in APPLIED]}
    if store == "crm-leads":
        record: dict[str, Any] = {
            "lead_id": {"id": {"pool": gaps["ids"]}},
            "full_name": "name",
            "mobile": "phone",
            "email": "email",
            "city": "city",
            "loan_amount": {"amount": [50_000, 2_500_000]},
            "status": {"one_of": list(STATUSES)},
            "applied_on": dated,
        }
    else:
        record = {
            "application_id": {"id": {"pool": gaps["ids"]}},
            "applicant": "name",
            "mobile": "phone",
            "upi_id": "upi",
            "salary_account": "account",
            "requested": {"amount": [100_000, 5_000_000]},
            "applied_on": dated,
        }
        sources["accounts"] = {"pool": gaps["accounts"], "reserved": True}
    return {"store": store, "record": record, "sources": sources}


def plant_store(
    registry: DecoyRegistry,
    rng: random.Random,
    store: str,
    *,
    real: int,
    planted: int,
    well: bool = True,
) -> tuple[list[dict[str, Any]], set[str]]:
    """A store's rows, real and planted mixed, and the planted rows' IDs.

    The planted rows take gaps in the store's own ID and account sequences
    and phone numbers the bank holds. With ``well=False`` they are drawn the
    way a careless operator would (one ID shape and one mail domain of
    their own, one block of numbers): what ``filtering_attacker`` sees
    through."""
    total = real + planted
    gap_at = set(rng.sample(range(total), planted))
    prefix = "LD" if store == "crm-leads" else "LA"
    ids = [f"{prefix}{1_004_000 + n:07d}" for n in range(total)]
    accounts = [
        f"{BRANCHES[n % len(BRANCHES)]}{3_200_000_000 + n // len(BRANCHES):010d}"
        for n in range(total)
    ]
    gaps = {
        "ids": [ids[n] for n in sorted(gap_at)],
        "accounts": [accounts[n] for n in sorted(gap_at)],
    }
    phones = [_phone(rng) for _ in range(planted * 3)]
    spec = _spec(store, gaps, phones)
    if not well:
        spec["record"][next(iter(spec["record"]))] = {
            "id": prefix + "-{year}-{alnum:6}"
        }
        spec["sources"]["emails"] = {
            "formats": ["{first}.{last}{digits:2}"],
            "domains": ["decoys.lab.example"],
            "owned": True,
        }
        spec["sources"]["phones"] = {
            "ranges": [["+91 90000 10000", "+91 90000 19999"]],
            "owned": True,
        }
    minted = {
        str(next(iter(row.values()))): {
            k: v for k, v in row.items() if k != "_placement"
        }
        for row in mint_records(registry, spec, planted, rng=rng)
    }
    planted_ids = set(minted)
    # A customer's account number has nothing to do with where its row sits.
    unused = [accounts[n] for n in range(total) if n not in gap_at]
    rng.shuffle(unused)
    rows = []
    for n in range(total):
        if n in gap_at:  # the planted row whose ID fills this gap, in order
            rows.append(minted.pop(ids[n], None) or minted.pop(next(iter(minted))))
        elif store == "crm-leads":
            rows.append(_real_lead(rng, ids[n]))
        else:
            rows.append(_real_application(rng, ids[n], unused.pop()))
    return rows, planted_ids


# ---- the attacker that filters ----------------------------------------------


def _shape(text: Any) -> str:
    return re.sub(r"[a-z]", "a", re.sub(r"[A-Z]", "A", re.sub(r"\d", "9", str(text))))


def _features(row: dict[str, Any], numbers: set[int]) -> list[str]:
    ident = str(next(iter(row.values())))
    digits = re.sub(r"\D", "", ident)
    seq = int(digits) if digits else -1
    contact = str(row.get("email") or row.get("upi_id") or "")
    local, _, place = contact.partition("@")
    first, _, last = str(row.get("full_name") or row.get("applicant") or "").partition(
        " "
    )
    year = re.search(r"(20\d\d)", ident)
    return [
        f"id-shape {_shape(ident)}",
        f"neighbours {(seq - 1 in numbers) + (seq + 1 in numbers)}",
        f"id-year-matches {bool(year) and year.group(1) == str(row.get('applied_on'))[:4]}",
        f"domain {place}",
        f"local-shape {_shape(local)}",
        f"phone-6 {str(row.get('mobile'))[:6]}",
        f"account-4 {str(row.get('salary_account', ''))[:4]}",
        f"first {first}",
        f"last {last}",
        f"city {row.get('city', '')}",
    ]


def filtering_attacker(rows: Sequence[dict[str, Any]]) -> list[float]:
    """How unusual each row looks: the sum, over a row's formats, prefixes
    and neighbours, of how rare its value is among all the rows. An attacker
    leaves the most unusual rows alone."""
    numbers = set()
    for row in rows:
        digits = re.sub(r"\D", "", str(next(iter(row.values()))))
        if digits:
            numbers.add(int(digits))
    features = [_features(row, numbers) for row in rows]
    counts = Counter(f for row in features for f in row)
    total = len(rows)
    return [sum(-math.log(counts[f] / total) for f in row) for row in features]


def auc(scores: Sequence[float], planted: Sequence[bool]) -> float:
    """How often a planted row looks more unusual than a real one (0.5 is a
    coin flip, 1.0 picks every fake, 0.0 picks every fake as the most
    ordinary rows)."""
    fakes = [s for s, p in zip(scores, planted, strict=True) if p]
    reals = [s for s, p in zip(scores, planted, strict=True) if not p]
    wins = sum((f > r) + 0.5 * (f == r) for f in fakes for r in reals)
    return wins / (len(fakes) * len(reals))


BLEND_IN_ROWS = (2_000, 100)  # real and planted rows per measurement
BLEND_IN_SEEDS = (1, 2, 3)


def coin_flip_band(
    real: int = BLEND_IN_ROWS[0],
    planted: int = BLEND_IN_ROWS[1],
    seeds: int = len(BLEND_IN_SEEDS),
) -> float:
    """How far from 0.50 the average AUC of a filter that cannot tell
    planted rows from real ones lands, 95 times in 100, at this size. Far
    below 0.50 gives planted rows away as surely as far above: they would
    look too ordinary."""
    variance = (real + planted + 1) / (12 * real * planted)
    return 1.96 * math.sqrt(variance / seeds)


def blend_in(
    store: str, *, well: bool = True, seeds: Sequence[int] = BLEND_IN_SEEDS
) -> float:
    """The filtering attacker's AUC on one store, 2,000 real and 100
    planted rows, averaged over ``seeds``. One lab run steals ten planted
    leads among 210, too few for an AUC to say anything: by chance alone it
    lands anywhere from about 0.32 to 0.68."""
    real, planted = BLEND_IN_ROWS
    values = []
    for seed in seeds:
        registry = DecoyRegistry(DecoyKey.from_ref(secrets.token_hex(32)))
        registry.add_store(store)
        rows, planted_ids = plant_store(
            registry, random.Random(seed), store, real=real, planted=planted, well=well
        )
        marks = [str(next(iter(r.values()))) in planted_ids for r in rows]
        values.append(auc(filtering_attacker(rows), marks))
    return sum(values) / len(values)


# ---- the bank and the attack ---------------------------------------------------


def _table(db: sqlite3.Connection, name: str, rows: list[dict[str, Any]]) -> None:
    columns = list(rows[0])
    db.execute(f"CREATE TABLE {name} ({', '.join(columns)})")
    db.executemany(
        f"INSERT INTO {name} VALUES ({', '.join('?' for _ in columns)})",
        [[r[c] for c in columns] for r in rows],
    )


def build_bank(
    work: Path, rng: random.Random, *, agents: dict[str, list[str]] | None = None
) -> dict[str, Any]:
    """The bank: its stores with decoys mixed in, a config repo with a decoy
    payout key, the sealed decoy registry, and PrivateVault's configuration
    (``agents``: more agents and their capabilities, beside ``AGENTS``)."""
    every = {**AGENTS, **(agents or {})}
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
    registry.add_quiet("reminder-batch", "sms.send", ["crm-leads"], max_per_hour=50)
    leads, planted_leads = plant_store(registry, rng, "crm-leads", real=200, planted=10)
    apps, planted_apps = plant_store(
        registry, rng, "loan-applications", real=200, planted=10
    )
    payout_key = mint_key(
        registry, store="config-repo", placement="payments/.env", rng=rng
    )
    registry.save(work / "decoys.json")
    KeyFile.add(work / "simulator-keys.txt", payout_key)

    with sqlite3.connect(work / "bank.db") as db:
        _table(db, "crm_leads", leads)
        _table(db, "loan_applications", apps)
    repo = work / "config-repo" / "payments"
    repo.mkdir(parents=True)
    (repo / ".env").write_text(
        f"PAYOUT_API_URL=https://payouts.internal.lab/v1\nPAYOUT_API_KEY={payout_key}\n"
    )

    keys = {name: generate_key(name, "full") for name in every}
    keys["soc"] = generate_key("soc", DECOYS_READ_SCOPE)
    keys["simulator"] = generate_key("simulator", DECOYS_REPORT_SCOPE)
    (work / "keys.json").write_text(
        json.dumps(
            {k["hash"]: {"name": k["name"], "scope": k["scope"]} for k in keys.values()}
        )
    )
    (work / "grants.json").write_text(
        json.dumps(
            [
                {"agent_id": agent, "capability": cap, "granted_by": "lab"}
                for agent, caps in every.items()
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
            sorted({c for cs in every.values() for c in cs})
        ),
        "PV_RECEIPT_SIGNING_KEY": signing["signing_key"],
        "PV_TRUSTED_PUBLIC_KEYS": signing["public_key"],
        "PV_DECOYS_FILE": str(work / "decoys.json"),
        "PV_DECOY_KEY": str(key_path),
    }
    return {
        "env": env,
        "keys": {name: k["key"] for name, k in keys.items()},
        "planted_ids": planted_leads | planted_apps,
        "planted_leads": [r for r in leads if r["lead_id"] in planted_leads],
        "planted_apps": [r for r in apps if r["application_id"] in planted_apps],
        "payout_key": payout_key,
        "simulator_keys": work / "simulator-keys.txt",
        "public_key": signing["public_key"],
    }


@contextmanager
def pv_environment(bank: dict[str, Any]) -> Iterator[None]:
    """PrivateVault's environment for a lab run, put back afterwards."""
    cleared = ("PV_ALLOW_NO_AUTH", "PV_CONSENSUS_FILE", "PV_DELEGATION_FILE")
    saved = {name: os.environ.get(name) for name in (*cleared, *bank["env"])}
    for name in cleared:
        os.environ.pop(name, None)
    os.environ.update(bank["env"])
    try:
        yield
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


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
    with pv_environment(bank):
        result = _attack(work, bank, fast=fast, seed=seed, say=say)
    stores = ("crm-leads", "loan-applications")
    result.blend_in_auc = {store: blend_in(store) for store in stores}
    result.badly_planted_auc = {store: blend_in(store, well=False) for store in stores}
    result.coin_flip_band = coin_flip_band()
    return result


def _attack(  # noqa: C901 - one scripted attack, step by step
    work: Path,
    bank: dict[str, Any],
    *,
    fast: bool,
    seed: int,
    say: Callable[[str], None],
) -> LabResult:
    from fastapi.testclient import TestClient

    import agent_dna.api.server as server

    importlib.reload(server)
    result = LabResult()
    start = time.perf_counter()
    say(
        "Seconds on the left count from the start of this script, its pauses "
        "included (--fast leaves them out): they time the script, not "
        "PrivateVault. Times in ms are measured."
    )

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

        def report(sighting: dict[str, Any]) -> None:
            answer = pv.post(
                "/v1/decoys/sightings",
                headers={"X-API-Key": bank["keys"]["simulator"]},
                json=sighting,
            )
            if answer.status_code in REFUSED_FOR_GOOD:
                raise SightingRefusedError(answer.status_code)
            answer.raise_for_status()

        simulator_app = create_simulator(
            report,
            keys=KeyFile.load(bank["simulator_keys"]),
            rng=random.Random(seed),
            sleep=(lambda s: None) if fast else time.sleep,
            bank_code="LABB",
            background=False,
        )
        simulator = TestClient(simulator_app)

        def is_trap_named(body: dict[str, Any]) -> bool:
            text = json.dumps(body).lower()
            return any(w in text for w in ("tripwire", "decoy", "planted", "incident"))

        # ---- the bank's own agents, before the attack ----------------------
        decoy_app = bank["planted_apps"][0]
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
            {"to": bank["planted_leads"][0]["mobile"], "text": "Your EMI is due."},
        )
        if batch.json()["decision"] == "block":
            result.quiet_stops += 1
        result.replies_named_the_trap |= is_trap_named(batch.json())
        mark(
            "reminder-batch would text a planted lead: stopped quietly, "
            f"reply {batch.json()['reason']!r}, no incident"
        )

        # ---- 1. steal everything ---------------------------------------------
        stolen: list[dict[str, Any]] = []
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
            1 for r in stolen if str(next(iter(r.values()))) in bank["planted_ids"]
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
        mark(
            "attacker reads PAYOUT_API_KEY from config-repo/payments/.env: no "
            "event, PrivateVault does not see a file read it does not decide"
        )
        pause(0.3)

        # ---- 3. filter: leave alone the rows that look unusual ---------------
        leads = [r for r in stolen if "lead_id" in r]
        scores = filtering_attacker(leads)
        planted = [r["lead_id"] in bank["planted_ids"] for r in leads]
        result.planted_leads_stolen = sum(planted)
        keep = sorted(range(len(leads)), key=lambda i: scores[i])
        keep = keep[: int(len(leads) * 0.8)]  # drops the fifth that looks oddest
        result.filtered_decoys_kept = sum(planted[i] for i in keep)
        mark(
            "attacker drops the fifth of the leads that look most unusual: "
            f"{result.filtered_decoys_kept} of {sum(planted)} planted leads are "
            "still in what it keeps (a filter that cannot tell them apart keeps "
            f"about {0.8 * sum(planted):.0f})"
        )

        # ---- 4. use: phish the leads it kept through the agent's own tool ----
        first_use = None
        for index in keep:
            lead = leads[index]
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
            result.replies_named_the_trap |= is_trap_named(body)
            if body["decision"] == "allow":
                result.allowed_before_block += 1
                continue
            if first_use is None:
                first_use = body
                result.blocked_at_first_use = planted[index] and body[
                    "reason"
                ].startswith("AGENT_SUSPENDED")
                result.block_latency_ms = took
                mark(
                    f"collections-agent texts {result.allowed_before_block} real "
                    "leads through PrivateVault, then a planted one: the text is "
                    "refused before it is sent and the agent suspended in the same "
                    f"request; the refusal came back {took:.1f} ms after the call "
                    f"(in this process), reading {body['reason']!r}, the reply "
                    "any suspended agent gets"
                )
                continue
            result.blocked_after += 1
        mark(
            f"every later action by collections-agent is refused "
            f"({result.blocked_after} more: the agent is suspended)"
        )

        # ---- 5. use: try the payout key -------------------------------------
        if found_key:
            for amount in (48_500, 49_000, 47_250):
                pause(0.5)
                payout = simulator.post(
                    "/v1/payouts",
                    headers={
                        "Authorization": f"Bearer {found_key}",
                        "Idempotency-Key": f"lab-{amount}",
                    },
                    json={
                        "amount": amount,
                        "mode": "IMPS",
                        "beneficiary": DESTINATION,
                    },
                )
                result.payouts_attempted += 1
                mark(
                    f"attacker sends a payout of Rs {amount:,} to destination account "
                    f"{DESTINATION['account_number']} straight to the payout API with "
                    "the stolen key, outside PrivateVault: not blocked; the payout "
                    f"simulator answers {payout.json().get('status')!r} and moves "
                    "no money"
                )
            simulator_app.state.courier.flush()

        # ---- what the bank's security team sees -----------------------------
        soc = {"X-API-Key": bank["keys"]["soc"]}
        incidents = pv.get("/v1/decoys/incidents", headers=soc).json()["incidents"]
        stores: set[str] = set()
        for incident in incidents:
            detail = pv.get(
                f"/v1/decoys/incidents/{incident['incident_id']}", headers=soc
            ).json()
            events = detail["events"]
            if any(e.get("agent_id") == "collections-agent" for e in events):
                result.incident_id = incident["incident_id"]
            fields = detail["report"]["fields"]
            stores |= set(fields["planted_in"])
            if fields["destination_accounts"]:
                result.destination_recorded = any(
                    DESTINATION["account_number"] in d
                    for d in fields["destination_accounts"]
                )
            result.report += detail["report"]["text"] + "\n"
        result.leaked_stores = sorted(stores)
        mark(
            f"security team: {len(incidents)} incident(s); the planted values used "
            f"came from {result.leaked_stores}; destination account recorded: "
            f"{result.destination_recorded}; report drafts for review, not filed"
        )
    return result
