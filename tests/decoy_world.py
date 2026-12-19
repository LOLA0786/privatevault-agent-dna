"""Shared decoy test material (ADR 0068): a mint spec whose every source is
the bank's own, and a registry with stores and a narrow quiet rule."""

from __future__ import annotations

import json
import random
from datetime import date

from nacl.encoding import HexEncoder
from nacl.signing import SigningKey

from agent_dna.decoys import DecoyKey, DecoyRegistry
from agent_dna.decoys.mint import mint_key, mint_records

NAMES = {
    "first": ["Ritika", "Arjun", "Meera", "Kabir", "Ananya", "Vikram", "Farhan"],
    "last": ["Somvanshi", "Iyer", "Khan", "Patel", "Das", "Reddy", "Menon"],
}
CITIES = ["Pune", "Indore", "Kochi", "Surat"]
OWNED_RANGES = [
    ["+91 98990 10000", "+91 98990 10999"],
    ["+91 70421 55000", "+91 70421 55999"],
]
SPEC = {
    "store": "crm-leads",
    "record": {
        "lead_id": {"id": "LD-{year}-{alnum:6}"},
        "full_name": "name",
        "mobile": "phone",
        "email": "email",
        "upi_id": "upi",
        "account_no": "account",
        "city": "city",
        "loan_amount": {"amount": [50000, 2500000]},
        "applied_on": {"date": ["2025-01-01", "2026-11-30"]},
        "status": {"one_of": ["new", "contacted"]},
        "notes": {"fixed": ""},
    },
    "sources": {
        "names": NAMES,
        "cities": CITIES,
        "phones": {"ranges": OWNED_RANGES, "owned": True},
        "emails": {
            "pool": [f"lead.{n}@inbox.example" for n in range(40)],
            "owned": True,
        },
        "upi": {
            "formats": ["{first}{l}{digits:2}", "{mobile}"],
            "handles": ["okbank"],
            "owned": True,
        },
        "accounts": {"prefixes": ["5099", "6120"], "length": 14, "reserved": True},
    },
}
QUIET_CAP = 3


def new_seed() -> str:
    return SigningKey.generate().encode(HexEncoder).decode()


def spec() -> dict:
    return json.loads(json.dumps(SPEC))


def fresh_registry(key: DecoyKey | None = None, *, readers=("collections-agent",)):
    registry = DecoyRegistry(key or DecoyKey.from_ref(new_seed()))
    registry.add_store(
        "crm-leads",
        readers=list(readers),
        read_capabilities=["crm.read_lead"],
        channels=["lead-notes"],
    )
    registry.add_store("config-repo")
    registry.add_quiet("reminder-batch", "sms.send", ["crm-leads"], QUIET_CAP)
    return registry


def planted(
    key: DecoyKey | None = None, *, count: int = 5, readers=("collections-agent",)
):
    """A registry with ``count`` minted leads and one payout key."""
    registry = fresh_registry(key, readers=readers)
    rows = mint_records(
        registry, spec(), count, rng=random.Random(1), today=date(2026, 12, 1)
    )
    payout_key = mint_key(
        registry, store="config-repo", placement="payments/.env", rng=random.Random(2)
    )
    return registry, rows, payout_key
