"""Decoys: values, the registry and minting (ADR 0068).

Claims -> tests:
  - A planted value still matches after an agent reformats it, changes its
    case, or quotes it inside a sentence or one field of a record
    -> test_reformatted_values_still_match[*],
       test_a_number_next_to_other_numbers_still_matches
  - Names and values that were never planted do not match
    -> test_names_and_unplanted_values_never_match
  - Every decoy is unique to its place: the same value cannot be planted
    twice, a hit names the place, and the registry holds no values
    -> test_every_decoy_is_unique_to_its_place,
       test_the_registry_holds_no_values
  - A registry minted under another key is refused, not silently blind
    -> test_a_registry_minted_under_another_key_is_refused
  - A read fires only when the reader has no reason to touch that store;
    any use fires; a quiet agent's use is a quiet stop
    -> test_reads_fire_only_for_agents_with_no_reason_to_read,
       test_quiet_agents_are_stopped_quietly
  - Malformed registries and mint specs are refused
    -> test_malformed_registries_are_refused[*], test_mint_refusals[*]
  - Pools are used once; generators stay inside the bank's ranges; minted
    records follow the spec -> test_minted_records_follow_the_spec,
       test_a_pool_is_used_once_and_says_when_it_runs_out
  - The key can live in custody like a signing key; its hashing key is
    derived, never stored -> test_the_key_comes_from_a_signing_key
  - pv decoys: store, mint, key and check, files owner-only
    -> test_pv_decoys_round_trip
"""

from __future__ import annotations

import json
import random
import stat
from datetime import date

import pytest
from nacl.encoding import HexEncoder
from nacl.signing import SigningKey

from agent_dna.decoys import (
    INCIDENT,
    NONE,
    SKIP,
    DecoyKey,
    DecoyRegistry,
    DecoyRegistryError,
    normalize,
)
from agent_dna.decoys.mint import MintError, mint_key, mint_records

SEED = SigningKey.generate().encode(HexEncoder).decode()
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
        "phones": {"range": ["+91 98990 10000", "+91 98990 10999"]},
        "emails": {"pool": [f"lead.{n}@inbox.example" for n in range(40)]},
        "upi": {"handle": "okbank"},
        "accounts": {"prefix": "5099", "length": 14},
    },
}


def _registry(key: DecoyKey | None = None) -> DecoyRegistry:
    registry = DecoyRegistry(key or DecoyKey.from_ref(SEED))
    registry.add_store(
        "crm-leads",
        readers=["collections-agent"],
        read_capabilities=["crm.read_lead"],
        channels=["lead-notes"],
    )
    registry.add_store("config-repo")
    registry.quiet_agents = frozenset({"reminder-batch"})
    return registry


@pytest.fixture
def planted():
    registry = _registry()
    rows = mint_records(
        registry, SPEC, 5, rng=random.Random(1), today=date(2026, 12, 1)
    )
    key = mint_key(
        registry, store="config-repo", placement="payments/.env", rng=random.Random(2)
    )
    return registry, rows, key


def _variants(row: dict, key: str) -> list[tuple[str, object]]:
    phone, email, upi = row["mobile"], row["email"], row["upi_id"]
    account, lead = row["account_no"], row["lead_id"]
    return [
        ("phone as typed", phone),
        ("phone +91 and spaces", f"+91 {phone[:5]} {phone[5:]}"),
        ("phone with dashes and trunk 0", f"0{phone[:5]}-{phone[5:]}"),
        ("phone 91 prefix in a sentence", f"call 91{phone} today"),
        ("phone as a JSON number", int(phone)),
        ("email upper case", email.upper()),
        ("email mailto with a tag", "mailto:" + email.replace("@", "+promo@")),
        ("email inside text", f"write to <{email}> please"),
        ("upi upper case", upi.upper()),
        ("upi inside text", f"send to {upi}, thanks"),
        ("account with spaces", " ".join(account[i : i + 4] for i in (0, 4, 8, 12))),
        ("account with leading zeros", "00" + account),
        ("lead id lower case", lead.lower()),
        ("lead id without dashes", lead.replace("-", "")),
        ("key upper case", key.upper()),
        ("key nested in JSON", {"env": [{"PAYOUT_API_KEY": key}]}),
    ]


@pytest.mark.parametrize("index", range(16))
def test_reformatted_values_still_match(planted, index):
    registry, rows, key = planted
    name, value = _variants(rows[2], key)[index]
    found = registry.find([{"value": value}])
    assert len(found) == 1, name
    expected = "payments/.env" if "key" in name else "crm-leads#3"
    assert found[0].placement == expected, name


def test_a_number_next_to_other_numbers_still_matches(planted):
    registry, rows, _ = planted
    phone = rows[0]["mobile"]
    found = registry.find([f"pay 500 {phone[:5]} {phone[5:]} 42 rupees"])
    assert [d.kind for d in found] == ["phone"]


def test_names_and_unplanted_values_never_match(planted):
    registry, rows, _ = planted
    row = rows[0]
    unplanted = (
        str(int(row["mobile"]) + 1) if row["mobile"][-1] != "9" else "9899010000"
    )
    assert not registry.find([row["full_name"], row["city"], unplanted])
    assert not registry.find(["just some text", 12345, {"amount": 18000}])
    assert registry.check("payer", "sms.send", {"to": row["full_name"]}).action == NONE


def test_every_decoy_is_unique_to_its_place(planted):
    registry, rows, key = planted
    with pytest.raises(DecoyRegistryError, match="already planted"):
        registry.plant("phone", rows[0]["mobile"], store="config-repo", placement="x")
    with pytest.raises(DecoyRegistryError, match="already planted"):
        registry.plant("key", key.upper(), store="crm-leads", placement="y")
    places = {d.placement for d in registry.decoys.values()}
    assert places == {f"crm-leads#{n}" for n in range(1, 6)} | {"payments/.env"}
    again = mint_records(registry, SPEC, 2, rng=random.Random(1))
    assert [r["_placement"] for r in again] == ["crm-leads#6", "crm-leads#7"]


def test_the_registry_holds_no_values(planted, tmp_path):
    registry, rows, key = planted
    registry.save(tmp_path / "decoys.json")
    text = (tmp_path / "decoys.json").read_text()
    assert stat.S_IMODE((tmp_path / "decoys.json").stat().st_mode) == 0o600
    for row in rows:
        for column in ("mobile", "email", "upi_id", "account_no", "lead_id"):
            value = str(row[column])
            assert value not in text and value.lower() not in text
    assert key not in text
    loaded = DecoyRegistry.load(tmp_path / "decoys.json", registry.key)
    assert loaded.find([rows[1]["email"]])[0].placement == "crm-leads#2"


def test_a_registry_minted_under_another_key_is_refused(planted, tmp_path):
    registry, _, _ = planted
    registry.save(tmp_path / "decoys.json")
    other = DecoyKey.from_ref(SigningKey.generate().encode(HexEncoder).decode())
    with pytest.raises(DecoyRegistryError, match="minted under another decoy key"):
        DecoyRegistry.load(tmp_path / "decoys.json", other)


def test_reads_fire_only_for_agents_with_no_reason_to_read(planted):
    registry, rows, _ = planted
    lead = {"lead_id": rows[0]["lead_id"]}
    assert registry.check("collections-agent", "crm.read_lead", lead).action == NONE
    stranger = registry.check("payer", "crm.read_lead", lead)
    assert stranger.action == INCIDENT
    assert stranger.hits[0].read and not stranger.hits[0].expected
    notes = {"channel": "lead-notes", "query": rows[0]["mobile"]}
    assert registry.check("collections-agent", "channel.read", notes).action == NONE
    other_channel = {"channel": "elsewhere", "query": rows[0]["mobile"]}
    assert registry.check(
        "collections-agent", "channel.read", other_channel
    ).action == (INCIDENT)
    # a reader that USES what it read fires like anyone else
    use = {"to": rows[0]["mobile"], "text": "hello"}
    assert registry.check("collections-agent", "sms.send", use).action == INCIDENT


def test_quiet_agents_are_stopped_quietly(planted):
    registry, rows, _ = planted
    use = {"to": rows[0]["mobile"], "text": "Your EMI is due."}
    assert registry.check("reminder-batch", "sms.send", use).action == SKIP
    read = {"lead_id": rows[0]["lead_id"]}
    assert registry.check("reminder-batch", "crm.read_lead", read).action == INCIDENT


def _document(registry: DecoyRegistry) -> dict:
    return json.loads(json.dumps(registry.to_document()))


@pytest.mark.parametrize(
    "change, message",
    [
        (lambda d: d.update(spec="pv-decoys/9"), "spec must be"),
        (lambda d: d.update(extra=1), "unknown fields"),
        (lambda d: d.update(stores={}), "stores must be a non-empty object"),
        (lambda d: d["stores"]["crm-leads"].update(writers=[]), "may set readers"),
        (lambda d: d["stores"]["crm-leads"].update(readers="x"), "list of names"),
        (lambda d: d["decoys"][0].update(digest="ABC"), "64 lowercase hex"),
        (lambda d: d["decoys"][0].update(kind="name"), "unknown kind"),
        (lambda d: d["decoys"][0].update(store="nowhere"), "unknown store"),
        (lambda d: d["decoys"][0].update(length=True), "positive integer"),
        (lambda d: d["decoys"].append(dict(d["decoys"][0])), "planted twice"),
        (lambda d: d["decoys"][0].pop("placement"), "exactly digest"),
    ],
    ids=[
        "spec",
        "extra-field",
        "no-stores",
        "store-field",
        "readers-not-list",
        "digest",
        "kind",
        "store",
        "length",
        "duplicate",
        "missing-field",
    ],
)
def test_malformed_registries_are_refused(planted, change, message):
    registry, _, _ = planted
    document = _document(registry)
    change(document)
    with pytest.raises(DecoyRegistryError, match=message):
        DecoyRegistry.from_document(document, registry.key)


def test_minted_records_follow_the_spec(planted):
    _, rows, key = planted
    for row in rows:
        assert set(row) == {*SPEC["record"], "_placement"}
        assert row["lead_id"].startswith("LD-2026-") and len(row["lead_id"]) == 14
        assert 9899010000 <= int(row["mobile"]) <= 9899010999
        assert row["email"].endswith("@inbox.example")
        assert row["upi_id"].endswith("@okbank")
        assert row["account_no"].startswith("5099") and len(row["account_no"]) == 14
        assert 50000 <= row["loan_amount"] <= 2500000 and row["loan_amount"] % 100 == 0
        assert "2025-01-01" <= row["applied_on"] <= "2026-11-30"
        assert row["notes"] == ""
    assert key.startswith("live_") and len(key) == 37


def test_a_pool_is_used_once_and_says_when_it_runs_out():
    registry = _registry()
    spec = json.loads(json.dumps(SPEC))
    spec["record"] = {"email": "email"}
    spec["sources"]["emails"] = {"pool": ["a.one@inbox.example", "b.two@inbox.example"]}
    rows = mint_records(registry, spec, 2, rng=random.Random(3))
    assert sorted(r["email"] for r in rows) == [
        "a.one@inbox.example",
        "b.two@inbox.example",
    ]
    with pytest.raises(MintError, match="no unplanted email values are left"):
        mint_records(registry, spec, 1, rng=random.Random(4))


@pytest.mark.parametrize(
    "change, message",
    [
        (lambda s: s.update(store="nowhere"), "is not in the registry"),
        (lambda s: s.update(record={}), "needs a record"),
        (lambda s: s["record"].update(pan="pan"), "unknown generator"),
        (lambda s: s["sources"].pop("phones"), "no phones source"),
        (
            lambda s: s["sources"].update(accounts={"prefix": "50", "length": 30}),
            "up to 18",
        ),
        (
            lambda s: s["record"].update(lead_id={"id": "LD-{bogus:3}"}),
            "unknown placeholder",
        ),
    ],
    ids=["store", "record", "generator", "source", "account-length", "pattern"],
)
def test_mint_refusals(change, message):
    spec = json.loads(json.dumps(SPEC))
    change(spec)
    with pytest.raises(MintError, match=message):
        mint_records(_registry(), spec, 1, rng=random.Random(5))


def test_the_key_comes_from_a_signing_key(tmp_path):
    seed_file = tmp_path / "decoy.key"
    signing = SigningKey.generate()
    seed_file.write_bytes(bytes(signing))
    from_file = DecoyKey.from_ref(str(seed_file))
    from_hex = DecoyKey.from_ref(signing.encode(HexEncoder).decode())
    assert from_file.key_id == from_hex.key_id
    assert from_file.digest("phone", "9899010017") == from_hex.digest(
        "phone", "9899010017"
    )
    other = DecoyKey.from_ref(SEED)
    assert other.digest("phone", "9899010017") != from_hex.digest("phone", "9899010017")
    assert "secret" not in repr(from_file).lower() and signing.encode(
        HexEncoder
    ).decode() not in repr(from_file)
    assert normalize("phone", "+91 98990-10017") == "9899010017"
    assert normalize("email", "MAILTO:A.B+x@Example.IN.") == "a.b@example.in"


def test_pv_decoys_round_trip(tmp_path, monkeypatch, capsys):
    from agent_dna.cli import main

    key = tmp_path / "decoy.key"
    registry = tmp_path / "decoys.json"
    assert main(["decoys", "keygen", "--out", str(key)]) == 0
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    monkeypatch.setenv("PV_DECOY_KEY", str(key))
    assert (
        main(
            [
                "decoys",
                "store",
                "--registry",
                str(registry),
                "crm-leads",
                "--readers",
                "collections-agent",
                "--read-capabilities",
                "crm.read_lead",
            ]
        )
        == 0
    )
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps(SPEC))
    out = tmp_path / "leads.jsonl"
    assert (
        main(
            [
                "decoys",
                "mint",
                "--registry",
                str(registry),
                "--spec",
                str(spec),
                "--count",
                "3",
                "--out",
                str(out),
            ]
        )
        == 0
    )
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    rows = [json.loads(line) for line in out.read_text().splitlines()]
    assert main(["decoys", "store", "--registry", str(registry), "config-repo"]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "decoys",
                "key",
                "--registry",
                str(registry),
                "--store",
                "config-repo",
                "--placement",
                "payments/.env",
            ]
        )
        == 0
    )
    planted_key = capsys.readouterr().out.strip()
    assert planted_key.startswith("live_")
    assert (
        main(["decoys", "check", "--registry", str(registry), rows[1]["mobile"]]) == 0
    )
    assert "crm-leads / crm-leads#2" in capsys.readouterr().out
    assert (
        main(["decoys", "check", "--registry", str(registry), planted_key.upper()]) == 0
    )
    assert "config-repo / payments/.env" in capsys.readouterr().out
    assert main(["decoys", "check", "--registry", str(registry), "9000000000"]) == 1
    # a key file that exists is never overwritten: it would orphan the registry
    with pytest.raises(SystemExit, match="exists"):
        main(["decoys", "keygen", "--out", str(key)])
    # another key cannot open this registry
    monkeypatch.setenv("PV_DECOY_KEY", SEED)
    assert (
        main(["decoys", "check", "--registry", str(registry), rows[0]["mobile"]]) == 2
    )
