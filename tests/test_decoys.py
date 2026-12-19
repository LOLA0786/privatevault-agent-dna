"""Decoys: values, the sealed registry and minting (ADR 0068).

Claims -> tests:
  - A planted value still matches after an agent reformats it, changes its
    case, or quotes it inside a sentence or one field of a record
    -> test_reformatted_values_still_match[*],
       test_a_number_next_to_other_numbers_still_matches
  - Names and values that were never planted do not match
    -> test_names_and_unplanted_values_never_match
  - Every decoy is unique to its place: the same value cannot be planted
    twice, and a hit names the place -> test_every_decoy_is_unique_to_its_place
  - The registry file says nothing to whoever copies it: no values, no
    places, no stores, readers or quiet agents (review H2)
    -> test_the_sealed_registry_says_nothing
  - A registry minted under another key, sealed under another secret, or
    tampered with is refused, not silently blind (review L2)
    -> test_a_registry_under_another_key_or_tampered_with_is_refused
  - A plain pv-decoys/0.1 registry is read only to be sealed; the gate
    refuses it -> test_a_plain_registry_is_read_only_to_be_sealed
  - A read fires only when the reader has no reason to touch that store;
    any use fires -> test_reads_fire_only_for_agents_with_no_reason_to_read
  - A channel that is not a name is judged like any other read, never an
    error (review C1) -> test_a_channel_that_is_not_a_name_is_still_judged[*]
  - A quiet stop covers exactly one agent, capability and set of stores;
    anything else by a quiet agent is an incident (review C2)
    -> test_a_quiet_rule_covers_one_agent_capability_and_stores
  - Malformed sealed bodies and mint specs are refused
    -> test_malformed_registries_are_refused[*], test_mint_refusals[*]
  - Minted records follow the spec, draw from the bank's own sources, and
    their ID year is the record's own year (review H5)
    -> test_minted_records_follow_the_spec
  - IDs and accounts can come from pools of gaps; a live account is never
    minted (review M9) -> test_pools_of_gaps_and_live_accounts
  - Pools are used once -> test_a_pool_is_used_once_and_says_when_it_runs_out
  - The key can live in custody like a signing key; the hashing, sealing
    and check keys are derived, never stored
    -> test_the_keys_come_from_a_signing_key
  - pv decoys: store, quiet, scan, mint, key (and the simulator's key
    file, a salted PBKDF2 hash per key), check, show and seal, files
    owner-only -> test_pv_decoys_round_trip
  - A payout key carries at least 128 bits of randomness
    -> test_a_guessable_payout_key_is_refused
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
    DecoyGate,
    DecoyKey,
    DecoyRegistry,
    DecoyRegistryError,
    normalize,
)
from agent_dna.decoys.mint import MintError, mint_key, mint_records
from agent_dna.decoys.simulator import KeyFile
from tests.decoy_world import NAMES, QUIET_CAP, fresh_registry, new_seed, planted, spec


@pytest.fixture
def world():
    return planted()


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
def test_reformatted_values_still_match(world, index):
    registry, rows, key = world
    name, value = _variants(rows[2], key)[index]
    found = registry.find([{"value": value}])
    expected = "payments/.env" if "key" in name else "crm-leads#3"
    assert expected in {d.placement for d in found}, name
    assert {d.placement for d in found} <= {expected}, name


def test_a_number_next_to_other_numbers_still_matches(world):
    registry, rows, _ = world
    phone = rows[0]["mobile"]
    found = registry.find([f"pay 500 {phone[:5]} {phone[5:]} 42 rupees"])
    assert [d.kind for d in found] == ["phone"]


def test_names_and_unplanted_values_never_match(world):
    registry, rows, _ = world
    row = rows[0]
    unplanted = (
        str(int(row["mobile"]) + 1) if row["mobile"][-1] != "9" else "9899010000"
    )
    assert not registry.find([row["full_name"], row["city"], unplanted])
    assert not registry.find(["just some text", 12345, {"amount": 18000}])
    assert registry.check("payer", "sms.send", {"to": row["full_name"]}).action == NONE


def test_every_decoy_is_unique_to_its_place(world):
    registry, rows, key = world
    with pytest.raises(DecoyRegistryError, match="already planted"):
        registry.plant("phone", rows[0]["mobile"], store="config-repo", placement="x")
    with pytest.raises(DecoyRegistryError, match="already planted"):
        registry.plant("key", key.upper(), store="crm-leads", placement="y")
    places = {d.placement for d in registry.decoys.values()}
    assert places == {f"crm-leads#{n}" for n in range(1, 6)} | {"payments/.env"}
    again = mint_records(registry, spec(), 2, rng=random.Random(1))
    assert [r["_placement"] for r in again] == ["crm-leads#6", "crm-leads#7"]


def test_the_sealed_registry_says_nothing(world, tmp_path):
    registry, rows, key = world
    path = tmp_path / "decoys.json"
    registry.save(path)
    text = path.read_text()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    document = json.loads(text)
    assert set(document) == {"spec", "key_id", "check", "sealed"}
    assert document["spec"] == "pv-decoys/0.2"
    secrets_of_the_registry = [
        "crm-leads",
        "config-repo",
        "payments",
        "collections-agent",
        "crm.read_lead",
        "lead-notes",
        "reminder-batch",
        "sms.send",
        "placement",
        "readers",
        "quiet",
        "phone",
    ]
    for row in rows:
        for column in ("mobile", "email", "upi_id", "account_no", "lead_id"):
            secrets_of_the_registry.append(str(row[column]))
    secrets_of_the_registry.append(key)
    for secret in secrets_of_the_registry:
        assert secret.lower() not in text.lower(), secret
    loaded = DecoyRegistry.load(path, registry.key)
    assert loaded.sealed
    assert loaded.find([rows[1]["email"]])[0].placement == "crm-leads#2"
    assert loaded.quiet == registry.quiet


def test_a_registry_under_another_key_or_tampered_with_is_refused(world, tmp_path):
    registry, _, _ = world
    path = tmp_path / "decoys.json"
    registry.save(path)
    other = DecoyKey.from_ref(new_seed())
    with pytest.raises(DecoyRegistryError, match="minted under another decoy key"):
        DecoyRegistry.load(path, other)
    document = json.loads(path.read_text())
    # the same key id, but a derived secret that changed (say, a KMS whose
    # signatures stopped being deterministic): refused, never blind
    changed = dict(document, check="0" * 64)
    with pytest.raises(DecoyRegistryError, match="derived secret has changed"):
        DecoyRegistry.from_document(changed, registry.key)
    flipped = document["sealed"][:-6] + ("A" if document["sealed"][-6] != "A" else "B")
    flipped += document["sealed"][-5:]
    with pytest.raises(DecoyRegistryError, match="does not open"):
        DecoyRegistry.from_document(dict(document, sealed=flipped), registry.key)


def test_a_plain_registry_is_read_only_to_be_sealed(tmp_path, monkeypatch, capsys):
    from agent_dna.cli import main

    seed = new_seed()
    registry, rows, _ = planted(DecoyKey.from_ref(seed))
    plain = {
        "spec": "pv-decoys/0.1",
        "key_id": registry.key.key_id,
        "stores": registry.body()["stores"],
        "quiet_agents": ["reminder-batch"],
        "decoys": registry.body()["decoys"],
    }
    path = tmp_path / "decoys.json"
    path.write_text(json.dumps(plain))
    loaded = DecoyRegistry.load(path, registry.key)
    assert not loaded.sealed and loaded.quiet == ()  # 0.1 quiet agents are dropped
    with pytest.raises(DecoyRegistryError, match="not sealed"):
        DecoyGate(path, registry.key)
    monkeypatch.setenv("PV_DECOY_KEY", seed)
    assert main(["decoys", "seal", "--registry", str(path)]) == 0
    assert "it is sealed now" in capsys.readouterr().out
    gate = DecoyGate(path, registry.key)
    assert gate.find([rows[0]["mobile"]])[0].placement == "crm-leads#1"


def test_reads_fire_only_for_agents_with_no_reason_to_read(world):
    registry, rows, _ = world
    lead = {"lead_id": rows[0]["lead_id"]}
    assert registry.check("collections-agent", "crm.read_lead", lead).action == NONE
    stranger = registry.check("payer", "crm.read_lead", lead)
    assert stranger.action == INCIDENT
    assert stranger.hits[0].read and not stranger.hits[0].expected
    notes = {"channel": "lead-notes", "query": rows[0]["mobile"]}
    assert registry.check("collections-agent", "channel.read", notes).action == NONE
    other_channel = {"channel": "elsewhere", "query": rows[0]["mobile"]}
    assert (
        registry.check("collections-agent", "channel.read", other_channel).action
        == INCIDENT
    )
    # a reader that USES what it read fires like anyone else
    use = {"to": rows[0]["mobile"], "text": "hello"}
    assert registry.check("collections-agent", "sms.send", use).action == INCIDENT


@pytest.mark.parametrize(
    "channel", [["lead-notes"], {"name": "lead-notes"}, 7, None], ids=str
)
def test_a_channel_that_is_not_a_name_is_still_judged(world, channel):
    registry, rows, _ = world
    with_decoy = {"channel": channel, "query": rows[0]["mobile"]}
    assert registry.check("collections-agent", "channel.read", with_decoy).action == (
        INCIDENT
    )
    real = {"channel": channel, "query": "9123456789"}
    assert registry.check("collections-agent", "channel.read", real).action == NONE


def test_a_quiet_rule_covers_one_agent_capability_and_stores(world):
    registry, rows, key = world
    phone = rows[0]["mobile"]
    stopped = registry.check("reminder-batch", "sms.send", {"to": phone})
    assert stopped.action == SKIP and stopped.quiet.max_per_hour == QUIET_CAP
    for agent, capability, arguments in [
        ("reminder-batch", "http.post", {"body": phone}),  # sending it out
        ("reminder-batch", "sms.send", {"to": phone, "note": key}),  # another store
        ("reminder-batch", "crm.read_lead", {"lead_id": rows[0]["lead_id"]}),  # a read
        ("collections-agent", "sms.send", {"to": phone}),  # another agent
    ]:
        assert registry.check(agent, capability, arguments).action == INCIDENT, (
            agent,
            capability,
        )
    with pytest.raises(DecoyRegistryError, match="stores of this registry"):
        registry.add_quiet("reminder-batch", "sms.send", ["nowhere"])


def _resealed(registry: DecoyRegistry, change) -> dict:
    body = json.loads(json.dumps(registry.body()))
    change(body)
    document = registry.to_document()
    document["sealed"] = registry.key.seal(json.dumps(body).encode())
    return document


@pytest.mark.parametrize(
    "change, message",
    [
        (lambda b: b.update(extra=1), "has stores, quiet, decoys, scan"),
        (lambda b: b.update(stores={}), "stores must be a non-empty object"),
        (lambda b: b["stores"]["crm-leads"].update(writers=[]), "may set readers"),
        (lambda b: b["stores"]["crm-leads"].update(readers="x"), "list of names"),
        (lambda b: b["decoys"][0].update(digest="ABC"), "64 lowercase hex"),
        (lambda b: b["decoys"][0].update(kind="name"), "unknown kind"),
        (lambda b: b["decoys"][0].update(store="nowhere"), "unknown store"),
        (lambda b: b["decoys"][0].update(length=True), "positive integer"),
        (lambda b: b["decoys"].append(dict(b["decoys"][0])), "planted twice"),
        (lambda b: b["decoys"][0].pop("placement"), "exactly digest"),
        (lambda b: b["quiet"][0].update(stores=["nowhere"]), "stores of this registry"),
        (lambda b: b["quiet"][0].update(max_per_hour=0), "positive integer"),
        (lambda b: b["quiet"][0].pop("capability"), "capability must be named"),
        (lambda b: b.update(scan={"max_chars": -1}), "positive integer"),
    ],
    ids=[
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
        "quiet-store",
        "quiet-cap",
        "quiet-capability",
        "scan",
    ],
)
def test_malformed_registries_are_refused(world, change, message):
    registry, _, _ = world
    with pytest.raises(DecoyRegistryError, match=message):
        DecoyRegistry.from_document(_resealed(registry, change), registry.key)


def test_minted_records_follow_the_spec(world):
    _, rows, key = world
    for row in rows:
        assert set(row) == {*spec()["record"], "_placement"}
        # the year in the ID is the record's own year
        assert row["lead_id"].startswith(f"LD-{row['applied_on'][:4]}-")
        assert len(row["lead_id"]) == 14
        assert 9899010000 <= int(row["mobile"]) <= 9899010999 or (
            7042155000 <= int(row["mobile"]) <= 7042155999
        )
        first, last = row["full_name"].split(" ")
        assert first in NAMES["first"] and last in NAMES["last"]
        assert row["email"].endswith("@inbox.example")
        local, _, handle = row["upi_id"].partition("@")
        assert handle == "okbank"
        assert local == row["mobile"] or local.startswith(first.lower())
        assert (
            row["account_no"][:4] in ("5099", "6120") and len(row["account_no"]) == 14
        )
        assert 50000 <= row["loan_amount"] <= 2500000 and row["loan_amount"] % 100 == 0
        assert "2025-01-01" <= row["applied_on"] <= "2026-11-30"
        assert row["notes"] == ""
    assert key.startswith("live_") and len(key) == 37


def test_pools_of_gaps_and_live_accounts(tmp_path):
    registry = fresh_registry()
    gaps = ["LD-2026-004117", "LD-2026-004123"]
    live = ["5099000000000001", "5099000000000002"]
    (tmp_path / "live.txt").write_text("\n".join(live) + "\n")
    pool_spec = {
        "store": "crm-leads",
        "record": {"lead_id": {"id": {"pool": gaps}}, "account_no": "account"},
        "sources": {
            "accounts": {
                "pool": [*live, "5099000000000003", "5099000000000004"],
                "exclude_file": str(tmp_path / "live.txt"),
            }
        },
    }
    rows = mint_records(registry, pool_spec, 2, rng=random.Random(9))
    assert sorted(r["lead_id"] for r in rows) == gaps
    assert sorted(r["account_no"] for r in rows) == [
        "5099000000000003",
        "5099000000000004",
    ]  # never a live account
    with pytest.raises(MintError, match="no unplanted id values are left"):
        mint_records(registry, pool_spec, 1, rng=random.Random(9))


def test_a_pool_is_used_once_and_says_when_it_runs_out():
    registry = fresh_registry()
    once = spec()
    once["record"] = {"email": "email"}
    once["sources"]["emails"] = {
        "pool": ["a.one@inbox.example", "b.two@inbox.example"],
        "owned": True,
    }
    rows = mint_records(registry, once, 2, rng=random.Random(3))
    assert sorted(r["email"] for r in rows) == [
        "a.one@inbox.example",
        "b.two@inbox.example",
    ]
    with pytest.raises(MintError, match="no unplanted email values are left"):
        mint_records(registry, once, 1, rng=random.Random(4))


@pytest.mark.parametrize(
    "change, message",
    [
        (lambda s: s.update(store="nowhere"), "is not in the registry"),
        (lambda s: s.update(record={}), "needs a record"),
        (lambda s: s["record"].update(pan="pan"), "unknown generator"),
        (lambda s: s["sources"].pop("phones"), "no phones source"),
        (lambda s: s["sources"]["phones"].pop("owned"), '"owned": true'),
        (lambda s: s["sources"]["emails"].pop("owned"), '"owned": true'),
        (lambda s: s["sources"]["upi"].update(owned=False), '"owned": true'),
        (lambda s: s["sources"]["accounts"].pop("reserved"), '"reserved": true'),
        (
            lambda s: s["sources"].update(
                accounts={"prefixes": ["50"], "length": 30, "reserved": True}
            ),
            "up to 18",
        ),
        (
            lambda s: s["record"].update(lead_id={"id": "LD-{bogus:3}"}),
            "unknown placeholder",
        ),
        (lambda s: s["sources"].pop("names"), "sources.names"),
        (lambda s: s["sources"].pop("cities"), "sources.cities"),
        (
            lambda s: s["sources"]["upi"].update(formats=["{first}{nickname}"]),
            "unknown placeholder",
        ),
    ],
    ids=[
        "store",
        "record",
        "generator",
        "source",
        "phones-owned",
        "emails-owned",
        "upi-owned",
        "accounts-reserved",
        "account-length",
        "pattern",
        "names",
        "cities",
        "format",
    ],
)
def test_mint_refusals(change, message):
    changed = spec()
    change(changed)
    with pytest.raises(MintError, match=message):
        mint_records(
            fresh_registry(), changed, 1, rng=random.Random(5), today=date(2026, 12, 1)
        )


def test_a_guessable_payout_key_is_refused():
    registry = fresh_registry()
    with pytest.raises(MintError, match="at least 128 bits"):
        mint_key(
            registry, store="config-repo", placement="x", pattern="live_{digits:12}"
        )
    long_enough = mint_key(
        registry, store="config-repo", placement="y", pattern="sk_{alnum:25}"
    )
    assert long_enough.startswith("sk_") and len(long_enough) == 28


def test_the_keys_come_from_a_signing_key(tmp_path):
    seed_file = tmp_path / "decoy.key"
    signing = SigningKey.generate()
    seed_file.write_bytes(bytes(signing))
    from_file = DecoyKey.from_ref(str(seed_file))
    from_hex = DecoyKey.from_ref(signing.encode(HexEncoder).decode())
    assert from_file.key_id == from_hex.key_id
    assert from_file.check == from_hex.check
    assert from_file.digest("phone", "9899010017") == from_hex.digest(
        "phone", "9899010017"
    )
    assert from_hex.unseal(from_file.seal(b"stores")) == b"stores"
    other = DecoyKey.from_ref(new_seed())
    assert other.digest("phone", "9899010017") != from_hex.digest("phone", "9899010017")
    assert other.check != from_hex.check
    with pytest.raises(ValueError, match="does not open"):
        other.unseal(from_hex.seal(b"stores"))
    hex_seed = signing.encode(HexEncoder).decode()
    assert "secret" not in repr(from_file).lower() and hex_seed not in repr(from_file)
    assert normalize("phone", "+91 98990-10017") == "9899010017"
    assert normalize("email", "MAILTO:A.B+x@Example.IN.") == "a.b@example.in"


def test_pv_decoys_round_trip(tmp_path, monkeypatch, capsys):
    from agent_dna.cli import main

    key = tmp_path / "decoy.key"
    registry = tmp_path / "decoys.json"

    def run(*args: str) -> int:
        return main(["decoys", *args])

    assert run("keygen", "--out", str(key)) == 0
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    monkeypatch.setenv("PV_DECOY_KEY", str(key))
    reg = ["--registry", str(registry)]
    assert (
        run(
            "store",
            *reg,
            "crm-leads",
            "--readers",
            "collections-agent",
            "--read-capabilities",
            "crm.read_lead",
        )
        == 0
    )
    assert run("store", *reg, "config-repo") == 0
    assert (
        run(
            "quiet",
            *reg,
            "--agent",
            "reminder-batch",
            "--capability",
            "sms.send",
            "--stores",
            "crm-leads",
            "--max-per-hour",
            "40",
        )
        == 0
    )
    assert run("scan", *reg, "--max-chars", "65536") == 0
    spec_file = tmp_path / "spec.json"
    spec_file.write_text(json.dumps(spec()))
    out = tmp_path / "leads.jsonl"
    assert (
        run("mint", *reg, "--spec", str(spec_file), "--count", "3", "--out", str(out))
        == 0
    )
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    rows = [json.loads(line) for line in out.read_text().splitlines()]
    sim_keys = tmp_path / "sim-keys.txt"
    capsys.readouterr()
    assert (
        run(
            "key",
            *reg,
            "--store",
            "config-repo",
            "--placement",
            "payments/.env",
            "--simulator-keys",
            str(sim_keys),
        )
        == 0
    )
    planted_key = capsys.readouterr().out.strip()
    assert planted_key.startswith("live_")
    line = sim_keys.read_text()
    assert line.startswith("pbkdf2-sha256$600000$") and planted_key not in line
    held = KeyFile.load(sim_keys)
    assert held.hashes == {held.derive(planted_key)}
    assert stat.S_IMODE(sim_keys.stat().st_mode) == 0o600
    assert run("check", *reg, rows[1]["mobile"]) == 0
    assert "crm-leads / crm-leads#2" in capsys.readouterr().out
    assert run("check", *reg, planted_key.upper()) == 0
    assert "config-repo / payments/.env" in capsys.readouterr().out
    assert run("check", *reg, "9000000000") == 1
    capsys.readouterr()
    assert run("show", *reg) == 0
    shown = capsys.readouterr().out
    assert (
        "store crm-leads: 15 planted value(s) in 3 place(s)" in shown
        and "readers: collections-agent" in shown
    )
    assert "quiet: reminder-batch sms.send on crm-leads, up to 40 an hour" in shown
    assert "scan: 65536 characters" in shown
    assert rows[0]["mobile"] not in shown  # never the values
    assert run("quiet", *reg, "--agent", "reminder-batch", "--capability", "sms.send",
               "--remove") == 0  # fmt: skip
    assert DecoyRegistry.load(registry, DecoyKey.from_ref(str(key))).quiet == ()
    # a key file that exists is never overwritten: it would orphan the registry
    with pytest.raises(SystemExit, match="exists"):
        run("keygen", "--out", str(key))
    # another key cannot open this registry
    monkeypatch.setenv("PV_DECOY_KEY", new_seed())
    assert run("check", *reg, rows[0]["mobile"]) == 2
