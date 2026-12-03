"""Hybrid Ed25519 + ML-DSA-65 checkpoint signatures (ADR 0050).

A quantum computer that can run Shor's algorithm forges Ed25519. It does not
break SHA-256, so a checkpoint whose signature it cannot forge still pins
every record before it. These tests hold the hybrid signature to the rule
that makes that true: BOTH halves verify against pinned keys, a pinned
ML-DSA key refuses a checkpoint stripped back to Ed25519, and every way of
swapping, re-signing or reshaping the post-quantum half fails. Each attack
below is run against the independent verifier (tools/verify_records.py) as
well as the in-repo check (agent_dna.checkpoint.signature_problem).
"""

from __future__ import annotations

import importlib
import itertools
import json
import os
import secrets
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA65PrivateKey,
)

from agent_dna.advisory import AdvisorySignal, Severity
from agent_dna.checkpoint import (
    build_checkpoint,
    checkpoint_for_store,
    signature_problem,
)
from agent_dna.composition import RuntimeConfig, build_production_runtime
from agent_dna.decision import DecisionEngine
from agent_dna.decision_recorder import DecisionRecorder
from agent_dna.grants import GrantRegistry
from agent_dna.multi_agent_security.counterparty import CounterpartyLedger
from agent_dna.pq_signing import (
    HYBRID_ALGORITHM,
    PQ_CONTEXT,
    PQ_KEY_ENV,
    MLDSASigner,
    mldsa_available,
    pq_key_id,
)
from agent_dna.signer_python import KEY_ENV, ReceiptSigner, generate_keypair
from agent_dna.sqlite_store import SQLiteDecisionStore
from agent_dna.trace import AgentAction

VERIFIER = "tools/verify_records.py"


def test_this_build_has_ml_dsa():
    # The lock pins cryptography 50 with OpenSSL 4. If this ever fails the
    # hybrid tests below would be meaningless, so fail loudly instead of
    # skipping them.
    assert mldsa_available()


class _Scorer:
    def score(self, action, prev=None):
        return AdvisorySignal(
            agent_id=action.agent_id,
            capability=action.capability,
            drift_score=0.0,
            severity=Severity.INFO,
            reasons=[],
        )


class World:
    """A signed export, its envelopes, and a hybrid-signed checkpoint."""

    def __init__(self, tmp_path: Path):
        self.tmp = tmp_path
        self.keys = generate_keypair()
        self.pq_seed = secrets.token_bytes(32).hex()
        self.signer = ReceiptSigner(
            seed_hex=self.keys["signing_key"], pq_seed_hex=self.pq_seed
        )
        self.pq_key_id = self.signer.pq_key_id
        self.store = SQLiteDecisionStore(tmp_path / "audit.db")
        recorder = DecisionRecorder(store=self.store, signer=self.signer)
        registry = GrantRegistry()
        for agent in ("treasury-bot", "crm-bot"):
            registry.grant(agent_id=agent, capability="ledger.read", granted_by="ops")
        engine = DecisionEngine(scorer=_Scorer(), authorizer=registry)
        tick, start = itertools.count(1), time.time()
        for agent in ("treasury-bot", "crm-bot", "treasury-bot"):
            action = AgentAction(
                agent_id=agent, capability="ledger.read", timestamp=start + next(tick)
            )
            record = recorder.record(action, engine.decide(action))
            recorder.report_outcome(record.decision_id, "ok", "done")
        self.records = Path(self.store.export_jsonl(tmp_path / "records.jsonl"))
        self.envelopes = Path(
            self.store.export_envelopes_jsonl(tmp_path / "records.env")
        )
        with open(self.records, encoding="utf-8") as handle:
            self.checkpoint = build_checkpoint(handle, signer=self.signer)

    def write(self, checkpoint: dict, name: str = "checkpoint.json") -> Path:
        path = self.tmp / name
        path.write_text(json.dumps(checkpoint))
        return path

    def verify(self, checkpoint: dict, *pq_ids: str) -> tuple[int, str]:
        command = [
            sys.executable,
            VERIFIER,
            str(self.records),
            "--envelopes",
            str(self.envelopes),
            "--trusted-key",
            self.keys["public_key"],
            "--checkpoint",
            str(self.write(checkpoint)),
        ]
        for key_id in pq_ids:
            command += ["--trusted-pq-key-id", key_id]
        done = subprocess.run(command, capture_output=True, text=True, check=False)
        return done.returncode, done.stdout + done.stderr

    def problem(self, checkpoint: dict, *pq_ids: str) -> str | None:
        return signature_problem(checkpoint, {self.keys["public_key"]}, pq_ids)


@pytest.fixture
def world(tmp_path):
    w = World(tmp_path)
    yield w
    w.store.close()


def _with_signature(checkpoint: dict, **changes) -> dict:
    forged = json.loads(json.dumps(checkpoint))
    forged["signature"].update(changes)
    return forged


def _flip(hex_text: str) -> str:
    return ("1" if hex_text[0] != "1" else "2") + hex_text[1:]


# ---- what an honest deployment produces -----------------------------------


def test_checkpoint_is_hybrid_and_both_halves_verify(world):
    envelope = world.checkpoint["signature"]
    assert envelope["algorithm"] == HYBRID_ALGORITHM
    assert len(bytes.fromhex(envelope["pq_public_key"])) == 1952
    assert len(bytes.fromhex(envelope["pq_signature"])) == 3309
    assert envelope["pq_key_id"] == world.pq_key_id
    assert world.problem(world.checkpoint, world.pq_key_id) is None
    code, out = world.verify(world.checkpoint, world.pq_key_id)
    assert code == 0, out
    assert "signed by a trusted key (Ed25519+ML-DSA-65, both halves verified)" in out


def test_without_a_pinned_ml_dsa_key_the_output_says_that_half_was_not_checked(world):
    assert world.problem(world.checkpoint) is None
    code, out = world.verify(world.checkpoint)
    assert code == 0, out
    assert "the ML-DSA-65 half was NOT VERIFIED -- no --trusted-pq-key-id" in out


def test_record_envelopes_stay_ed25519(world):
    # The hot path (decide, authorize) is untouched: only checkpoints are
    # hybrid, so per-record envelopes keep their size and their verifier.
    rows = [json.loads(line) for line in world.envelopes.read_text().splitlines()]
    assert rows and {row["algorithm"] for row in rows} == {"Ed25519"}


# ---- the downgrade --------------------------------------------------------


def test_a_checkpoint_stripped_to_ed25519_fails_when_an_ml_dsa_key_is_pinned(world):
    signature = world.checkpoint["signature"]
    stripped = json.loads(json.dumps(world.checkpoint))
    stripped["signature"] = {
        key: signature[key]
        for key in ("envelope_id", "signed_hash", "signature", "public_key", "key_id")
    }
    stripped["signature"]["algorithm"] = "Ed25519"
    # without the pin it is an ordinary, valid Ed25519 checkpoint ...
    assert world.problem(stripped) is None
    # ... with the pin, the missing post-quantum half is the failure
    assert "Ed25519 only" in world.problem(stripped, world.pq_key_id)
    code, out = world.verify(stripped, world.pq_key_id)
    assert code == 1
    assert "is signed with Ed25519 only" in out


# ---- tampering with either half -------------------------------------------


def test_a_tampered_ml_dsa_signature_fails(world):
    forged = _with_signature(
        world.checkpoint,
        pq_signature=_flip(world.checkpoint["signature"]["pq_signature"]),
    )
    assert (
        world.problem(forged, world.pq_key_id) == "has an invalid ML-DSA-65 signature"
    )
    code, out = world.verify(forged, world.pq_key_id)
    assert code == 1
    assert "has an invalid ML-DSA-65 signature" in out


def test_a_tampered_ed25519_half_fails_even_beside_a_valid_ml_dsa_half(world):
    forged = _with_signature(
        world.checkpoint, signature=_flip(world.checkpoint["signature"]["signature"])
    )
    assert world.problem(forged, world.pq_key_id) == "has an invalid Ed25519 signature"
    code, out = world.verify(forged, world.pq_key_id)
    assert code == 1
    assert "has an invalid Ed25519 signature" in out


def test_another_ml_dsa_key_signing_the_same_hash_is_untrusted(world):
    attacker = MLDSASigner(secrets.token_bytes(32).hex())
    signed_hash = world.checkpoint["signature"]["signed_hash"]
    forged = _with_signature(
        world.checkpoint,
        pq_public_key=attacker.public_key.hex(),
        pq_key_id=attacker.key_id,
        pq_signature=attacker.sign(signed_hash.encode()).hex(),
    )
    assert "untrusted ML-DSA key" in world.problem(forged, world.pq_key_id)
    code, out = world.verify(forged, world.pq_key_id)
    assert code == 1
    assert "is co-signed by untrusted ML-DSA key" in out


def test_claiming_the_pinned_key_id_for_another_key_fails(world):
    attacker = MLDSASigner(secrets.token_bytes(32).hex())
    signed_hash = world.checkpoint["signature"]["signed_hash"]
    forged = _with_signature(
        world.checkpoint,
        pq_public_key=attacker.public_key.hex(),
        pq_key_id=world.pq_key_id,  # the id the verifier pinned
        pq_signature=attacker.sign(signed_hash.encode()).hex(),
    )
    expected = "pq_key_id is not the sha256 of pq_public_key"
    assert world.problem(forged, world.pq_key_id) == expected
    code, out = world.verify(forged, world.pq_key_id)
    assert code == 1
    assert expected in out


def test_an_ml_dsa_signature_without_the_context_string_does_not_verify(world):
    # Same pinned key, same message, no FIPS 204 context: a signature the key
    # made for some other purpose must not count here.
    key = MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(world.pq_seed))
    signed_hash = world.checkpoint["signature"]["signed_hash"]
    forged = _with_signature(
        world.checkpoint, pq_signature=key.sign(signed_hash.encode()).hex()
    )
    assert (
        world.problem(forged, world.pq_key_id) == "has an invalid ML-DSA-65 signature"
    )
    code, _ = world.verify(forged, world.pq_key_id)
    assert code == 1
    # and the context is what the honest signer uses
    honest = key.sign(signed_hash.encode(), PQ_CONTEXT)
    ok = _with_signature(world.checkpoint, pq_signature=honest.hex())
    assert world.problem(ok, world.pq_key_id) is None


def test_another_parameter_set_is_refused_by_shape(world):
    small = MLDSA44PrivateKey.generate()
    signed_hash = world.checkpoint["signature"]["signed_hash"]
    public = small.public_key().public_bytes_raw()
    forged = _with_signature(
        world.checkpoint,
        pq_public_key=public.hex(),
        pq_key_id=pq_key_id(public),
        pq_signature=small.sign(signed_hash.encode(), PQ_CONTEXT).hex(),
    )
    assert "ML-DSA-65 public key" in world.problem(forged)  # even with no pin
    code, out = world.verify(forged, pq_key_id(public))
    assert code == 1
    assert "is not an ML-DSA-65 public key" in out


def test_an_unknown_field_in_a_hybrid_signature_is_refused(world):
    forged = _with_signature(world.checkpoint, pq_note="trust me")
    expected = "hybrid signature has unexpected or missing fields"
    assert world.problem(forged) == expected
    code, out = world.verify(forged, world.pq_key_id)
    assert code == 1
    assert expected in out


def test_the_verifier_refuses_a_pq_pin_it_cannot_apply(world):
    # Without a checkpoint there is nothing post-quantum to check: refuse the
    # flag rather than let a PASS read as post-quantum verified.
    command = [sys.executable, VERIFIER, str(world.records)]
    command += ["--envelopes", str(world.envelopes), "--trusted-key"]
    command += [world.keys["public_key"], "--trusted-pq-key-id", world.pq_key_id]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    assert done.returncode == 2
    assert "--trusted-pq-key-id checks checkpoint signatures" in done.stderr


# ---- keys are refused before anything is signed ---------------------------


def test_sign_hash_hybrid_refuses_without_a_pq_key(monkeypatch):
    monkeypatch.delenv(PQ_KEY_ENV, raising=False)
    signer = ReceiptSigner(seed_hex=generate_keypair()["signing_key"])
    assert signer.pq_key_id is None
    with pytest.raises(RuntimeError, match="no post-quantum key"):
        signer.sign_hash_hybrid("a" * 64)


@pytest.mark.parametrize(
    "seed, message",
    [
        ("awskms:arn:aws:kms:ap-south-1:1:key/x", "not supported yet"),
        ("gcpkms:projects/p/locations/l/keyRings/r/cryptoKeys/k", "not supported yet"),
        ("ab" * 31, "64-character hexadecimal"),
        ("zz" * 32, "64-character hexadecimal"),
    ],
)
def test_a_pq_seed_that_is_not_a_local_64_hex_seed_is_refused(seed, message):
    keys = generate_keypair()
    with pytest.raises(ValueError, match=message):
        ReceiptSigner(seed_hex=keys["signing_key"], pq_seed_hex=seed)


def test_the_pq_seed_must_differ_from_the_ed25519_seed():
    seed = generate_keypair()["signing_key"]
    with pytest.raises(ValueError, match="must differ"):
        ReceiptSigner(seed_hex=seed, pq_seed_hex=seed.upper())


def test_the_rust_signer_refuses_while_a_pq_key_is_set(monkeypatch):
    # The Rust runtime has no ML-DSA. A stand-in module lets the guard run
    # whether or not the wheel is built: it must refuse before signing, so
    # no checkpoint is ever signed Ed25519-only while a PQ key is configured.
    fake = types.ModuleType("pv_runtime")
    fake.RustReceiptSigner = lambda seed: pytest.fail("signed without the PQ half")  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "pv_runtime", fake)
    monkeypatch.setenv(PQ_KEY_ENV, secrets.token_bytes(32).hex())
    monkeypatch.delitem(sys.modules, "agent_dna.signer_bridge", raising=False)
    try:
        bridge = importlib.import_module("agent_dna.signer_bridge")
        with pytest.raises(RuntimeError, match="no ML-DSA-65"):
            bridge.ReceiptSigner(seed_hex=generate_keypair()["signing_key"])
    finally:
        # never leave a bridge bound to the stand-in for later tests
        sys.modules.pop("agent_dna.signer_bridge", None)


def test_a_pq_key_without_an_ed25519_key_is_reported_unused(tmp_path, monkeypatch):
    # The runtime starts unsigned without an Ed25519 key, as it does with no
    # key at all, so a key exported in a shell does not stop every demo and
    # gate started from it. It must not pass the ML-DSA key off as in use:
    # the signing status (startup banner, composition manifest) says it is
    # unused, and nothing is signed with half a hybrid signature.
    monkeypatch.delenv(KEY_ENV, raising=False)
    monkeypatch.setenv(PQ_KEY_ENV, secrets.token_bytes(32).hex())
    runtime = build_production_runtime(RuntimeConfig(db_path=str(tmp_path / "pv.db")))
    signing = runtime.composition["signing"]
    assert signing["status"] == "not_configured"
    assert "never signs alone, so it is unused" in signing["detail"]
    assert runtime.signer is None
    assert (
        checkpoint_for_store(runtime.store, signer=runtime.signer)["signature"] is None
    )


def test_an_ed25519_key_alone_reports_nothing_about_post_quantum(tmp_path, monkeypatch):
    monkeypatch.delenv(KEY_ENV, raising=False)
    monkeypatch.delenv(PQ_KEY_ENV, raising=False)
    runtime = build_production_runtime(RuntimeConfig(db_path=str(tmp_path / "pv.db")))
    assert "ML-DSA" not in runtime.composition["signing"]["detail"]


def test_the_checkpoint_command_refuses_a_pq_key_alone(world):
    env = {name: value for name, value in os.environ.items() if name != KEY_ENV}
    env[PQ_KEY_ENV] = world.pq_seed
    done = subprocess.run(
        [sys.executable, "-m", "agent_dna.checkpoint", str(world.records)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 2
    assert "never signs alone" in done.stderr
    assert done.stdout == ""  # no unsigned checkpoint was written


def test_keygen_writes_an_owner_only_seed_and_prints_the_key_id(tmp_path):
    out = tmp_path / "pq-seed.hex"
    done = subprocess.run(
        [sys.executable, "-m", "agent_dna.pq_signing", "keygen", "--out", str(out)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert out.stat().st_mode & 0o777 == 0o600
    key_id = MLDSASigner(out.read_text()).key_id
    assert key_id in done.stdout
    again = subprocess.run(
        [sys.executable, "-m", "agent_dna.pq_signing", "keygen", "--out", str(out)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert again.returncode == 1  # never overwrites a key


# ---- consumers of checkpoints keep working ---------------------------------


def test_a_counterparty_ledger_accepts_a_hybrid_checkpoint(world, tmp_path):
    ledger = CounterpartyLedger(tmp_path / "held.jsonl", [world.keys["public_key"]])
    assert (
        ledger.accept(world.checkpoint)["checkpoint_hash"]
        == (world.checkpoint["checkpoint_hash"])
    )


def test_the_live_server_signs_checkpoints_hybrid_and_names_the_key(
    tmp_path, monkeypatch
):
    from fastapi.testclient import TestClient

    from tests.decide_binding import decide_json

    keys, pq_seed = generate_keypair(), secrets.token_bytes(32).hex()
    grants = tmp_path / "grants.json"
    grants.write_text(
        json.dumps(
            [
                {
                    "agent_id": "crm-bot",
                    "capability": "crm.read_contact",
                    "granted_by": "ops",
                }
            ]
        )
    )
    monkeypatch.setenv("PV_DB_PATH", str(tmp_path / "pv.db"))
    monkeypatch.setenv("PV_GRANTS_FILE", str(grants))
    monkeypatch.setenv("PV_BASELINE_CAPABILITIES", "crm.read_contact")
    monkeypatch.delenv("PV_API_KEYS_FILE", raising=False)
    monkeypatch.delenv("PV_USE_RUST_SIGNER", raising=False)
    monkeypatch.setenv("PV_ALLOW_NO_AUTH", "1")
    monkeypatch.setenv("PV_RECEIPT_SIGNING_KEY", keys["signing_key"])
    monkeypatch.setenv("PV_TRUSTED_PUBLIC_KEYS", keys["public_key"])
    monkeypatch.setenv(PQ_KEY_ENV, pq_seed)
    import api.server as server

    importlib.reload(server)
    expected_id = MLDSASigner(pq_seed).key_id
    with TestClient(server.app) as client:
        for _ in range(2):
            body = decide_json("crm-bot", "crm.read_contact", arguments={"id": "C-1"})
            assert client.post("/v1/decide", json=body).status_code == 200
        signing = client.get("/").json()["signing"]
        checkpoint = client.get("/v1/audit/checkpoint").json()
        records = client.get("/v1/audit/export").text
        envelopes = client.get("/v1/audit/envelopes").text

    assert signing["checkpoints"] == {
        "algorithm": HYBRID_ALGORITHM,
        "pq_key_id": expected_id,
    }
    assert checkpoint["signature"]["algorithm"] == HYBRID_ALGORITHM
    (tmp_path / "r.jsonl").write_text(records)
    (tmp_path / "r.env").write_text(envelopes)
    (tmp_path / "cp.json").write_text(json.dumps(checkpoint))
    done = subprocess.run(
        [
            sys.executable,
            VERIFIER,
            str(tmp_path / "r.jsonl"),
            "--envelopes",
            str(tmp_path / "r.env"),
            "--trusted-key",
            keys["public_key"],
            "--checkpoint",
            str(tmp_path / "cp.json"),
            "--trusted-pq-key-id",
            expected_id,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stdout
    assert "both halves verified" in done.stdout
