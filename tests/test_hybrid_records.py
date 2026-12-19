"""Every record signed Ed25519 + ML-DSA-65 (ADR 0058).

With ``PV_HYBRID_RECORDS=1`` each decision and execution event carries the
bound hybrid envelope checkpoints already carry (ADR 0051), so a record is
post-quantum evidence on its own, not only through the checkpoint that later
commits to it. These tests hold that to the same rules as checkpoints: BOTH
halves verify, a pinned ML-DSA key refuses any other, a stripped or changed
post-quantum half fails, and an auditor can require every record to be
hybrid. They run against the independent verifier (tools/verify_records.py)
and the in-repo checks, on whichever ML-DSA backend this machine has
(tests/test_rust_mldsa_parity.py holds the two backends to each other).

The recorder no longer keeps every envelope in memory once a store keeps
them: a hybrid envelope is about 11 KB.
"""

from __future__ import annotations

import dataclasses
import importlib
import itertools
import json
import secrets
import sqlite3
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

from agent_dna import pq_signing
from agent_dna.advisory import AdvisorySignal, Severity
from agent_dna.decision import DecisionEngine
from agent_dna.decision_recorder import (
    HYBRID_RECORDS_ENV,
    DecisionRecorder,
    EnvelopeMap,
    hybrid_records_from_env,
)
from agent_dna.grants import GrantRegistry
from agent_dna.pq_signing import (
    BOUND_BINDING,
    HYBRID_ALGORITHM,
    MLDSA_BACKEND_ENV,
    PQ_KEY_ENV,
    MLDSASigner,
    PQUnavailableError,
    mldsa_backend_choice,
)
from agent_dna.signer_python import (
    KEY_ENV,
    ReceiptSigner,
    generate_keypair,
    verify_envelope,
    verify_trusted_envelope,
)
from agent_dna.sqlite_store import SQLiteDecisionStore
from agent_dna.trace import AgentAction
from tests.pg_support import requires_pg
from tests.test_authorize_mint_claim import (
    _authorize_body,
    _decide_allow,
    build_mint_env,
)

VERIFIER = "tools/verify_records.py"
AGENTS = ("treasury-bot", "crm-bot", "treasury-bot")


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
    """Decisions and execution events recorded by one signer into SQLite."""

    def __init__(self, tmp_path: Path, store=None):
        self.tmp = tmp_path
        self.keys = generate_keypair()
        self.signer = ReceiptSigner(
            seed_hex=self.keys["signing_key"],
            pq_seed_hex=secrets.token_bytes(32).hex(),
        )
        self.pq_key_id = self.signer.pq_key_id
        self.store = store or SQLiteDecisionStore(tmp_path / "audit.db")
        registry = GrantRegistry()
        for agent in set(AGENTS):
            registry.grant(agent_id=agent, capability="ledger.read", granted_by="ops")
        self.engine = DecisionEngine(scorer=_Scorer(), authorizer=registry)
        self.clock = itertools.count(1)
        self.start = time.time()
        self.records: list = []

    def recorder(self, *, hybrid: bool) -> DecisionRecorder:
        return DecisionRecorder(
            store=self.store, signer=self.signer, hybrid_records=hybrid
        )

    def run(self, *, hybrid: bool = True) -> DecisionRecorder:
        recorder = self.recorder(hybrid=hybrid)
        for agent in AGENTS:
            action = AgentAction(
                agent_id=agent,
                capability="ledger.read",
                timestamp=self.start + next(self.clock),
            )
            record = recorder.record(action, self.engine.decide(action))
            recorder.report_outcome(record.decision_id, "ok", "done")
            self.records.append(record)
        return recorder

    def export(self) -> tuple[Path, Path]:
        records = Path(self.store.export_jsonl(self.tmp / "records.jsonl"))
        envelopes = Path(self.store.export_envelopes_jsonl(self.tmp / "records.env"))
        return records, envelopes

    def envelopes(self) -> list[dict]:
        _, path = self.export()
        return [json.loads(line) for line in path.read_text().splitlines() if line]

    def verify(self, *extra: str, envelopes: Path | None = None) -> tuple[int, str]:
        records, exported = self.export()
        command = [sys.executable, VERIFIER, str(records)]
        command += ["--envelopes", str(envelopes or exported)]
        command += ["--trusted-key", self.keys["public_key"], *extra]
        done = subprocess.run(command, capture_output=True, text=True, check=False)
        return done.returncode, done.stdout + done.stderr

    def write_envelopes(self, envelopes: list[dict]) -> Path:
        path = self.tmp / "changed.env"
        path.write_text("".join(json.dumps(e) + "\n" for e in envelopes))
        return path


@pytest.fixture()
def world(tmp_path):
    return World(tmp_path)


# ---- what the recorder signs -----------------------------------------------


def test_every_record_and_execution_event_is_signed_hybrid(world):
    world.run()
    envelopes = world.envelopes()
    assert len(envelopes) == 2 * len(AGENTS)  # decisions and their outcomes
    for envelope in envelopes:
        assert envelope["algorithm"] == HYBRID_ALGORITHM
        assert envelope["binding"] == BOUND_BINDING
        assert envelope["pq_key_id"] == world.pq_key_id
        signed = envelope["signed_hash"]
        assert verify_envelope(envelope, signed)
        trusted = [world.keys["public_key"]]
        assert verify_trusted_envelope(
            envelope, signed, trusted_keys=trusted, trusted_pq_key_ids=[world.pq_key_id]
        )
        assert not verify_trusted_envelope(
            envelope, signed, trusted_keys=trusted, trusted_pq_key_ids=["ab" * 32]
        )
        assert not verify_trusted_envelope(
            envelope, signed, trusted_keys=[generate_keypair()["public_key"]]
        )
        assert not verify_envelope(envelope, "0" * 64)


def test_a_changed_ml_dsa_byte_fails_the_in_repo_check(world):
    world.run()
    envelope = world.envelopes()[0]
    flipped = "1" if envelope["pq_signature"][100] == "0" else "0"
    envelope["pq_signature"] = (
        envelope["pq_signature"][:100] + flipped + envelope["pq_signature"][101:]
    )
    assert not verify_envelope(envelope, envelope["signed_hash"])


def test_hybrid_records_need_an_ml_dsa_key(world):
    classical = ReceiptSigner(seed_hex=generate_keypair()["signing_key"])
    with pytest.raises(ValueError, match=PQ_KEY_ENV):
        DecisionRecorder(signer=classical, hybrid_records=True)
    # without a signer nothing is signed at all, which the signing status says
    assert DecisionRecorder(hybrid_records=True).hybrid_records


def test_the_setting_is_one_or_zero(monkeypatch):
    assert hybrid_records_from_env("1") and hybrid_records_from_env("yes")
    assert not hybrid_records_from_env("0")
    assert not hybrid_records_from_env("")
    with pytest.raises(ValueError, match=HYBRID_RECORDS_ENV):
        hybrid_records_from_env("maybe")
    monkeypatch.setenv(HYBRID_RECORDS_ENV, "true")
    assert hybrid_records_from_env()
    monkeypatch.delenv(HYBRID_RECORDS_ENV)
    assert not hybrid_records_from_env()


def test_an_unsealed_record_is_refused_before_anything_is_signed(world):
    world.run()
    tampered = dataclasses.replace(world.records[0], reason="rewritten afterwards")
    with pytest.raises(ValueError, match="unsealed or tampered"):
        world.signer.sign_record_hybrid(tampered)


# ---- what the independent verifier proves -----------------------------------


def test_the_verifier_checks_both_halves_with_the_key_pinned(world):
    world.run()
    code, out = world.verify(
        "--trusted-pq-key-id", world.pq_key_id, "--require-hybrid-records"
    )
    assert code == 0, out
    assert "hybrid envelopes: 6" in out
    assert (
        f"6 of 6 record envelopes {HYBRID_ALGORITHM} bound, both halves "
        "verified, ML-DSA key pinned" in out
    )


def test_without_a_pin_the_verifier_says_the_ml_dsa_key_is_unpinned(world):
    world.run()
    code, out = world.verify()
    assert code == 0, out
    assert "ML-DSA key NOT PINNED" in out


def test_another_ml_dsa_key_is_refused_when_one_is_pinned(world):
    world.run()
    code, out = world.verify("--trusted-pq-key-id", "ab" * 32)
    assert code == 1
    assert "co-signed by untrusted ML-DSA key" in out


def test_a_changed_ml_dsa_byte_fails_the_verifier(world):
    world.run()
    envelopes = world.envelopes()
    signature = envelopes[2]["pq_signature"]
    flipped = "1" if signature[-2] == "0" else "0"
    envelopes[2]["pq_signature"] = signature[:-2] + flipped + signature[-1]
    path = world.write_envelopes(envelopes)
    code, out = world.verify("--trusted-pq-key-id", world.pq_key_id, envelopes=path)
    assert code == 1
    assert "envelopes line 3: has an invalid ML-DSA-65 signature" in out


def test_a_post_quantum_half_stripped_off_fails(world):
    # Keep the Ed25519 half, drop the rest: that half signed the bound
    # message, not the record hash, so it does not pass as a classical one.
    world.run()
    envelopes = world.envelopes()
    stripped = {
        key: envelopes[0][key]
        for key in (
            "envelope_id",
            "signed_hash",
            "signature",
            "public_key",
            "key_id",
        )
    }
    envelopes[0] = {**stripped, "algorithm": "Ed25519"}
    path = world.write_envelopes(envelopes)
    code, out = world.verify(envelopes=path)
    assert code == 1
    assert "envelopes line 1: invalid Ed25519 signature" in out
    code, out = world.verify(
        "--trusted-pq-key-id",
        world.pq_key_id,
        "--require-hybrid-records",
        envelopes=path,
    )
    assert code == 1
    assert "envelopes line 1: signed with Ed25519 alone" in out


def test_an_auditor_can_require_every_record_hybrid(world):
    # The first records were signed before hybrid records were switched on:
    # they verify, and the verifier says how many carried the ML-DSA half.
    world.run(hybrid=False)
    world.run(hybrid=True)
    code, out = world.verify("--trusted-pq-key-id", world.pq_key_id)
    assert code == 0, out
    assert "6 of 12 record envelopes" in out
    code, out = world.verify(
        "--trusted-pq-key-id", world.pq_key_id, "--require-hybrid-records"
    )
    assert code == 1
    assert out.count("signed with Ed25519 alone") == 6


def test_require_hybrid_records_needs_envelopes_and_a_pin(world):
    world.run()
    records, envelopes = world.export()
    command = [sys.executable, VERIFIER, str(records), "--require-hybrid-records"]
    command += [
        "--envelopes",
        str(envelopes),
        "--trusted-key",
        world.keys["public_key"],
    ]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    assert done.returncode == 2
    assert "--require-hybrid-records checks record envelopes" in done.stderr


# ---- memory: envelopes stay in the store ------------------------------------


def test_envelopes_past_the_cache_are_read_back_from_the_store(world):
    world.run()
    hashes = [e["signed_hash"] for e in world.envelopes()]
    envelopes = EnvelopeMap(world.store, cache_size=2)
    for signed in hashes:
        envelopes[signed] = world.store.get_envelope(signed)
    assert envelopes.cached() == 2
    for signed in hashes:  # the four evicted ones come back from SQLite
        assert signed in envelopes
        assert envelopes[signed] == world.store.get_envelope(signed)
    assert "f" * 64 not in envelopes
    assert envelopes.get("f" * 64) is None
    with pytest.raises(KeyError):
        envelopes["f" * 64]


def test_a_restarted_recorder_loads_no_envelopes_into_memory(world):
    world.run()
    restarted = world.recorder(hybrid=True)
    assert restarted.envelopes.cached() == 0
    assert len(restarted.envelopes) == 2 * len(AGENTS)  # counted in the store
    for envelope in world.envelopes():
        assert restarted.envelopes[envelope["signed_hash"]] == envelope


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=requires_pg)])
def either_store(request, tmp_path):
    if request.param == "sqlite":
        store = SQLiteDecisionStore(tmp_path / "either.db")
    else:
        from agent_dna.pg_store import PostgresDecisionStore

        store = PostgresDecisionStore(request.getfixturevalue("dsn"))
    yield store
    store.close()


def test_hybrid_envelopes_come_back_from_either_store(tmp_path, either_store):
    world = World(tmp_path, store=either_store)
    world.run()
    restarted = world.recorder(hybrid=True)
    assert restarted.envelopes.cached() == 0
    assert len(restarted.envelopes) == 2 * len(AGENTS)
    for record in world.records:
        envelope = restarted.envelopes[record.record_hash]
        assert envelope["algorithm"] == HYBRID_ALGORITHM
        assert verify_envelope(envelope, record.record_hash)


def test_without_a_store_every_envelope_stays_in_memory():
    envelopes = EnvelopeMap(None, cache_size=2)
    for n in range(5):
        envelopes[f"{n:064x}"] = {"n": n}
    assert envelopes.cached() == len(envelopes) == 5


# ---- which ML-DSA implementation signs ---------------------------------------


def test_the_backend_setting_is_checked(monkeypatch):
    assert mldsa_backend_choice("OpenSSL") == "openssl"
    monkeypatch.setenv(MLDSA_BACKEND_ENV, "rust")
    assert mldsa_backend_choice() == "rust"
    monkeypatch.delenv(MLDSA_BACKEND_ENV)
    assert mldsa_backend_choice() == "auto"
    with pytest.raises(ValueError, match=MLDSA_BACKEND_ENV):
        mldsa_backend_choice("fastest")


def test_rust_is_refused_without_the_wheel_and_auto_uses_openssl(monkeypatch):
    monkeypatch.setattr(pq_signing, "native_mldsa", lambda: None)
    seed = secrets.token_bytes(32).hex()
    with pytest.raises(PQUnavailableError, match="refusing to fall back"):
        MLDSASigner(seed, backend="rust")
    assert MLDSASigner(seed, backend="auto").backend == "openssl"
    assert MLDSASigner(seed, backend="openssl").backend == "openssl"


def _stand_in(public_key: bytes, signature: bytes) -> types.ModuleType:
    class Signer:
        def __init__(self, seed_hex):
            self.public_key = public_key
            self.key_id = "unused"

        def sign(self, message, context):
            return signature

    module = types.ModuleType("pv_runtime")
    module.RustMlDsa65Signer = Signer  # type: ignore[attr-defined]
    module.mldsa_backend = lambda: "stand-in"  # type: ignore[attr-defined]
    return module


def test_a_native_key_openssl_does_not_derive_is_refused(monkeypatch):
    stand_in = _stand_in(b"\x01" * 1952, b"\x00" * 3309)
    monkeypatch.setattr(pq_signing, "native_mldsa", lambda: stand_in)
    with pytest.raises(RuntimeError, match="different ML-DSA-65 key"):
        MLDSASigner(secrets.token_bytes(32).hex())


def test_a_native_signature_openssl_rejects_is_never_returned(monkeypatch):
    # Every signature, from either implementation, is checked by OpenSSL,
    # the implementation auditors run, before it is used.
    seed = secrets.token_bytes(32).hex()
    real = MLDSASigner(seed, backend="openssl")
    stand_in = _stand_in(real.public_key, b"\x00" * 3309)
    monkeypatch.setattr(pq_signing, "native_mldsa", lambda: stand_in)
    signer = MLDSASigner(seed)
    assert signer.backend == "rust-libcrux-stand-in"
    with pytest.raises(RuntimeError, match="did not verify"):
        signer.sign(b"message", b"")


# ---- the API -----------------------------------------------------------------


def _hybrid_env(monkeypatch) -> dict[str, str]:
    keys = generate_keypair()
    monkeypatch.setenv(KEY_ENV, keys["signing_key"])
    monkeypatch.setenv("PV_TRUSTED_PUBLIC_KEYS", keys["public_key"])
    monkeypatch.setenv(PQ_KEY_ENV, secrets.token_bytes(32).hex())
    monkeypatch.setenv(HYBRID_RECORDS_ENV, "1")
    return keys


def test_the_api_signs_decisions_hybrid_and_says_so(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from tests.decide_binding import decide_json

    _hybrid_env(monkeypatch)
    monkeypatch.setenv("PV_DB_PATH", str(tmp_path / "pv.db"))
    monkeypatch.setenv("PV_ALLOW_NO_AUTH", "1")
    monkeypatch.delenv("PV_API_KEYS_FILE", raising=False)
    import api.server as server

    importlib.reload(server)
    with TestClient(server.app) as client:
        decided = client.post(
            "/v1/decide", json=decide_json("hybrid-agent", "crm.read_contact")
        )
        envelope = decided.json()["envelope"]
        signing = client.get("/").json()["signing"]
        verified = client.get("/v1/verify").json()["signatures"]
    assert envelope["algorithm"] == HYBRID_ALGORITHM
    assert signing["records"]["pq_key_id"] == envelope["pq_key_id"]
    assert signing["pq_backend"].startswith(("openssl", "rust-libcrux-"))
    assert verified["valid_envelopes"] == 1 and verified["invalid_envelopes"] == 0


@pytest.fixture()
def hybrid_mint_env(tmp_path, monkeypatch):
    _hybrid_env(monkeypatch)
    yield from build_mint_env(tmp_path, monkeypatch)


def test_a_permit_mints_for_a_hybrid_signed_decision(hybrid_mint_env):
    # /v1/authorize re-checks the stored decision's signature before it
    # mints: a hybrid envelope must pass that check whole, and fail it once
    # its ML-DSA half is changed in the store.
    client, key = hybrid_mint_env["client"], hybrid_mint_env["key"]
    first = _decide_allow(client, key)
    minted = client.post(
        "/v1/authorize", headers={"X-API-Key": key}, json=_authorize_body(first)
    )
    assert minted.status_code == 200, minted.text

    second = _decide_allow(client, key)
    with sqlite3.connect(hybrid_mint_env["db_path"]) as db:
        (stored,) = db.execute(
            "SELECT envelope FROM envelopes WHERE record_hash = ?",
            (second["record_hash"],),
        ).fetchone()
        envelope = json.loads(stored)
        assert envelope["algorithm"] == HYBRID_ALGORITHM
        signature = envelope["pq_signature"]
        envelope["pq_signature"] = ("1" if signature[0] == "0" else "0") + signature[1:]
        db.execute(
            "UPDATE envelopes SET envelope = ? WHERE record_hash = ?",
            (json.dumps(envelope), second["record_hash"]),
        )
    refused = client.post(
        "/v1/authorize", headers={"X-API-Key": key}, json=_authorize_body(second)
    )
    assert refused.status_code == 403, refused.text
    assert "no valid signature" in refused.text
