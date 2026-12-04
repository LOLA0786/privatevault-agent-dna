"""Evidence that leaves the operator is signed hybrid (ADR 0057).

Checkpoints and witness cosignatures already carried a bound Ed25519 +
ML-DSA-65 signature once an ML-DSA key was set (ADRs 0050, 0051, 0054).
Export manifests and counterparty acknowledgements stayed Ed25519, though
they are the evidence most likely to be produced years later. Now every
one of them is signed by one helper and checked by one rule.

Claims -> tests:
  - With an ML-DSA key every kind of evidence is signed hybrid, without
    one it stays Ed25519
    -> test_evidence_is_signed_hybrid_once_an_ml_dsa_key_is_set,
       test_without_an_ml_dsa_key_evidence_stays_ed25519
  - A hybrid export manifest verifies both halves; a pinned ML-DSA key
    refuses one re-signed with Ed25519 alone, another ML-DSA key, a
    tampered half and an edited manifest; an Ed25519 manifest still
    verifies where nothing is pinned
    -> test_a_hybrid_manifest_verifies_both_halves_with_the_key_pinned and
       the manifest tests after it
  - The standalone verifier checks custody (the file's SHA-256 and record
    count) and the manifest's signature like a checkpoint's, and agrees
    with the library
    -> test_the_standalone_verifier_checks_custody_and_both_halves and the
       verifier tests after it, test_library_and_standalone_verifier_agree
  - GET /v1/audit/export/signed returns the export with a hybrid-signed
    manifest naming who asked, and refuses without a signing key
    -> test_the_signed_export_is_the_export_with_a_hybrid_manifest,
       test_the_signed_export_names_the_audit_key_that_asked,
       test_the_signed_export_is_refused_without_a_signing_key
  - Counterparty acknowledgements are hybrid; a pinned holder key refuses
    one stripped back to Ed25519; Ed25519 acknowledgements still verify
    unpinned
    -> test_an_acknowledgement_is_hybrid_and_verifies_with_the_holder_key_pinned
       and the acknowledgement tests after it
  - JSON nested too deep to parse is a failure in every input the verifier
    reads, not a crash with no verdict
    -> test_deeply_nested_json_is_a_failure_not_a_crash[*]
"""

from __future__ import annotations

import importlib
import io
import itertools
import json
import secrets
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest

from agent_dna.advisory import AdvisorySignal, Severity
from agent_dna.checkpoint import build_checkpoint, envelope_problem
from agent_dna.decision import DecisionEngine
from agent_dna.decision_recorder import DecisionRecorder
from agent_dna.export_manifest import (
    ExportManifest,
    create_export_manifest,
    verify_export_manifest,
)
from agent_dna.multi_agent_security import CounterpartyLedger, verify_acknowledgement
from agent_dna.open_authorizer import OpenAuthorizer
from agent_dna.pq_signing import HYBRID_ALGORITHM, PQ_KEY_ENV, is_bound, sign_evidence
from agent_dna.signer_python import ReceiptSigner, generate_keypair
from agent_dna.sqlite_store import SQLiteDecisionStore
from agent_dna.trace import AgentAction

ROOT = Path(__file__).resolve().parents[1]
VERIFIER = str(ROOT / "tools" / "verify_records.py")


class _Scorer:
    def score(self, action, prev=None):
        return AdvisorySignal(
            agent_id=action.agent_id,
            capability=action.capability,
            drift_score=0.0,
            severity=Severity.INFO,
            reasons=[],
        )


class Party:
    """One operator: an Ed25519 key, an ML-DSA key, its own log."""

    def __init__(self, tmp_path: Path, name: str):
        self.tmp = tmp_path / name
        self.tmp.mkdir()
        self.keys = generate_keypair()
        self.pq_seed = secrets.token_bytes(32).hex()
        self.hybrid = ReceiptSigner(
            seed_hex=self.keys["signing_key"], pq_seed_hex=self.pq_seed
        )
        # the same Ed25519 key with no ML-DSA key: what a forger who broke
        # Ed25519 alone can sign with
        self.classical = ReceiptSigner(
            seed_hex=self.keys["signing_key"], pq_seed_hex=""
        )
        self.public_key = self.keys["public_key"]
        self.pq_key_id = self.hybrid.pq_key_id
        self.store = SQLiteDecisionStore(self.tmp / "audit.db")
        recorder = DecisionRecorder(store=self.store, signer=self.hybrid)
        engine = DecisionEngine(scorer=_Scorer(), authorizer=OpenAuthorizer())
        tick, start = itertools.count(1), time.time()
        for agent in ("settlement-bot", "crm-bot", "settlement-bot"):
            action = AgentAction(
                agent_id=agent, capability="ledger.post", timestamp=start + next(tick)
            )
            record = recorder.record(action, engine.decide(action))
            recorder.report_outcome(record.decision_id, "ok", "posted")
        self.records = Path(self.store.export_jsonl(self.tmp / "records.jsonl"))
        self.count = sum(1 for line in self.records.read_text().splitlines() if line)


@pytest.fixture
def party(tmp_path):
    party = Party(tmp_path, "operator")
    yield party
    party.store.close()


def _manifest(party: Party, signer=None, **overrides) -> dict:
    signer = party.hybrid if signer is None else signer
    count = overrides.pop("record_count", party.count)
    manifest = create_export_manifest(
        party.records, count, requested_by="auditor-1", signer=signer
    )
    return manifest.to_dict()


def _resigned(manifest: dict, signer) -> dict:
    """The same manifest, its signature replaced by one from ``signer``."""
    body = {k: v for k, v in manifest.items() if k != "signature"}
    digest = ExportManifest(**body)._content_hash()
    return {**manifest, "signature": sign_evidence(signer, digest)}


def _flip(hex_text: str) -> str:
    return ("1" if hex_text[0] != "1" else "2") + hex_text[1:]


def _write(path: Path, manifest: dict) -> Path:
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return path


def _verify(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, VERIFIER, *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _custody(done: subprocess.CompletedProcess) -> str:
    return next(line for line in done.stdout.splitlines() if line.startswith("custody"))


# ---- one helper signs every kind of evidence --------------------------------


def test_evidence_is_signed_hybrid_once_an_ml_dsa_key_is_set(party):
    digest = "ab" * 32
    envelope = sign_evidence(party.hybrid, digest)
    assert envelope["algorithm"] == HYBRID_ALGORITHM and is_bound(envelope)
    assert envelope["pq_key_id"] == party.pq_key_id
    assert (
        envelope_problem(envelope, digest, [party.public_key], [party.pq_key_id])
        is None
    )
    # every artifact that leaves the operator goes through it
    checkpoint = build_checkpoint(
        party.records.read_text().splitlines(), signer=party.hybrid
    )
    assert is_bound(checkpoint["signature"])
    assert is_bound(_manifest(party)["signature"])


def test_without_an_ml_dsa_key_evidence_stays_ed25519(party):
    digest = "cd" * 32
    envelope = sign_evidence(party.classical, digest)
    assert envelope["algorithm"] == "Ed25519"
    assert envelope_problem(envelope, digest, [party.public_key]) is None
    assert _manifest(party, party.classical)["signature"]["algorithm"] == "Ed25519"


# ---- export manifests ---------------------------------------------------------


def test_a_hybrid_manifest_verifies_both_halves_with_the_key_pinned(party):
    result = verify_export_manifest(
        _manifest(party),
        party.records,
        trusted_keys={party.public_key},
        trusted_pq_key_ids={party.pq_key_id},
    )
    assert result["custody_verified"] is True
    assert result["post_quantum_verified"] is True
    assert result["signature_algorithm"] == HYBRID_ALGORITHM
    assert result["signature_problem"] is None


def test_without_a_pin_a_bound_manifest_verifies_but_is_not_post_quantum_verified(
    party,
):
    result = verify_export_manifest(
        _manifest(party), party.records, trusted_keys={party.public_key}
    )
    assert result["custody_verified"] is True
    assert result["post_quantum_verified"] is False


def test_a_pinned_key_refuses_a_manifest_resigned_with_ed25519_alone(party):
    """What a forger holding only the Ed25519 key can make: the pin stops it."""
    forged = _resigned(_manifest(party), party.classical)
    unpinned = verify_export_manifest(
        forged, party.records, trusted_keys={party.public_key}
    )
    assert unpinned["custody_verified"] is True  # nothing pinned, nothing to miss
    pinned = verify_export_manifest(
        forged,
        party.records,
        trusted_keys={party.public_key},
        trusted_pq_key_ids={party.pq_key_id},
    )
    assert pinned["custody_verified"] is False
    assert "Ed25519 only" in pinned["signature_problem"]


def test_an_ed25519_manifest_still_verifies_without_a_pin(party):
    result = verify_export_manifest(
        _manifest(party, party.classical),
        party.records,
        trusted_keys={party.public_key.upper()},  # trust stays case-insensitive
    )
    assert result["custody_verified"] is True
    assert result["post_quantum_verified"] is False


def test_a_tampered_ml_dsa_half_fails_pinned_or_not(party):
    manifest = _manifest(party)
    signature = dict(manifest["signature"])
    signature["pq_signature"] = _flip(signature["pq_signature"])
    tampered = {**manifest, "signature": signature}
    for pins in ((), (party.pq_key_id,)):
        result = verify_export_manifest(
            tampered,
            party.records,
            trusted_keys={party.public_key},
            trusted_pq_key_ids=pins,
        )
        assert result["custody_verified"] is False
        assert "ML-DSA-65 signature" in result["signature_problem"]


def test_another_ml_dsa_key_is_refused_by_the_pin(party):
    other = ReceiptSigner(
        seed_hex=party.keys["signing_key"], pq_seed_hex=secrets.token_bytes(32).hex()
    )
    result = verify_export_manifest(
        _resigned(_manifest(party), other),
        party.records,
        trusted_keys={party.public_key},
        trusted_pq_key_ids={party.pq_key_id},
    )
    assert result["custody_verified"] is False
    assert "untrusted ML-DSA key" in result["signature_problem"]


def test_an_edited_manifest_fails_its_signature(party):
    edited = {**_manifest(party), "requested_by": "someone-else"}
    result = verify_export_manifest(
        edited,
        party.records,
        trusted_keys={party.public_key},
        trusted_pq_key_ids={party.pq_key_id},
    )
    assert result["custody_verified"] is False
    assert "different hash" in result["signature_problem"]


# ---- the standalone verifier (check 16, CUSTODY) --------------------------------


def test_the_standalone_verifier_checks_custody_and_both_halves(party):
    manifest = _write(party.tmp / "manifest.json", _manifest(party))
    done = _verify(
        str(party.records),
        "--manifest",
        str(manifest),
        "--trusted-key",
        party.public_key,
        "--trusted-pq-key-id",
        party.pq_key_id,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    custody = _custody(done)
    assert "this file matches it" in custody and "for auditor-1" in custody
    assert "both halves verified, ML-DSA key pinned" in custody
    # custody is not origin: without envelopes the output still says so
    assert "origin          : NOT VERIFIED" in done.stdout


def test_the_standalone_verifier_says_when_the_ml_dsa_key_is_not_pinned(party):
    manifest = _write(party.tmp / "manifest.json", _manifest(party))
    done = _verify(
        str(party.records),
        "--manifest",
        str(manifest),
        "--trusted-key",
        party.public_key,
    )
    assert done.returncode == 0, done.stdout
    assert "NOT PINNED" in _custody(done)


def test_the_standalone_verifier_refuses_an_altered_file(party):
    manifest = _write(party.tmp / "manifest.json", _manifest(party))
    with open(party.records, "a", encoding="utf-8") as handle:
        handle.write("\n")  # one byte: no record changes, the file does
    done = _verify(
        str(party.records),
        "--manifest",
        str(manifest),
        "--trusted-key",
        party.public_key,
    )
    assert done.returncode == 1
    assert "does NOT match it" in _custody(done)
    assert "SHA-256 differs" in done.stdout


def test_the_standalone_verifier_refuses_a_wrong_record_count(party):
    manifest = _write(
        party.tmp / "manifest.json", _manifest(party, record_count=party.count + 1)
    )
    done = _verify(
        str(party.records),
        "--manifest",
        str(manifest),
        "--trusted-key",
        party.public_key,
    )
    assert done.returncode == 1
    assert f"lists {party.count + 1} records; the file has {party.count}" in done.stdout


def test_the_standalone_verifier_refuses_ed25519_alone_under_a_pin(party):
    forged = _resigned(_manifest(party), party.classical)
    manifest = _write(party.tmp / "manifest.json", forged)
    done = _verify(
        str(party.records),
        "--manifest",
        str(manifest),
        "--trusted-key",
        party.public_key,
        "--trusted-pq-key-id",
        party.pq_key_id,
    )
    assert done.returncode == 1
    assert "is signed with Ed25519 only" in done.stdout
    assert "signature REFUSED" in _custody(done)


def test_the_standalone_verifier_refuses_an_untrusted_key_and_an_unsigned_manifest(
    party,
):
    stranger = generate_keypair()["public_key"]
    signed = _write(party.tmp / "signed.json", _manifest(party))
    done = _verify(
        str(party.records), "--manifest", str(signed), "--trusted-key", stranger
    )
    assert done.returncode == 1 and "untrusted key" in done.stdout
    unsigned = _write(
        party.tmp / "unsigned.json", {**_manifest(party), "signature": None}
    )
    done = _verify(
        str(party.records),
        "--manifest",
        str(unsigned),
        "--trusted-key",
        party.public_key,
    )
    assert done.returncode == 1 and "is unsigned" in done.stdout


def test_without_a_trusted_key_custody_signature_is_reported_not_verified(party):
    signed = _write(party.tmp / "signed.json", _manifest(party))
    done = _verify(str(party.records), "--manifest", str(signed))
    assert done.returncode == 0
    assert "signature NOT VERIFIED -- no --trusted-key supplied" in _custody(done)
    unsigned = _write(
        party.tmp / "unsigned.json", {**_manifest(party), "signature": None}
    )
    done = _verify(str(party.records), "--manifest", str(unsigned))
    assert "UNSIGNED" in _custody(done)


@pytest.mark.parametrize(
    "text",
    [
        "[]",
        '{"manifest_id": "x"}',
        "not json",
        '{"manifest_id": "a", "manifest_id": "b"}',
    ],
)
def test_a_malformed_manifest_is_a_failure_not_a_crash(party, text):
    bad = party.tmp / "bad.json"
    bad.write_text(text)
    done = _verify(str(party.records), "--manifest", str(bad))
    assert done.returncode == 1, done.stderr
    assert "Traceback" not in done.stderr
    assert "FAIL manifest" in done.stdout


@pytest.mark.parametrize(
    "case",
    [
        "hybrid",
        "classical",
        "stripped",
        "tampered",
        "other-key",
        "edited",
        "wrong-count",
    ],
)
def test_library_and_standalone_verifier_agree(party, case):
    other = ReceiptSigner(
        seed_hex=party.keys["signing_key"], pq_seed_hex=secrets.token_bytes(32).hex()
    )
    manifest = _manifest(party)
    if case == "classical":
        manifest = _manifest(party, party.classical)
    elif case == "stripped":
        manifest = _resigned(manifest, party.classical)
    elif case == "tampered":
        signature = dict(manifest["signature"])
        signature["pq_signature"] = _flip(signature["pq_signature"])
        manifest = {**manifest, "signature": signature}
    elif case == "other-key":
        manifest = _resigned(manifest, other)
    elif case == "edited":
        manifest = {**manifest, "exported_at": manifest["exported_at"] + 1}
    elif case == "wrong-count":
        manifest = _manifest(party, record_count=party.count + 1)
    for pins in ((), (party.pq_key_id,)):
        library = verify_export_manifest(
            manifest,
            party.records,
            trusted_keys={party.public_key},
            trusted_pq_key_ids=pins,
        )
        # the library checks custody and signature; the record count is the
        # verifier's extra check against the file
        library_pass = (
            library["custody_verified"] and manifest["record_count"] == party.count
        )
        args = [
            str(party.records),
            "--manifest",
            str(_write(party.tmp / "m.json", manifest)),
        ]
        args += ["--trusted-key", party.public_key]
        args += ["--trusted-pq-key-id", party.pq_key_id] if pins else []
        assert (_verify(*args).returncode == 0) == library_pass, (case, pins)


def test_trusted_key_needs_envelopes_or_a_manifest(party):
    done = _verify(str(party.records), "--trusted-key", party.public_key)
    assert done.returncode == 2 and "must be supplied together" in done.stderr
    manifest = _write(party.tmp / "manifest.json", _manifest(party))
    done = _verify(
        str(party.records),
        "--manifest",
        str(manifest),
        "--trusted-key",
        party.public_key,
        "--trusted-pq-key-id",
        party.pq_key_id,
    )
    assert done.returncode == 0, done.stderr


# ---- GET /v1/audit/export/signed ------------------------------------------------


def _server(tmp_path, monkeypatch, *, signing=True, keys_file=None):
    from agent_dna.apikeys import generate_key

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
    monkeypatch.delenv("PV_USE_RUST_SIGNER", raising=False)
    keys, pq_seed = generate_keypair(), secrets.token_bytes(32).hex()
    if signing:
        monkeypatch.setenv("PV_RECEIPT_SIGNING_KEY", keys["signing_key"])
        monkeypatch.setenv("PV_TRUSTED_PUBLIC_KEYS", keys["public_key"])
        monkeypatch.setenv(PQ_KEY_ENV, pq_seed)
    else:
        monkeypatch.delenv("PV_RECEIPT_SIGNING_KEY", raising=False)
        monkeypatch.delenv(PQ_KEY_ENV, raising=False)
    api_keys = {}
    if keys_file:
        full = generate_key("crm-bot", scope="full")  # owns the deciding agent
        audit = generate_key("auditor-1", scope="audit")
        path = tmp_path / "keys.json"
        path.write_text(
            json.dumps(
                {
                    full["hash"]: {"name": full["name"], "scope": "full"},
                    audit["hash"]: {"name": audit["name"], "scope": "audit"},
                }
            )
        )
        monkeypatch.setenv("PV_API_KEYS_FILE", str(path))
        monkeypatch.delenv("PV_ALLOW_NO_AUTH", raising=False)
        api_keys = {"full": full["key"], "audit": audit["key"]}
    else:
        monkeypatch.delenv("PV_API_KEYS_FILE", raising=False)
        monkeypatch.setenv("PV_ALLOW_NO_AUTH", "1")
    import api.server as server

    importlib.reload(server)
    return server, keys, pq_seed, api_keys


def _decide(client, headers=None):
    from tests.decide_binding import decide_json

    body = decide_json("crm-bot", "crm.read_contact", arguments={"id": "C-1"})
    assert (
        client.post("/v1/decide", json=body, headers=headers or {}).status_code == 200
    )


def test_the_signed_export_is_the_export_with_a_hybrid_manifest(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from agent_dna.pq_signing import MLDSASigner

    server, keys, pq_seed, _ = _server(tmp_path, monkeypatch)
    pq_key_id = MLDSASigner(pq_seed).key_id
    with TestClient(server.app) as client:
        for _ in range(2):
            _decide(client)
        signed = client.get("/v1/audit/export/signed")
        plain = client.get("/v1/audit/export").content
        signing = client.get("/").json()["signing"]
    assert signed.status_code == 200
    assert signed.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(signed.content)) as bundle:
        assert sorted(bundle.namelist()) == ["manifest.json", "records.jsonl"]
        records = bundle.read("records.jsonl")
        manifest = json.loads(bundle.read("manifest.json"))
    assert records == plain  # what /v1/audit/export returns, unchanged
    assert manifest["signature"]["algorithm"] == HYBRID_ALGORITHM
    assert manifest["signature"]["pq_key_id"] == pq_key_id
    assert signing["export_manifests"] == {
        "algorithm": HYBRID_ALGORITHM,
        "pq_key_id": pq_key_id,
    }

    (tmp_path / "records.jsonl").write_bytes(records)
    _write(tmp_path / "manifest.json", manifest)
    done = _verify(
        str(tmp_path / "records.jsonl"),
        "--manifest",
        str(tmp_path / "manifest.json"),
        "--trusted-key",
        keys["public_key"],
        "--trusted-pq-key-id",
        pq_key_id,
    )
    assert done.returncode == 0, done.stdout
    assert "ML-DSA key pinned" in _custody(done)


def test_the_signed_export_names_the_audit_key_that_asked(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    server, *_, api_keys = _server(tmp_path, monkeypatch, keys_file=True)
    with TestClient(server.app) as client:
        _decide(client, {"X-API-Key": api_keys["full"]})
        assert client.get("/v1/audit/export/signed").status_code == 401
        as_auditor = client.get(
            "/v1/audit/export/signed", headers={"X-API-Key": api_keys["audit"]}
        )
        as_operator = client.get(
            "/v1/audit/export/signed", headers={"X-API-Key": api_keys["full"]}
        )
    assert as_auditor.status_code == 200 and as_operator.status_code == 200
    with zipfile.ZipFile(io.BytesIO(as_auditor.content)) as bundle:
        assert json.loads(bundle.read("manifest.json"))["requested_by"] == "auditor-1"


def test_the_signed_export_is_refused_without_a_signing_key(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    server, *_ = _server(tmp_path, monkeypatch, signing=False)
    with TestClient(server.app) as client:
        response = client.get("/v1/audit/export/signed")
    assert response.status_code == 503
    assert "PV_RECEIPT_SIGNING_KEY" in response.json()["detail"]


# ---- counterparty acknowledgements ---------------------------------------------


@pytest.fixture
def exchange(tmp_path):
    """The seller's checkpoint, held by the buyer, who acknowledges it."""
    seller, buyer = Party(tmp_path, "seller"), Party(tmp_path, "buyer")
    checkpoint = build_checkpoint(
        seller.records.read_text().splitlines(), signer=seller.hybrid
    )
    ledger = CounterpartyLedger(buyer.tmp / "held.jsonl", [seller.public_key])
    ledger.accept(checkpoint)
    yield seller, buyer, ledger, checkpoint
    seller.store.close()
    buyer.store.close()


def test_an_acknowledgement_is_hybrid_and_verifies_with_the_holder_key_pinned(exchange):
    _, buyer, ledger, checkpoint = exchange
    ack = ledger.acknowledge(checkpoint, buyer.hybrid)
    assert is_bound(ack["signature"])
    assert (
        verify_acknowledgement(ack, checkpoint, [buyer.public_key], [buyer.pq_key_id])
        is None
    )
    assert verify_acknowledgement(ack, checkpoint, [buyer.public_key]) is None


def test_a_pinned_holder_key_refuses_an_ack_resigned_with_ed25519_alone(exchange):
    _, buyer, ledger, checkpoint = exchange
    ack = ledger.acknowledge(checkpoint, buyer.hybrid)
    stripped = {**ack, "signature": sign_evidence(buyer.classical, ack["ack_hash"])}
    assert verify_acknowledgement(stripped, checkpoint, [buyer.public_key]) is None
    problem = verify_acknowledgement(
        stripped, checkpoint, [buyer.public_key], [buyer.pq_key_id]
    )
    assert problem is not None and "Ed25519 only" in problem


def test_a_tampered_ml_dsa_half_of_an_ack_fails_pinned_or_not(exchange):
    _, buyer, ledger, checkpoint = exchange
    ack = ledger.acknowledge(checkpoint, buyer.hybrid)
    signature = dict(ack["signature"])
    signature["pq_signature"] = _flip(signature["pq_signature"])
    tampered = {**ack, "signature": signature}
    for pins in ((), (buyer.pq_key_id,)):
        problem = verify_acknowledgement(tampered, checkpoint, [buyer.public_key], pins)
        assert problem is not None and "ML-DSA-65 signature" in problem


def test_ed25519_acknowledgements_still_verify_without_a_pin(exchange):
    _, buyer, ledger, checkpoint = exchange
    ack = ledger.acknowledge(checkpoint, buyer.classical)
    assert ack["signature"]["algorithm"] == "Ed25519"
    assert verify_acknowledgement(ack, checkpoint, [buyer.public_key]) is None
    problem = verify_acknowledgement(
        ack, checkpoint, [buyer.public_key], [buyer.pq_key_id]
    )
    assert problem is not None and "Ed25519 only" in problem


@pytest.mark.parametrize("where", ["records", "envelopes", "checkpoint", "manifest"])
def test_deeply_nested_json_is_a_failure_not_a_crash(party, where):
    """200,000 nested arrays exceed Python's recursion limit while parsing.
    Each input the verifier reads reports it as invalid instead of dying
    with a traceback and no verdict."""
    nested = "[" * 200_000 + "]" * 200_000
    hostile = party.tmp / "nested.json"
    hostile.write_text(nested + "\n")
    records = str(party.records)
    if where == "records":
        args = [str(hostile)]
    elif where == "envelopes":
        args = [records, "--envelopes", str(hostile), "--trusted-key", party.public_key]
    elif where == "checkpoint":
        args = [records, "--checkpoint", str(hostile)]
    else:
        args = [records, "--manifest", str(hostile)]
    done = _verify(*args)
    assert done.returncode == 1, done.stderr[-500:]
    assert "Traceback" not in done.stderr
    assert "VERDICT: FAIL" in done.stdout
