"""The independent log end to end (ADR 0054).

A real API signs pv-checkpoint/2 checkpoints with a bound hybrid signature;
two witnesses, each with its own keys, pin the log's keys and countersign
only checkpoints that extend the last one they saw; the publisher sends each
checkpoint to both and writes the bundle to create-only storage. The
standalone verifiers then check what an auditor holds: a witnessed export
(verify_records.py --min-witnesses) and one decision without the log
(verify_inclusion.py). The attacks are the operator's, holding every log
key: rewrite history, fork it, roll it back, strip the post-quantum half,
drop a witness, edit a countersignature, alter the one decision shown.
"""

from __future__ import annotations

import hashlib
import importlib
import io
import json
import secrets
import subprocess
import sys
import urllib.parse
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agent_dna.checkpoint import build_checkpoint
from agent_dna.merkle import consistency_proof, leaf_hash
from agent_dna.pq_signing import PQ_KEY_ENV, MLDSASigner
from agent_dna.publisher import (
    DirectorySink,
    Publisher,
    PublishError,
    S3ObjectLockSink,
    WitnessTarget,
)
from agent_dna.signer_python import ReceiptSigner, generate_keypair
from agent_dna.witness import LogPolicy, Witness, WitnessRefusedError, create_app
from tests.decide_binding import decide_json

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "acme-prod"


class Log:
    def __init__(self, tmp_path: Path, monkeypatch) -> None:
        self.keys = generate_keypair()
        self.pq_seed = secrets.token_bytes(32).hex()
        self.pq_key_id = MLDSASigner(self.pq_seed).key_id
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
        for name, value in {
            "PV_DB_PATH": str(tmp_path / "pv.db"),
            "PV_GRANTS_FILE": str(grants),
            "PV_BASELINE_CAPABILITIES": "crm.read_contact",
            "PV_ALLOW_NO_AUTH": "1",
            "PV_RECEIPT_SIGNING_KEY": self.keys["signing_key"],
            "PV_TRUSTED_PUBLIC_KEYS": self.keys["public_key"],
            PQ_KEY_ENV: self.pq_seed,
            "PV_LOG_ORIGIN": ORIGIN,
        }.items():
            monkeypatch.setenv(name, value)
        monkeypatch.delenv("PV_API_KEYS_FILE", raising=False)
        monkeypatch.delenv("PV_USE_RUST_SIGNER", raising=False)
        import api.server as server

        importlib.reload(server)
        self.client = TestClient(server.app)
        self.client.__enter__()
        self.decisions = 0

    def decide(self, count: int) -> None:
        for _ in range(count):
            self.decisions += 1
            body = decide_json(
                "crm-bot", "crm.read_contact", arguments={"id": f"C-{self.decisions}"}
            )
            assert self.client.post("/v1/decide", json=body).status_code == 200

    def signer(self) -> ReceiptSigner:
        # what the operator holds: every log key
        return ReceiptSigner(
            seed_hex=self.keys["signing_key"], pq_seed_hex=self.pq_seed
        )


def _witness(log: Log, tmp_path: Path, name: str, pq_key_ids=None) -> Witness:
    keys = generate_keypair()
    signer = ReceiptSigner(
        seed_hex=keys["signing_key"], pq_seed_hex=secrets.token_bytes(32).hex()
    )
    policy = LogPolicy(
        ORIGIN,
        frozenset({log.keys["public_key"]}),
        frozenset({log.pq_key_id}) if pq_key_ids is None else frozenset(pq_key_ids),
    )
    return Witness(name, signer, {ORIGIN: policy}, tmp_path / f"{name}.db")


def _target(witness: Witness) -> WitnessTarget:
    return WitnessTarget(
        witness.name,
        f"http://{witness.name}",
        witness.signer.public_key,
        frozenset({witness.signer.pq_key_id}),
    )


def _router(clients: dict[str, TestClient]):
    def http(method, url, headers, body):
        parts = urllib.parse.urlsplit(url)
        client = clients[f"{parts.scheme}://{parts.netloc}"]
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        response = client.request(method, path, headers=headers, json=body)
        try:
            return response.status_code, response.json()
        except ValueError:
            return response.status_code, None

    return http


@pytest.fixture
def world(tmp_path, monkeypatch):
    log = Log(tmp_path, monkeypatch)
    witnesses = [_witness(log, tmp_path, "w1"), _witness(log, tmp_path, "w2")]
    clients = {"http://log": log.client}
    clients.update({f"http://{w.name}": TestClient(create_app(w)) for w in witnesses})
    publisher = Publisher(
        log_url="http://log",
        api_key="",
        trusted_keys=frozenset({log.keys["public_key"]}),
        trusted_pq_key_ids=frozenset({log.pq_key_id}),
        witnesses=[_target(w) for w in witnesses],
        sinks=[DirectorySink(tmp_path / "published")],
        min_witnesses=2,
        http=_router(clients),
    )
    yield log, witnesses, publisher, clients, tmp_path
    log.client.__exit__(None, None, None)


def _witness_args(witnesses: list[Witness]) -> list[str]:
    args = []
    for w in witnesses:
        args += [
            "--witness-key",
            f"{w.name}={w.signer.public_key}:{w.signer.pq_key_id}",
        ]
    return args


def _verify_export(
    log: Log, tmp: Path, bundle: Path, extra: list[str]
) -> tuple[int, str]:
    records, envelopes = tmp / "export.jsonl", tmp / "envelopes.jsonl"
    records.write_text(log.client.get("/v1/audit/export").text)
    envelopes.write_text(log.client.get("/v1/audit/envelopes").text)
    done = subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "verify_records.py"),
            str(records),
            "--envelopes",
            str(envelopes),
            "--trusted-key",
            log.keys["public_key"],
            "--trusted-pq-key-id",
            log.pq_key_id,
            "--checkpoint",
            str(bundle),
            *extra,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return done.returncode, done.stdout + done.stderr


# ---- publish, witness, verify ---------------------------------------------


def test_a_published_checkpoint_is_witnessed_and_verifies(world):
    log, witnesses, publisher, _, tmp = world
    log.decide(3)
    report = publisher.publish_once()
    assert report["witnessed_by"] == ["w1", "w2"] and not report["errors"]
    bundle = Path(report["written_to"][0])
    assert json.loads(bundle.read_text())["checkpoint"]["spec"] == "pv-checkpoint/2"
    code, out = _verify_export(
        log, tmp, bundle, _witness_args(witnesses) + ["--min-witnesses", "2"]
    )
    assert code == 0, out
    assert "witnessed by 2 of 2 required (w1, w2)" in out
    assert "bound, both halves verified, ML-DSA key pinned" in out


def test_the_next_checkpoint_is_witnessed_through_a_consistency_proof(world):
    log, witnesses, publisher, _, tmp = world
    log.decide(3)
    first = publisher.publish_once()
    log.decide(4)
    second = publisher.publish_once()
    assert second["tree_size"] > first["tree_size"]
    assert second["witnessed_by"] == ["w1", "w2"]
    for w in witnesses:
        assert w.head(ORIGIN)["tree_size"] == second["tree_size"]
    code, out = _verify_export(
        log,
        tmp,
        Path(second["written_to"][0]),
        _witness_args(witnesses) + ["--min-witnesses", "2"],
    )
    assert code == 0, out


# ---- the operator's attacks, holding every log key ------------------------


def _forged(log: Log, record_hashes: list[str]) -> dict:
    lines = [
        json.dumps({"kind": "decision", "agent_id": "crm-bot", "record_hash": h})
        for h in record_hashes
    ]
    return build_checkpoint(lines, signer=log.signer(), version=2, origin=ORIGIN)


def test_a_witness_refuses_rewritten_history(world):
    log, witnesses, publisher, _, _ = world
    log.decide(3)
    publisher.publish_once()
    w1 = witnesses[0]
    held = w1.head(ORIGIN)["tree_size"]
    rewritten = [
        hashlib.sha256(f"rewritten {i}".encode()).hexdigest() for i in range(held + 2)
    ]
    forged = _forged(log, rewritten)
    proof = consistency_proof([leaf_hash(h) for h in rewritten], held)
    with pytest.raises(WitnessRefusedError, match="not an append-only extension"):
        w1.add_checkpoint(forged, [p.hex() for p in proof])
    with pytest.raises(WitnessRefusedError, match="fork"):
        w1.add_checkpoint(_forged(log, rewritten[:held]), [])
    with pytest.raises(WitnessRefusedError, match="goes backwards"):
        w1.add_checkpoint(_forged(log, rewritten[: held - 1]), [])
    assert w1.head(ORIGIN)["tree_size"] == held


def test_a_witness_refuses_a_checkpoint_stripped_of_its_ml_dsa_half(world):
    log, witnesses, _, _, _ = world
    log.decide(2)
    checkpoint = log.client.get("/v1/audit/checkpoint?version=2").json()
    signature = checkpoint["signature"]
    checkpoint["signature"] = {
        **{
            k: signature[k]
            for k in ("envelope_id", "signed_hash", "signature", "public_key", "key_id")
        },
        "algorithm": "Ed25519",
    }
    with pytest.raises(WitnessRefusedError, match="signed with Ed25519 only"):
        witnesses[0].add_checkpoint(checkpoint, [])


def test_a_witness_refuses_what_it_does_not_watch(world):
    log, witnesses, _, _, _ = world
    log.decide(1)
    v1 = log.client.get("/v1/audit/checkpoint").json()
    with pytest.raises(WitnessRefusedError, match="pv-checkpoint/2"):
        witnesses[0].add_checkpoint(v1, [])
    other = build_checkpoint([], signer=log.signer(), version=2, origin="another-log")
    with pytest.raises(WitnessRefusedError, match="does not watch"):
        witnesses[0].add_checkpoint(other, [])


def test_a_bundle_short_of_witnesses_or_with_an_edited_cosignature_fails(world):
    log, witnesses, publisher, _, tmp = world
    log.decide(3)
    bundle_path = Path(publisher.publish_once()["written_to"][0])
    bundle = json.loads(bundle_path.read_text())
    one = tmp / "one-witness.json"
    one.write_text(json.dumps({**bundle, "cosignatures": bundle["cosignatures"][:1]}))
    code, out = _verify_export(
        log, tmp, one, _witness_args(witnesses) + ["--min-witnesses", "2"]
    )
    assert code == 1
    assert "NOT WITNESSED -- 1 pinned witness(es) countersigned" in out
    edited = json.loads(json.dumps(bundle))
    edited["cosignatures"][1]["witnessed_at"] += 1
    path = tmp / "edited.json"
    path.write_text(json.dumps(edited))
    code, out = _verify_export(
        log, tmp, path, _witness_args(witnesses) + ["--min-witnesses", "2"]
    )
    assert code == 1
    assert "cosignature_hash mismatch" in out


def test_the_publisher_will_not_publish_a_checkpoint_from_unpinned_keys(world):
    log, _, publisher, _, _ = world
    log.decide(1)
    publisher.trusted_keys = frozenset({generate_keypair()["public_key"]})
    with pytest.raises(PublishError, match="untrusted key"):
        publisher.publish_once()


def test_a_witness_shortfall_is_reported_and_the_bundle_still_written(world):
    log, witnesses, publisher, clients, tmp = world
    wrong = _witness(
        log, tmp, "w3", pq_key_ids=[MLDSASigner(secrets.token_bytes(32).hex()).key_id]
    )
    clients["http://w3"] = TestClient(create_app(wrong))
    publisher.witnesses = [_target(witnesses[0]), _target(wrong)]
    log.decide(2)
    with pytest.raises(PublishError, match="1 of 2 required witnesses"):
        publisher.publish_once()
    written = list((tmp / "published" / ORIGIN).glob("*.json"))
    assert len(written) == 1
    assert [
        c["witness"] for c in json.loads(written[0].read_text())["cosignatures"]
    ] == ["w1"]


# ---- one decision, without the log ----------------------------------------


def _inclusion(log: Log, tmp: Path, bundle: Path, witnesses, record: dict, proof: dict):
    (tmp / "record.json").write_text(json.dumps(record))
    (tmp / "proof.json").write_text(json.dumps(proof))
    done = subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "verify_inclusion.py"),
            "--record",
            str(tmp / "record.json"),
            "--proof",
            str(tmp / "proof.json"),
            "--checkpoint",
            str(bundle),
            "--trusted-key",
            log.keys["public_key"],
            "--trusted-pq-key-id",
            log.pq_key_id,
            *_witness_args(witnesses),
            "--min-witnesses",
            "2",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return done.returncode, done.stdout + done.stderr


def test_one_decision_is_proven_without_the_log(world):
    log, witnesses, publisher, _, tmp = world
    log.decide(5)
    report = publisher.publish_once()
    bundle = Path(report["written_to"][0])
    records = [
        json.loads(line)
        for line in log.client.get("/v1/audit/export").text.splitlines()
        if line
    ]
    record = records[2]
    response = log.client.get(
        "/v1/audit/proof/inclusion",
        params={"record_hash": record["record_hash"], "tree_size": report["tree_size"]},
    )
    assert response.status_code == 200
    proof = response.json()
    code, out = _inclusion(log, tmp, bundle, witnesses, record, proof)
    assert code == 0, out
    assert f"record 2 of {report['tree_size']}" in out
    assert "2 of 2 required (w1, w2)" in out

    altered = {**record, "agent_id": "someone-else"}
    code, out = _inclusion(log, tmp, bundle, witnesses, altered, proof)
    assert code == 1
    assert "does not match its contents" in out

    other = records[3]
    code, out = _inclusion(log, tmp, bundle, witnesses, other, proof)  # wrong proof
    assert code == 1
    assert "INCLUSION FAILS" in out


def test_the_proof_endpoints_refuse_what_is_not_there(world):
    log, _, _, _, _ = world
    log.decide(2)
    missing = log.client.get(
        "/v1/audit/proof/inclusion", params={"record_hash": "ab" * 32, "tree_size": 1}
    )
    assert missing.status_code == 404
    too_far = log.client.get(
        "/v1/audit/proof/consistency", params={"first": 1, "second": 999}
    )
    assert too_far.status_code == 400
    assert (
        log.client.get("/v1/audit/checkpoint", params={"version": 3}).status_code == 400
    )


# ---- storage the operator cannot rewrite -----------------------------------


def test_a_directory_sink_never_overwrites(tmp_path):
    sink = DirectorySink(tmp_path)
    where = sink.put("acme/1.json", b"first")
    assert sink.put("acme/1.json", b"first") == where  # same bytes: already published
    with pytest.raises(PublishError, match="different contents"):
        sink.put("acme/1.json", b"second")
    assert Path(where).read_bytes() == b"first"


def _s3():
    stub = pytest.importorskip("botocore.stub")
    boto3 = pytest.importorskip("boto3")
    client = boto3.client(
        "s3", region_name="ap-south-1", aws_access_key_id="t", aws_secret_access_key="t"
    )
    return stub, client, stub.Stubber(client)


def _expected_put(stub, key: str) -> dict:
    return {
        "Bucket": "acme-pv-checkpoints",
        "Key": key,
        "Body": stub.ANY,
        "ContentType": "application/json",
        "ObjectLockMode": "COMPLIANCE",
        "ObjectLockRetainUntilDate": stub.ANY,
        "IfNoneMatch": "*",
        "ChecksumAlgorithm": "SHA256",
    }


def test_an_s3_sink_writes_once_with_object_lock():
    stub, client, stubber = _s3()
    stubber.add_response("put_object", {}, _expected_put(stub, "prod/acme/1.json"))
    with stubber:
        sink = S3ObjectLockSink("acme-pv-checkpoints", "prod", 2555, client=client)
        assert (
            sink.put("acme/1.json", b"{}")
            == "s3://acme-pv-checkpoints/prod/acme/1.json"
        )
    stubber.assert_no_pending_responses()


def test_an_s3_sink_refuses_to_replace_different_contents():
    from botocore.response import StreamingBody

    stub, client, stubber = _s3()
    for held in (b"{}", b'{"other": 1}'):
        stubber.add_client_error(
            "put_object",
            service_error_code="PreconditionFailed",
            http_status_code=412,
            expected_params=_expected_put(stub, "prod/acme/1.json"),
        )
        stubber.add_response(
            "get_object",
            {"Body": StreamingBody(io.BytesIO(held), len(held))},
            {"Bucket": "acme-pv-checkpoints", "Key": "prod/acme/1.json"},
        )
    with stubber:
        sink = S3ObjectLockSink("acme-pv-checkpoints", "prod", 2555, client=client)
        assert sink.put("acme/1.json", b"{}").endswith("prod/acme/1.json")
        with pytest.raises(PublishError, match="different contents"):
            sink.put("acme/1.json", b"{}")
