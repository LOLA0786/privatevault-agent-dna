"""ML-DSA-65 keys that sign without handing out their seed (ADR 0053).

The signer process answers two requests over a Unix socket and has none
that returns the seed; an AWS KMS key never leaves KMS. Both sign bound
messages only, every signature they return is verified before it is used,
and a failure refuses the checkpoint instead of signing it Ed25519-only.
The AWS tests run the real boto3 client against botocore's Stubber, which
checks every request against the KMS API model, so a call shaped wrongly
for the real service fails here too.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from agent_dna.checkpoint import build_checkpoint, signature_problem
from agent_dna.pq_custody import (
    AwsKmsMLDSASigner,
    CustodyError,
    SocketMLDSASigner,
    pq_signer_from_reference,
    serve,
)
from agent_dna.pq_signing import PQ_CONTEXT, MLDSASigner, bound_message, bound_problem
from agent_dna.signer_python import ReceiptSigner, generate_keypair

LINES = [json.dumps({"kind": "decision", "agent_id": "a", "record_hash": "ab" * 32})]


@pytest.fixture
def signer_process(tmp_path):
    seed = secrets.token_bytes(32).hex()
    seed_file = tmp_path / "pq-seed.hex"
    seed_file.write_text(seed + "\n")
    seed_file.chmod(0o600)
    sock = str(tmp_path / "pq.sock")
    server = serve(str(seed_file), sock)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield seed, sock, server
    server.shutdown()
    server.server_close()


def _raw(sock: str, request: bytes) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(sock)
        conn.sendall(request)
        data = b""
        while not data.endswith(b"\n"):
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data)


# ---- the signer process ---------------------------------------------------


def test_checkpoints_signed_through_the_signer_process_verify(signer_process):
    seed, sock, _ = signer_process
    keys = generate_keypair()
    signer = ReceiptSigner(seed_hex=keys["signing_key"], pq_seed_hex=f"unix:{sock}")
    assert signer.pq_key_id == MLDSASigner(seed).key_id
    checkpoint = build_checkpoint(LINES, signer=signer)
    assert checkpoint["signature"]["binding"] == "pv-hybrid-envelope/2"
    problem = signature_problem(checkpoint, {keys["public_key"]}, {signer.pq_key_id})
    assert problem is None


def test_the_socket_is_owner_only(signer_process):
    _, sock, _ = signer_process
    assert os.stat(sock).st_mode & 0o777 == 0o600


def test_no_request_returns_the_seed(signer_process):
    seed, sock, _ = signer_process
    for request in (
        {"op": "seed"},
        {"op": "export"},
        {"op": "private_key"},
        {"op": "public_key"},
        {},
        [],
    ):
        reply = json.dumps(_raw(sock, json.dumps(request).encode() + b"\n"))
        assert seed not in reply
        assert "error" in reply or "public_key" in reply


def test_the_signer_process_signs_bound_messages_only(signer_process):
    seed, sock, _ = signer_process
    for message in (b"\x00" * 32, b"pv-hybrid-envelope/1" + b"\x00" * 97):
        reply = _raw(
            sock, json.dumps({"op": "sign", "message": message.hex()}).encode() + b"\n"
        )
        assert "bound hybrid messages only" in reply["error"]
    other_key = MLDSASigner(secrets.token_bytes(32).hex()).key_id
    named_other = bound_message("11" * 32, "22" * 32, other_key)
    reply = _raw(
        sock, json.dumps({"op": "sign", "message": named_other.hex()}).encode() + b"\n"
    )
    assert "another ML-DSA key" in reply["error"]


def test_the_signer_process_can_be_tied_to_one_ed25519_key(tmp_path):
    seed = secrets.token_bytes(32).hex()
    seed_file = tmp_path / "s"
    seed_file.write_text(seed)
    seed_file.chmod(0o600)
    allowed = generate_keypair()["public_key"]
    server = serve(str(seed_file), str(tmp_path / "pq.sock"), allowed)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        key_id = MLDSASigner(seed).key_id
        good = bound_message("11" * 32, allowed, key_id)
        bad = bound_message("11" * 32, generate_keypair()["public_key"], key_id)
        sock = str(tmp_path / "pq.sock")
        assert "signature" in _raw(
            sock, json.dumps({"op": "sign", "message": good.hex()}).encode() + b"\n"
        )
        reply = _raw(
            sock, json.dumps({"op": "sign", "message": bad.hex()}).encode() + b"\n"
        )
        assert "another Ed25519 key" in reply["error"]
    finally:
        server.shutdown()
        server.server_close()


def test_a_seed_file_others_can_read_is_refused(tmp_path):
    seed_file = tmp_path / "s"
    seed_file.write_text(secrets.token_bytes(32).hex())
    seed_file.chmod(0o640)
    with pytest.raises(CustodyError, match="chmod 600"):
        serve(str(seed_file), str(tmp_path / "pq.sock"))


def test_the_client_refuses_the_parallel_context(signer_process):
    _, sock, _ = signer_process
    client = SocketMLDSASigner(sock)
    message = bound_message("11" * 32, "22" * 32, client.key_id)
    with pytest.raises(CustodyError, match="bound envelope only"):
        client.sign(message, PQ_CONTEXT)


def test_a_wrong_signature_from_the_process_is_refused_not_used(signer_process):
    _, sock, server = signer_process
    impostor = MLDSASigner(secrets.token_bytes(32).hex())
    real_key = server.key
    client = SocketMLDSASigner(sock)
    server.key = impostor  # answers with another key's signature
    server.key.key_id = real_key.key_id  # ... claiming the right key id
    message = bound_message("11" * 32, "22" * 32, client.key_id)
    with pytest.raises(CustodyError, match="does not verify"):
        client.sign(message, b"")


def test_an_unreachable_signer_refuses_the_checkpoint(tmp_path, signer_process):
    _, sock, server = signer_process
    keys = generate_keypair()
    signer = ReceiptSigner(seed_hex=keys["signing_key"], pq_seed_hex=f"unix:{sock}")
    server.shutdown()
    server.server_close()
    Path(sock).unlink()
    with pytest.raises(CustodyError):
        build_checkpoint(LINES, signer=signer)  # never an Ed25519-only fallback


def test_gcp_references_are_refused_for_ml_dsa():
    with pytest.raises(ValueError, match="not wired yet"):
        pq_signer_from_reference(
            "gcpkms:projects/p/locations/l/keyRings/r/cryptoKeys/k"
        )


# ---- AWS KMS, against the KMS API model -----------------------------------


class _Kms:
    """A local ML-DSA-65 key answering like KMS, behind botocore's Stubber."""

    def __init__(self, spec: str = "ML_DSA_65") -> None:
        stub_module = pytest.importorskip("botocore.stub")
        boto3 = pytest.importorskip("boto3")
        self.key = MLDSA65PrivateKey.generate()
        self.client = boto3.client(
            "kms",
            region_name="ap-south-1",
            aws_access_key_id="test",
            aws_secret_access_key="test",
        )
        self.stubber = stub_module.Stubber(self.client)
        self.arn = "arn:aws:kms:ap-south-1:111122223333:key/abcd"
        spki = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.stubber.add_response(
            "get_public_key",
            {
                "KeyId": self.arn,
                "PublicKey": spki,
                "KeySpec": spec,
                "KeyUsage": "SIGN_VERIFY",
                "SigningAlgorithms": ["ML_DSA_SHAKE_256"],
            },
            {"KeyId": self.arn},
        )
        self.stubber.activate()

    def expect_sign(self, message: bytes, signature: bytes | None = None) -> None:
        self.stubber.add_response(
            "sign",
            {
                "KeyId": self.arn,
                "Signature": signature or self.key.sign(message, b""),
                "SigningAlgorithm": "ML_DSA_SHAKE_256",
            },
            {
                "KeyId": self.arn,
                "Message": message,
                "MessageType": "RAW",
                "SigningAlgorithm": "ML_DSA_SHAKE_256",
            },
        )


def test_an_aws_kms_ml_dsa_key_signs_the_bound_message():
    kms = _Kms()
    signer = AwsKmsMLDSASigner(kms.arn, client=kms.client)
    assert signer.public_key == kms.key.public_key().public_bytes_raw()
    message = bound_message("11" * 32, "22" * 32, signer.key_id)
    kms.expect_sign(message)
    assert len(signer.sign(message, b"")) == 3309
    kms.stubber.assert_no_pending_responses()


def test_a_kms_signature_that_does_not_verify_is_refused():
    kms = _Kms()
    signer = AwsKmsMLDSASigner(kms.arn, client=kms.client)
    message = bound_message("11" * 32, "22" * 32, signer.key_id)
    kms.expect_sign(message, signature=kms.key.sign(message, PQ_CONTEXT))
    with pytest.raises(CustodyError, match="does not verify"):
        signer.sign(message, b"")


def test_a_kms_key_of_another_spec_is_refused():
    kms = _Kms(spec="ML_DSA_87")
    with pytest.raises(CustodyError, match="not ML_DSA_65"):
        AwsKmsMLDSASigner(kms.arn, client=kms.client)


def test_a_receipt_signer_uses_an_awskms_reference(monkeypatch):
    kms = _Kms()
    boto3 = pytest.importorskip("boto3")
    monkeypatch.setattr(boto3, "client", lambda *a, **k: kms.client)
    keys = generate_keypair()
    signer = ReceiptSigner(
        seed_hex=keys["signing_key"], pq_seed_hex=f"awskms:{kms.arn}"
    )
    digest = "ab" * 32
    kms.expect_sign(bound_message(digest, keys["public_key"], str(signer.pq_key_id)))
    envelope = signer.sign_hash_hybrid(digest)
    assert (
        bound_problem(envelope, digest, {keys["public_key"]}, {signer.pq_key_id})
        is None
    )
    kms.stubber.assert_no_pending_responses()
