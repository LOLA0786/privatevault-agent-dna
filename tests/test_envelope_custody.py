"""Envelope custody (ADR 0066): seeds stay wrapped at rest and out of logs.

The local backend is AES-256-GCM under scrypt. AWS KMS and Vault Transit
are the same wrap, exercised here with stand-in clients that speak the
real request shape. Neither stand-in is a live KMS or a live Vault.
"""

from __future__ import annotations

import base64
import json
import logging
import stat
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from agent_dna.envelope_custody import (
    PASSPHRASE_ENV,
    VAULT_TOKEN_ENV,
    AwsKmsEnvelope,
    CustodyError,
    EnvelopeStore,
    FileBackend,
    VaultTransit,
    ed25519_from_custody_ref,
    main,
    mldsa_from_custody_ref,
    open_file_store,
    open_wrapped_store,
)
from agent_dna.pq_signing import bound_problem
from agent_dna.signer_python import (
    ReceiptSigner,
    verify_envelope,
    verify_trusted_envelope,
)

HASH = "ab" * 32
PASSPHRASE = "test-passphrase-not-a-key"


class FakeKms:
    """GenerateDataKey / Decrypt with a wrapping key that never leaves the fake."""

    def __init__(self) -> None:
        self._kek = AESGCM(b"k" * 32)
        self.generate_calls: list[dict] = []
        self.decrypt_calls: list[dict] = []
        self.fail_decrypt = False

    def generate_data_key(self, **kwargs):
        # Keyword names match the AWS KMS API (KeyId, KeySpec, EncryptionContext).
        self.generate_calls.append(dict(kwargs))
        if kwargs.get("KeySpec") != "AES_256":
            raise RuntimeError("KeySpec must be AES_256")
        context = kwargs["EncryptionContext"]
        dek = AESGCM.generate_key(bit_length=256)
        nonce = b"n" * 12
        blob = nonce + self._kek.encrypt(
            nonce, dek, json.dumps(context, sort_keys=True).encode()
        )
        return {"Plaintext": dek, "CiphertextBlob": blob}

    def decrypt(self, **kwargs):
        context = kwargs["EncryptionContext"]
        blob = kwargs["CiphertextBlob"]
        self.decrypt_calls.append(
            {"KeyId": kwargs.get("KeyId"), "EncryptionContext": dict(context)}
        )
        if self.fail_decrypt:
            raise RuntimeError("plaintext-dek-should-not-leak " + blob.hex())
        nonce, ciphertext = blob[:12], blob[12:]
        dek = self._kek.decrypt(
            nonce, ciphertext, json.dumps(context, sort_keys=True).encode()
        )
        return {"Plaintext": dek}


class BoomKms:
    def generate_data_key(self, **_kwargs):
        raise RuntimeError("seed-material-should-not-leak " + ("ab" * 32))


class FakeVault:
    def __init__(self, token: str = "s.token-value") -> None:
        self.token = token
        self.seen_tokens: list[str | None] = []
        self.rows: dict[tuple[str, str], str] = {}
        self.fail: tuple[int, dict] | None = None

    def __call__(self, method, url, headers, body):
        self.seen_tokens.append(headers.get("X-Vault-Token"))
        if self.fail is not None:
            status, payload = self.fail
            return status, json.dumps(payload).encode()
        if headers.get("X-Vault-Token") != self.token:
            echoed = {"errors": [self.token, "permission denied"]}
            return 403, json.dumps(echoed).encode()
        data = json.loads(body)
        if url.endswith("/encrypt/privatevault") or "/encrypt/" in url:
            token = (
                "vault:v1:"
                + base64.b64encode(
                    json.dumps(
                        {"pt": data["plaintext"], "ctx": data["context"]},
                        separators=(",", ":"),
                    ).encode()
                ).decode()
            )
            self.rows[(data["plaintext"], data["context"])] = token
            return 200, json.dumps({"data": {"ciphertext": token}}).encode()
        raw = base64.b64decode(data["ciphertext"].removeprefix("vault:v1:"))
        saved = json.loads(raw)
        if saved["ctx"] != data["context"]:
            return 400, json.dumps(
                {"errors": ["context mismatch", self.token]}
            ).encode()
        return 200, json.dumps({"data": {"plaintext": saved["pt"]}}).encode()


def _file_store(tmp_path: Path, *, n: int = 2**10):
    return open_file_store(tmp_path / "keys.json", PASSPHRASE, n=n)


class RecordingFile(FileBackend):
    def __init__(self, passphrase: str, **kwargs) -> None:
        super().__init__(passphrase, **kwargs)
        self.plaintexts: list[bytes] = []

    def wrap(self, plaintext: bytes, aad: bytes) -> str:
        self.plaintexts.append(bytes(plaintext))
        return super().wrap(plaintext, aad)


def test_file_store_holds_ciphertext_and_signs(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    backend = RecordingFile(PASSPHRASE, n=2**10)
    store = EnvelopeStore(tmp_path / "keys.json", backend)
    created = store.generate("receipt-ed25519", "ed25519")
    text = (tmp_path / "keys.json").read_text(encoding="utf-8")
    secrets = [
        item.hex()
        for item in backend.plaintexts
        if item != b"pv-envelope-custody-check"
    ]
    assert secrets
    for secret in secrets:
        assert secret not in text
        assert secret not in caplog.text
    signer = store.open_ed25519("receipt-ed25519")
    mode = (tmp_path / "keys.json").stat().st_mode
    assert stat.S_IMODE(mode) == 0o600
    assert PASSPHRASE not in text
    assert PASSPHRASE not in caplog.text
    assert created.public_key in text
    assert signer.public_key.hex() == created.public_key
    assert "envelope custody receipt-ed25519 v1 (file)" == signer.description
    envelope = ReceiptSigner(signer=signer, key_id=signer.key_id).sign_hash(HASH)
    assert verify_envelope(envelope.to_dict(), HASH)
    assert "private key" not in repr(store)
    assert PASSPHRASE not in repr(store.backend)


def test_rotation_keeps_old_records_verifiable(tmp_path):
    store = _file_store(tmp_path)
    store.generate("receipt-ed25519", "ed25519")
    first = store.open_ed25519("receipt-ed25519")
    older = ReceiptSigner(signer=first, key_id=first.key_id).sign_hash(HASH)
    rotated = store.rotate("receipt-ed25519")
    reloaded = open_file_store(tmp_path / "keys.json", PASSPHRASE)
    second = reloaded.open_ed25519("receipt-ed25519")
    newer_hash = "cd" * 32
    newer = ReceiptSigner(signer=second, key_id=second.key_id).sign_hash(newer_hash)
    trust = list(reloaded.public_keys("receipt-ed25519"))
    assert rotated.version == 2
    assert first.public_key.hex() != second.public_key.hex()
    assert trust == [first.public_key.hex(), second.public_key.hex()]
    assert verify_trusted_envelope(older.to_dict(), HASH, trusted_keys=trust)
    assert verify_trusted_envelope(newer.to_dict(), newer_hash, trusted_keys=trust)
    assert not verify_trusted_envelope(
        older.to_dict(), HASH, trusted_keys=[second.public_key.hex()]
    )
    retired = reloaded.open_ed25519("receipt-ed25519", version=1)
    assert retired.public_key == first.public_key


def test_ml_dsa_rotation_keeps_both_hybrid_envelopes(tmp_path):
    store = _file_store(tmp_path)
    store.generate("receipt-ed25519", "ed25519")
    store.generate("receipt-pq", "ml-dsa-65")
    ed = store.open_ed25519("receipt-ed25519")
    pq = store.open_mldsa("receipt-pq")
    signer = ReceiptSigner(signer=ed, key_id=ed.key_id, pq_seed_hex=None)
    signer.pq_signer = pq
    first = signer.sign_hash_hybrid(HASH)
    store.rotate("receipt-pq")
    reloaded = open_file_store(tmp_path / "keys.json", PASSPHRASE)
    pq2 = reloaded.open_mldsa("receipt-pq")
    signer.pq_signer = pq2
    second_hash = "cd" * 32
    second = signer.sign_hash_hybrid(second_hash)
    pins = set(reloaded.key_ids("receipt-pq"))
    ed_keys = set(reloaded.public_keys("receipt-ed25519"))
    assert first["pq_key_id"] != second["pq_key_id"]
    assert pins == {first["pq_key_id"], second["pq_key_id"]}
    assert bound_problem(first, HASH, ed_keys, pins) is None
    assert bound_problem(second, second_hash, ed_keys, pins) is None
    assert bound_problem(first, HASH, ed_keys, {second["pq_key_id"]}) is not None
    text = (tmp_path / "keys.json").read_text(encoding="utf-8")
    assert first["pq_signature"] not in text


def test_wrong_passphrase_tamper_symlink_and_loose_mode_fail(tmp_path):
    path = tmp_path / "keys.json"
    store = open_file_store(path, PASSPHRASE, n=2**10)
    store.generate("receipt-ed25519", "ed25519")
    with pytest.raises(CustodyError, match="does not open"):
        open_file_store(path, "other-passphrase")
    document = json.loads(path.read_text(encoding="utf-8"))
    versions = document["keys"]["receipt-ed25519"]["versions"]
    blob = json.loads(versions[0]["wrapped"])
    raw = bytearray(base64.b64decode(blob["ciphertext"]))
    raw[0] ^= 0x01
    blob["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
    versions[0]["wrapped"] = json.dumps(blob, separators=(",", ":"), sort_keys=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o600)
    tampered = open_file_store(path, PASSPHRASE)
    with pytest.raises(CustodyError, match="does not open"):
        tampered.open_ed25519("receipt-ed25519")
    path.chmod(0o644)
    with pytest.raises(CustodyError, match="chmod 600"):
        open_file_store(path, PASSPHRASE)
    path.chmod(0o600)
    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(CustodyError, match="symlink"):
        open_file_store(link, PASSPHRASE)


def test_swapped_version_ciphertext_does_not_open(tmp_path):
    store = _file_store(tmp_path)
    store.generate("receipt-ed25519", "ed25519")
    store.rotate("receipt-ed25519")
    path = tmp_path / "keys.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    versions = document["keys"]["receipt-ed25519"]["versions"]
    versions[0]["wrapped"], versions[1]["wrapped"] = (
        versions[1]["wrapped"],
        versions[0]["wrapped"],
    )
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o600)
    reloaded = open_file_store(path, PASSPHRASE)
    with pytest.raises(CustodyError, match="does not open"):
        reloaded.open_ed25519("receipt-ed25519", version=1)


def test_empty_passphrase_and_duplicate_name_are_refused(tmp_path):
    with pytest.raises(CustodyError, match=PASSPHRASE_ENV):
        open_file_store(tmp_path / "keys.json", "")
    store = _file_store(tmp_path)
    store.generate("receipt-ed25519", "ed25519")
    with pytest.raises(CustodyError, match="rotate"):
        store.generate("receipt-ed25519", "ed25519")
    with pytest.raises(CustodyError, match="algorithm"):
        store.generate("other", "rsa")


def test_custody_reference_round_trip_from_the_environment(tmp_path, monkeypatch):
    path = tmp_path / "keys.json"
    store = open_file_store(path, PASSPHRASE, n=2**10)
    store.generate("receipt-ed25519", "ed25519")
    store.generate("receipt-pq", "ml-dsa-65")
    monkeypatch.setenv("PV_KEY_CUSTODY", f"file:{path}")
    monkeypatch.setenv(PASSPHRASE_ENV, PASSPHRASE)
    monkeypatch.setenv("PV_RECEIPT_SIGNING_KEY", "custody:receipt-ed25519")
    monkeypatch.setenv("PV_RECEIPT_PQ_SIGNING_KEY", "custody:receipt-pq")
    signer = ReceiptSigner()
    envelope = signer.sign_hash_hybrid(HASH)
    assert envelope["public_key"] == signer.public_key
    assert (
        bound_problem(
            envelope,
            HASH,
            {signer.public_key},
            {signer.pq_key_id},
        )
        is None
    )
    assert ed25519_from_custody_ref("custody:receipt-ed25519").public_key.hex() == (
        signer.public_key
    )
    assert mldsa_from_custody_ref("custody:receipt-pq").key_id == signer.pq_key_id


def test_aws_kms_envelope_wraps_with_a_data_key_and_fails_closed(tmp_path):
    fake = FakeKms()
    backend = AwsKmsEnvelope("alias/privatevault-wrap", client=fake)
    store = open_wrapped_store(tmp_path / "kms.json", backend)
    created = store.generate("receipt-pq", "ml-dsa-65")
    text = (tmp_path / "kms.json").read_text(encoding="utf-8")
    assert fake.generate_calls[0]["KeySpec"] == "AES_256"
    assert fake.generate_calls[0]["EncryptionContext"]["purpose"] == (
        "pv-envelope-custody/1"
    )
    assert created.public_key in text
    assert "Plaintext" not in text
    signer = store.open_mldsa("receipt-pq")
    assert signer.public_key.hex() == created.public_key
    assert fake.decrypt_calls
    fake.fail_decrypt = True
    with pytest.raises(CustodyError, match="Decrypt failed") as caught:
        store.open_mldsa("receipt-pq")
    assert "plaintext-dek" not in str(caught.value)
    assert caught.value.__cause__ is None
    boom = AwsKmsEnvelope("alias/privatevault-wrap", client=BoomKms())
    with pytest.raises(CustodyError, match="GenerateDataKey failed") as generated:
        boom.wrap(b"seed", b"aad")
    assert "seed-material" not in str(generated.value)
    assert generated.value.__cause__ is None


def test_vault_transit_does_not_log_or_raise_the_token(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    transport = FakeVault()
    backend = VaultTransit(
        "https://vault.test:8200",
        transport.token,
        "privatevault",
        transport=transport,
    )
    store = open_wrapped_store(tmp_path / "vault.json", backend)
    created = store.generate("receipt-ed25519", "ed25519")
    opened = store.open_ed25519("receipt-ed25519")
    text = (tmp_path / "vault.json").read_text(encoding="utf-8")
    assert opened.public_key.hex() == created.public_key
    assert transport.token not in text
    assert transport.token not in caplog.text
    assert transport.token not in repr(backend)
    assert transport.seen_tokens[0] == transport.token
    transport.fail = (500, {"errors": [transport.token, "ab" * 32]})
    with pytest.raises(CustodyError, match="HTTP 500") as caught:
        store.rotate("receipt-ed25519")
    assert transport.token not in str(caught.value)
    assert "ab" * 32 not in str(caught.value)
    assert caught.value.__cause__ is None
    with pytest.raises(CustodyError, match="credentials"):
        VaultTransit(
            "https://user:secret@vault.test", "t", "privatevault", transport=transport
        )


def test_cli_prints_public_material_only_and_takes_no_secret_flag(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setenv(PASSPHRASE_ENV, PASSPHRASE)
    monkeypatch.setenv(VAULT_TOKEN_ENV, "s.not-in-argv")
    path = tmp_path / "keys.json"
    assert (
        main(
            [
                "generate",
                "--store",
                str(path),
                "--backend",
                "file",
                "--name",
                "receipt-ed25519",
                "--algorithm",
                "ed25519",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "public_key=" in out
    assert PASSPHRASE not in out
    assert (
        main(
            [
                "rotate",
                "--store",
                str(path),
                "--backend",
                "file",
                "--name",
                "receipt-ed25519",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        main(
            [
                "public-keys",
                "--store",
                str(path),
                "--backend",
                "file",
                "--name",
                "receipt-ed25519",
            ]
        )
        == 0
    )
    shown = capsys.readouterr().out
    assert "version=1 status=retired" in shown
    assert "version=2 status=active" in shown
    assert shown.count("public_key=") >= 2
    parser_help = __import__(
        "agent_dna.envelope_custody", fromlist=["_build_parser"]
    )._build_parser()
    parser_help.print_help()
    rendered = capsys.readouterr().out
    assert "--passphrase" not in rendered
    assert "--token" not in rendered
    assert "environment" in rendered


def test_low_scrypt_n_is_not_the_default():
    assert FileBackend(PASSPHRASE).n >= 2**15
