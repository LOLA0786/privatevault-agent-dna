"""Rust (pv_runtime, libcrux) and OpenSSL ML-DSA-65 are interchangeable (ADR 0058).

The runtime signs the post-quantum half in Rust when the wheel is installed;
auditors verify with OpenSSL through pyca/cryptography. That is only sound
if the two agree exactly, so: the same seed gives the same key, signatures
from either verify under the other, and neither accepts what the other
rejects. Skips cleanly when pv_runtime is not installed (CI's rust workflow
builds the wheel and runs it).
"""

from __future__ import annotations

import os
import secrets

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)

from agent_dna.pq_signing import (
    BOUND_MESSAGE_BYTES,
    PQ_CONTEXT,
    MLDSASigner,
    bound_message,
    pq_key_id,
)

pv_runtime = pytest.importorskip("pv_runtime", reason="Rust wheel not installed")
if not hasattr(pv_runtime, "RustMlDsa65Signer"):
    pytest.skip("pv_runtime built before ADR 0058", allow_module_level=True)

ROUNDS = 200


def _openssl_verifies(public_key: bytes, signature: bytes, message, context) -> bool:
    try:
        MLDSA65PublicKey.from_public_bytes(public_key).verify(
            signature, message, context
        )
    except InvalidSignature:
        return False
    return True


def _contexts():
    yield b""  # the bound envelope (ADR 0051)
    yield PQ_CONTEXT  # the parallel envelope (ADR 0050)
    yield secrets.token_bytes(255)  # the longest FIPS 204 allows


def test_a_seed_gives_the_same_key_in_rust_and_openssl():
    for _ in range(50):
        seed = secrets.token_bytes(32)
        rust = pv_runtime.RustMlDsa65Signer(seed.hex())
        openssl = MLDSA65PrivateKey.from_seed_bytes(seed).public_key()
        assert bytes(rust.public_key) == openssl.public_bytes_raw()
        assert rust.key_id == pq_key_id(openssl.public_bytes_raw())


def test_rust_signatures_verify_in_openssl_and_openssl_ones_in_rust():
    seed = secrets.token_bytes(32)
    rust = pv_runtime.RustMlDsa65Signer(seed.hex())
    openssl = MLDSA65PrivateKey.from_seed_bytes(seed)
    public_key = bytes(rust.public_key)
    for n in range(ROUNDS):
        message = os.urandom(BOUND_MESSAGE_BYTES if n % 2 else n % 300)
        for context in _contexts():
            signature = bytes(rust.sign(message, context))
            assert _openssl_verifies(public_key, signature, message, context)
            theirs = openssl.sign(message, context)
            assert pv_runtime.mldsa65_verify(public_key, theirs, message, context)


def test_neither_accepts_what_the_other_rejects():
    seed = secrets.token_bytes(32)
    rust = pv_runtime.RustMlDsa65Signer(seed.hex())
    public_key = bytes(rust.public_key)
    message = bound_message("a" * 64, "b" * 64, "c" * 64)
    signature = bytearray(rust.sign(message, b""))
    for index in (0, 1500, len(signature) - 1):
        signature[index] ^= 0x01
        changed = bytes(signature)
        assert not pv_runtime.mldsa65_verify(public_key, changed, message, b"")
        assert not _openssl_verifies(public_key, changed, message, b"")
        signature[index] ^= 0x01
    good = bytes(signature)
    for other_message, context in ((message + b"x", b""), (message, b"x")):
        assert not pv_runtime.mldsa65_verify(public_key, good, other_message, context)
        assert not _openssl_verifies(public_key, good, other_message, context)


def test_malformed_input_is_refused_not_crashed():
    rust = pv_runtime.RustMlDsa65Signer(secrets.token_bytes(32).hex())
    public_key = bytes(rust.public_key)
    signature = bytes(rust.sign(b"m", b""))
    assert not pv_runtime.mldsa65_verify(public_key[:-1], signature, b"m", b"")
    assert not pv_runtime.mldsa65_verify(public_key, signature[:-1], b"m", b"")
    assert not pv_runtime.mldsa65_verify(public_key, signature, b"m", b"c" * 256)
    with pytest.raises(RuntimeError, match="at most 255 bytes"):
        rust.sign(b"m", b"c" * 256)
    for bad_seed in ("zz", "07" * 31, "07" * 33):
        with pytest.raises(ValueError, match="32 bytes"):
            pv_runtime.RustMlDsa65Signer(bad_seed)


def test_the_signer_says_which_code_runs():
    assert pv_runtime.mldsa_backend() in {"avx2", "neon", "portable"}
    signer = MLDSASigner(secrets.token_bytes(32).hex(), backend="rust")
    assert signer.backend == f"rust-libcrux-{pv_runtime.mldsa_backend()}"
    openssl = MLDSASigner(secrets.token_bytes(32).hex(), backend="openssl")
    assert openssl.backend == "openssl"
