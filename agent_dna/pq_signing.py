"""
Post-quantum co-signing: ML-DSA-65 next to Ed25519 (ADR 0050).

A large quantum computer running Shor's algorithm would forge Ed25519
signatures. It would not break SHA-256, so the per-agent hash chains and
the checkpoint's log accumulator keep their meaning. What it would take
away is the proof of WHO sealed them. This module adds the second half of
a hybrid signature, ML-DSA-65 (FIPS 204), from the maintained
implementation the repository already locks: pyca/cryptography over
OpenSSL. No new dependency.

A hybrid envelope is the ordinary Ed25519 envelope with a different
``algorithm`` and three more fields:

    algorithm      "Ed25519+ML-DSA-65"
    pq_public_key  hex of the 1,952-byte ML-DSA-65 public key
    pq_key_id      sha256 of those bytes, hex: the value verifiers pin
    pq_signature   hex of the 3,309-byte ML-DSA-65 signature

Both halves sign the same message: the ASCII hex of ``signed_hash``, the
bytes the Ed25519 half has always signed. ML-DSA signs it under the
FIPS 204 context string ``pv-hybrid-envelope/1``, so a signature this key
makes for any other purpose never verifies here. The envelope is valid
only when BOTH halves verify against keys the verifier pinned. A verifier
with no pinned ML-DSA key can check the Ed25519 half alone and must say
the post-quantum half was not checked.

Scope today is checkpoints (``agent_dna.checkpoint``). Record envelopes,
permits, receipts, approvals and revocation lists stay Ed25519. A
hybrid-signed checkpoint kept outside the operator's reach commits to every
record it covers through SHA-256, and that is what protects them.

Fail closed:
  * ``PV_RECEIPT_PQ_SIGNING_KEY`` is a 64-hex ML-DSA seed (32 bytes, the
    FIPS 204 seed xi). A KMS reference is refused: no ML-DSA custody is
    wired yet.
  * A build of cryptography or OpenSSL without ML-DSA refuses to make a
    signer instead of signing with the classical half alone.
  * Every signature is verified against its own public key before use.

    python -m agent_dna.pq_signing keygen --out pq-seed.hex
    python -m agent_dna.pq_signing key-id pq-seed.hex
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import secrets
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

PQ_KEY_ENV = "PV_RECEIPT_PQ_SIGNING_KEY"
PQ_ALGORITHM = "ML-DSA-65"
HYBRID_ALGORITHM = "Ed25519+ML-DSA-65"
PQ_CONTEXT = b"pv-hybrid-envelope/1"
PQ_PUBLIC_KEY_BYTES = 1952
PQ_SIGNATURE_BYTES = 3309

ED25519_ENVELOPE_FIELDS = frozenset(
    {"envelope_id", "algorithm", "signed_hash", "signature", "public_key", "key_id"}
)
HYBRID_ENVELOPE_FIELDS = ED25519_ENVELOPE_FIELDS | {
    "pq_public_key",
    "pq_key_id",
    "pq_signature",
}

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_SEED = re.compile(r"[0-9a-fA-F]{64}\Z")
_PQ_PUBLIC_KEY_HEX = re.compile(rf"[0-9a-f]{{{2 * PQ_PUBLIC_KEY_BYTES}}}\Z")
_PQ_SIGNATURE_HEX = re.compile(rf"[0-9a-f]{{{2 * PQ_SIGNATURE_BYTES}}}\Z")


class PQUnavailableError(RuntimeError):
    """The installed cryptography or OpenSSL build has no ML-DSA."""


def mldsa_available() -> bool:
    """True when this process can sign and verify ML-DSA."""
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
    except ImportError:
        return False
    supported = getattr(backend, "mldsa_supported", None)
    return bool(callable(supported) and supported())


def pq_key_id(public_key: bytes) -> str:
    """The value a verifier pins: sha256 of the raw ML-DSA public key."""
    return hashlib.sha256(public_key).hexdigest()


def parse_trusted_pq_key_ids(value: str | Iterable[str] | None) -> frozenset[str]:
    """Comma-separated (or iterable) ML-DSA key ids, normalised and checked."""
    items = value.split(",") if isinstance(value, str) else (value or ())
    ids = frozenset(item.strip().lower() for item in items if item and item.strip())
    for item in ids:
        if not _HEX64.match(item):
            raise ValueError(
                "trusted ML-DSA key ids must be 64 hex characters "
                "(sha256 of the raw public key)"
            )
    return ids


def _seed_bytes(seed_hex: str) -> bytes:
    value = seed_hex.strip()
    if value.startswith(("awskms:", "gcpkms:")):
        raise ValueError(
            f"{PQ_KEY_ENV}: ML-DSA keys in a KMS are not supported yet; "
            "use a 64-hex seed (docs/adr/0050-post-quantum-checkpoint-signatures.md)"
        )
    if not _SEED.match(value):
        raise ValueError(f"{PQ_KEY_ENV} must be a 64-character hexadecimal ML-DSA seed")
    return bytes.fromhex(value)


def _public_key_type() -> Any:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    return MLDSA65PublicKey


def verify_pq_signature(public_key: bytes, signature: bytes, message: bytes) -> bool:
    """ML-DSA-65 over ``message`` under PQ_CONTEXT. Raises PQUnavailableError
    when this build cannot check; never answers "valid" by default."""
    if len(public_key) != PQ_PUBLIC_KEY_BYTES or len(signature) != PQ_SIGNATURE_BYTES:
        return False
    if not mldsa_available():
        raise PQUnavailableError("ML-DSA is not available in this cryptography build")
    from cryptography.exceptions import InvalidSignature

    try:
        _public_key_type().from_public_bytes(public_key).verify(
            signature, message, PQ_CONTEXT
        )
    except (InvalidSignature, ValueError):
        return False
    return True


class MLDSASigner:
    """ML-DSA-65 key derived from a 32-byte FIPS 204 seed."""

    algorithm = PQ_ALGORITHM

    def __init__(self, seed_hex: str) -> None:
        seed = _seed_bytes(seed_hex)
        if not mldsa_available():
            raise PQUnavailableError(
                "ML-DSA is not available in this cryptography/OpenSSL build; "
                "refusing to sign with the classical half alone"
            )
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

        self._key = MLDSA65PrivateKey.from_seed_bytes(seed)
        del seed
        self.public_key: bytes = self._key.public_key().public_bytes_raw()
        self.key_id: str = pq_key_id(self.public_key)

    def sign(self, message: bytes) -> bytes:
        signature: bytes = self._key.sign(message, PQ_CONTEXT)
        if not verify_pq_signature(self.public_key, signature, message):
            raise RuntimeError(
                "ML-DSA signature did not verify against its own key; refusing it"
            )
        return signature


def pq_signer_from_env() -> MLDSASigner | None:
    value = os.getenv(PQ_KEY_ENV)
    return MLDSASigner(value) if value else None


def hybrid_envelope(
    ed25519_envelope: dict[str, Any], pq_signer: MLDSASigner
) -> dict[str, Any]:
    """Add the ML-DSA-65 half to an Ed25519 envelope over the same hash."""
    if ed25519_envelope.get("algorithm") != "Ed25519":
        raise ValueError("the classical half must be a plain Ed25519 envelope")
    if set(ed25519_envelope) != ED25519_ENVELOPE_FIELDS:
        raise ValueError("the classical half has unexpected or missing fields")
    signed_hash = ed25519_envelope["signed_hash"]
    signature = pq_signer.sign(signed_hash.encode())
    envelope = dict(ed25519_envelope)
    envelope.update(
        {
            "algorithm": HYBRID_ALGORITHM,
            "pq_public_key": pq_signer.public_key.hex(),
            "pq_key_id": pq_signer.key_id,
            "pq_signature": signature.hex(),
        }
    )
    return envelope


def pq_shape_problem(envelope: dict[str, Any]) -> str | None:
    """None when a hybrid envelope is well formed, else the reason.

    Checked even when no ML-DSA key is pinned, so a malformed post-quantum
    half is never carried along unread."""
    if envelope.get("algorithm") != HYBRID_ALGORITHM:
        return "is not a hybrid signature"
    if set(envelope) != HYBRID_ENVELOPE_FIELDS:
        return "hybrid signature has unexpected or missing fields"
    public_key = envelope["pq_public_key"]
    signature = envelope["pq_signature"]
    if not isinstance(public_key, str) or not _PQ_PUBLIC_KEY_HEX.match(public_key):
        return "pq_public_key is not an ML-DSA-65 public key (3,904 lowercase hex)"
    if not isinstance(signature, str) or not _PQ_SIGNATURE_HEX.match(signature):
        return "pq_signature is not an ML-DSA-65 signature (6,618 lowercase hex)"
    if envelope["pq_key_id"] != pq_key_id(bytes.fromhex(public_key)):
        return "pq_key_id is not the sha256 of pq_public_key"
    return None


def pq_half_problem(
    envelope: dict[str, Any], signed_hash: str, trusted_pq_key_ids: Iterable[str]
) -> str | None:
    """None when the ML-DSA half is well formed, pinned and valid."""
    problem = pq_shape_problem(envelope)
    if problem is not None:
        return problem
    key_id = envelope["pq_key_id"]
    if key_id not in frozenset(trusted_pq_key_ids):
        return f"is co-signed by untrusted ML-DSA key {key_id}"
    try:
        valid = verify_pq_signature(
            bytes.fromhex(envelope["pq_public_key"]),
            bytes.fromhex(envelope["pq_signature"]),
            signed_hash.encode(),
        )
    except PQUnavailableError:
        return "cannot be checked: ML-DSA verification requires cryptography with ML-DSA support"
    return None if valid else "has an invalid ML-DSA-65 signature"


def _keygen(out: str) -> int:
    seed = secrets.token_bytes(32).hex()
    signer = MLDSASigner(seed)  # proves this build can sign before anything is written
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(seed + "\n")
    print(f"wrote {out} (mode 0600): set {PQ_KEY_ENV} to its contents")
    print("ML-DSA-65 key id to pin in verifiers (--trusted-pq-key-id):")
    print(signer.key_id)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="ML-DSA-65 key for hybrid checkpoint signatures (ADR 0050)."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    keygen = commands.add_parser(
        "keygen", help="write a new ML-DSA seed to a file only you can read"
    )
    keygen.add_argument(
        "--out", required=True, help="seed file to create (never overwritten)"
    )
    key_id = commands.add_parser("key-id", help="print the key id verifiers pin")
    key_id.add_argument("seed_file", help="file holding the 64-hex seed")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            return _keygen(args.out)
        seed = Path(args.seed_file).read_text(encoding="ascii")
        print(MLDSASigner(seed).key_id)
        return 0
    except (OSError, ValueError, PQUnavailableError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
