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
``algorithm`` and more fields:

    algorithm      "Ed25519+ML-DSA-65"
    binding        "pv-hybrid-envelope/2"      (bound form, ADR 0051)
    pq_public_key  hex of the 1,952-byte ML-DSA-65 public key
    pq_key_id      sha256 of those bytes, hex: the value verifiers pin
    pq_signature   hex of the 3,309-byte ML-DSA-65 signature

Bound (what the signer emits): both halves sign one message,

    "pv-hybrid-envelope/2" 0x00 || hash || Ed25519 public key || ML-DSA key id

ML-DSA with an EMPTY FIPS 204 context, since the prefix separates the
domain and an empty context is what a KMS or HSM key can produce. Neither
half can be stripped off or paired with another key: each names the other.

Parallel (ADR 0050, no ``binding``; still verified): both halves sign the
ASCII hex of ``signed_hash``, ML-DSA under the context ``pv-hybrid-envelope/1``.
Its halves are separable, which is why only a pinned ML-DSA key protects it.

Either way the envelope is valid only when BOTH halves verify against keys
the verifier trusts. Without a pinned ML-DSA key id a verifier must say so.

Scope (``sign_evidence``): checkpoints (``agent_dna.checkpoint``), witness
cosignatures, export manifests and counterparty acknowledgements (ADR
0057), and, with ``PV_HYBRID_RECORDS=1``, every decision record and
execution event (ADR 0058). Permits, receipts, approvals and revocation
lists stay Ed25519. Records signed Ed25519 alone are still protected by
the hybrid-signed checkpoint that commits to them through SHA-256, within
about a second; a hybrid record envelope protects its record on its own.

Where the key is a local seed it signs in Rust when the ``pv_runtime`` wheel
is installed (libcrux-ml-dsa, AVX2/NEON code picked at run time; ADR 0058),
else through OpenSSL. ``PV_MLDSA_BACKEND`` = ``auto`` (default), ``rust``
(refuse to start without the wheel) or ``openssl``; ``MLDSASigner.backend``
says which runs. Either way the seed gives the same key, and every signature
is verified by OpenSSL, the implementation verifiers run, before it is used.

Fail closed:
  * ``PV_RECEIPT_PQ_SIGNING_KEY`` is a 64-hex ML-DSA seed (32 bytes, the
    FIPS 204 seed xi), a ``unix:`` / ``awskms:`` reference
    (``agent_dna.pq_custody``, ADR 0053), or ``custody:<name>`` for an
    envelope-wrapped seed (``agent_dna.envelope_custody``, ADR 0066).
    This class itself holds only a local seed.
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
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, Protocol

PQ_KEY_ENV = "PV_RECEIPT_PQ_SIGNING_KEY"
MLDSA_BACKEND_ENV = "PV_MLDSA_BACKEND"
MLDSA_BACKENDS = ("auto", "rust", "openssl")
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
# Bound envelope (ADR 0051): both halves sign one message that names the
# hash, the Ed25519 key and the ML-DSA key, so neither half can be stripped
# off or paired with another key. ML-DSA signs it with an EMPTY context: the
# domain separation is the prefix, which a KMS or HSM key can also sign.
BOUND_BINDING = "pv-hybrid-envelope/2"
BOUND_ENVELOPE_FIELDS = HYBRID_ENVELOPE_FIELDS | {"binding"}
BOUND_PREFIX = BOUND_BINDING.encode() + b"\x00"
BOUND_MESSAGE_BYTES = len(BOUND_PREFIX) + 3 * 32

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_SEED = re.compile(r"[0-9a-fA-F]{64}\Z")
_PQ_PUBLIC_KEY_HEX = re.compile(rf"[0-9a-f]{{{2 * PQ_PUBLIC_KEY_BYTES}}}\Z")
_PQ_SIGNATURE_HEX = re.compile(rf"[0-9a-f]{{{2 * PQ_SIGNATURE_BYTES}}}\Z")


class PQSigner(Protocol):
    """What a hybrid envelope needs from an ML-DSA-65 key, wherever it lives:
    a local seed (MLDSASigner) or a custody signer (agent_dna.pq_custody).

    A signer whose ``sign`` already verifies every signature it returns sets
    ``verifies_own_signatures = True``; ``bound_envelope`` checks the others."""

    public_key: bytes
    key_id: str

    def sign(self, message: bytes, context: bytes = ...) -> bytes: ...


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


def mldsa_backend_choice(value: str | None = None) -> str:
    """``auto``, ``rust`` or ``openssl``: the argument, else
    ``PV_MLDSA_BACKEND``, else ``auto``. Anything else is refused."""
    raw = value if value is not None else os.getenv(MLDSA_BACKEND_ENV, "")
    choice = raw.strip().lower() or "auto"
    if choice not in MLDSA_BACKENDS:
        raise ValueError(
            f"{MLDSA_BACKEND_ENV} must be auto, rust or openssl, not {raw!r}"
        )
    return choice


def native_mldsa() -> Any | None:
    """The ``pv_runtime`` module when it carries the ML-DSA signer (ADR 0058),
    else None: the wheel is not installed, or was built before it had one."""
    try:
        import pv_runtime
    except ImportError:
        return None
    if not all(
        hasattr(pv_runtime, name) for name in ("RustMlDsa65Signer", "mldsa_backend")
    ):
        return None
    return pv_runtime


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
    if value.startswith(("awskms:", "gcpkms:", "unix:")):
        raise ValueError(
            f"{PQ_KEY_ENV}: a local signer holds a 64-hex seed; KMS and signer-"
            "process references go through agent_dna.pq_custody (ADR 0053)"
        )
    if not _SEED.match(value):
        raise ValueError(f"{PQ_KEY_ENV} must be a 64-character hexadecimal ML-DSA seed")
    return bytes.fromhex(value)


def _public_key_type() -> Any:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    return MLDSA65PublicKey


def verify_pq_signature(
    public_key: bytes, signature: bytes, message: bytes, context: bytes = PQ_CONTEXT
) -> bool:
    """ML-DSA-65 over ``message`` under ``context`` (PQ_CONTEXT for the
    parallel envelope, empty for the bound one). Raises PQUnavailableError
    when this build cannot check; never answers "valid" by default."""
    if len(public_key) != PQ_PUBLIC_KEY_BYTES or len(signature) != PQ_SIGNATURE_BYTES:
        return False
    if not mldsa_available():
        raise PQUnavailableError("ML-DSA is not available in this cryptography build")
    from cryptography.exceptions import InvalidSignature

    try:
        _public_key_type().from_public_bytes(public_key).verify(
            signature, message, context
        )
    except (InvalidSignature, ValueError):
        return False
    return True


class MLDSASigner:
    """ML-DSA-65 key derived from a 32-byte FIPS 204 seed.

    Signs in Rust (``pv_runtime``, libcrux) when that wheel is installed and
    ``PV_MLDSA_BACKEND`` allows it, else through OpenSSL; ``backend`` says
    which. The Rust key is refused unless OpenSSL derives the same key from
    the same seed, and every signature, from either, is verified by OpenSSL
    before ``sign`` returns it."""

    algorithm = PQ_ALGORITHM
    verifies_own_signatures = True

    def __init__(self, seed_hex: str, *, backend: str | None = None) -> None:
        seed = _seed_bytes(seed_hex)
        choice = mldsa_backend_choice(backend)
        if not mldsa_available():
            raise PQUnavailableError(
                "ML-DSA is not available in this cryptography/OpenSSL build; "
                "refusing to sign with the classical half alone"
            )
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

        native = None if choice == "openssl" else native_mldsa()
        if choice == "rust" and native is None:
            raise PQUnavailableError(
                f"{MLDSA_BACKEND_ENV}=rust but the pv_runtime wheel with ML-DSA "
                "is not installed (maturin build --release -m rust/Cargo.toml); "
                "refusing to fall back to another implementation"
            )
        openssl_key = MLDSA65PrivateKey.from_seed_bytes(seed)
        openssl_public_key: bytes = openssl_key.public_key().public_bytes_raw()
        self._key: Any = openssl_key
        self.backend = "openssl"
        if native is not None:
            rust_key = native.RustMlDsa65Signer(seed.hex())
            if bytes(rust_key.public_key) != openssl_public_key:
                raise RuntimeError(
                    "pv_runtime derived a different ML-DSA-65 key from the seed "
                    "than OpenSSL did; refusing to sign with it"
                )
            self._key = rust_key
            self.backend = f"rust-libcrux-{native.mldsa_backend()}"
        del seed, openssl_key
        self.public_key: bytes = openssl_public_key
        self.key_id: str = pq_key_id(self.public_key)

    def sign(self, message: bytes, context: bytes = PQ_CONTEXT) -> bytes:
        signature = bytes(self._key.sign(message, context))
        if not verify_pq_signature(self.public_key, signature, message, context):
            raise RuntimeError(
                "ML-DSA signature did not verify against its own key; refusing it"
            )
        return signature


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


def bound_message(
    signed_hash: str, ed25519_public_key: str, pq_key_id_hex: str
) -> bytes:
    """The bytes BOTH halves of a bound hybrid signature sign (ADR 0051).

        "pv-hybrid-envelope/2" 0x00 || hash (32) || Ed25519 key (32) || ML-DSA key id (32)

    Every field after the fixed prefix has a fixed length, so no two inputs
    encode to the same message. The ML-DSA key enters through its sha256,
    the same value verifiers pin."""
    for name, value in (
        ("signed_hash", signed_hash),
        ("public_key", ed25519_public_key),
        ("pq_key_id", pq_key_id_hex),
    ):
        if not isinstance(value, str) or not _HEX64.match(value):
            raise ValueError(f"{name} must be 64 lowercase hex characters")
    return (
        BOUND_PREFIX
        + bytes.fromhex(signed_hash)
        + bytes.fromhex(ed25519_public_key)
        + bytes.fromhex(pq_key_id_hex)
    )


def is_bound(envelope: dict[str, Any]) -> bool:
    """True for a bound (pv-hybrid-envelope/2) hybrid envelope."""
    return envelope.get("algorithm") == HYBRID_ALGORITHM and "binding" in envelope


def bound_envelope(
    signed_hash: str,
    *,
    ed25519_sign: Callable[[bytes], bytes],
    ed25519_public_key: str,
    key_id: str | None,
    pq_signer: Any,
    envelope_id: str,
) -> dict[str, Any]:
    """A bound hybrid envelope over ``signed_hash`` (ADR 0051).

    ``ed25519_sign`` signs raw bytes with the classical key; ``pq_signer`` is
    anything with ``public_key``, ``key_id`` and ``sign(message, context)``.
    Both halves are verified before the envelope is returned."""
    message = bound_message(signed_hash, ed25519_public_key, pq_signer.key_id)
    classical = ed25519_sign(message)
    if not _ed25519_valid(ed25519_public_key, classical, message):
        raise RuntimeError(
            "Ed25519 half did not verify against its own key; refusing it"
        )
    pq_signature = pq_signer.sign(message, context=b"")
    if not getattr(pq_signer, "verifies_own_signatures", False) and not (
        verify_pq_signature(pq_signer.public_key, pq_signature, message, b"")
    ):
        raise RuntimeError(
            "ML-DSA half did not verify against its own key; refusing it"
        )
    return {
        "envelope_id": envelope_id,
        "algorithm": HYBRID_ALGORITHM,
        "binding": BOUND_BINDING,
        "signed_hash": signed_hash,
        "signature": classical.hex(),
        "public_key": ed25519_public_key,
        "key_id": key_id,
        "pq_public_key": pq_signer.public_key.hex(),
        "pq_key_id": pq_signer.key_id,
        "pq_signature": pq_signature.hex(),
    }


def sign_evidence(signer: Any, signed_hash: str) -> dict[str, Any]:
    """The signature on evidence that leaves the operator: checkpoints,
    witness cosignatures, export manifests, counterparty acknowledgements.

    Bound hybrid (ADR 0051) when ``signer`` holds an ML-DSA key, else
    Ed25519. ``signer`` is a ReceiptSigner: anything with ``sign_hash`` and,
    for the hybrid form, ``pq_signer`` and ``sign_hash_hybrid``. One helper,
    so no artifact signs classically by oversight once the key is set."""
    if getattr(signer, "pq_signer", None) is not None:
        result: dict[str, Any] = signer.sign_hash_hybrid(signed_hash)
        return result
    classical: dict[str, Any] = signer.sign_hash(signed_hash).to_dict()
    return classical


def _ed25519_valid(public_key_hex: str, signature: bytes, message: bytes) -> bool:
    from nacl.exceptions import BadSignatureError
    from nacl.signing import VerifyKey

    try:
        VerifyKey(bytes.fromhex(public_key_hex)).verify(message, signature)
    except (BadSignatureError, ValueError):
        return False
    return True


def bound_problem(
    envelope: dict[str, Any],
    signed_hash: str,
    trusted_keys: Iterable[str],
    trusted_pq_key_ids: Iterable[str] = (),
) -> str | None:
    """None when a bound envelope signs ``signed_hash`` with a trusted Ed25519
    key and both halves verify over the bound message. With pins, the ML-DSA
    key must be one of them; without, it is vouched for by the Ed25519 key
    alone, which a quantum forger of Ed25519 could also do."""
    problem = pq_shape_problem(envelope)
    if problem is not None:
        return problem
    if envelope.get("signed_hash") != signed_hash:
        return "signature covers a different hash"
    public_key = envelope["public_key"]
    if not isinstance(public_key, str) or not _HEX64.match(public_key):
        return "public_key is not an Ed25519 public key (64 lowercase hex)"
    if public_key not in frozenset(trusted_keys):
        return f"is signed by untrusted key {public_key}"
    pins = frozenset(trusted_pq_key_ids)
    if pins and envelope["pq_key_id"] not in pins:
        return f"is co-signed by untrusted ML-DSA key {envelope['pq_key_id']}"
    message = bound_message(signed_hash, public_key, envelope["pq_key_id"])
    try:
        classical = bytes.fromhex(envelope["signature"])
    except (TypeError, ValueError):
        return "has an invalid Ed25519 signature"
    if not _ed25519_valid(public_key, classical, message):
        return "has an invalid Ed25519 signature over the bound message"
    try:
        valid = verify_pq_signature(
            bytes.fromhex(envelope["pq_public_key"]),
            bytes.fromhex(envelope["pq_signature"]),
            message,
            b"",
        )
    except PQUnavailableError:
        return "cannot be checked: ML-DSA verification requires cryptography with ML-DSA support"
    return (
        None if valid else "has an invalid ML-DSA-65 signature over the bound message"
    )


def pq_shape_problem(envelope: dict[str, Any]) -> str | None:
    """None when a hybrid envelope is well formed, else the reason.

    Checked even when no ML-DSA key is pinned, so a malformed post-quantum
    half is never carried along unread."""
    if envelope.get("algorithm") != HYBRID_ALGORITHM:
        return "is not a hybrid signature"
    if "binding" in envelope:
        if envelope["binding"] != BOUND_BINDING:
            return f"hybrid signature has an unknown binding {envelope['binding']!r}"
        if set(envelope) != BOUND_ENVELOPE_FIELDS:
            return "hybrid signature has unexpected or missing fields"
    elif set(envelope) != HYBRID_ENVELOPE_FIELDS:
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
    """None when the ML-DSA half of a PARALLEL (pv-hybrid-envelope/1)
    envelope is well formed, pinned and valid. Bound envelopes are checked
    whole by ``bound_problem``."""
    if is_bound(envelope):
        return "is a bound hybrid signature; check it with bound_problem"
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
