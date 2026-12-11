"""
ReceiptSigner — Ed25519 signing per drp-spec docs/SIGNING.md.

Rule 1: sign the record_hash (ASCII hex bytes), never a
        re-canonicalized body.
Rule 2: chain links are inside record_hash, so signatures cover
        history automatically.
Rule 3: detached envelope; the record references it via receipt_ref
        and a signed_as edge — this module is the producer that
        activates both.
Rule 4: verify record first, signature second.

Key handling: 64-char hex seed from PV_RECEIPT_SIGNING_KEY (same env
var as the PrivateVault.ai signer for operational continuity), or an
explicit seed for tests. generate_keypair() for provisioning.
"""

from __future__ import annotations

import hashlib
import os
import uuid
from collections.abc import Collection
from dataclasses import dataclass
from typing import Any

from nacl.encoding import HexEncoder
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from .key_custody import Ed25519Signer, signer_from_hex_seed
from .pq_custody import is_local_seed, pq_signer_from_reference
from .pq_signing import PQ_KEY_ENV, PQSigner, bound_envelope, bound_problem, is_bound

KEY_ENV = "PV_RECEIPT_SIGNING_KEY"
TRUSTED_KEYS_ENV = "PV_TRUSTED_PUBLIC_KEYS"


@dataclass
class SignatureEnvelope:
    envelope_id: str
    algorithm: str
    signed_hash: str  # record_hash of the signed record
    signature: str  # hex
    public_key: str  # hex
    key_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "envelope_id": self.envelope_id,
            "algorithm": self.algorithm,
            "signed_hash": self.signed_hash,
            "signature": self.signature,
            "public_key": self.public_key,
            "key_id": self.key_id,
        }


def generate_keypair() -> dict[str, str]:
    sk = SigningKey.generate()
    return {
        "signing_key": sk.encode(encoder=HexEncoder).decode(),
        "public_key": sk.verify_key.encode(encoder=HexEncoder).decode(),
    }


def parse_trusted_keys(value: str | None) -> frozenset[str]:
    keys = frozenset(
        item.strip().lower() for item in (value or "").split(",") if item.strip()
    )

    for key in keys:
        if len(key) != 64:
            raise ValueError("trusted Ed25519 public keys must be 64 hex characters")

        try:
            bytes.fromhex(key)
        except ValueError as exc:
            raise ValueError("trusted Ed25519 public keys must be hexadecimal") from exc

    return keys


class ReceiptSigner:
    """``PV_RECEIPT_SIGNING_KEY`` is a 64-hex seed or an ``awskms:`` /
    ``gcpkms:`` key reference (agent_dna.key_custody); the signature over
    the 64-character record hash is pure Ed25519 either way.

    ``PV_RECEIPT_PQ_SIGNING_KEY`` (or ``pq_seed_hex``) adds an ML-DSA-65 key
    used only by ``sign_hash_hybrid`` (ADR 0050). ``sign_hash`` and
    ``sign_record`` stay pure Ed25519 with or without it."""

    def __init__(
        self,
        seed_hex: str | None = None,
        key_id: str | None = None,
        *,
        signer: Ed25519Signer | None = None,
        pq_seed_hex: str | None = None,
    ):
        seed = ""
        if signer is None:
            seed = seed_hex or os.getenv(KEY_ENV) or ""
            if not seed:
                raise RuntimeError(f"no signing key: pass seed_hex or set {KEY_ENV}")
            if seed.strip().startswith("custody:"):
                from .envelope_custody import ed25519_from_custody_ref

                signer = ed25519_from_custody_ref(seed.strip())
                # Not a hex seed. Do not compare it to the ML-DSA reference.
                seed = ""
            else:
                signer = signer_from_hex_seed(seed)
        self._signer = signer
        self.public_key = signer.public_key.hex()
        self.key_id = key_id if key_id is not None else getattr(signer, "key_id", None)
        pq_seed = pq_seed_hex if pq_seed_hex is not None else os.getenv(PQ_KEY_ENV)
        self.pq_signer: PQSigner | None = None
        if pq_seed:
            if (
                is_local_seed(pq_seed)
                and seed
                and seed.strip().lower() == pq_seed.strip().lower()
            ):
                raise ValueError(
                    f"{PQ_KEY_ENV} must differ from {KEY_ENV}: one secret must "
                    "not key two signature algorithms"
                )
            # a local seed, a unix: signer process or an awskms: key (ADR 0053)
            self.pq_signer = pq_signer_from_reference(pq_seed)
        del seed, pq_seed

    @property
    def pq_key_id(self) -> str | None:
        """sha256 of the ML-DSA-65 public key, or None without one."""
        return self.pq_signer.key_id if self.pq_signer is not None else None

    def sign_record(self, record) -> SignatureEnvelope:
        """Sign a sealed record. Refuses unsealed/tampered input
        (Rule 4: a signature over an unverifiable record is meaningless)."""
        if not record.verify():
            raise ValueError("record is unsealed or tampered; refusing to sign")
        return self.sign_hash(record.record_hash)

    def sign_hash(self, hash_hex: str) -> SignatureEnvelope:
        """Sign an arbitrary hex-encoded hash directly -- the general
        primitive sign_record uses internally. Used for signing
        artifacts that aren't DecisionRecords (e.g. export manifests)
        but still want the same envelope shape and verify_envelope
        compatibility."""
        sig = self._signer.sign(hash_hex.encode()).hex()
        return SignatureEnvelope(
            envelope_id=f"sig-{uuid.uuid4()}",
            algorithm="Ed25519",
            signed_hash=hash_hex,
            signature=sig,
            public_key=self.public_key,
            key_id=self.key_id,
        )

    def sign_record_hybrid(self, record) -> dict[str, Any]:
        """A bound Ed25519 + ML-DSA-65 envelope over a sealed record's hash
        (ADR 0058). Rule 4 as for ``sign_record``: an unsealed or tampered
        record is refused before anything is signed."""
        if not record.verify():
            raise ValueError("record is unsealed or tampered; refusing to sign")
        return self.sign_hash_hybrid(record.record_hash)

    def sign_hash_hybrid(self, hash_hex: str) -> dict[str, Any]:
        """A bound Ed25519 + ML-DSA-65 envelope over ``hash_hex`` (ADR 0050,
        bound form ADR 0051): both halves sign one message naming the hash
        and both keys, so neither can be stripped off or re-paired.

        Refuses without an ML-DSA key: a caller that asked for a hybrid
        signature must never be handed a classical one in its place."""
        if self.pq_signer is None:
            raise RuntimeError(
                f"no post-quantum key: set {PQ_KEY_ENV} to sign a hybrid envelope"
            )
        return bound_envelope(
            hash_hex,
            ed25519_sign=self._signer.sign,
            ed25519_public_key=self.public_key,
            key_id=self.key_id,
            pq_signer=self.pq_signer,
            envelope_id=f"sig-{uuid.uuid4()}",
        )


def pq_key_alone() -> str | None:
    """Why ``PV_RECEIPT_PQ_SIGNING_KEY`` signs nothing here, or None.

    The ML-DSA-65 key co-signs beside the Ed25519 key and never signs alone
    (ADR 0050), so with ``PV_RECEIPT_SIGNING_KEY`` unset it is unused. The
    checkpoint command refuses on this; the runtime starts unsigned, as it
    does with no key at all, and says so in its signing status."""
    if os.getenv(PQ_KEY_ENV) and not os.getenv(KEY_ENV):
        return (
            f"{PQ_KEY_ENV} is set but {KEY_ENV} is not: the ML-DSA-65 key "
            "co-signs beside the Ed25519 key and never signs alone"
        )
    return None


def rotate_key(old_seed_hex: str, new_seed_hex: str | None = None) -> dict[str, Any]:
    """Explicit key rotation: produces a new envelope binding old->new.

    The caller MUST provision ``new_seed_hex``. Generated seeds are not
    returned, logged, or persisted by this function.
    """
    if new_seed_hex is None or new_seed_hex == "":
        raise ValueError("new_seed_hex is required")
    try:
        old_sk = SigningKey(old_seed_hex.encode("ascii"), encoder=HexEncoder)
        new_sk = SigningKey(new_seed_hex.encode("ascii"), encoder=HexEncoder)
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid rotation seed") from exc

    old_public = old_sk.verify_key.encode(encoder=HexEncoder).decode()
    new_public = new_sk.verify_key.encode(encoder=HexEncoder).decode()
    challenge = b"privatevault-key-rotation-v1:" + bytes.fromhex(new_public)
    challenge_sig = new_sk.sign(challenge).signature
    try:
        VerifyKey(new_public.encode("ascii"), encoder=HexEncoder).verify(
            challenge, challenge_sig
        )
    except BadSignatureError as exc:
        raise ValueError("rotation challenge verification failed") from exc

    rotation_hash = hashlib.sha256((old_public + new_public).encode()).hexdigest()
    envelope = SignatureEnvelope(
        envelope_id=f"rotate-{uuid.uuid4()}",
        algorithm="Ed25519-key-rotation",
        signed_hash=rotation_hash,
        signature=old_sk.sign(rotation_hash.encode()).signature.hex(),
        public_key=old_public,
        key_id=f"rotated-to-{new_public[:16]}",
    )
    return {
        "rotation_envelope": envelope.to_dict(),
        "new_public_key": new_public,
        "key_id": envelope.key_id,
        "challenge_verified": True,
    }


def verify_envelope(envelope: dict[str, Any], record_hash: str) -> bool:
    """Standalone verification: envelope + the record_hash it claims to
    sign. No dependency on the signer instance or the record class.

    A bound hybrid envelope (ADR 0051) is valid only when BOTH halves verify
    over the bound message, each under the key the envelope names. Whether
    those keys are trusted is ``verify_trusted_envelope``'s question."""
    if is_bound(envelope):
        public_key = envelope.get("public_key")
        return isinstance(public_key, str) and (
            bound_problem(envelope, record_hash, {public_key}) is None
        )
    if envelope.get("algorithm") != "Ed25519":
        return False
    if envelope.get("signed_hash") != record_hash:
        return False
    try:
        VerifyKey(envelope["public_key"], encoder=HexEncoder).verify(
            record_hash.encode(),
            bytes.fromhex(envelope["signature"]),
        )
        return True
    except (BadSignatureError, KeyError, ValueError):
        return False


def verify_trusted_envelope(
    envelope: dict[str, Any],
    record_hash: str,
    *,
    trusted_keys: Collection[str] | None,
    trusted_pq_key_ids: Collection[str] = (),
) -> bool:
    """Verify a signature only when its public key is explicitly trusted.

    A bound hybrid envelope must also verify its ML-DSA half, and with
    ``trusted_pq_key_ids`` its ML-DSA key must be one of them. An Ed25519
    envelope is still accepted: records signed before hybrid records were
    switched on carry one (ADR 0058)."""
    if not trusted_keys:
        return False

    public_key = envelope.get("public_key")
    normalized_trust = {key.lower() for key in trusted_keys}

    if not isinstance(public_key, str) or public_key.lower() not in normalized_trust:
        return False
    if is_bound(envelope):
        pins = {key.lower() for key in trusted_pq_key_ids}
        return bound_problem(envelope, record_hash, normalized_trust, pins) is None

    return verify_envelope(envelope, record_hash)
