"""
Signed export manifest — closes the gap between "records are
internally consistent" (proven by verify_records.py) and "this
specific file a third party received matches what was actually
exported" (custody integrity, not proven by internal consistency
alone).

An export manifest is produced ALONGSIDE an audit export, never
embedded inside it -- the exported JSONL stays byte-identical to
what verify_records.py already consumes, unchanged. The manifest is
a separate, small, signable artifact: hash of the exported file,
timestamp, who requested the export, and (if a signer is available)
a signature over that manifest: Ed25519, or a bound hybrid Ed25519 +
ML-DSA-65 envelope when the signer holds an ML-DSA key (ADR 0057), the
same envelope checkpoints carry -- no second, inconsistent signature
format. A manifest outlives the export it describes, so it is signed
like the other evidence that has to hold up for years.

A third party who later verifies:
  1. verify_records.py against the JSONL (internal consistency), AND
  2. this manifest's file_hash against the JSONL they actually
     received (custody: is this the file that was really exported),
     and the manifest's signature (was the manifest itself produced
     by the claimed operator, not forged after the fact)
...gets both properties this module exists to distinguish.

``GET /v1/audit/export/signed`` returns an export and its signed manifest
together, and ``tools/verify_records.py --manifest`` checks one without
this codebase.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .checkpoint import envelope_problem
from .pq_signing import HYBRID_ALGORITHM, parse_trusted_pq_key_ids, sign_evidence


def _hash_file(path: Path) -> str:
    """SHA-256 of the file's exact bytes -- must match how a
    recipient would hash the file they received, byte for byte."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class ExportManifest:
    manifest_id: str
    exported_file_hash: str  # SHA-256 of the exported JSONL's bytes
    exported_at: float
    requested_by: str | None  # e.g. API key name, or None if not tracked
    record_count: int
    signature: dict[str, Any] | None = None  # SignatureEnvelope.to_dict()

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_id": self.manifest_id,
            "exported_file_hash": self.exported_file_hash,
            "exported_at": self.exported_at,
            "requested_by": self.requested_by,
            "record_count": self.record_count,
            "signature": self.signature,
        }

    def _content_hash(self) -> str:
        """Hash of the manifest's own content (excluding signature) --
        this is what gets signed, same pattern as a DecisionRecord's
        record_hash."""
        content = json.dumps(
            {k: v for k, v in self.to_dict().items() if k != "signature"},
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(content.encode()).hexdigest()

    def verify_against_file(self, path: Path) -> bool:
        """The core custody check: does this manifest's recorded hash
        match the actual bytes of the file a recipient has in hand?
        A mismatch means the file was altered after export, or this
        manifest doesn't belong to this file at all."""
        return _hash_file(Path(path)) == self.exported_file_hash


def create_export_manifest(
    exported_path: Path,
    record_count: int,
    requested_by: str | None = None,
    signer=None,  # optional ReceiptSigner -- signs the manifest, not the export
) -> ExportManifest:
    """Call this immediately after export_jsonl produces the file.
    The manifest binds to the file's actual bytes at the moment of
    creation -- if the file changes even slightly afterward, the
    hash will no longer match and verify_against_file will catch it."""
    file_hash = _hash_file(Path(exported_path))

    manifest = ExportManifest(
        manifest_id=f"export-{uuid.uuid4()}",
        exported_file_hash=file_hash,
        exported_at=time.time(),
        requested_by=requested_by,
        record_count=record_count,
    )

    if signer is not None:
        manifest.signature = sign_evidence(signer, manifest._content_hash())

    return manifest


def verify_export_manifest(
    manifest_dict: dict[str, Any],
    exported_path: Path,
    *,
    trusted_keys: Collection[str] | None = None,
    trusted_pq_key_ids: Collection[str] = (),
) -> dict[str, Any]:
    """Standalone verification a third party runs: does the manifest's
    recorded hash match the file they actually have, and (if signed)
    does the signature validate against the manifest's own content
    hash. Returns a structured result -- never raises on a bad
    signature, always reports what it found.

    ``trusted_pq_key_ids`` pins ML-DSA keys (ADR 0057): the manifest must
    then carry a hybrid signature by one of them with both halves valid,
    so one re-signed with the Ed25519 key alone is refused.
    ``post_quantum_verified`` is True only then; a bound hybrid signature
    checked without a pin verifies, but only the Ed25519 key vouches for
    its ML-DSA key."""
    trusted = frozenset(key.lower() for key in trusted_keys or ())
    pins = parse_trusted_pq_key_ids(trusted_pq_key_ids)

    manifest = ExportManifest(
        manifest_id=manifest_dict["manifest_id"],
        exported_file_hash=manifest_dict["exported_file_hash"],
        exported_at=manifest_dict["exported_at"],
        requested_by=manifest_dict.get("requested_by"),
        record_count=manifest_dict["record_count"],
        signature=manifest_dict.get("signature"),
    )

    file_matches = manifest.verify_against_file(exported_path)

    envelope = manifest.signature
    signature_valid = None
    problem = None
    if envelope is not None:
        problem = envelope_problem(envelope, manifest._content_hash(), trusted, pins)
        signature_valid = problem is None
    algorithm = envelope.get("algorithm") if isinstance(envelope, dict) else None

    return {
        "file_hash_matches": file_matches,
        "signature_valid": signature_valid,
        "signature_problem": problem,
        "signature_algorithm": algorithm,
        "post_quantum_verified": bool(
            signature_valid and algorithm == HYBRID_ALGORITHM and pins
        ),
        "content_integrity_verified": file_matches,
        "custody_verified": file_matches and signature_valid is True,
    }
