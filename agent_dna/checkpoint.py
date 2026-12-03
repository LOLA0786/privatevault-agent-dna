"""
Signed log checkpoints -- completeness for the audit trail.

The per-agent hash chain proves that the records in an export were not
edited and that no record was removed from the MIDDLE of an agent's chain.
It cannot show that records are missing from the END of a chain, that a
whole agent is missing, or that an execution event was removed: an
execution hangs off its decision alone, so deleting it leaves nothing
dangling. Signatures do not help, because a deleted record's envelope is
deleted with it. The independent verifier passed all three.

A checkpoint closes that. It commits to the whole log in append order:

    log_head_0 = sha256("pv-log/1")
    log_head_i = sha256(log_head_{i-1} || record_hash_i)

together with the record count, the decision and execution counts, and each
agent's chain head. It is signed with the receipt key. ``verify_records.py
--checkpoint`` then requires an export to EXTEND the checkpoint: the first
``record_count`` records must reproduce ``log_head`` exactly. Any deletion,
reordering or substitution among those records changes the head.

What it takes to be useful: the checkpoint must be held by someone other
than the party who could delete records -- the customer, an auditor, a
write-once bucket. A checkpoint fetched from the operator together with the
export only proves the two agree. Fetch checkpoints on a schedule, keep
them, and verify every later export against every one you hold.

The signature covers ``sha256("pv-checkpoint/1:" || canonical JSON)``, so a
checkpoint signature can never be presented as a record signature: record
hashes are taken over bare canonical JSON, which never starts with that tag.

With ``PV_RECEIPT_PQ_SIGNING_KEY`` set the signature is hybrid, Ed25519 and
ML-DSA-65, both over one message that names that hash and both keys
(ADR 0050, bound form ADR 0051). A quantum computer that could forge
Ed25519 could not forge the ML-DSA half, and could not change a record the
checkpoint covers without breaking SHA-256: every record before a hybrid-
signed checkpoint someone else holds keeps its proof of origin.

    python -m agent_dna.checkpoint records.jsonl --out checkpoint.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import time
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .pq_signing import (
    HYBRID_ALGORITHM,
    PQ_KEY_ENV,
    bound_problem,
    is_bound,
    pq_half_problem,
    pq_shape_problem,
)

SPEC = "pv-checkpoint/1"
LOG_GENESIS = hashlib.sha256(b"pv-log/1").hexdigest()
_SIGNING_TAG = b"pv-checkpoint/1:"


def advance(head: str, record_hash: str) -> str:
    """One step of the log accumulator."""
    return hashlib.sha256((head + record_hash).encode()).hexdigest()


def checkpoint_hash(checkpoint: dict[str, Any]) -> str:
    """Hash the signature covers: every field except hash and signature."""
    body = {
        k: v for k, v in checkpoint.items() if k not in ("checkpoint_hash", "signature")
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(_SIGNING_TAG + canonical.encode()).hexdigest()


def build_checkpoint(
    lines: Iterable[str],
    *,
    signer: Any = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Checkpoint over an export's records, in file order.

    ``signer`` is a ReceiptSigner (anything with ``sign_hash``); without one
    the checkpoint is unsigned and a verifier given trusted keys rejects it.
    A signer holding an ML-DSA key signs it hybrid (``sign_hash_hybrid``).
    """
    head = LOG_GENESIS
    total = decisions = executions = 0
    agents: dict[str, dict[str, Any]] = {}
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        record = json.loads(line)
        record_hash = record["record_hash"]
        head = advance(head, record_hash)
        total += 1
        if record.get("kind", "decision") == "execution":
            executions += 1
        else:
            decisions += 1
            entry = agents.setdefault(
                str(record.get("agent_id")), {"decisions": 0, "head": ""}
            )
            entry["decisions"] += 1
            entry["head"] = record_hash

    checkpoint: dict[str, Any] = {
        "spec": SPEC,
        "checkpoint_id": f"cp-{uuid.uuid4()}",
        "created_at": time.time() if now is None else float(now),
        "record_count": total,
        "decision_count": decisions,
        "execution_count": executions,
        "log_head": head,
        "agents": agents,
    }
    digest = checkpoint_hash(checkpoint)
    checkpoint["checkpoint_hash"] = digest
    if signer is None:
        checkpoint["signature"] = None
    elif getattr(signer, "pq_signer", None) is not None:
        checkpoint["signature"] = signer.sign_hash_hybrid(digest)
    else:
        checkpoint["signature"] = signer.sign_hash(digest).to_dict()
    return checkpoint


def _ed25519_half_problem(
    envelope: dict[str, Any], checkpoint: dict[str, Any], trusted_keys: Iterable[str]
) -> str | None:
    """None when the Ed25519 half signs this checkpoint with a trusted key."""
    if envelope.get("signed_hash") != checkpoint.get("checkpoint_hash"):
        return "signature covers a different hash"
    public_key = envelope.get("public_key")
    signature = envelope.get("signature")
    if not isinstance(public_key, str) or not isinstance(signature, str):
        return "signature is malformed"
    if public_key not in frozenset(trusted_keys):
        return f"is signed by untrusted key {public_key}"
    try:
        from nacl.encoding import HexEncoder
        from nacl.exceptions import BadSignatureError
        from nacl.signing import VerifyKey

        VerifyKey(public_key.encode(), encoder=HexEncoder).verify(
            envelope["signed_hash"].encode(), bytes.fromhex(signature)
        )
    except (BadSignatureError, ValueError):
        return "has an invalid Ed25519 signature"
    return None


def signature_problem(
    checkpoint: dict[str, Any],
    trusted_keys: Iterable[str],
    trusted_pq_key_ids: Iterable[str] = (),
) -> str | None:
    """None when the checkpoint is signed by a trusted key, else the reason.

    With ``trusted_pq_key_ids`` the signature must be hybrid and BOTH halves
    must verify: pinning an ML-DSA key is how a verifier refuses a checkpoint
    stripped back to Ed25519.

    A bound envelope (ADR 0051) is checked whole, pinned or not: both halves
    sign one message naming the hash and both keys, so both must verify. A
    parallel envelope (ADR 0050) keeps its rule: without pins its ML-DSA half
    is shape-checked and its Ed25519 half verified.
    """
    envelope = checkpoint.get("signature")
    if not isinstance(envelope, dict):
        return "is unsigned"
    pq_ids = frozenset(trusted_pq_key_ids)
    if is_bound(envelope):
        return bound_problem(
            envelope, str(checkpoint.get("checkpoint_hash")), trusted_keys, pq_ids
        )
    algorithm = envelope.get("algorithm")
    if algorithm == "Ed25519":
        if pq_ids:
            return (
                "is signed with Ed25519 only; a pinned ML-DSA key requires a "
                f"hybrid {HYBRID_ALGORITHM} signature"
            )
    elif algorithm == HYBRID_ALGORITHM:
        shape = pq_shape_problem(envelope)
        if shape is not None:
            return shape
    else:
        return "has an unsupported signature algorithm"
    problem = _ed25519_half_problem(envelope, checkpoint, trusted_keys)
    if problem is not None or algorithm != HYBRID_ALGORITHM or not pq_ids:
        return problem
    return pq_half_problem(envelope, envelope["signed_hash"], pq_ids)


def export_failures(
    checkpoint: dict[str, Any], records: list[dict[str, Any]]
) -> list[str]:
    """Why ``records`` (an export, in order) does not extend ``checkpoint``.

    The same rule ``tools/verify_records.py --checkpoint`` applies: the
    first ``record_count`` records must reproduce ``log_head``.
    """
    name = checkpoint.get("checkpoint_id", "checkpoint")
    count = checkpoint["record_count"]
    if len(records) < count:
        return [
            f"{name}: INCOMPLETE EXPORT -- covers {count} records, the export "
            f"has {len(records)}; {count - len(records)} record(s) are missing"
        ]
    head = LOG_GENESIS
    for record in records[:count]:
        head = advance(head, str(record.get("record_hash", "")))
    if head != checkpoint["log_head"]:
        return [
            f"{name}: INCOMPLETE OR ALTERED EXPORT -- the first {count} records "
            "do not reproduce the checkpoint (log_head mismatch): records "
            "present at the checkpoint were removed, reordered or replaced"
        ]
    return []


def checkpoint_for_store(store: Any, *, signer: Any = None) -> dict[str, Any]:
    """Checkpoint of everything a store would export right now."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(store.export_jsonl(Path(tmp) / "records.jsonl"))
        with open(path, encoding="utf-8") as handle:
            return build_checkpoint(handle, signer=signer)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Produce a signed checkpoint for a DRP record export."
    )
    parser.add_argument("records", help="record JSONL export")
    parser.add_argument("--out", help="write the checkpoint here (default: stdout)")
    args = parser.parse_args(argv)

    from .signer import KEY_ENV, ReceiptSigner
    from .signer_python import pq_key_alone

    unused_pq = pq_key_alone()
    if unused_pq:
        # Asked for a hybrid checkpoint, this command must not write an
        # unsigned one in its place.
        print(
            f"error: {unused_pq}. Set {KEY_ENV} too, or unset {PQ_KEY_ENV}.",
            file=sys.stderr,
        )
        return 2
    signer = ReceiptSigner() if os.getenv(KEY_ENV) else None
    with open(args.records, encoding="utf-8") as handle:
        checkpoint = build_checkpoint(handle, signer=signer)
    text = json.dumps(checkpoint, sort_keys=True, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if signer is None:
        print(
            f"warning: {KEY_ENV} is not set; the checkpoint is UNSIGNED",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
