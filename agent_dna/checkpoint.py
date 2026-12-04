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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import merkle
from .pq_signing import (
    HYBRID_ALGORITHM,
    PQ_KEY_ENV,
    bound_problem,
    is_bound,
    pq_half_problem,
    pq_shape_problem,
    sign_evidence,
)

SPEC = "pv-checkpoint/1"
# Version 2 adds the log's name ("origin") and an RFC 9162 Merkle root over
# the same record hashes in the same order ("root_hash"): short inclusion
# and consistency proofs for witnesses and single-decision checks (ADR 0054).
SPEC_V2 = "pv-checkpoint/2"
ORIGIN_ENV = "PV_LOG_ORIGIN"
DEFAULT_ORIGIN = "privatevault"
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
    tag = SPEC_V2.encode() + b":" if checkpoint.get("spec") == SPEC_V2 else _SIGNING_TAG
    return hashlib.sha256(tag + canonical.encode()).hexdigest()


@dataclass
class Tally:
    """Everything a checkpoint counts, folded one record at a time.

    ``build_checkpoint`` folds an export; ``agent_dna.log_tree`` folds the
    log as records are sequenced (ADR 0056). Both use this, so the two can
    never disagree about a count or a head.
    """

    record_count: int = 0
    decision_count: int = 0
    execution_count: int = 0
    log_head: str = LOG_GENESIS
    agents: dict[str, dict[str, Any]] = field(default_factory=dict)

    def add(self, record_hash: str, kind: str | None, agent_id: Any) -> None:
        self.log_head = advance(self.log_head, record_hash)
        self.record_count += 1
        if (kind or "decision") == "execution":
            self.execution_count += 1
            return
        self.decision_count += 1
        entry = self.agents.setdefault(str(agent_id), {"decisions": 0, "head": ""})
        entry["decisions"] += 1
        entry["head"] = record_hash

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_count": self.record_count,
            "decision_count": self.decision_count,
            "execution_count": self.execution_count,
            "log_head": self.log_head,
            "agents": self.agents,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Tally:
        return cls(
            record_count=int(data["record_count"]),
            decision_count=int(data["decision_count"]),
            execution_count=int(data["execution_count"]),
            log_head=str(data["log_head"]),
            agents={
                str(k): {"decisions": int(v["decisions"]), "head": str(v["head"])}
                for k, v in data["agents"].items()
            },
        )


def assemble_checkpoint(
    tally: Tally,
    *,
    root_hash: bytes | None,
    signer: Any = None,
    now: float | None = None,
    version: int = 1,
    origin: str | None = None,
) -> dict[str, Any]:
    """A checkpoint from its counts and, for version 2, its Merkle root.

    ``signer`` is a ReceiptSigner (anything with ``sign_hash``); without one
    the checkpoint is unsigned and a verifier given trusted keys rejects it.
    A signer holding an ML-DSA key signs it hybrid (``sign_hash_hybrid``).
    """
    if version not in (1, 2):
        raise ValueError("checkpoint version is 1 or 2")
    checkpoint: dict[str, Any] = {
        "spec": SPEC if version == 1 else SPEC_V2,
        "checkpoint_id": f"cp-{uuid.uuid4()}",
        "created_at": time.time() if now is None else float(now),
        "record_count": tally.record_count,
        "decision_count": tally.decision_count,
        "execution_count": tally.execution_count,
        "log_head": tally.log_head,
        "agents": {k: dict(v) for k, v in tally.agents.items()},
    }
    if version == 2:
        if root_hash is None:
            raise ValueError("a version 2 checkpoint needs its Merkle root")
        name = origin if origin is not None else os.getenv(ORIGIN_ENV, DEFAULT_ORIGIN)
        if not name or not isinstance(name, str):
            raise ValueError("a version 2 checkpoint needs a non-empty origin")
        checkpoint["origin"] = name
        checkpoint["root_hash"] = root_hash.hex()
    digest = checkpoint_hash(checkpoint)
    checkpoint["checkpoint_hash"] = digest
    checkpoint["signature"] = None if signer is None else sign_evidence(signer, digest)
    return checkpoint


def build_checkpoint(
    lines: Iterable[str],
    *,
    signer: Any = None,
    now: float | None = None,
    version: int = 1,
    origin: str | None = None,
) -> dict[str, Any]:
    """Checkpoint over an export's records, in file order.

    ``version=2`` also names the log (``origin``, default ``PV_LOG_ORIGIN``
    or "privatevault") and commits to the RFC 9162 Merkle root of the
    record hashes, which inclusion and consistency proofs are checked
    against (ADR 0054).

    ``signer`` is a ReceiptSigner (anything with ``sign_hash``); without one
    the checkpoint is unsigned and a verifier given trusted keys rejects it.
    A signer holding an ML-DSA key signs it hybrid (``sign_hash_hybrid``).
    """
    if version not in (1, 2):
        raise ValueError("checkpoint version is 1 or 2")
    tally = Tally()
    leaves: list[bytes] = []
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        record = json.loads(line)
        record_hash = record["record_hash"]
        tally.add(record_hash, record.get("kind", "decision"), record.get("agent_id"))
        if version == 2:
            leaves.append(merkle.leaf_hash(record_hash))
    return assemble_checkpoint(
        tally,
        root_hash=merkle.root(leaves) if version == 2 else None,
        signer=signer,
        now=now,
        version=version,
        origin=origin,
    )


def _ed25519_half_problem(
    envelope: dict[str, Any], signed_hash: str, trusted_keys: Iterable[str]
) -> str | None:
    """None when the Ed25519 half signs ``signed_hash`` with a trusted key."""
    if envelope.get("signed_hash") != signed_hash:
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
    """None when the checkpoint is signed by a trusted key, else the reason
    (``envelope_problem`` over its ``checkpoint_hash``)."""
    return envelope_problem(
        checkpoint.get("signature"),
        str(checkpoint.get("checkpoint_hash")),
        trusted_keys,
        trusted_pq_key_ids,
    )


def envelope_problem(
    envelope: Any,
    signed_hash: str,
    trusted_keys: Iterable[str],
    trusted_pq_key_ids: Iterable[str] = (),
) -> str | None:
    """None when ``envelope`` signs ``signed_hash`` with a trusted key, else
    the reason. One rule for every artifact ``sign_evidence`` signs:
    checkpoints, cosignatures, export manifests, acknowledgements (ADR 0057).

    With ``trusted_pq_key_ids`` the signature must be hybrid and BOTH halves
    must verify: pinning an ML-DSA key is how a verifier refuses a signature
    stripped back to Ed25519.

    A bound envelope (ADR 0051) is checked whole, pinned or not: both halves
    sign one message naming the hash and both keys, so both must verify. A
    parallel envelope (ADR 0050) keeps its rule: without pins its ML-DSA half
    is shape-checked and its Ed25519 half verified.
    """
    if not isinstance(envelope, dict):
        return "is unsigned"
    pq_ids = frozenset(trusted_pq_key_ids)
    if is_bound(envelope):
        return bound_problem(envelope, signed_hash, trusted_keys, pq_ids)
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
    problem = _ed25519_half_problem(envelope, signed_hash, trusted_keys)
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
    if checkpoint.get("spec") == SPEC_V2:
        leaves = [
            merkle.leaf_hash(str(r.get("record_hash", ""))) for r in records[:count]
        ]
        if merkle.root(leaves).hex() != checkpoint.get("root_hash"):
            return [
                f"{name}: INCOMPLETE OR ALTERED EXPORT -- the first {count} "
                "records do not reproduce the checkpoint's Merkle root"
            ]
    return []


def checkpoint_for_store(
    store: Any, *, signer: Any = None, version: int = 1, origin: str | None = None
) -> dict[str, Any]:
    """Checkpoint of everything a store would export right now.

    A store that keeps the log's tree (SQLite and PostgreSQL, ADR 0056)
    answers from it without re-reading the log; any other store is exported
    and hashed whole, as before."""
    if hasattr(store, "log_batch"):
        from . import log_tree

        return log_tree.checkpoint(store, signer=signer, version=version, origin=origin)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(store.export_jsonl(Path(tmp) / "records.jsonl"))
        with open(path, encoding="utf-8") as handle:
            return build_checkpoint(
                handle, signer=signer, version=version, origin=origin
            )


def store_record_hashes(store: Any) -> list[str]:
    """Every record hash the store would export, in export order."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(store.export_jsonl(Path(tmp) / "records.jsonl"))
        with open(path, encoding="utf-8") as handle:
            return [json.loads(line)["record_hash"] for line in handle if line.strip()]


def inclusion_proof_for(
    record_hashes: list[str], record_hash: str, tree_size: int
) -> dict[str, Any]:
    """RFC 9162 inclusion proof of ``record_hash`` in the first ``tree_size``
    records. Raises ValueError when it is not among them."""
    if not 0 < tree_size <= len(record_hashes):
        raise ValueError(f"the log holds {len(record_hashes)} records, not {tree_size}")
    try:
        index = record_hashes[:tree_size].index(record_hash)
    except ValueError:
        raise ValueError(
            f"record {record_hash} is not in the first {tree_size}"
        ) from None
    leaves = [merkle.leaf_hash(h) for h in record_hashes[:tree_size]]
    return {
        "record_hash": record_hash,
        "leaf_index": index,
        "tree_size": tree_size,
        "proof": [p.hex() for p in merkle.inclusion_proof(leaves, index)],
        "root_hash": merkle.root(leaves).hex(),
    }


def consistency_proof_for(
    record_hashes: list[str], first: int, second: int
) -> dict[str, Any]:
    """RFC 9162 proof that the first ``first`` records are a prefix of the
    first ``second``."""
    if not 0 <= first <= second <= len(record_hashes):
        raise ValueError(
            f"need 0 <= first <= second <= {len(record_hashes)}, got {first}, {second}"
        )
    leaves = [merkle.leaf_hash(h) for h in record_hashes[:second]]
    return {
        "first": first,
        "second": second,
        "proof": [p.hex() for p in merkle.consistency_proof(leaves, first)],
        "first_root": merkle.root(leaves[:first]).hex(),
        "second_root": merkle.root(leaves).hex(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Produce a signed checkpoint for a DRP record export."
    )
    parser.add_argument("records", help="record JSONL export")
    parser.add_argument("--out", help="write the checkpoint here (default: stdout)")
    parser.add_argument(
        "--version",
        type=int,
        choices=(1, 2),
        default=1,
        help="2 adds the log's origin and a Merkle root (ADR 0054)",
    )
    parser.add_argument(
        "--origin", help=f"log name for version 2 (default ${ORIGIN_ENV})"
    )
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
        checkpoint = build_checkpoint(
            handle, signer=signer, version=args.version, origin=args.origin
        )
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
