#!/usr/bin/env python3
"""
Prove one decision is in a signed, witnessed log -- without the log.

    python3 verify_inclusion.py --record record.json --proof proof.json \\
        --checkpoint bundle.json --trusted-key <ed25519 hex> \\
        [--trusted-pq-key-id <ml-dsa key id>] \\
        [--witness-key name=<ed25519 hex>[:<pq key id>] ... --min-witnesses K]

``record.json`` is one record as exported (one line of the JSONL export).
``proof.json`` is the log's inclusion proof
(GET /v1/audit/proof/inclusion?record_hash=...&tree_size=N):
``{"leaf_index": i, "tree_size": N, "proof": ["<hex>", ...]}``.
``bundle.json`` is a pv-checkpoint/2 checkpoint, or the publisher's bundle
``{"checkpoint": ..., "cosignatures": [...]}``.

Checks, in order: the record's hash is recomputed from its contents; the
checkpoint's hash is recomputed and its signature verified against the
pinned keys (both halves of a hybrid signature when an ML-DSA key id is
pinned); when --min-witnesses is given, that many pinned witnesses
countersigned that exact checkpoint; the proof's tree size is the
checkpoint's; and the RFC 9162 inclusion proof places the record's leaf at
its index under the checkpoint's Merkle root.

It imports nothing from the runtime: the checks are verify_records.py's,
which sits beside it. Exit codes: 0 pass, 1 fail, 2 usage.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import verify_records as vr  # noqa: E402


def _load(path: str):
    with open(path, encoding="utf-8") as source:
        return json.loads(
            source.read(),
            parse_constant=vr._reject_nonfinite,
            parse_float=vr._finite_float,
            object_pairs_hook=vr._reject_duplicate_keys,
        )


def check(  # noqa: C901 - one check after another, in the order documented
    record_path: str,
    proof_path: str,
    checkpoint_path: str,
    trusted_keys: frozenset[str],
    trusted_pq_key_ids: frozenset[str] = frozenset(),
    witness_keys: dict | None = None,
    min_witnesses: int = 0,
) -> tuple[list[str], list[str]]:
    """(failures, report lines)."""
    failures: list[str] = []
    report: list[str] = []
    try:
        record = _load(record_path)
        proof = _load(proof_path)
        checkpoint, cosignatures = vr._load_checkpoint_file(checkpoint_path)
    except (OSError, ValueError) as exc:
        return [f"unreadable input: {exc}"], report
    if not isinstance(record, dict) or not isinstance(proof, dict):
        return ["record and proof must be JSON objects"], report

    record_hash = record.get("record_hash")
    if not isinstance(record_hash, str) or vr.compute_hash(record) != record_hash:
        return ["record: record_hash does not match its contents (altered)"], report
    report.append(f"record          : {record_hash} (hash recomputed)")

    if checkpoint.get("spec") != vr.CHECKPOINT_SPEC_V2:
        return [
            f"checkpoint: inclusion needs a {vr.CHECKPOINT_SPEC_V2} checkpoint"
        ], report
    if vr._checkpoint_hash(checkpoint) != checkpoint.get("checkpoint_hash"):
        return ["checkpoint: checkpoint_hash mismatch (contents were altered)"], report
    problem, how = vr._checkpoint_signature(
        checkpoint, trusted_keys, trusted_pq_key_ids
    )
    if problem is not None:
        failures.append(f"checkpoint {problem}")
    else:
        report.append("signature       : trusted key" + (f" ({how})" if how else ""))

    if min_witnesses or witness_keys:
        witness_failures, summary = vr._witness_summary(
            checkpoint, cosignatures, witness_keys or {}, min_witnesses
        )
        failures.extend(witness_failures)
        report.append(f"witnesses       : {summary}")

    size, index = proof.get("tree_size"), proof.get("leaf_index")
    if size != checkpoint.get("record_count"):
        failures.append(
            f"proof is for a tree of {size}, the checkpoint covers "
            f"{checkpoint.get('record_count')}"
        )
        return failures, report
    try:
        path = [bytes.fromhex(str(p)) for p in proof.get("proof", [])]
        root = bytes.fromhex(str(checkpoint.get("root_hash")))
    except ValueError:
        return failures + ["proof or root is not hex"], report
    if (
        not isinstance(index, int)
        or isinstance(index, bool)
        or not vr._merkle_verify_inclusion(
            vr._merkle_leaf(record_hash), index, size, path, root
        )
    ):
        failures.append(
            "INCLUSION FAILS -- the proof does not place this record under the "
            "checkpoint's Merkle root"
        )
    else:
        report.append(
            f"inclusion       : record {index} of {size} under root "
            f"{checkpoint['root_hash'][:16]}... ({len(path)} hashes)"
        )
    return failures, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Prove one decision is in a signed, witnessed log."
    )
    parser.add_argument("--record", required=True)
    parser.add_argument("--proof", required=True)
    parser.add_argument("--checkpoint", required=True)
    parser.add_argument(
        "--trusted-key", action="append", required=True, type=vr._trusted_key
    )
    parser.add_argument(
        "--trusted-pq-key-id", action="append", default=[], type=vr._trusted_key
    )
    parser.add_argument(
        "--witness-key", action="append", default=[], type=vr._witness_key
    )
    parser.add_argument("--min-witnesses", type=int, default=0)
    args = parser.parse_args(argv)
    witnesses = dict(args.witness_key)
    if args.min_witnesses > len(witnesses):
        parser.error("--min-witnesses is more than the --witness-key values given")
    failures, report = check(
        args.record,
        args.proof,
        args.checkpoint,
        frozenset(args.trusted_key),
        frozenset(args.trusted_pq_key_id),
        witnesses,
        args.min_witnesses,
    )
    for line in report:
        print(line)
    for failure in failures:
        print(f"  FAIL {failure}")
    print("VERDICT:", "FAIL" if failures else "PASS")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
