#!/usr/bin/env python3
"""Generate the hybrid checkpoint signature vectors (ADR 0050, ADR 0051).

    uv run python tools/gen_hybrid_vectors.py --out spec/test-vectors/hybrid

The export is spec/test-vectors/clean.jsonl, its envelopes are Ed25519 by a
fixed test key, and every case is a checkpoint over that export signed in one
of the ways a verifier must accept or refuse. The keys are derived from fixed
labels and published in keys.json: they are test keys and sign nothing else.

Ed25519 is deterministic, so the envelopes and every Ed25519 half come out
the same on each run. ML-DSA signing is hedged (randomized), so the ML-DSA
halves differ from run to run: the committed files are the vectors, and
regenerating them gives new, equally valid ones. manifest.json lists, for each
case, the checkpoint, whether the ML-DSA key id is pinned, and the verdict
and message a conforming verifier must produce. tools/check_hybrid_vectors.py
runs a verifier over them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent_dna.checkpoint import build_checkpoint, checkpoint_hash  # noqa: E402
from agent_dna.pq_signing import (  # noqa: E402
    PQ_CONTEXT,
    MLDSASigner,
    bound_message,
    hybrid_envelope,
)
from agent_dna.signer_python import ReceiptSigner  # noqa: E402

EXPORT = ROOT / "spec" / "test-vectors" / "clean.jsonl"
CREATED_AT = 1764720000.0  # 2025-12-03T00:00:00Z, fixed so the hash is fixed


def _seed(label: str) -> str:
    return hashlib.sha256(f"drp test vector: {label}".encode()).hexdigest()


def _write(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )


def _checkpoint(lines: list[str]) -> dict[str, Any]:
    checkpoint = build_checkpoint(lines, signer=None, now=CREATED_AT)
    checkpoint["checkpoint_id"] = "cp-hybrid-vectors"
    del checkpoint["checkpoint_hash"], checkpoint["signature"]
    checkpoint["checkpoint_hash"] = checkpoint_hash(checkpoint)
    return checkpoint


def _with(checkpoint: dict[str, Any], envelope: dict[str, Any], name: str) -> dict:
    signed = json.loads(json.dumps(checkpoint))
    signed["signature"] = {**envelope, "envelope_id": f"sig-vector-{name}"}
    return signed


def _stripped(envelope: dict[str, Any]) -> dict[str, Any]:
    keep = ("envelope_id", "signed_hash", "signature", "public_key", "key_id")
    return {**{k: envelope[k] for k in keep}, "algorithm": "Ed25519"}


def generate(out: Path) -> None:  # noqa: C901 - one case after another
    out.mkdir(parents=True, exist_ok=True)
    signer = ReceiptSigner(seed_hex=_seed("ed25519"), pq_seed_hex=_seed("ml-dsa-65"))
    forger = MLDSASigner(_seed("forger ml-dsa-65"))
    pq = signer.pq_signer
    assert pq is not None

    lines = EXPORT.read_text(encoding="utf-8").splitlines()
    shutil.copyfile(EXPORT, out / "records.jsonl")
    envelopes = []
    for index, line in enumerate(row for row in lines if row.strip()):
        envelope = signer.sign_hash(json.loads(line)["record_hash"]).to_dict()
        envelopes.append({**envelope, "envelope_id": f"sig-vector-record-{index}"})
    (out / "envelopes.jsonl").write_text(
        "".join(json.dumps(e, sort_keys=True) + "\n" for e in envelopes),
        encoding="utf-8",
    )

    base = _checkpoint(lines)
    digest = base["checkpoint_hash"]
    bound = signer.sign_hash_hybrid(digest)
    parallel = hybrid_envelope(signer.sign_hash(digest).to_dict(), pq)
    message = bound_message(digest, signer.public_key, pq.key_id)
    forged_message = bound_message(digest, signer.public_key, forger.key_id)
    forger_bound = ReceiptSigner(
        seed_hex=_seed("ed25519"), pq_seed_hex=_seed("forger ml-dsa-65")
    ).sign_hash_hybrid(digest)

    checkpoints = {
        "bound": bound,
        "bound-stripped": _stripped(bound),
        "bound-repaired": {
            **bound,
            "pq_public_key": forger.public_key.hex(),
            "pq_key_id": forger.key_id,
            "pq_signature": forger.sign(forged_message, context=b"").hex(),
        },
        "bound-context": {
            **bound,
            "pq_signature": pq.sign(message, context=PQ_CONTEXT).hex(),
        },
        "bound-unknown-binding": {**bound, "binding": "pv-hybrid-envelope/3"},
        "bound-forger-key": forger_bound,
        "parallel": parallel,
        "parallel-stripped": _stripped(parallel),
        "parallel-no-context": {
            **parallel,
            "pq_signature": pq.sign(digest.encode(), context=b"").hex(),
        },
    }
    for name, envelope in checkpoints.items():
        _write(out / f"checkpoint-{name}.json", _with(base, envelope, name))

    cases = [
        ("bound, ML-DSA key pinned", "bound", True, 0,
         "Ed25519+ML-DSA-65 bound, both halves verified, ML-DSA key pinned"),
        ("bound, nothing pinned but Ed25519", "bound", False, 0,
         "the ML-DSA-65 key is NOT PINNED"),
        ("bound, stripped to its Ed25519 half", "bound-stripped", False, 1,
         "has an invalid Ed25519 signature"),
        ("bound, ML-DSA half re-paired with another key", "bound-repaired", False, 1,
         "has an invalid Ed25519 signature over the bound message"),
        ("bound, ML-DSA half under a non-empty context", "bound-context", True, 1,
         "has an invalid ML-DSA-65 signature over the bound message"),
        ("bound, unknown binding", "bound-unknown-binding", False, 1,
         "unknown binding"),
        ("bound with another ML-DSA key, that key not pinned", "bound-forger-key", True, 1,
         "is co-signed by untrusted ML-DSA key"),
        ("bound with another ML-DSA key, nothing pinned", "bound-forger-key", False, 0,
         "the ML-DSA-65 key is NOT PINNED"),
        ("parallel, ML-DSA key pinned", "parallel", True, 0,
         "Ed25519+ML-DSA-65, both halves verified"),
        ("parallel, nothing pinned", "parallel", False, 0,
         "the ML-DSA-65 half was NOT VERIFIED"),
        ("parallel, stripped, ML-DSA key pinned", "parallel-stripped", True, 1,
         "is signed with Ed25519 only"),
        ("parallel, stripped, nothing pinned", "parallel-stripped", False, 0,
         "signed by a trusted key"),
        ("parallel, ML-DSA half without its context", "parallel-no-context", True, 1,
         "has an invalid ML-DSA-65 signature"),
    ]  # fmt: skip
    _write(
        out / "keys.json",
        {
            "note": "TEST KEYS. Derived from fixed labels; they sign nothing else.",
            "ed25519_seed": _seed("ed25519"),
            "ed25519_public_key": signer.public_key,
            "ml_dsa_65_seed": _seed("ml-dsa-65"),
            "ml_dsa_65_key_id": pq.key_id,
            "forger_ml_dsa_65_seed": _seed("forger ml-dsa-65"),
            "forger_ml_dsa_65_key_id": forger.key_id,
        },
    )
    _write(
        out / "manifest.json",
        {
            "records": "records.jsonl",
            "envelopes": "envelopes.jsonl",
            "trusted_key": signer.public_key,
            "trusted_pq_key_id": pq.key_id,
            "cases": [
                {
                    "name": name,
                    "checkpoint": f"checkpoint-{file}.json",
                    "pin_pq_key_id": pin,
                    "exit_code": code,
                    "output_contains": text,
                }
                for name, file, pin, code, text in cases
            ],
        },
    )
    sums = sorted(p for p in out.iterdir() if p.name != "SHA256SUMS")
    (out / "SHA256SUMS").write_text(
        "".join(
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sums
        ),
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", required=True, help="directory to write")
    generate(Path(parser.parse_args(argv).out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
