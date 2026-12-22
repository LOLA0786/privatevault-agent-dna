"""
A witness: an independent party that countersigns a log's checkpoints
only if each one extends the last it saw (ADR 0054).

A checkpoint the operator keeps proves nothing to anyone who must trust the
operator. A witness run by someone else -- the customer, an auditor, a
counterparty -- holds the newest checkpoint it has seen for each log it
watches. Given a new one and a Merkle consistency proof from the old size,
it countersigns only if:

    * the log's pinned keys signed it (the ML-DSA half too, when pinned:
      both halves of a bound signature, ADR 0051);
    * it is the same tree or a strict extension of the one held: the
      consistency proof (RFC 9162) shows the old tree is a prefix of the new;
    * it does not go backwards, and at an equal size it has the same root.

A log that rewrites, drops or reorders history after a witness has seen it
can no longer get that witness's countersignature, and a verifier that
requires k witnesses (``verify_records.py --min-witnesses``) refuses its
checkpoints. The witness never sees the records: a consistency proof is
log2(n) hashes.

    PV_WITNESS_NAME=acme-audit PV_WITNESS_SIGNING_KEY=<ed25519 seed hex> \\
    PV_WITNESS_PQ_SIGNING_KEY=<ml-dsa seed hex | unix:... | awskms:...> \\
    PV_WITNESS_LOGS=logs.json PV_WITNESS_STATE=witness.db \\
    python -m agent_dna.witness serve --port 8780

``logs.json`` names each log the witness watches and the keys it pins:
``{"acme-prod": {"ed25519": ["<hex>"], "pq_key_ids": ["<hex>"]}}``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .checkpoint import checkpoint_hash, signature_problem
from .merkle import verify_consistency
from .pq_signing import parse_trusted_pq_key_ids, sign_evidence
from .signer_python import ReceiptSigner

COSIGNATURE_SPEC = "pv-witness-cosignature/1"
_COSIGNATURE_TAG = b"pv-witness-cosignature/1:"
CHECKPOINT_V2 = "pv-checkpoint/2"


class WitnessRefusedError(ValueError):
    """The checkpoint is not one this witness will countersign."""


@dataclass(frozen=True)
class LogPolicy:
    origin: str
    ed25519_keys: frozenset[str]
    pq_key_ids: frozenset[str]


def load_policies(path: str | Path) -> dict[str, LogPolicy]:
    """``{"origin": {"ed25519": [...], "pq_key_ids": [...]}}`` from a file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    policies = {}
    for origin, entry in raw.items():
        keys = frozenset(str(k).lower() for k in entry.get("ed25519", []))
        if not keys:
            raise ValueError(f"log {origin!r}: pin at least one Ed25519 key")
        policies[origin] = LogPolicy(
            origin, keys, parse_trusted_pq_key_ids(entry.get("pq_key_ids", []))
        )
    return policies


def checked_head(
    checkpoint: Any, policies: Mapping[str, LogPolicy]
) -> tuple[str, int, bytes]:
    """The log, tree size and root a checkpoint commits to, once its hash and
    the log's pinned keys check out. Raises ``WitnessRefusedError``."""
    if not isinstance(checkpoint, dict) or checkpoint.get("spec") != CHECKPOINT_V2:
        raise WitnessRefusedError(f"only {CHECKPOINT_V2} checkpoints can be witnessed")
    origin = checkpoint.get("origin")
    if not isinstance(origin, str) or origin not in policies:
        raise WitnessRefusedError(f"this witness does not watch log {origin!r}")
    policy = policies[origin]
    if checkpoint_hash(checkpoint) != checkpoint.get("checkpoint_hash"):
        raise WitnessRefusedError("checkpoint_hash mismatch (contents were altered)")
    problem = signature_problem(checkpoint, policy.ed25519_keys, policy.pq_key_ids)
    if problem is not None:
        raise WitnessRefusedError(f"checkpoint {problem}")
    size, root = checkpoint.get("record_count"), checkpoint.get("root_hash")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise WitnessRefusedError("record_count is not a count")
    try:
        root_bytes = bytes.fromhex(str(root))
    except ValueError as exc:
        raise WitnessRefusedError(f"malformed root or proof: {exc}") from exc
    if len(root_bytes) != 32:
        raise WitnessRefusedError("root and proof entries must be 32-byte hashes")
    return origin, size, root_bytes


def cosignature_hash(cosignature: dict[str, Any]) -> str:
    body = {
        k: v
        for k, v in cosignature.items()
        if k not in ("cosignature_hash", "signature")
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(_COSIGNATURE_TAG + canonical.encode()).hexdigest()


class Witness:
    def __init__(
        self,
        name: str,
        signer: ReceiptSigner,
        policies: dict[str, LogPolicy],
        state_path: str | Path,
    ) -> None:
        if not name:
            raise ValueError("a witness needs a name")
        self.name = name
        self.signer = signer
        self.policies = policies
        self._db = sqlite3.connect(str(state_path), check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS heads (origin TEXT PRIMARY KEY, "
            "tree_size INTEGER NOT NULL, root_hash TEXT NOT NULL, "
            "checkpoint_hash TEXT NOT NULL, witnessed_at REAL NOT NULL)"
        )
        self._db.commit()
        self._lock = threading.Lock()

    def head(self, origin: str) -> dict[str, Any] | None:
        row = self._db.execute(
            "SELECT tree_size, root_hash, checkpoint_hash, witnessed_at "
            "FROM heads WHERE origin = ?",
            (origin,),
        ).fetchone()
        if row is None:
            return None
        return dict(
            zip(
                ("tree_size", "root_hash", "checkpoint_hash", "witnessed_at"),
                row,
                strict=True,
            )
        )

    def identity(self) -> dict[str, Any]:
        return {
            "witness": self.name,
            "public_key": self.signer.public_key,
            "pq_key_id": self.signer.pq_key_id,
            "logs": sorted(self.policies),
        }

    def add_checkpoint(
        self, checkpoint: Any, consistency_proof: Any = ()
    ) -> dict[str, Any]:
        """Countersign ``checkpoint`` if it extends the head held, else raise."""
        origin, size, root_bytes = checked_head(checkpoint, self.policies)
        try:
            proof = [bytes.fromhex(str(p)) for p in consistency_proof]
        except ValueError as exc:
            raise WitnessRefusedError(f"malformed root or proof: {exc}") from exc
        if any(len(p) != 32 for p in proof):
            raise WitnessRefusedError("root and proof entries must be 32-byte hashes")

        with self._lock:
            held = self.head(origin)
            if held is not None:
                old_size, old_root = held["tree_size"], bytes.fromhex(held["root_hash"])
                if size < old_size:
                    raise WitnessRefusedError(
                        f"goes backwards: tree size {size}, this witness holds {old_size}"
                    )
                if size == old_size and root_bytes != old_root:
                    raise WitnessRefusedError(
                        "same tree size as the head held, different root: the "
                        "log's history was rewritten (fork)"
                    )
                if size > old_size and not verify_consistency(
                    old_size, size, old_root, root_bytes, proof
                ):
                    raise WitnessRefusedError(
                        f"not an append-only extension of the tree of {old_size} "
                        "this witness holds (consistency proof fails)"
                    )
            now = time.time()
            self._db.execute(
                "INSERT INTO heads VALUES (?, ?, ?, ?, ?) ON CONFLICT(origin) DO "
                "UPDATE SET tree_size = excluded.tree_size, root_hash = "
                "excluded.root_hash, checkpoint_hash = excluded.checkpoint_hash, "
                "witnessed_at = excluded.witnessed_at",
                (origin, size, root_bytes.hex(), checkpoint["checkpoint_hash"], now),
            )
            self._db.commit()

        cosignature: dict[str, Any] = {
            "spec": COSIGNATURE_SPEC,
            "witness": self.name,
            "origin": origin,
            "tree_size": size,
            "root_hash": root_bytes.hex(),
            "checkpoint_hash": checkpoint["checkpoint_hash"],
            "witnessed_at": now,
        }
        digest = cosignature_hash(cosignature)
        cosignature["cosignature_hash"] = digest
        cosignature["signature"] = sign_evidence(self.signer, digest)
        return cosignature


def cosignature_problem(
    cosignature: Any,
    checkpoint: dict[str, Any],
    trusted_keys: frozenset[str] | set[str],
    trusted_pq_key_ids: frozenset[str] | set[str] = frozenset(),
) -> str | None:
    """None when ``cosignature`` is a witness's valid countersignature of
    ``checkpoint`` by a trusted witness key, else the reason."""
    if not isinstance(cosignature, dict) or cosignature.get("spec") != COSIGNATURE_SPEC:
        return "is not a witness cosignature"
    for field in ("origin", "checkpoint_hash"):
        if cosignature.get(field) != checkpoint.get(field):
            return f"cosigns another checkpoint ({field} differs)"
    if cosignature.get("tree_size") != checkpoint.get("record_count"):
        return "cosigns another tree size"
    if cosignature.get("root_hash") != checkpoint.get("root_hash"):
        return "cosigns another root"
    digest = cosignature_hash(cosignature)
    if cosignature.get("cosignature_hash") != digest:
        return "cosignature_hash mismatch (contents were altered)"
    as_checkpoint = {
        "checkpoint_hash": digest,
        "signature": cosignature.get("signature"),
    }
    return signature_problem(as_checkpoint, trusted_keys, trusted_pq_key_ids)


def witness_from_env() -> Witness:
    name = os.getenv("PV_WITNESS_NAME", "")
    seed = os.getenv("PV_WITNESS_SIGNING_KEY", "")
    if not seed:
        raise ValueError(
            "PV_WITNESS_SIGNING_KEY (the witness's Ed25519 seed) is required"
        )
    signer = ReceiptSigner(
        seed_hex=seed, pq_seed_hex=os.getenv("PV_WITNESS_PQ_SIGNING_KEY", "")
    )
    policies = load_policies(os.environ["PV_WITNESS_LOGS"])
    return Witness(name, signer, policies, os.getenv("PV_WITNESS_STATE", "witness.db"))


def create_app(witness: Witness) -> Any:
    from fastapi import Body, FastAPI, HTTPException

    app = FastAPI(title="PrivateVault witness", docs_url=None, redoc_url=None)

    @app.get("/")
    def identity() -> dict[str, Any]:
        return witness.identity()

    @app.get("/v1/witness/head/{origin}")
    def head(origin: str) -> dict[str, Any]:
        held = witness.head(origin)
        return {"origin": origin, **(held or {"tree_size": 0})}

    @app.post("/v1/witness/add-checkpoint")
    def add_checkpoint(request: dict[str, Any] = Body(...)) -> dict[str, Any]:  # noqa: B008
        try:
            return witness.add_checkpoint(
                request.get("checkpoint"), request.get("consistency_proof") or []
            )
        except WitnessRefusedError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PrivateVault witness (ADR 0054).")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("serve", help="serve the witness API")
    run.add_argument("--host", default="127.0.0.1")
    run.add_argument("--port", type=int, default=8780)
    cosign = commands.add_parser("cosign", help="countersign one checkpoint file")
    cosign.add_argument("checkpoint", help="pv-checkpoint/2 JSON")
    cosign.add_argument("--proof", help="JSON list of hex hashes (consistency proof)")
    args = parser.parse_args(argv)
    try:
        witness = witness_from_env()
    except (KeyError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.command == "cosign":
        checkpoint = json.loads(Path(args.checkpoint).read_text(encoding="utf-8"))
        proof = json.loads(Path(args.proof).read_text()) if args.proof else []
        try:
            print(json.dumps(witness.add_checkpoint(checkpoint, proof), indent=2))
        except WitnessRefusedError as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 1
        return 0
    import uvicorn

    uvicorn.run(create_app(witness), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
