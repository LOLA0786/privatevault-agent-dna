"""The allowlist issuer's keys: AppSec's, never a developer's (ADR 0059).

``create_issuer`` writes an Ed25519 seed and an ML-DSA-65 seed, owner-only,
and ``trust.json``, the public half a managed machine pins:

    <dir>/issuer.key       Ed25519 seed, 64 hex      (0600)
    <dir>/issuer-pq.key    ML-DSA-65 seed, 64 hex    (0600)
    <dir>/trust.json       {"spec": "pv-mcp-trust/0.1", "issuers": [...]}

Keep the folder with whoever signs lists; copy only trust.json to machines.
"""

from __future__ import annotations

import json
import os
import secrets
import stat
from pathlib import Path
from typing import Any

from agent_dna.pq_signing import MLDSASigner
from agent_dna.signer_python import ReceiptSigner, generate_keypair

from .allowlist import TRUST_SPEC, AllowlistError

ISSUER_KEY = "issuer.key"
ISSUER_PQ_KEY = "issuer-pq.key"
TRUST_FILE = "trust.json"


def _write_owner_only(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def _read_owner_only(path: Path) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise AllowlistError(f"cannot read {path}: {exc.strerror}") from exc
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise AllowlistError(f"{path} is not a regular file")
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise AllowlistError(f"{path} belongs to another user")
        if info.st_mode & 0o077:
            raise AllowlistError(f"{path} is readable by others; run: chmod 600 {path}")
        return handle.read(200).strip()


def create_issuer(directory: Path, issuer: str) -> dict[str, Any]:
    """New issuer keys in ``directory`` (refusing to overwrite any) and the
    trust file that pins them. Returns the trust document."""
    directory = Path(directory)
    for name in (ISSUER_KEY, ISSUER_PQ_KEY, TRUST_FILE):
        if (directory / name).exists():
            raise AllowlistError(
                f"{directory / name} exists; refusing to replace a key"
            )
    if directory.exists() and any(directory.iterdir()):
        raise AllowlistError(
            f"{directory} is not empty; give a new folder for the keys"
        )
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o700)
    keypair = generate_keypair()
    pq_seed = secrets.token_bytes(32).hex()
    trust = {
        "spec": TRUST_SPEC,
        "issuers": [
            {
                "issuer": issuer,
                "public_key": keypair["public_key"],
                "pq_key_id": MLDSASigner(pq_seed).key_id,
            }
        ],
    }
    _write_owner_only(directory / ISSUER_KEY, keypair["signing_key"] + "\n")
    _write_owner_only(directory / ISSUER_PQ_KEY, pq_seed + "\n")
    (directory / TRUST_FILE).write_text(json.dumps(trust, indent=2) + "\n")
    return trust


def issuer_signer(directory: Path) -> ReceiptSigner:
    """The signer for lists, from the owner-only seeds in ``directory``."""
    directory = Path(directory)
    return ReceiptSigner(
        seed_hex=_read_owner_only(directory / ISSUER_KEY),
        pq_seed_hex=_read_owner_only(directory / ISSUER_PQ_KEY),
    )
