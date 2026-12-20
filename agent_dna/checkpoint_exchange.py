"""Two-way checkpoint exchange, equivocation detection, and disputes.

Stores signed peer tree heads (``origin_org``, ``tree_size``, ``root_hash``),
detects split-view equivocation (same ``origin_org`` and ``tree_size`` with a
different ``root_hash``), and records immutable disputes (``OPEN``,
``ACKNOWLEDGED``, ``RESOLVED``) with both conflicting heads as evidence.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS peer_checkpoints (
    origin_org   TEXT NOT NULL,
    tree_size    BIGINT NOT NULL,
    root_hash    TEXT NOT NULL,
    signer_org   TEXT NOT NULL,
    signature    TEXT NOT NULL,
    received_at  TEXT NOT NULL,
    PRIMARY KEY (origin_org, tree_size, root_hash)
);
CREATE TABLE IF NOT EXISTS checkpoint_disputes (
    dispute_id    TEXT PRIMARY KEY,
    origin_org    TEXT NOT NULL,
    tree_size     BIGINT NOT NULL,
    root_hash_a   TEXT NOT NULL,
    root_hash_b   TEXT NOT NULL,
    state         TEXT NOT NULL,
    detected_at   TEXT NOT NULL
);
"""
_VALID_STATES = frozenset({"OPEN", "ACKNOWLEDGED", "RESOLVED"})


def _dispute_id(origin_org: str, tree_size: int, hash_a: str, hash_b: str) -> str:
    pair = sorted([hash_a, hash_b])
    payload = json.dumps(
        {"origin_org": origin_org, "tree_size": tree_size, "roots": pair},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return "disp-" + hashlib.sha256(payload).hexdigest()[:24]


@dataclass(frozen=True)
class ExchangeOutcome:
    accepted: bool
    equivocation: bool
    dispute_id: str | None
    reason: str


class CheckpointExchangeStore:
    """Persistent store for mutual checkpoint exchange and disputes."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def record_checkpoint(
        self,
        *,
        origin_org: str,
        tree_size: int,
        root_hash: str,
        signer_org: str,
        signature: str,
        received_at: str,
    ) -> ExchangeOutcome:
        """Record a peer checkpoint and open a dispute on equivocation."""
        if not origin_org or not root_hash or not signer_org or not signature:
            raise ValueError("checkpoint fields must be non-empty")
        if tree_size < 0:
            raise ValueError("tree_size must be >= 0")

        existing = self._conn.execute(
            "SELECT root_hash FROM peer_checkpoints "
            "WHERE origin_org = ? AND tree_size = ?",
            (origin_org, tree_size),
        ).fetchall()
        existing_hashes = {str(r[0]) for r in existing}

        self._conn.execute(
            "INSERT INTO peer_checkpoints "
            "(origin_org, tree_size, root_hash, signer_org, signature, received_at) "
            "VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (origin_org, tree_size, root_hash) DO NOTHING",
            (origin_org, tree_size, root_hash, signer_org, signature, received_at),
        )

        conflict = next((h for h in sorted(existing_hashes) if h != root_hash), None)
        if conflict is not None:
            pair = sorted([conflict, root_hash])
            did = _dispute_id(origin_org, tree_size, pair[0], pair[1])
            self._conn.execute(
                "INSERT INTO checkpoint_disputes "
                "(dispute_id, origin_org, tree_size, root_hash_a, root_hash_b, "
                "state, detected_at) VALUES (?, ?, ?, ?, ?, 'OPEN', ?) "
                "ON CONFLICT (dispute_id) DO NOTHING",
                (did, origin_org, tree_size, pair[0], pair[1], received_at),
            )
            self._conn.commit()
            return ExchangeOutcome(False, True, did, "equivocation_detected")

        self._conn.commit()
        return ExchangeOutcome(True, False, None, "accepted")

    def update_dispute_state(self, *, dispute_id: str, state: str) -> None:
        if state not in _VALID_STATES:
            raise ValueError(f"unsupported dispute state: {state}")
        cur = self._conn.execute(
            "UPDATE checkpoint_disputes SET state = ? WHERE dispute_id = ?",
            (state, dispute_id),
        )
        if cur.rowcount != 1:
            raise KeyError(f"dispute not found: {dispute_id}")
        self._conn.commit()

    def list_disputes(self, state: str | None = None) -> list[dict[str, Any]]:
        if state is None:
            rows = self._conn.execute(
                "SELECT dispute_id, origin_org, tree_size, root_hash_a, root_hash_b, "
                "state, detected_at FROM checkpoint_disputes ORDER BY dispute_id"
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT dispute_id, origin_org, tree_size, root_hash_a, root_hash_b, "
                "state, detected_at FROM checkpoint_disputes WHERE state = ? "
                "ORDER BY dispute_id",
                (state,),
            ).fetchall()
        return [
            {
                "dispute_id": str(r[0]),
                "origin_org": str(r[1]),
                "tree_size": int(r[2]),
                "root_hash_a": str(r[3]),
                "root_hash_b": str(r[4]),
                "state": str(r[5]),
                "detected_at": str(r[6]),
            }
            for r in rows
        ]
