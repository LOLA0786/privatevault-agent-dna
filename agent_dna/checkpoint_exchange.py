"""Checkpoint exchange between two organisations, and proof of a split view.

Each organisation sends the other its signed ``pv-checkpoint/2`` documents.
The receiver keeps one only if

  * a key it pinned for that log signed it (the ML-DSA half too, if pinned);
  * it extends the newest checkpoint held, or is a prefix of it, shown by an
    RFC 9162 consistency proof;
  * the log has no open dispute.

Two validly signed checkpoints of one size with different roots prove that a
log showed two histories. Both are kept whole in a dispute, so anyone with the
log's public key can check them (``dispute_problem``) without trusting this
store. An unsigned or altered document proves nothing and opens no dispute.

A checkpoint may be handed over by anyone: its signature says whose it is.
That is how two organisations compare what a third one showed them. Doing it
automatically, peer to peer, is a non-goal (ADR 0072).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .merkle import verify_consistency
from .witness import LogPolicy, WitnessRefusedError, checked_head

_SCHEMA = """
CREATE TABLE IF NOT EXISTS peer_checkpoints (
    origin_org   TEXT NOT NULL,
    tree_size    BIGINT NOT NULL,
    root_hash    TEXT NOT NULL,
    document     TEXT NOT NULL,
    submitted_by TEXT NOT NULL,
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
    detected_at   TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    updated_by    TEXT NOT NULL,
    note          TEXT NOT NULL
);
"""
# A dispute only moves forward. Its evidence never changes.
_NEXT = {
    "OPEN": frozenset({"ACKNOWLEDGED", "RESOLVED"}),
    "ACKNOWLEDGED": frozenset({"RESOLVED"}),
    "RESOLVED": frozenset(),
}


class CheckpointRefused(ValueError):  # noqa: N818 - reads as the event
    """The checkpoint was not kept. ``held_size`` is the tree size a
    consistency proof must start from or end at, when there is one."""

    def __init__(self, reason: str, held_size: int | None = None) -> None:
        super().__init__(reason)
        self.held_size = held_size


def _dispute_id(origin: str, tree_size: int, roots: Sequence[str]) -> str:
    payload = json.dumps(
        {"origin_org": origin, "tree_size": tree_size, "roots": sorted(roots)},
        sort_keys=True,
        separators=(",", ":"),
    )
    return "disp-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


@dataclass(frozen=True)
class ExchangeOutcome:
    accepted: bool
    equivocation: bool
    dispute_id: str | None
    reason: str
    tree_size: int


class CheckpointExchangeStore:
    """What this organisation was shown of its peers' logs.

    ``db`` is a SQLite file, or a connection: ``PgCompatConnection`` when
    replicas share PostgreSQL. ``policies`` pins each peer log's keys, as
    ``agent_dna.witness.load_policies`` reads them.
    """

    def __init__(self, db: Any, policies: Mapping[str, LogPolicy]) -> None:
        self._db = db
        self._local = threading.local()
        self.policies = dict(policies)
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    @property
    def _conn(self) -> Any:
        if not isinstance(self._db, (str, Path)):
            return self._db
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self._db, timeout=30)
            conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn = conn
        return conn

    def receive(
        self,
        checkpoint: Any,
        consistency_proof: Sequence[str] = (),
        *,
        submitted_by: str,
        received_at: str,
    ) -> ExchangeOutcome:
        """Keep a peer's checkpoint, or open a dispute, or raise
        ``CheckpointRefused`` and keep nothing."""
        try:
            origin, size, root = checked_head(checkpoint, self.policies)
            proof = [bytes.fromhex(str(p)) for p in consistency_proof]
        except (WitnessRefusedError, TypeError, ValueError) as exc:
            raise CheckpointRefused(str(exc)) from exc
        if any(len(p) != 32 for p in proof):
            raise CheckpointRefused("proof entries must be 32-byte hashes")
        if not submitted_by:
            raise CheckpointRefused("the submitter is required")
        document = json.dumps(checkpoint, sort_keys=True, separators=(",", ":"))
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            outcome = self._judge(conn, origin, size, root, proof)
            if outcome.reason != "already_held":
                conn.execute(
                    "INSERT INTO peer_checkpoints VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT (origin_org, tree_size, root_hash) DO NOTHING",
                    (origin, size, root.hex(), document, submitted_by, received_at),
                )
            if outcome.equivocation:
                self._open_dispute(
                    conn, origin, size, root.hex(), outcome.dispute_id, received_at
                )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        return outcome

    def _judge(
        self, conn: Any, origin: str, size: int, root: bytes, proof: list[bytes]
    ) -> ExchangeOutcome:
        same_size = [
            str(row[0])
            for row in conn.execute(
                "SELECT root_hash FROM peer_checkpoints "
                "WHERE origin_org = ? AND tree_size = ? ORDER BY root_hash",
                (origin, size),
            ).fetchall()
        ]
        other = next((held for held in same_size if held != root.hex()), None)
        if other is not None:
            return ExchangeOutcome(
                False,
                True,
                _dispute_id(origin, size, (other, root.hex())),
                "equivocation_detected",
                size,
            )
        if self._unresolved(conn, origin):
            raise CheckpointRefused("this log has an unresolved dispute")
        if same_size:
            return ExchangeOutcome(True, False, None, "already_held", size)
        held = self._head(conn, origin)
        if held is not None:
            held_size, held_root = held
            small, large = sorted([(held_size, held_root), (size, root)])
            if not verify_consistency(small[0], large[0], small[1], large[1], proof):
                raise CheckpointRefused(
                    f"no valid consistency proof between tree sizes {small[0]} "
                    f"and {large[0]}",
                    held_size,
                )
        return ExchangeOutcome(True, False, None, "accepted", size)

    def _open_dispute(
        self,
        conn: Any,
        origin: str,
        size: int,
        root: str,
        dispute_id: str | None,
        at: str,
    ) -> None:
        other = conn.execute(
            "SELECT root_hash FROM peer_checkpoints WHERE origin_org = ? "
            "AND tree_size = ? AND root_hash <> ? ORDER BY root_hash",
            (origin, size, root),
        ).fetchone()
        first, second = sorted([str(other[0]), root])
        conn.execute(
            "INSERT INTO checkpoint_disputes VALUES "
            "(?, ?, ?, ?, ?, 'OPEN', ?, ?, '', '') ON CONFLICT (dispute_id) DO NOTHING",
            (dispute_id, origin, size, first, second, at, at),
        )

    @staticmethod
    def _unresolved(conn: Any, origin: str) -> bool:
        return bool(
            conn.execute(
                "SELECT 1 FROM checkpoint_disputes "
                "WHERE origin_org = ? AND state <> 'RESOLVED'",
                (origin,),
            ).fetchone()
        )

    @staticmethod
    def _head(conn: Any, origin: str) -> tuple[int, bytes] | None:
        """The largest tree held, leaving out sizes with two histories."""
        row = conn.execute(
            "SELECT p.tree_size, p.root_hash FROM peer_checkpoints AS p "
            "WHERE p.origin_org = ? AND NOT EXISTS ("
            "SELECT 1 FROM checkpoint_disputes AS d WHERE "
            "d.origin_org = p.origin_org AND d.tree_size = p.tree_size) "
            "ORDER BY p.tree_size DESC LIMIT 1",
            (origin,),
        ).fetchone()
        return None if row is None else (int(row[0]), bytes.fromhex(str(row[1])))

    def heads(self) -> list[dict[str, Any]]:
        """Every pinned log, the newest tree held and whether it is disputed."""
        conn = self._conn
        out = []
        for origin in sorted(self.policies):
            held = self._head(conn, origin)
            out.append(
                {
                    "origin": origin,
                    "tree_size": held[0] if held else 0,
                    "root_hash": held[1].hex() if held else None,
                    "disputed": self._unresolved(conn, origin),
                }
            )
        return out

    def update_dispute_state(
        self,
        *,
        dispute_id: str,
        state: str,
        updated_by: str,
        updated_at: str,
        note: str,
    ) -> None:
        """Move a dispute forward, saying who did and why."""
        if state not in _NEXT:
            raise ValueError(f"unsupported dispute state: {state}")
        if not updated_by or not note.strip():
            raise ValueError("updated_by and note are required")
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT state FROM checkpoint_disputes WHERE dispute_id = ?",
                (dispute_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"dispute not found: {dispute_id}")
            if state not in _NEXT[str(row[0])]:
                raise ValueError(f"a dispute cannot go from {row[0]} to {state}")
            conn.execute(
                "UPDATE checkpoint_disputes SET state = ?, updated_at = ?, "
                "updated_by = ?, note = ? WHERE dispute_id = ?",
                (state, updated_at, updated_by, note, dispute_id),
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise

    def list_disputes(self, state: str | None = None) -> list[dict[str, Any]]:
        """Disputes with both signed checkpoints, oldest first."""
        if state is not None and state not in _NEXT:
            raise ValueError(f"unsupported dispute state: {state}")
        names = (
            "dispute_id",
            "origin_org",
            "tree_size",
            "root_hash_a",
            "root_hash_b",
            "state",
            "detected_at",
            "updated_at",
            "updated_by",
            "note",
        )
        conn = self._conn
        rows = conn.execute(
            f"SELECT {', '.join(names)} FROM checkpoint_disputes "
            "WHERE (? = '' OR state = ?) ORDER BY detected_at, dispute_id",
            (state or "", state or ""),
        ).fetchall()
        disputes = []
        for row in rows:
            dispute = dict(zip(names, row, strict=True))
            dispute["checkpoints"] = [
                json.loads(
                    conn.execute(
                        "SELECT document FROM peer_checkpoints WHERE origin_org = ? "
                        "AND tree_size = ? AND root_hash = ?",
                        (dispute["origin_org"], dispute["tree_size"], root),
                    ).fetchone()[0]
                )
                for root in (dispute["root_hash_a"], dispute["root_hash_b"])
            ]
            disputes.append(dispute)
        return disputes


def dispute_problem(
    checkpoints: Sequence[Any], policies: Mapping[str, LogPolicy]
) -> str | None:
    """None when these two checkpoints prove that one log showed two
    histories, else the reason. Needs only the log's pinned public keys."""
    if len(checkpoints) != 2:
        return "needs exactly two checkpoints"
    try:
        first, second = (checked_head(c, policies) for c in checkpoints)
    except WitnessRefusedError as exc:
        return str(exc)
    if first[:2] != second[:2]:
        return "the checkpoints are not of one log at one size"
    if first[2] == second[2]:
        return "both checkpoints show the same history"
    return None
