"""Swarm cohort isolation, peer-message gating, and cohort kill-switch.

Addresses multi-agent swarm failure modes:

- Blocks unauthorized peer-to-peer ``GO`` / delegation signals unless the sender
  is explicitly listed as an authorized parent in the cohort.
- Enforces per-agent distinct-peer fan-out caps to surface emergent
  message-board bursts early.
- Provides an atomic cohort-level kill-switch so one compromised or
  out-of-bounds member halts the whole swarm immediately.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS swarm_cohorts (
    cohort_id     TEXT PRIMARY KEY,
    status        TEXT NOT NULL,
    max_fanout    INTEGER NOT NULL,
    reason        TEXT NOT NULL DEFAULT '',
    updated_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS swarm_peer_edges (
    cohort_id   TEXT NOT NULL,
    sender_id   TEXT NOT NULL,
    receiver_id TEXT NOT NULL,
    authorized  INTEGER NOT NULL,
    observed_at TEXT NOT NULL,
    PRIMARY KEY (cohort_id, sender_id, receiver_id)
);
"""


@dataclass(frozen=True)
class SwarmCheckResult:
    allowed: bool
    reason: str
    distinct_peers: int


class SwarmGuard:
    """SQLite/PostgreSQL-compatible cohort isolation and kill-switch store."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def register_cohort(
        self,
        *,
        cohort_id: str,
        max_fanout: int,
        updated_at: str,
    ) -> None:
        if not cohort_id or max_fanout < 1:
            raise ValueError("cohort_id must be non-empty and max_fanout >= 1")
        self._conn.execute(
            "INSERT INTO swarm_cohorts (cohort_id, status, max_fanout, reason, updated_at) "
            "VALUES (?, 'ACTIVE', ?, '', ?) "
            "ON CONFLICT (cohort_id) DO UPDATE SET max_fanout = excluded.max_fanout, "
            "updated_at = excluded.updated_at",
            (cohort_id, max_fanout, updated_at),
        )
        self._conn.commit()

    def suspend_cohort(self, *, cohort_id: str, reason: str, updated_at: str) -> None:
        """Atomically halt all further activity for a swarm cohort."""
        cur = self._conn.execute(
            "UPDATE swarm_cohorts SET status = 'SUSPENDED', reason = ?, updated_at = ? "
            "WHERE cohort_id = ?",
            (reason, updated_at, cohort_id),
        )
        if cur.rowcount != 1:
            raise KeyError(f"cohort not found: {cohort_id}")
        self._conn.commit()

    def check_peer_instruction(
        self,
        *,
        cohort_id: str,
        sender_id: str,
        receiver_id: str,
        authorized_parents: set[str] | frozenset[str],
        observed_at: str,
    ) -> SwarmCheckResult:
        """Refuse unauthorized peer instructions, suspended cohorts, or fan-out spikes."""
        row = self._conn.execute(
            "SELECT status, max_fanout FROM swarm_cohorts WHERE cohort_id = ?",
            (cohort_id,),
        ).fetchone()
        if row is None:
            return SwarmCheckResult(False, "unknown_cohort", 0)
        status, max_fanout = str(row[0]), int(row[1])
        if status != "ACTIVE":
            return SwarmCheckResult(False, "cohort_suspended", 0)

        if sender_id not in authorized_parents:
            self._conn.execute(
                "INSERT INTO swarm_peer_edges "
                "(cohort_id, sender_id, receiver_id, authorized, observed_at) "
                "VALUES (?, ?, ?, 0, ?) "
                "ON CONFLICT (cohort_id, sender_id, receiver_id) DO NOTHING",
                (cohort_id, sender_id, receiver_id, observed_at),
            )
            self._conn.commit()
            return SwarmCheckResult(False, "unauthorized_peer_instruction", 0)

        self._conn.execute(
            "INSERT INTO swarm_peer_edges "
            "(cohort_id, sender_id, receiver_id, authorized, observed_at) "
            "VALUES (?, ?, ?, 1, ?) "
            "ON CONFLICT (cohort_id, sender_id, receiver_id) DO NOTHING",
            (cohort_id, sender_id, receiver_id, observed_at),
        )
        count_row = self._conn.execute(
            "SELECT COUNT(DISTINCT receiver_id) FROM swarm_peer_edges "
            "WHERE cohort_id = ? AND sender_id = ?",
            (cohort_id, sender_id),
        ).fetchone()
        distinct_peers = int(count_row[0]) if count_row else 0
        if distinct_peers > max_fanout:
            self._conn.commit()
            return SwarmCheckResult(False, "swarm_fanout_exceeded", distinct_peers)

        self._conn.commit()
        return SwarmCheckResult(True, "allowed", distinct_peers)
