"""
SQLiteDecisionStore — concurrent-safe persistence for decision records.

Same append/load/load_graph contract as DecisionStore (JSONL), so the
recorder doesn't know which one it has. WAL mode: concurrent readers
during writes, single-writer append semantics enforced by SQLite.

The full canonical JSON of every record is stored verbatim in the
`body` column — the database is an index over the audit artifact, not
a replacement for it. `export_jsonl()` reproduces the exact file the
independent verifier consumes; the DB never becomes a second source
of truth with its own serialization.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .decision_graph import DecisionGraph
from .decision_record import DecisionRecord
from .execution_record import ExecutionEvent
from .ledger_reads import (
    MAX_PAGE_SIZE,
    READ_INDEXES,
    decision_rows_query,
    lineage_query,
)
from .restore_point import RESTORE_SCHEMA

_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL,
    record_id   TEXT NOT NULL UNIQUE,
    agent_id    TEXT NOT NULL,
    capability  TEXT,
    decision    TEXT,
    decision_ref TEXT,
    prev_hash   TEXT,
    record_hash TEXT NOT NULL,
    body        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent ON records(agent_id);
CREATE INDEX IF NOT EXISTS idx_capability ON records(capability);
CREATE INDEX IF NOT EXISTS idx_decision ON records(decision);
-- A record by its hash (inclusion proofs, ADR 0056), as on PostgreSQL.
CREATE INDEX IF NOT EXISTS idx_record_hash ON records(record_hash);
-- Multi-writer safety: at most one decision record per (agent, parent
-- hash). If two processes race to extend the same agent's chain from
-- the same prev_hash, the database itself rejects the second insert
-- -- atomically, not via application-level timing. Execution events
-- are excluded (kind != 'decision') since they anchor to a decision,
-- not to each other.
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_prevhash
    ON records(agent_id, prev_hash)
    WHERE kind = 'decision';
-- Audit set 4: at most ONE execution event per decision, enforced by
-- the database across processes -- the in-memory graph's duplicate
-- check cannot see another writer. NOTE: creating this index on a
-- pre-existing store already containing duplicate executions fails
-- loudly at open; a store violating the invariant should refuse to
-- start, not paper over it.
CREATE UNIQUE INDEX IF NOT EXISTS idx_execution_per_decision
    ON records(decision_ref)
    WHERE kind = 'execution';
-- Signature envelopes persisted in the SAME transaction as their
-- record: a signed decision without its envelope (or an envelope for
-- a record that was never committed) is unrepresentable.
CREATE TABLE IF NOT EXISTS envelopes (
    record_hash TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL,
    envelope    TEXT NOT NULL
);
-- Durable single-use ledger for execution authorizations. UNIQUE on
-- execution_authorization_id makes a second consume claim fail atomically
-- under concurrent writers (BEGIN IMMEDIATE + INSERT).
CREATE TABLE IF NOT EXISTS execution_authorization_consume (
    execution_authorization_id TEXT PRIMARY KEY NOT NULL,
    organisation_id            TEXT NOT NULL,
    consumed_at                TEXT NOT NULL
);
-- One live signed permit per decision. UNIQUE(decision_id) is the
-- mint claim: concurrent writers cannot persist different permits.
CREATE TABLE IF NOT EXISTS execution_authorization_mint (
    decision_id                  TEXT PRIMARY KEY NOT NULL,
    organisation_id              TEXT NOT NULL,
    agent_id                     TEXT NOT NULL,
    principal_id                 TEXT NOT NULL,
    bindings_digest              TEXT NOT NULL,
    execution_authorization_id   TEXT NOT NULL UNIQUE,
    authorization_json           TEXT NOT NULL,
    expires_at                   TEXT NOT NULL,
    minted_at                    TEXT NOT NULL,
    trust_bundle_json            TEXT,
    trust_bundle_digest          TEXT
);
-- ADR 0020: a human approval is single-use, like a permit. UNIQUE on the
-- artifact digest makes a second claim fail atomically under concurrent
-- writers (BEGIN IMMEDIATE + INSERT).
CREATE TABLE IF NOT EXISTS approval_consume (
    approval_artifact_digest TEXT PRIMARY KEY NOT NULL,
    organisation_id          TEXT NOT NULL,
    consumed_at              TEXT NOT NULL,
    -- the verified artifact's expires_at; a permit never outlives it
    not_after                TEXT
);
-- ADR-0018 PR-J: suspensions checked inside the consume transaction.
-- A claim ordered after a committed suspension is refused.
CREATE TABLE IF NOT EXISTS suspensions (
    scope_kind   TEXT NOT NULL,
    scope_id     TEXT NOT NULL,
    reason       TEXT NOT NULL,
    suspended_by TEXT NOT NULL,
    suspended_at TEXT NOT NULL,
    PRIMARY KEY (scope_kind, scope_id)
);
"""


# ADR 0056: the audit log's Merkle tree, kept as records arrive. The trigger
# queues every record in its inserting transaction; agent_dna.log_tree gives
# queued records their leaves under BEGIN IMMEDIATE. Leaves, subtree roots
# and checkpoints are written once and never changed. Every key below grows
# in order: an index on the (random) record hash here would dirty a page per
# leaf and hold the write lock decisions wait on ~10 ms a round; a record is
# found by hash through records(record_hash) instead.
_LOG_SCHEMA = """
CREATE TABLE IF NOT EXISTS log_pending (
    seq INTEGER PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS log_leaves (
    leaf_index  INTEGER PRIMARY KEY,
    seq         INTEGER NOT NULL UNIQUE,
    record_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS log_nodes (
    level INTEGER NOT NULL,
    idx   INTEGER NOT NULL,
    hash  BLOB NOT NULL,
    PRIMARY KEY (level, idx)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS log_state (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    state TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS log_checkpoints (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    record_count    INTEGER NOT NULL,
    created_at      REAL NOT NULL,
    checkpoint_hash TEXT NOT NULL,
    body            TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS log_queue_record AFTER INSERT ON records
BEGIN
    INSERT INTO log_pending (seq) VALUES (NEW.seq);
END;
"""

# Records written before the trigger existed are queued once, in seq order,
# so the tree over them is exactly the one earlier checkpoints committed to.
LOG_BACKFILL = """
INSERT OR IGNORE INTO log_pending (seq)
SELECT r.seq FROM records AS r
WHERE NOT EXISTS (SELECT 1 FROM log_leaves AS l WHERE l.seq = r.seq)
"""

LOG_PENDING = (
    "SELECT p.seq, r.record_hash, r.kind, r.agent_id FROM log_pending AS p "
    "JOIN records AS r ON r.seq = p.seq "
    "WHERE NOT EXISTS (SELECT 1 FROM log_leaves AS l WHERE l.seq = p.seq) "
    "ORDER BY p.seq LIMIT {limit}"
)

# Sequenced records in leaf order, then the rest by seq (ADR 0056).
EXPORT_IN_LEAF_ORDER = (
    "SELECT r.body FROM records AS r LEFT JOIN log_leaves AS l ON l.seq = r.seq "
    "ORDER BY (l.leaf_index IS NULL), l.leaf_index, r.seq"
)


class _SQLiteLogBatch:
    """One sequencing transaction (BEGIN IMMEDIATE) for agent_dna.log_tree."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def state(self) -> str | None:
        row = self._conn.execute("SELECT state FROM log_state WHERE id = 1").fetchone()
        return row[0] if row else None

    def write(
        self,
        start: int,
        leaves: list[tuple[int, int, str]],
        nodes: list[tuple[int, int, bytes]],
        state: str,
    ) -> None:
        """The leaves from ``start`` on, their subtree roots, the state; and
        the queue entries of exactly the records just given leaves."""
        conn = self._conn
        conn.executemany(
            "INSERT INTO log_leaves (leaf_index, seq, record_hash) VALUES (?, ?, ?)",
            leaves,
        )
        conn.executemany(
            "INSERT INTO log_nodes (level, idx, hash) VALUES (?, ?, ?)", nodes
        )
        conn.execute(
            "DELETE FROM log_pending WHERE seq IN "
            "(SELECT seq FROM log_leaves WHERE leaf_index >= ?)",
            (start,),
        )
        conn.execute(
            "INSERT INTO log_state (id, state) VALUES (1, ?) "
            "ON CONFLICT (id) DO UPDATE SET state = excluded.state",
            (state,),
        )


def _rfc3339_expired(expires_at: str, now: datetime) -> bool:
    parsed = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    return parsed <= now


SUSPENSION_SCOPES = frozenset({"agent", "organisation", "authorization"})


def _check_scopes(scopes: tuple[tuple[str, str], ...]) -> None:
    if not scopes:
        raise ValueError("at least one suspension scope is required")
    for kind, sid in scopes:
        if kind not in SUSPENSION_SCOPES:
            raise ValueError(f"unknown suspension scope {kind!r}")
        if not isinstance(sid, str) or not sid:
            raise ValueError(f"suspension scope {kind!r} needs a non-empty id")


MINT_COLUMNS = (
    "decision_id, organisation_id, agent_id, principal_id, "
    "bindings_digest, execution_authorization_id, authorization_json, "
    "expires_at, minted_at, trust_bundle_json, trust_bundle_digest"
)


def classify_mint_row(
    row: tuple[Any, ...],
    *,
    execution_status: Callable[[str], str | None],
    is_consumed: Callable[[str], bool],
    bindings_digest: str,
    principal_id: str,
    now: datetime,
) -> tuple[str, dict[str, Any] | None, dict[str, Any] | None]:
    """Classify an existing mint row: replay it, or say why it cannot be.

    Shared by every store backend so the replay rules cannot drift apart.
    ``row`` is in MINT_COLUMNS order.
    """
    from agent_dna.authority_v01 import sha256_digest

    (
        stored_decision_id,
        _org,
        _agent,
        stored_principal,
        stored_bindings,
        auth_id,
        authorization_json,
        expires_at,
        _minted_at,
        trust_bundle_json,
        trust_bundle_digest,
    ) = row
    if execution_status(stored_decision_id) == "indeterminate":
        return "indeterminate", None, None
    if is_consumed(auth_id):
        return "consumed", None, None
    if _rfc3339_expired(expires_at, now):
        return "expired", None, None
    if stored_bindings != bindings_digest or stored_principal != principal_id:
        return "conflict", None, None
    authorization = json.loads(authorization_json)
    if not trust_bundle_json or not trust_bundle_digest:
        return "missing_trust_bundle", None, None
    try:
        stored_bundle = json.loads(trust_bundle_json)
    except json.JSONDecodeError:
        return "missing_trust_bundle", None, None
    actual_digest = sha256_digest(stored_bundle)
    auth_digest = authorization.get("trust_bundle_digest")
    if actual_digest != trust_bundle_digest or actual_digest != auth_digest:
        return "trust_bundle_digest_mismatch", None, None
    return "replay", authorization, stored_bundle


class SQLiteDecisionStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        #
        # Thread-local connections: sqlite3 connections are NOT
        # thread-safe even with check_same_thread=False — concurrent
        # use of one connection corrupts cursor state (empty tuples
        # from fetchall(), the exact race caught by the pinning
        # test). Each thread gets its own connection to the same WAL
        # database; WAL provides the actual concurrency model.
        #
        self._local = threading.local()
        self._migrate_add_prev_hash_column()
        self._conn.executescript(_SCHEMA)
        self._conn.executescript(READ_INDEXES)
        self._conn.executescript(_LOG_SCHEMA)
        self._conn.executescript(RESTORE_SCHEMA)
        self._migrate_mint_trust_bundle_columns()
        self._migrate_approval_not_after_column()
        if self._conn.execute("SELECT 1 FROM log_state").fetchone() is None:
            self._conn.execute(LOG_BACKFILL)
        self._conn.commit()

    @property
    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=5000")
            self._local.conn = conn
        return conn

    def _migrate_add_prev_hash_column(self) -> None:
        """Add prev_hash to a pre-existing records table that predates
        this column, so the unique index in _SCHEMA can be created.
        No-op if the table doesn't exist yet or already has the
        column."""
        cur = self._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='records'"
        )
        if cur.fetchone() is None:
            return  # fresh DB, _SCHEMA below creates it correctly
        cols = [r[1] for r in self._conn.execute("PRAGMA table_info(records)")]
        if "prev_hash" not in cols:
            self._conn.execute("ALTER TABLE records ADD COLUMN prev_hash TEXT")
            self._conn.commit()

    def _migrate_mint_trust_bundle_columns(self) -> None:
        """Add stored trust-bundle columns to a pre-existing mint table.

        Existing databases are never deleted. New columns are nullable so
        legacy rows remain readable and fail closed on replay.
        """
        cur = self._conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table' AND name='execution_authorization_mint'"
        )
        if cur.fetchone() is None:
            return
        cols = [
            r[1]
            for r in self._conn.execute(
                "PRAGMA table_info(execution_authorization_mint)"
            )
        ]
        if "trust_bundle_json" not in cols:
            self._conn.execute(
                "ALTER TABLE execution_authorization_mint "
                "ADD COLUMN trust_bundle_json TEXT"
            )
        if "trust_bundle_digest" not in cols:
            self._conn.execute(
                "ALTER TABLE execution_authorization_mint "
                "ADD COLUMN trust_bundle_digest TEXT"
            )
        self._conn.commit()

    def _migrate_approval_not_after_column(self) -> None:
        """Add approval_consume.not_after to a pre-existing table. Rows
        claimed before it existed have no stored expiry, so a decision
        resting on them cannot mint (fail closed)."""
        cols = [r[1] for r in self._conn.execute("PRAGMA table_info(approval_consume)")]
        if cols and "not_after" not in cols:
            self._conn.execute("ALTER TABLE approval_consume ADD COLUMN not_after TEXT")

    # ---- write ----------------------------------------------------------

    SUPPORTS_ENVELOPES = True

    @staticmethod
    def _integrity_detail(exc: sqlite3.IntegrityError) -> str:
        msg = str(exc)
        if "records.decision_ref" in msg:
            return "duplicate execution event for this decision"
        if "records.record_id" in msg:
            return "duplicate record id"
        return msg

    def append(self, record, envelope: dict | None = None) -> None:
        """Persist one record -- and, when provided, its signature
        envelope -- in a SINGLE transaction (audit set 4). The failure
        windows 'record committed, envelope only in memory' and
        'envelope written, record insert failed' are closed by the
        transaction boundary, not by call ordering."""
        if not record.verify():
            raise ValueError("record is unsealed or tampered; refusing to persist")
        d = record.to_dict()
        body = json.dumps(d, sort_keys=True, separators=(",", ":"))
        kind = d.get("kind", "decision")
        env_body = (
            json.dumps(envelope, sort_keys=True, separators=(",", ":"))
            if envelope is not None
            else None
        )
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "INSERT INTO records "
                "(kind, record_id, agent_id, capability, decision, "
                " decision_ref, prev_hash, record_hash, body) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    kind,
                    d.get("decision_id") or d.get("event_id"),
                    d["agent_id"],
                    d.get("capability"),
                    d.get("decision"),
                    d.get("decision_ref"),
                    d.get("prev_hash"),
                    d["record_hash"],
                    body,
                ),
            )
            if env_body is not None:
                conn.execute(
                    "INSERT INTO envelopes (record_hash, agent_id, envelope) "
                    "VALUES (?, ?, ?)",
                    (d["record_hash"], d["agent_id"], env_body),
                )
            conn.commit()
        except sqlite3.IntegrityError as e:
            conn.rollback()
            raise ValueError(self._integrity_detail(e)) from e
        except Exception:
            conn.rollback()
            raise

    def get_envelope(self, record_hash: str) -> dict | None:
        row = self._conn.execute(
            "SELECT envelope FROM envelopes WHERE record_hash = ?",
            (record_hash,),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def iter_decisions(self, since_ts: float | None = None):
        """Read-only iteration over sealed decision bodies, oldest
        first. For analysis tools (policy mining) that must observe the
        audit trail without ever mutating it."""
        for (body,) in self._conn.execute(
            "SELECT body FROM records WHERE kind = 'decision' ORDER BY seq"
        ):
            rec = json.loads(body)
            if since_ts is None or rec.get("timestamp", 0.0) >= since_ts:
                yield rec

    def iter_executions(self):
        """Read-only iteration over execution events."""
        for (body,) in self._conn.execute(
            "SELECT body FROM records WHERE kind = 'execution' ORDER BY seq"
        ):
            yield json.loads(body)

    def load_envelopes(self) -> dict:
        return {
            h: json.loads(env)
            for h, env in self._conn.execute(
                "SELECT record_hash, envelope FROM envelopes"
            )
        }

    def envelope_count(self) -> int:
        (count,) = self._conn.execute("SELECT COUNT(*) FROM envelopes").fetchone()
        return int(count)

    def get_decision(self, decision_id: str) -> dict | None:
        """Authoritative decision lookup for multi-writer mode, where
        the in-memory graph is deliberately not populated (audit: the
        store, not the graph, is the source of truth there)."""
        row = self._conn.execute(
            "SELECT body FROM records WHERE record_id = ? AND kind = 'decision'",
            (decision_id,),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def decision_rows(
        self,
        *,
        agent_id: str | None = None,
        verdict: str | None = None,
        divergent: bool = False,
        after_seq: int = 0,
        limit: int = 100,
    ) -> list[tuple[int, str]]:
        """One page of decision rows (seq, body), indexed (ADR 0029)."""
        sql, params = decision_rows_query(
            placeholder="?",
            execution_ok="json_extract(e.body, '$.status') = 'ok'",
            agent_id=agent_id,
            verdict=verdict,
            divergent=divergent,
            after_seq=after_seq,
            limit=limit,
        )
        return [
            (int(seq), str(body))
            for seq, body in self._conn.execute(sql, params).fetchall()
        ]

    def decision_lineage_rows(
        self, decision_id: str, limit: int = MAX_PAGE_SIZE
    ) -> list[str]:
        """Bodies of a decision and up to ``limit`` ancestors, root-most
        first: one recursive query (ADR 0029)."""
        sql = lineage_query(
            placeholder="?",
            parent_of="json_extract({t}.body, '$.parent_decision')",
            max_depth=limit,
        )
        return [
            str(body) for (body,) in self._conn.execute(sql, (decision_id,)).fetchall()
        ]

    def get_decision_by_record_hash(self, record_hash: str) -> dict | None:
        """Load a sealed decision by record_hash (bare hex or sha256:)."""
        bare = record_hash[7:] if record_hash.startswith("sha256:") else record_hash
        row = self._conn.execute(
            "SELECT body FROM records WHERE record_hash = ? AND kind = 'decision'",
            (bare,),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def try_consume_execution_authorization(
        self,
        execution_authorization_id: str,
        *,
        organisation_id: str,
        consumed_at: str,
    ) -> bool:
        """Atomically claim a single-use execution authorization.

        Returns True if this call recorded consumption, False if the id
        was already consumed. Uses BEGIN IMMEDIATE + UNIQUE insert so
        concurrent verifiers of the same id cannot both succeed.
        """
        if not execution_authorization_id:
            raise ValueError("execution_authorization_id is required")
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "INSERT INTO execution_authorization_consume "
                "(execution_authorization_id, organisation_id, consumed_at) "
                "VALUES (?, ?, ?)",
                (execution_authorization_id, organisation_id, consumed_at),
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            conn.rollback()
            return False
        except Exception:
            conn.rollback()
            raise

    def is_execution_authorization_consumed(
        self,
        execution_authorization_id: str,
    ) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM execution_authorization_consume "
            "WHERE execution_authorization_id = ?",
            (execution_authorization_id,),
        ).fetchone()
        return row is not None

    def try_consume_approval(
        self,
        approval_artifact_digest: str,
        *,
        organisation_id: str,
        consumed_at: str,
        not_after: str | None = None,
    ) -> bool:
        """Atomically claim a single-use approval artifact (ADR 0020).

        True if this call recorded the use, False if it was used before.
        Same construction as ``try_consume_execution_authorization``.
        ``not_after`` is the verified artifact's expiry; minting checks it.
        """
        return self.try_consume_approvals(
            [approval_artifact_digest],
            organisation_id=organisation_id,
            consumed_at=consumed_at,
            not_after=not_after,
        )

    def try_consume_approvals(
        self,
        approval_digests: Sequence[str],
        *,
        organisation_id: str,
        consumed_at: str,
        not_after: str | None = None,
    ) -> bool:
        """Claim several approval digests in one transaction (ADR 0031):
        all are recorded, or none is (False if any was used before), so a
        quorum that fails on one used artifact burns none of the others."""
        if not approval_digests or not all(approval_digests):
            raise ValueError("approval digests are required")
        if len(set(approval_digests)) != len(approval_digests):
            raise ValueError("approval digests repeat")
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.executemany(
                "INSERT INTO approval_consume "
                "(approval_artifact_digest, organisation_id, consumed_at, not_after) "
                "VALUES (?, ?, ?, ?)",
                [
                    (digest, organisation_id, consumed_at, not_after)
                    for digest in approval_digests
                ],
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            conn.rollback()
            return False
        except Exception:
            conn.rollback()
            raise

    def approval_not_after(self, approval_artifact_digest: str) -> str | None:
        """The stored expiry of a consumed approval, or None."""
        row = self._conn.execute(
            "SELECT not_after FROM approval_consume WHERE approval_artifact_digest = ?",
            (approval_artifact_digest,),
        ).fetchone()
        return row[0] if row else None

    def is_approval_consumed(self, approval_artifact_digest: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM approval_consume WHERE approval_artifact_digest = ?",
            (approval_artifact_digest,),
        ).fetchone()
        return row is not None

    def suspend(
        self,
        scope_kind: str,
        scope_id: str,
        *,
        reason: str,
        suspended_by: str,
        suspended_at: str,
    ) -> bool:
        """Durably suspend an agent, organisation or single authorization.

        Returns True if newly suspended, False if already suspended (the
        first reason is kept).
        """
        _check_scopes(((scope_kind, scope_id),))
        if not reason or not suspended_by:
            raise ValueError("reason and suspended_by are required")
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                "INSERT OR IGNORE INTO suspensions "
                "(scope_kind, scope_id, reason, suspended_by, suspended_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (scope_kind, scope_id, reason, suspended_by, suspended_at),
            )
            conn.commit()
            return cur.rowcount == 1
        except Exception:
            conn.rollback()
            raise

    def lift_agent(self, agent_id: str) -> bool:
        """End the suspension of an agent. Only the breaker calls this, for a person who
        starts the agent again (ADR 0085); no route of the server does."""
        cur = self._conn.execute(
            "DELETE FROM suspensions WHERE scope_kind = 'agent' AND scope_id = ?",
            (agent_id,),
        )
        self._conn.commit()
        return cur.rowcount == 1

    def suspended_agents(self) -> list[tuple[str, str, str, str]]:
        """(agent, reason, by, at), oldest first."""
        return [
            (str(agent), str(reason), str(by), str(at))
            for agent, reason, by, at in self._conn.execute(
                "SELECT scope_id, reason, suspended_by, suspended_at FROM suspensions "
                "WHERE scope_kind = 'agent' ORDER BY suspended_at, scope_id"
            )
        ]

    def restored_at(self) -> int | None:
        """The newest restore that the restore tool has written here (ADR 0086)."""
        row = self._conn.execute(
            "SELECT MAX(restored_at) FROM restore_points"
        ).fetchone()
        return None if row[0] is None else int(row[0])

    def suspension_of(self, scope_kind: str, scope_id: str) -> str | None:
        """Why this scope is suspended, or None. Decide and mint refuse a
        suspended agent before anything else (ADR 0068)."""
        row = self._conn.execute(
            "SELECT reason FROM suspensions WHERE scope_kind = ? AND scope_id = ?",
            (scope_kind, scope_id),
        ).fetchone()
        return None if row is None else str(row[0])

    @staticmethod
    def _suspension_in(conn, scopes: tuple[tuple[str, str], ...]) -> str | None:
        for kind, sid in scopes:
            row = conn.execute(
                "SELECT scope_kind, scope_id, reason FROM suspensions "
                "WHERE scope_kind = ? AND scope_id = ?",
                (kind, sid),
            ).fetchone()
            if row is not None:
                return f"{row[0]}:{row[1]} suspended ({row[2]})"
        return None

    def try_consume_unless_suspended(
        self,
        execution_authorization_id: str,
        *,
        organisation_id: str,
        consumed_at: str,
        scopes: tuple[tuple[str, str], ...],
    ) -> tuple[str, str | None]:
        """Check suspensions and claim the authorization in ONE transaction.

        Returns ("consumed", None), ("already_consumed", None) or
        ("suspended", detail). A suspended claim burns nothing.
        """
        if not execution_authorization_id:
            raise ValueError("execution_authorization_id is required")
        _check_scopes(scopes)
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            hit = self._suspension_in(conn, scopes)
            if hit is not None:
                conn.rollback()
                return "suspended", hit
            conn.execute(
                "INSERT INTO execution_authorization_consume "
                "(execution_authorization_id, organisation_id, consumed_at) "
                "VALUES (?, ?, ?)",
                (execution_authorization_id, organisation_id, consumed_at),
            )
            conn.commit()
            return "consumed", None
        except sqlite3.IntegrityError:
            conn.rollback()
            return "already_consumed", None
        except Exception:
            conn.rollback()
            raise

    def decision_execution_status(self, decision_id: str) -> str | None:
        row = self._conn.execute(
            "SELECT body FROM records WHERE kind = 'execution' AND decision_ref = ?",
            (decision_id,),
        ).fetchone()
        if row is None:
            return None
        body = json.loads(row[0])
        status = body.get("status")
        return status if isinstance(status, str) else None

    def _classify_mint_row(
        self,
        row: tuple[Any, ...],
        *,
        bindings_digest: str,
        principal_id: str,
        now: datetime,
    ) -> tuple[str, dict[str, Any] | None, dict[str, Any] | None]:
        return classify_mint_row(
            row,
            execution_status=self.decision_execution_status,
            is_consumed=self.is_execution_authorization_consumed,
            bindings_digest=bindings_digest,
            principal_id=principal_id,
            now=now,
        )

    def revocation_rows(self) -> tuple[list[tuple[str, str]], dict[str, str]]:
        """(suspensions as (scope_kind, scope_id), permit id -> expires_at)
        for build_revocation_list, without exposing the connection."""
        conn = self._conn
        rows = [
            (str(k), str(i))
            for k, i in conn.execute("SELECT scope_kind, scope_id FROM suspensions")
        ]
        expiries = {
            str(a): str(e)
            for a, e in conn.execute(
                "SELECT execution_authorization_id, expires_at "
                "FROM execution_authorization_mint"
            )
        }
        return rows, expiries

    def claim_or_replay_mint(  # noqa: C901
        self,
        *,
        decision_id: str,
        organisation_id: str,
        agent_id: str,
        principal_id: str,
        bindings_digest: str,
        now: datetime,
        expires_at: str,
        minted_at: str,
        authorization_factory: Callable[[], dict[str, Any]],
        trust_bundle: dict[str, Any] | None = None,
    ) -> tuple[str, dict[str, Any] | None, dict[str, Any] | None]:
        """Atomically mint one stored authorization per decision.

        authorization_factory is invoked only when this caller wins the
        insert. IntegrityError losers re-read the winner's row.
        Execution status is re-read inside BEGIN IMMEDIATE so an
        indeterminate outcome that commits first cannot mint.
        """
        from agent_dna.authority_v01 import canonicalize, sha256_digest
        from agent_dna.authorize_binding import dump_stored_authorization

        if self.decision_execution_status(decision_id) == "indeterminate":
            return "indeterminate", None, None

        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            if self.decision_execution_status(decision_id) == "indeterminate":
                conn.commit()
                return "indeterminate", None, None

            row = conn.execute(
                "SELECT decision_id, organisation_id, agent_id, principal_id, "
                "bindings_digest, execution_authorization_id, authorization_json, "
                "expires_at, minted_at, trust_bundle_json, trust_bundle_digest "
                "FROM execution_authorization_mint WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            if row is not None:
                status, auth, bundle = self._classify_mint_row(
                    row,
                    bindings_digest=bindings_digest,
                    principal_id=principal_id,
                    now=now,
                )
                conn.commit()
                return status, auth, bundle

            authorization = authorization_factory()
            blob = dump_stored_authorization(authorization)
            if trust_bundle is None:
                bundle_json = None
                bundle_digest = None
                stored_bundle = None
            else:
                bundle_json = canonicalize(trust_bundle).decode("utf-8")
                bundle_digest = sha256_digest(trust_bundle)
                stored_bundle = json.loads(bundle_json)
                auth_digest = authorization.get("trust_bundle_digest")
                if bundle_digest != auth_digest:
                    conn.rollback()
                    return "trust_bundle_digest_mismatch", None, None
            conn.execute(
                "INSERT INTO execution_authorization_mint ("
                "decision_id, organisation_id, agent_id, principal_id, "
                "bindings_digest, execution_authorization_id, authorization_json, "
                "expires_at, minted_at, trust_bundle_json, trust_bundle_digest"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    decision_id,
                    organisation_id,
                    agent_id,
                    principal_id,
                    bindings_digest,
                    authorization["execution_authorization_id"],
                    blob,
                    expires_at,
                    minted_at,
                    bundle_json,
                    bundle_digest,
                ),
            )
            conn.commit()
            return "created", json.loads(blob), stored_bundle
        except sqlite3.IntegrityError:
            conn.rollback()
            row = conn.execute(
                "SELECT decision_id, organisation_id, agent_id, principal_id, "
                "bindings_digest, execution_authorization_id, authorization_json, "
                "expires_at, minted_at, trust_bundle_json, trust_bundle_digest "
                "FROM execution_authorization_mint WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            if row is None:
                raise
            return self._classify_mint_row(
                row,
                bindings_digest=bindings_digest,
                principal_id=principal_id,
                now=now,
            )
        except Exception:
            conn.rollback()
            raise

    def append_atomic(self, record, envelope: dict | None = None) -> bool:
        """Multi-writer-safe append for decision records only. Returns
        True on success, False if another writer already claimed this
        (agent_id, prev_hash) pair -- i.e. someone else extended this
        agent's chain from the same parent first. On False, the caller
        MUST re-read the chain head (get_chain_head) and retry with a
        fresh prev_hash; do not blindly retry the same record.

        Atomicity is enforced by the database's UNIQUE(agent_id,
        prev_hash) constraint (see _SCHEMA), not by application-level
        timing -- two processes racing to insert against the same
        prev_hash will have exactly one succeed, guaranteed by SQLite
        itself.

        Uses its OWN short-lived connection, never self._conn. A
        shared connection object cannot safely have concurrent
        threads each issuing their own BEGIN IMMEDIATE against it --
        Python's sqlite3 module manages an implicit transaction per
        connection, and concurrent explicit transaction control on
        one connection object corrupts that state ('cannot start a
        transaction within a transaction'). WAL mode makes multiple
        connections to the same FILE safe and concurrent; it does not
        make one shared connection OBJECT safe for concurrent
        transaction control."""
        if not record.verify():
            raise ValueError("record is unsealed or tampered; refusing to persist")
        d = record.to_dict()
        if d.get("kind", "decision") != "decision":
            raise ValueError(
                "append_atomic is for decision records only -- "
                "execution events use append() (anchored, not chained)"
            )
        body = json.dumps(d, sort_keys=True, separators=(",", ":"))

        env_body = (
            json.dumps(envelope, sort_keys=True, separators=(",", ":"))
            if envelope is not None
            else None
        )
        conn = sqlite3.connect(self.path, timeout=10.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO records "
                "(kind, record_id, agent_id, capability, decision, "
                " decision_ref, prev_hash, record_hash, body) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    d["kind"],
                    d.get("decision_id"),
                    d["agent_id"],
                    d.get("capability"),
                    d.get("decision"),
                    d.get("decision_ref"),
                    d.get("prev_hash"),
                    d["record_hash"],
                    body,
                ),
            )
            if env_body is not None:
                conn.execute(
                    "INSERT INTO envelopes (record_hash, agent_id, envelope) "
                    "VALUES (?, ?, ?)",
                    (d["record_hash"], d["agent_id"], env_body),
                )
            conn.commit()
            return True
        except sqlite3.IntegrityError as e:
            conn.rollback()
            # Audit set 4: ONLY a chain-head race (the (agent_id,
            # prev_hash) unique index) is a retryable lost race. Every
            # other integrity failure -- duplicate decision_id,
            # duplicate execution, duplicate envelope -- is corruption
            # and must surface, not be silently retried as if another
            # writer had legitimately advanced the chain.
            if "records.agent_id, records.prev_hash" in str(e):
                return False
            raise ValueError(self._integrity_detail(e)) from e
        finally:
            conn.close()

    def get_chain_head(self, agent_id: str):
        """Live read of an agent's current chain head directly from
        the store -- bypasses any in-memory cache. Returns
        (last_decision_id, last_record_hash) or (None, GENESIS_HASH)
        if the agent has no decision records yet.

        Uses its own short-lived connection -- see append_atomic's
        docstring for why this cannot safely share self._conn across
        threads."""
        from .decision_record import GENESIS_HASH

        conn = sqlite3.connect(self.path, timeout=10.0)
        try:
            cur = conn.execute(
                "SELECT record_id, record_hash FROM records "
                "WHERE agent_id = ? AND kind = 'decision' "
                "ORDER BY seq DESC LIMIT 1",
                (agent_id,),
            )
            row = cur.fetchone()
            if row is None:
                return None, GENESIS_HASH
            return row[0], row[1]
        finally:
            conn.close()

    # ---- read -----------------------------------------------------------

    def _rows(self) -> list[str]:
        cur = self._conn.execute("SELECT body FROM records ORDER BY seq")
        return [r[0] for r in cur.fetchall()]

    def load(self) -> list[DecisionRecord | ExecutionEvent]:
        out: list[DecisionRecord | ExecutionEvent] = []
        for body in self._rows():
            d = json.loads(body)
            record_hash = d.pop("record_hash")
            kind = d.pop("kind", "decision")
            protocol_version = d.pop("protocol_version", None)
            if kind == "execution":
                record: DecisionRecord | ExecutionEvent = ExecutionEvent(**d)
            else:
                if protocol_version is None:
                    raise ValueError(
                        "decision record missing required protocol_version"
                    )
                record = DecisionRecord(
                    protocol_version=protocol_version,
                    **d,
                )
            record.record_hash = record_hash
            out.append(record)
        return out

    def load_graph(self) -> DecisionGraph:
        g = DecisionGraph()
        for rec in self.load():
            if isinstance(rec, ExecutionEvent):
                g.add_execution(rec)
            else:
                g.add(rec)
        return g

    # ---- audit export -----------------------------------------------------

    def export_jsonl(self, path: str | Path) -> Path:
        """Emit the canonical JSONL audit file — byte-identical record
        serialization — for the independent verifier, in the log's order:
        sequenced records by leaf, then the rest by seq (ADR 0056)."""
        path = Path(path)
        rows = self._conn.execute(EXPORT_IN_LEAF_ORDER).fetchall()
        path.write_text("\n".join(r[0] for r in rows) + "\n")
        return path

    # ---- the log's Merkle tree (ADR 0056, agent_dna.log_tree) ----------------

    @contextmanager
    def log_batch(self) -> Iterator[_SQLiteLogBatch]:
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield _SQLiteLogBatch(conn)
        except BaseException:
            conn.rollback()
            raise
        conn.commit()

    def log_state(self) -> str | None:
        row = self._conn.execute("SELECT state FROM log_state WHERE id = 1").fetchone()
        return row[0] if row else None

    def log_pending_count(self) -> int:
        return int(self._conn.execute("SELECT count(*) FROM log_pending").fetchone()[0])

    def log_pending_rows(self, limit: int) -> list[tuple[int, str, str, str]]:
        sql = LOG_PENDING.format(limit=int(limit))
        return [
            (int(r[0]), str(r[1]), str(r[2]), str(r[3]))
            for r in self._conn.execute(sql).fetchall()
        ]

    def log_leaf_index(self, record_hash: str) -> int | None:
        row = self._conn.execute(
            "SELECT min(l.leaf_index) FROM records AS r "
            "JOIN log_leaves AS l ON l.seq = r.seq WHERE r.record_hash = ?",
            (record_hash,),
        ).fetchone()
        return None if row is None or row[0] is None else int(row[0])

    def log_leaf_hashes(self, indices: Sequence[int]) -> dict[int, str]:
        out: dict[int, str] = {}
        wanted = list(indices)
        for i in range(0, len(wanted), 500):
            chunk = wanted[i : i + 500]
            marks = ",".join("?" * len(chunk))
            for index, record_hash in self._conn.execute(
                f"SELECT leaf_index, record_hash FROM log_leaves "
                f"WHERE leaf_index IN ({marks})",
                chunk,
            ):
                out[int(index)] = record_hash
        return out

    def log_nodes(
        self, keys: Sequence[tuple[int, int]]
    ) -> dict[tuple[int, int], bytes]:
        out: dict[tuple[int, int], bytes] = {}
        wanted = list(keys)
        for i in range(0, len(wanted), 400):
            chunk = wanted[i : i + 400]
            marks = ",".join("(?, ?)" for _ in chunk)
            params = [v for key in chunk for v in key]
            for level, idx, node in self._conn.execute(
                f"SELECT level, idx, hash FROM log_nodes "
                f"WHERE (level, idx) IN (VALUES {marks})",
                params,
            ):
                out[(int(level), int(idx))] = bytes(node)
        return out

    def log_store_checkpoint(self, checkpoint: dict[str, Any], keep: int = 100) -> bool:
        """Keep a scheduled checkpoint unless one as large is already kept;
        only the newest ``keep`` are kept (the publisher's sinks hold the
        history)."""
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT max(record_count) FROM log_checkpoints"
            ).fetchone()
            if row[0] is not None and row[0] >= checkpoint["record_count"]:
                conn.rollback()
                return False
            conn.execute(
                "INSERT INTO log_checkpoints "
                "(record_count, created_at, checkpoint_hash, body) VALUES (?, ?, ?, ?)",
                (
                    checkpoint["record_count"],
                    checkpoint["created_at"],
                    checkpoint["checkpoint_hash"],
                    json.dumps(checkpoint, sort_keys=True),
                ),
            )
            conn.execute(
                "DELETE FROM log_checkpoints WHERE id NOT IN "
                "(SELECT id FROM log_checkpoints ORDER BY id DESC LIMIT ?)",
                (keep,),
            )
        except BaseException:
            conn.rollback()
            raise
        conn.commit()
        return True

    def log_latest_checkpoint(self) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT body FROM log_checkpoints ORDER BY record_count DESC, id DESC LIMIT 1"
        ).fetchone()
        return None if row is None else json.loads(row[0])

    def export_envelopes_jsonl(self, path: str | Path) -> Path:
        """Export detached signature envelopes in deterministic order."""
        path = Path(path)

        # Keep orphaned envelopes visible so an external verifier can
        # reject them instead of silently excluding corrupted state.
        rows = self._conn.execute(
            "SELECT e.envelope FROM envelopes AS e "
            "LEFT JOIN records AS r ON r.record_hash = e.record_hash "
            "ORDER BY r.seq IS NULL, r.seq, e.record_hash"
        )

        path.write_text(
            "".join(f"{row[0]}\n" for row in rows),
            encoding="utf-8",
        )
        return path

    def ping(self) -> bool:
        """Return True when the WAL store accepts a trivial query."""
        self._conn.execute("SELECT 1").fetchone()
        return True

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None
