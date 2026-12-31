"""
Circuit breaker (TUE-05 / RBM-06).

Two-phase control, distinct from per-action economics (L4):

  1. pre_gate   — a tripped agent is BLOCKed before any precedence
                  level evaluates. Deterministic, fail-closed,
                  survives process restart (SQLite-backed).
  2. observe    — counters update off the verdict stream after every
                  decision; crossing a threshold trips the breaker.

Trip conditions:
  rate            > max_decisions within window_seconds   (runaway loop)
  volume          amount allowed within window > cap      (salami drain)
  refusal_thrash  K consecutive non-ALLOW verdicts        (probing agent)

Reset is explicit, capability-gated (breaker.reset), and itself a
hash-chained record. There is no silent auto-reset; an optional
cooldown may be configured but defaults to manual-only.

A trip also suspends the agent in the decision store (``suspensions``), so that it gets no
permit for what was allowed before, and receivers hear of it. In a group of
``stop_together`` one that stops, for whatever reason, stops all (ADR 0085).

A volume cap is written with its currency, "INR 2000000" (ADR 0077). It then counts
what the operation declares it moves, blocks a request whose operation does not
say, and lets one through that moves nothing. A bare number counts ``arguments.amount``
as it stands, for servers whose operations declare no money. Only allowed amounts
count: a held or refused payment moved nothing.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal, Protocol

from .amount import INVALID_AMOUNT_REASON, InvalidAmountError, coerce_amount
from .decision import Decision, DecisionResult, Severity, fault_reason
from .grant_spend import GrantBudgetExceededError
from .grants import note_commit
from .money import (
    MONEY_CURRENCY,
    MONEY_UNDECLARED,
    Money,
    MoneyError,
    MoneyNotCountedError,
    parse_money,
    sealed_money,
)
from .pg_compat import PgCompatConnection

RESET_CAPABILITY = "breaker.reset"
RESET_GROUP_CAPABILITY = "breaker.reset_group"
GENESIS = "0" * 64
_DECIMAL_STORAGE_PREFIX = "decimal:"


def _serialize_amount(value: Decimal | None) -> str | None:
    if value is None:
        return None
    return f"{_DECIMAL_STORAGE_PREFIX}{value}"


def _deserialize_amount(raw: object) -> Decimal:
    if isinstance(raw, str) and raw.startswith(_DECIMAL_STORAGE_PREFIX):
        raw = raw.removeprefix(_DECIMAL_STORAGE_PREFIX)
    return coerce_amount(raw)


def as_cap(value: object) -> Money | Decimal:
    """A cap as configured: ``"INR 2000000"``, or a bare number."""
    if isinstance(value, Money):
        return value
    if isinstance(value, str) and value[:1].isalpha():
        return parse_money(value)
    return coerce_amount(value)


class Suspensions(Protocol):
    """What a stop has to reach beside the breaker: the decision store."""

    def suspend(
        self,
        scope_kind: str,
        scope_id: str,
        *,
        reason: str,
        suspended_by: str,
        suspended_at: str,
    ) -> bool: ...

    def lift_agent(self, agent_id: str) -> bool: ...


def team_of(group_id: str) -> str:
    """Who stopped an agent that was stopped with its group."""
    return f"team:{group_id}"


def _group_reason(group_id: str) -> str:
    return f"group_trip:{group_id}: "


def _stopped_with(agent_id: str) -> str:
    return f": stopped with {agent_id}"


def _in_group(reason: str, group_id: str) -> bool:
    return reason.startswith(_group_reason(group_id))


def _currency(cap: Money | Decimal) -> str | None:
    return cap.currency if isinstance(cap, Money) else None


def _in_major(cap: Money | Decimal) -> Decimal:
    return cap.major if isinstance(cap, Money) else cap


@dataclass(frozen=True)
class BreakerConfig:
    max_decisions: int | None = 100  # rate trip; None disables
    window_seconds: float = 10.0
    max_cumulative_amount: float | str | Money | None = None  # None disables
    max_consecutive_refusals: int | None = 5  # thrash trip; None disables
    cooldown_seconds: float | None = None  # None = manual reset only
    #
    # Group (swarm) trip conditions. Membership is DECLARED config,
    # not behavioral inference -- the breaker enforces stated
    # structure; detecting undeclared coordination is a drift/DEPA
    # problem and claiming otherwise would be dishonest.
    #
    groups: dict[str, list[str]] | None = None
    group_volume_caps: Mapping[str, float | str | Money] | None = None
    # The groups that stop as one, and only a person starts again.
    stop_together: frozenset[str] = frozenset()


# The first reason stays. Portable upsert (SQLite >= 3.24 and PostgreSQL), not INSERT OR REPLACE.
_UPSERT_STATE = (
    "INSERT INTO breaker_state (agent_id, tripped, reason, tripped_at) "
    "VALUES (?, 1, ?, ?) ON CONFLICT (agent_id) DO UPDATE SET "
    "tripped = excluded.tripped, reason = excluded.reason, "
    "tripped_at = excluded.tripped_at WHERE breaker_state.tripped = 0"
)


class CircuitBreaker:
    """Per-agent circuit breaker with a hash-chained trip/reset log, in
    SQLite or (given a PgCompatConnection) PostgreSQL shared by every
    instance. In-memory state is deliberately not offered: a restart must
    never clear a trip (restart-as-evasion)."""

    def __init__(
        self,
        path: str | Path | PgCompatConnection,
        config: BreakerConfig | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        config = config if config is not None else BreakerConfig()
        self.config = config
        own = config.max_cumulative_amount
        cap = None if own is None else as_cap(own)
        groups = {g: as_cap(c) for g, c in (config.group_volume_caps or {}).items()}
        currencies = {_currency(c) for c in (cap, *groups.values()) if c is not None}
        if len(currencies) > 1:
            raise MoneyError("write every cap in one currency, or none in any")
        # None: no cap, or caps that are bare numbers.
        self.currency = next(iter(currencies), None)
        self.capped = cap is not None or bool(groups)
        self._max_cumulative_amount = None if cap is None else _in_major(cap)
        self._group_volume_caps = {g: _in_major(c) for g, c in groups.items()}
        self._teams = self._stopping_teams(config)
        # Set by whoever has the decision store.
        self.suspensions: Suspensions | None = None
        self._clock = clock
        self._pg = path if isinstance(path, PgCompatConnection) else None
        self._path = "" if self._pg is not None else str(path)
        # Thread-local connections — same rationale as
        # SQLiteDecisionStore: sqlite3 connections are not
        # thread-safe; a pre_gate read racing an observe write on a
        # shared connection corrupts cursor state.
        self._local = threading.local()
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS breaker_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id TEXT NOT NULL,
                ts REAL NOT NULL,
                decision TEXT NOT NULL,
                amount TEXT,
                currency TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_events_agent_ts
                ON breaker_events (agent_id, ts);
            CREATE TABLE IF NOT EXISTS breaker_state (
                agent_id TEXT PRIMARY KEY,
                tripped INTEGER NOT NULL,
                reason TEXT NOT NULL,
                tripped_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS breaker_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id TEXT NOT NULL,
                event_type TEXT NOT NULL,   -- trip | reset
                reason TEXT NOT NULL,
                actor TEXT NOT NULL,
                ts REAL NOT NULL,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL
            );
            """
        )
        self._add_currency_column()
        self._conn.commit()

    @staticmethod
    def _stopping_teams(config: BreakerConfig) -> dict[str, str]:
        """agent: the group it stops with."""
        teams: dict[str, str] = {}
        for group in sorted(config.stop_together):
            members = (config.groups or {}).get(group)
            if not members:
                raise ValueError(f"stop_together names an unknown group {group!r}")
            if ":" in group:
                raise ValueError(f"a group that stops together has no ':': {group!r}")
            for agent in members:
                if agent in teams:
                    raise ValueError(
                        f"{agent!r} stops with {teams[agent]!r} and with {group!r}; "
                        "it can be in one of them"
                    )
                teams[agent] = group
        if teams and config.cooldown_seconds is not None:
            raise ValueError("a group that stops together is started by a person")
        return teams

    def _add_currency_column(self) -> None:
        """For a table from before ADR 0077. Its amounts are in the major unit, as
        today's are, so that release and this one can read each other's rows."""
        add = "ALTER TABLE breaker_events ADD COLUMN currency TEXT"
        if self._pg is not None:  # IF NOT EXISTS there
            self._conn.execute(add)
            return
        columns = self._conn.execute("PRAGMA table_info(breaker_events)")
        if "currency" not in {row[1] for row in columns}:
            try:
                self._conn.execute(add)
            except sqlite3.OperationalError as exc:
                if "duplicate column" not in str(exc):  # another worker was first
                    raise

    def _capped(self, agent_id: str) -> bool:
        return self._max_cumulative_amount is not None or any(
            agent_id in members and group in self._group_volume_caps
            for group, members in (self.config.groups or {}).items()
        )

    def _counted(
        self,
        agent_id: str,
        amount: object | None,
        money: Money | Literal[False] | None,
    ) -> tuple[Decimal | None, str | None]:
        """What this request adds to the caps, and its currency. Raises when a cap
        applies and the request cannot be counted against it."""
        if money is False:
            return None, None
        if self.currency is None:
            if amount is None and self._max_cumulative_amount is not None:
                raise InvalidAmountError("amount required for amount-capped breaker")
            return None if amount is None else coerce_amount(amount), None
        if money is not None and money.currency == self.currency:
            return money.major, money.currency
        if not self._capped(agent_id):
            return None, None
        if money is None:
            raise MoneyNotCountedError(
                MONEY_UNDECLARED,
                f"the cap is in {self.currency}, and no declared operation says what "
                "this request moves",
            )
        raise MoneyNotCountedError(
            MONEY_CURRENCY,
            f"the cap is in {self.currency}, and this request moves {money.currency}",
        )

    def _allowed_total(self, agents: Sequence[str], since: float) -> Decimal:
        """What these agents were allowed since then, with what is being decided."""
        marks = ",".join("?" * len(agents))
        sql = (
            f"SELECT amount FROM breaker_events WHERE agent_id IN ({marks}) "
            "AND ts >= ? AND amount IS NOT NULL AND decision IN ('reserved', ?)"
        )
        params: list[object] = [*agents, since, Decision.ALLOW.value]
        if self.currency is not None:
            # A row without one is from before the cap named its currency.
            sql += " AND (currency = ? OR currency IS NULL)"
            params.append(self.currency)
        rows = self._conn.execute(sql, params).fetchall()
        return sum((_deserialize_amount(row[0]) for row in rows), Decimal("0"))

    def _shown(self, value: Decimal) -> str:
        return f"{self.currency + ' ' if self.currency else ''}{value:.2f}"

    # ------------------------------------------------------------------
    # phase 1: pre-gate
    # ------------------------------------------------------------------

    def pre_gate(self, agent_id: str) -> str | None:
        """Return trip reason if the agent is suspended, else None."""
        row = self._conn.execute(
            "SELECT tripped, reason, tripped_at FROM breaker_state WHERE agent_id = ?",
            (agent_id,),
        ).fetchone()
        if row is None or not row[0]:
            return None
        tripped, reason, tripped_at = row
        cd = self.config.cooldown_seconds
        if cd is not None and (self._clock() - tripped_at) >= cd:
            self._write_reset(
                agent_id, actor="system:cooldown", reason=f"cooldown {cd}s elapsed"
            )
            return None
        return reason

    # ------------------------------------------------------------------
    # phase 2: observe verdict stream, evaluate trips
    # ------------------------------------------------------------------

    def observe(
        self,
        agent_id: str,
        decision: str,
        amount: object | None = None,
        money: Money | Literal[False] | None = None,
    ) -> str | None:
        """Record one verdict; trip if any threshold is crossed.
        Returns the trip reason if this observation tripped the breaker."""
        counted, currency = self._counted(agent_id, amount, money)
        now = self._clock()
        self._conn.execute(
            "INSERT INTO breaker_events (agent_id, ts, decision, amount, currency) "
            "VALUES (?, ?, ?, ?, ?)",
            (agent_id, now, decision, _serialize_amount(counted), currency),
        )
        self._conn.commit()
        reason = self._evaluate(agent_id, now)
        if reason is not None:
            self._trip(agent_id, reason, now)
            return reason
        return self._evaluate_groups(agent_id, now)

    def _evaluate(self, agent_id: str, now: float) -> str | None:
        cfg = self.config
        since = now - cfg.window_seconds

        if cfg.max_decisions is not None:
            (n,) = self._conn.execute(
                "SELECT COUNT(*) FROM breaker_events WHERE agent_id = ? AND ts >= ?",
                (agent_id, since),
            ).fetchone()
            if n > cfg.max_decisions:
                return (
                    f"rate_trip: {n} decisions in {cfg.window_seconds}s "
                    f"window (limit {cfg.max_decisions})"
                )

        if self._max_cumulative_amount is not None:
            total = self._allowed_total([agent_id], since)
            if total > self._max_cumulative_amount:
                return (
                    f"volume_trip: cumulative {self._shown(total)} in "
                    f"{cfg.window_seconds}s window "
                    f"(cap {self._shown(self._max_cumulative_amount)})"
                )

        if cfg.max_consecutive_refusals is not None:
            k = cfg.max_consecutive_refusals
            rows = self._conn.execute(
                "SELECT decision FROM breaker_events "
                "WHERE agent_id = ? AND decision != 'reserved' "
                "ORDER BY id DESC LIMIT ?",
                (agent_id, k),
            ).fetchall()
            if len(rows) == k and all(r[0] != Decision.ALLOW.value for r in rows):
                return f"refusal_thrash: {k} consecutive non-allow verdicts"

        return None

    # ------------------------------------------------------------------
    # trip / reset — both are chained records
    # ------------------------------------------------------------------

    def stop(self, agent_id: str, *, reason: str, by: str) -> None:
        """Stop this agent, and its group if that stops together."""
        self._trip(agent_id, reason, self._clock(), actor=by)

    def has_seen(self, agent_id: str) -> bool:
        return (
            self._conn.execute(
                "SELECT 1 FROM breaker_events WHERE agent_id = ? LIMIT 1", (agent_id,)
            ).fetchone()
            is not None
        )

    def stop_group(self, group_id: str, *, reason: str, by: str) -> None:
        members = (self.config.groups or {}).get(group_id)
        if not members:
            raise ValueError(f"unknown group '{group_id}'")
        text = _group_reason(group_id) + reason
        self._trip_group(group_id, members, text, self._clock(), actor=by)

    def _trip(
        self, agent_id: str, reason: str, now: float, actor: str = "system:breaker"
    ) -> None:
        self._conn.execute(_UPSERT_STATE, (agent_id, reason, now))
        self._append_log(agent_id, "trip", reason, actor=actor, ts=now)
        self._conn.commit()
        try:
            self._suspend([agent_id], reason, now, by=actor)
        finally:
            group = self._teams.get(agent_id)
            if group is not None:
                self._trip_group(
                    group,
                    (self.config.groups or {})[group],
                    f"group_trip:{group}{_stopped_with(agent_id)}",
                    now,
                )

    def _suspend(
        self, agents: Iterable[str], reason: str, now: float, *, by: str
    ) -> None:
        """After the breaker's own state is written: that alone ends new decisions."""
        if self.suspensions is None:
            return
        at = datetime.fromtimestamp(now, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        for agent in agents:
            self.suspensions.suspend(
                "agent", agent, reason=reason, suspended_by=by, suspended_at=at
            )

    def _stopped(self) -> list[tuple[str, str, float]]:
        return [
            (str(agent), str(reason), float(at))
            for agent, reason, at in self._conn.execute(
                "SELECT agent_id, reason, tripped_at FROM breaker_state "
                "WHERE tripped = 1 ORDER BY agent_id"
            ).fetchall()
        ]

    def _members_stopped(self, group_id: str) -> list[str]:
        return [agent for agent, why, _ in self._stopped() if _in_group(why, group_id)]

    def catch_up(self) -> None:
        """At the start of a server: whoever has joined a stopped group since is stopped,
        and every stop is in the decision store, those of older versions too."""
        for group in sorted(self.config.stop_together):
            members = (self.config.groups or {})[group]
            if self._members_stopped(group) and any(
                self.pre_gate(agent) is None for agent in members
            ):
                reason = f"{_group_reason(group)}it was stopped already"
                self._trip_group(group, members, reason, self._clock())
        for agent, reason, at in self._stopped():
            its = [g for g in self.config.groups or {} if _in_group(reason, g)]
            by = team_of(its[0]) if its else "system:breaker"
            self._suspend([agent], reason, at, by=by)

    def _find_group_breach(self, agent_id: str, now: float):
        """Return (gid, members, reason) for the first breached group
        containing agent_id, or None. Pure query -- no state change."""
        cfg = self.config
        if not cfg.groups or not cfg.group_volume_caps:
            return None
        since = now - cfg.window_seconds
        for gid, members in cfg.groups.items():
            if agent_id not in members:
                continue
            cap = self._group_volume_caps.get(gid)
            if cap is None:
                continue
            total = self._allowed_total(members, since)
            if total > cap:
                return (
                    gid,
                    members,
                    (
                        f"group_trip:{gid}: cumulative {self._shown(total)} across "
                        f"{len(members)} agents in {cfg.window_seconds}s "
                        f"window (cap {self._shown(cap)})"
                    ),
                )
        return None

    def _evaluate_groups(self, agent_id: str, now: float) -> str | None:
        """Distributed-drain detection: cumulative volume across a
        DECLARED agent group. Each member's actions may individually
        pass every per-agent check; the aggregate trips the swarm."""
        breach = self._find_group_breach(agent_id, now)
        if breach is None:
            return None
        gid, members, reason = breach
        self._trip_group(gid, members, reason, now)
        return reason

    # ------------------------------------------------------------------
    # transactional preflight (P0-5)
    # ------------------------------------------------------------------

    def reserve(
        self,
        agent_id: str,
        amount: object | None,
        money: Money | Literal[False] | None = None,
    ):
        """Pre-execution gate with PROJECTED counters (P0-5).

        Previously the breaker observed AFTER the inner decision, so
        the action that crossed a rate/volume threshold was itself
        returned ALLOW; only the next one blocked -- not a spending
        cap. reserve() runs BEFORE the engine: it inserts a
        reservation row inside BEGIN IMMEDIATE (the write lock
        serializes concurrent callers against the same remaining
        budget), evaluates every counter INCLUDING this action, and
        if the projection crosses a threshold, deletes the
        reservation, trips, and blocks the crossing action itself.

        Returns (trip_reason, None) if blocked, else
        (None, reservation_id) -- pass the id to finalize() with the
        verdict."""
        counted, currency = self._counted(agent_id, amount, money)
        pre = self.pre_gate(agent_id)
        if pre is not None:
            return pre, None

        conn = self._conn
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("BEGIN IMMEDIATE")
        try:
            now = self._clock()
            rid = conn.execute(
                "INSERT INTO breaker_events (agent_id, ts, decision, amount, currency)"
                " VALUES (?, ?, 'reserved', ?, ?) RETURNING id",
                (agent_id, now, _serialize_amount(counted), currency),
            ).fetchone()[0]
            reason = self._evaluate(agent_id, now)  # projected
            breach = None
            if reason is None:
                breach = self._find_group_breach(agent_id, now)
            if reason is None and breach is None:
                conn.commit()
                return None, rid
            # crossing action: never counts toward the window
            conn.execute("DELETE FROM breaker_events WHERE id = ?", (rid,))
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        if reason is not None:
            self._trip(agent_id, reason, now)
            return reason, None
        if breach is None:  # defensive: one of reason/breach must explain rejection
            raise RuntimeError("breaker rejected a reservation without a reason")
        gid, members, greason = breach
        self._trip_group(gid, members, greason, now)
        return greason, None

    def finalize(self, reservation_id: int | None, decision: str) -> str | None:
        """Convert a reservation into its verdict row and evaluate the
        verdict-dependent (refusal-thrash) trip."""
        if reservation_id is None:
            return None
        row = self._conn.execute(
            "SELECT agent_id FROM breaker_events WHERE id = ?",
            (reservation_id,),
        ).fetchone()
        self._conn.execute(
            "UPDATE breaker_events SET decision = ? WHERE id = ?",
            (decision, reservation_id),
        )
        self._conn.commit()
        if row is None:
            return None
        agent_id = row[0]
        now = self._clock()
        cfg = self.config
        if cfg.max_consecutive_refusals is not None:
            k = cfg.max_consecutive_refusals
            rows = self._conn.execute(
                "SELECT decision FROM breaker_events "
                "WHERE agent_id = ? AND decision != 'reserved' "
                "ORDER BY id DESC LIMIT ?",
                (agent_id, k),
            ).fetchall()
            if len(rows) == k and all(r[0] != Decision.ALLOW.value for r in rows):
                reason = f"refusal_thrash: {k} consecutive non-allow verdicts"
                self._trip(agent_id, reason, now)
                return reason
        return None

    def give_back(self, reservation_id: int) -> None:
        """The decide was allowed here and refused by a later control: its amount
        counts no more. The row stays, for the rate."""
        self._conn.execute(
            "UPDATE breaker_events SET amount = NULL WHERE id = ?", (reservation_id,)
        )
        self._conn.commit()

    def _trip_group(
        self,
        gid: str,
        members: Sequence[str],
        reason: str,
        now: float,
        actor: str = "system:breaker",
    ) -> None:
        """One chained group_trip record naming the collective cause;
        every member suspended at the existing per-agent pre-gate --
        zero new enforcement machinery. One that is stopped already keeps its own
        reason, and is started by itself."""
        for m in members:
            self._conn.execute(
                _UPSERT_STATE,
                (m, reason, now),
            )
        self._append_log(gid, "group_trip", reason, actor=actor, ts=now)
        self._conn.commit()
        self._suspend(self._members_stopped(gid), reason, now, by=team_of(gid))

    def reset_group(
        self,
        group_id: str,
        actor_id: str,
        authorize: Callable[[str, str], bool],
        note: str = "authorized group reset",
    ) -> dict:
        """Group-atomic reset: all members or none, one chained
        record. Requires breaker.reset_group -- deliberately distinct
        from breaker.reset: dissolving a swarm suspension is a bigger
        decision than resetting one noisy agent. A member that was stopped for a
        reason of its own stays stopped."""
        if not authorize(actor_id, RESET_GROUP_CAPABILITY):
            raise PermissionError(
                f"actor '{actor_id}' lacks capability '{RESET_GROUP_CAPABILITY}'"
            )
        members = self._members_stopped(group_id)
        if not members and group_id not in (self.config.groups or {}):
            raise ValueError(f"unknown group '{group_id}'")
        # Lifted first: if this breaks off, the breaker still holds them.
        self._lift(members)
        now = self._clock()
        for m in members:
            self._conn.execute(
                "UPDATE breaker_state SET tripped = 0 WHERE agent_id = ?",
                (m,),
            )
        record = self._append_log(
            group_id,
            "group_reset",
            f"{note} ({len(members)} members)",
            actor=actor_id,
            ts=now,
        )
        self._conn.commit()
        return record

    def _lift(self, agents: Iterable[str]) -> None:
        if self.suspensions is not None:
            for agent in agents:
                self.suspensions.lift_agent(agent)

    def reset(
        self,
        agent_id: str,
        actor_id: str,
        authorize: Callable[[str, str], bool],
        note: str = "authorized manual reset",
    ) -> dict:
        """Explicit reset. `authorize(actor_id, RESET_CAPABILITY)` must
        return True — wire this to the real Authorizer/CapabilityRegistry.
        The reset itself becomes a chained record. Raises PermissionError
        on unauthorized attempts; the trip state is untouched."""
        if not authorize(actor_id, RESET_CAPABILITY):
            raise PermissionError(
                f"actor '{actor_id}' lacks capability '{RESET_CAPABILITY}'"
            )
        row = self._conn.execute(
            "SELECT reason FROM breaker_state WHERE agent_id = ? AND tripped = 1",
            (agent_id,),
        ).fetchone()
        if row and row[0].startswith("group_trip:"):
            raise PermissionError(
                "agent is under a GROUP suspension; a per-agent reset "
                "must not dissolve a swarm suspension one member at a "
                "time -- use reset_group (capability breaker.reset_group)"
            )
        if any(why.endswith(_stopped_with(agent_id)) for _, why, _ in self._stopped()):
            raise PermissionError(
                f"others are stopped with '{agent_id}'; start the group first"
            )
        return self._write_reset(agent_id, actor=actor_id, reason=note)

    def _write_reset(self, agent_id: str, actor: str, reason: str) -> dict:
        self._lift([agent_id])
        now = self._clock()
        self._conn.execute(
            "UPDATE breaker_state SET tripped = 0 WHERE agent_id = ?",
            (agent_id,),
        )
        record = self._append_log(agent_id, "reset", reason, actor=actor, ts=now)
        self._conn.commit()
        return record

    def _append_log(
        self, agent_id: str, event_type: str, reason: str, actor: str, ts: float
    ) -> dict:
        row = self._conn.execute(
            "SELECT record_hash FROM breaker_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = row[0] if row else GENESIS
        body = {
            "agent_id": agent_id,
            "event_type": event_type,
            "reason": reason,
            "actor": actor,
            "ts": ts,
            "prev_hash": prev_hash,
        }
        record_hash = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode()
        ).hexdigest()
        self._conn.execute(
            "INSERT INTO breaker_log "
            "(agent_id, event_type, reason, actor, ts, prev_hash, record_hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (agent_id, event_type, reason, actor, ts, prev_hash, record_hash),
        )
        body["record_hash"] = record_hash
        return body

    def verify_log(self) -> bool:
        """Walk the trip/reset chain; True iff every link binds."""
        prev = GENESIS
        for row in self._conn.execute(
            "SELECT agent_id, event_type, reason, actor, ts, prev_hash, "
            "record_hash FROM breaker_log ORDER BY id"
        ):
            agent_id, event_type, reason, actor, ts, prev_hash, record_hash = row
            if prev_hash != prev:
                return False
            body = {
                "agent_id": agent_id,
                "event_type": event_type,
                "reason": reason,
                "actor": actor,
                "ts": ts,
                "prev_hash": prev_hash,
            }
            if (
                hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
                != record_hash
            ):
                return False
            prev = record_hash
        return True

    def is_tripped(self, agent_id: str) -> bool:
        return self.pre_gate(agent_id) is not None

    @property
    def _conn(self) -> Any:  # sqlite3.Connection or PgCompatConnection
        if self._pg is not None:
            return self._pg
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self._path)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=5000")
            self._local.conn = conn
        return conn

    def close(self) -> None:
        if self._pg is not None:  # the pool belongs to the decision store
            self._pg.rollback()
            return
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None


def _budget_refusal(result: DecisionResult, reason: str) -> DecisionResult:
    return DecisionResult(
        decision=Decision.REQUIRE_APPROVAL,
        triggered_by="authorization",
        reason=reason,
        capability=result.capability,
        agent_id=result.agent_id,
        drift_score=result.drift_score,
        severity=result.severity,
        advisory_reasons=list(result.advisory_reasons),
        evidence=result.evidence,
    )


def _spend_fault(result: DecisionResult, exc: Exception) -> DecisionResult:
    """Fail closed when the spend could not be recorded. The agent is NOT
    suspended (the breaker did not trip), so the reason must not say so."""
    return DecisionResult(
        decision=Decision.BLOCK,
        triggered_by="circuit_breaker",
        reason=f"grant_spend_fault: {type(exc).__name__}: {exc}",
        capability=result.capability,
        agent_id=result.agent_id,
        drift_score=0.0,
        severity=Severity.CRITICAL,
    )


@dataclass(frozen=True)
class CapUse:
    """What one ALLOW took from the money caps, until the decide is sealed."""

    breaker: CircuitBreaker
    reservation_id: int

    def release(self) -> None:
        self.breaker.give_back(self.reservation_id)


def _default_amount(action, evidence: dict | None) -> object | None:
    """The bare ``amount`` of the request. ``evidence`` is the caller's word about
    the request and never says how much it moves (ADR 0077)."""
    amt = getattr(action, "amount", None)
    if amt is None:
        # P0-5: normal AgentAction amounts live here -- this path was
        # missing, so ordinary payments never reached the breaker
        args = getattr(action, "arguments", None) or {}
        amt = args.get("amount")
    if amt is None:
        return None
    return coerce_amount(amt)


class GuardedEngine:
    """Composable wrapper: pre-gates a DecisionEngine (or anything with
    the same .decide contract) behind a CircuitBreaker, and feeds every
    verdict back into it. No edits to decision.py required."""

    def __init__(
        self,
        engine,
        breaker: CircuitBreaker,
        amount_fn: Callable = _default_amount,
    ) -> None:
        self.engine = engine
        self.breaker = breaker
        self._amount_fn = amount_fn

    _OWN = ("engine", "breaker", "_amount_fn")

    def __getattr__(self, name):
        # Transparent proxy: anything the wrapper doesn't define
        # (evidence_engine, scorer, ...) resolves to the real engine,
        # so RuntimeMonitor and friends see an unchanged surface.
        return getattr(self.engine, name)

    def __setattr__(self, name, value):
        # Symmetric transparency: setting scorer/uaal/policy on the
        # wrapper must reach the real engine (test harnesses inject
        # faulting components via state["engine"].scorer -- with an
        # opaque wrapper those writes would shadow on the wrapper and
        # silently never fire).
        if name in self._OWN:
            object.__setattr__(self, name, value)
        else:
            setattr(self.engine, name, value)

    def _blocked(self, action, reason: str) -> DecisionResult:
        return self._refused(action, f"agent suspended: {reason}")

    def _refused(self, action, reason: str) -> DecisionResult:
        return DecisionResult(
            decision=Decision.BLOCK,
            triggered_by="circuit_breaker",
            reason=reason,
            capability=action.capability,
            agent_id=action.agent_id,
            drift_score=0.0,
            severity=Severity.CRITICAL,
        )

    def _commit_spend(
        self, result: DecisionResult, amount: object | None
    ) -> DecisionResult:
        """Audit set 4: record budget spend for ALLOWed, grant-covered,
        amount-bearing actions. record_spend existed but was wired into
        nothing -- budgets were checked against a ledger nobody wrote to.
        A failing spend write fails CLOSED: an unrecorded spend would
        silently widen every future budget check."""
        if (
            result.decision is not Decision.ALLOW
            or not getattr(result, "grant_id", None)
            or amount is None
        ):
            return result
        authorizer = getattr(self.engine, "authorizer", None)
        if authorizer is None or not hasattr(authorizer, "record_spend"):
            return result
        try:
            authorizer.record_spend(result.grant_id, amount)
        except GrantBudgetExceededError as exc:
            # Lost a race for the last of the budget: another request (or
            # instance) spent it after explain() looked. That is the
            # ordinary budget refusal, not a fault: answer as the pre-check
            # would have.
            return _budget_refusal(result, str(exc))
        except Exception as exc:
            return _spend_fault(result, exc)
        return result

    def decide(
        self,
        action,
        prev_capability: str | None = None,
        evidence: dict | None = None,
        *,
        approval: object = None,
        approval_context: object = None,
    ) -> DecisionResult:
        # P0-5: transactional preflight -- the crossing action itself
        # is blocked; concurrent callers serialize against the same
        # remaining budget inside the breaker's write transaction.
        try:
            amount = self._amount_fn(action, evidence)
        except InvalidAmountError:
            return DecisionResult(
                decision=Decision.BLOCK,
                triggered_by="authorization",
                reason=INVALID_AMOUNT_REASON,
                capability=action.capability,
                agent_id=action.agent_id,
                drift_score=0.0,
                severity=Severity.CRITICAL,
            )
        try:
            reason, rid = self.breaker.reserve(
                action.agent_id, amount, sealed_money(evidence)
            )
        except MoneyNotCountedError as exc:
            return self._refused(action, str(exc))
        except InvalidAmountError:
            return DecisionResult(
                decision=Decision.BLOCK,
                triggered_by="authorization",
                reason=INVALID_AMOUNT_REASON,
                capability=action.capability,
                agent_id=action.agent_id,
                drift_score=0.0,
                severity=Severity.CRITICAL,
            )
        except Exception as exc:
            # a faulting breaker must never become a bypass
            return self._blocked(action, fault_reason(exc, "breaker_fault"))
        if reason is not None:
            return self._blocked(action, reason)
        # Every path from here MUST finalize the reservation. Rate and
        # cumulative-amount checks count reserved rows anyway, so a
        # stranded reservation does not distort the budget -- but the
        # refusal-thrash check reads `WHERE decision != 'reserved'` and
        # therefore cannot see it. An exit that skips finalize() makes a
        # genuine refusal invisible to the one detector built to escalate
        # a run of them. That is what the grant_spend_fault path did.
        verdict: str | None = None
        try:
            # Only forward the ADR 0020 keywords when an approval is actually
            # presented: anything with the plain .decide contract still fits.
            extra: dict[str, object] = (
                {"approval": approval, "approval_context": approval_context}
                if approval is not None
                else {}
            )
            result = self.engine.decide(action, prev_capability, evidence, **extra)
            verdict = result.decision.value
            result = self._commit_spend(result, amount)
            verdict = result.decision.value
            if result.decision is Decision.ALLOW and self.breaker.capped:
                note_commit(CapUse(self.breaker, rid))
            return result
        finally:
            if verdict is not None:
                try:
                    self.breaker.finalize(rid, verdict)
                except Exception:
                    # the verdict stands; a lost thrash-counter update is
                    # a monitoring gap, not an enforcement decision
                    pass
