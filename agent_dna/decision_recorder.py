"""
DecisionRecorder — the single seam between enforcement and audit.

Consumes (AgentAction, DecisionResult), produces a sealed
DecisionRecord, appends it to a DecisionGraph, and maintains
per-agent chain state (prev_hash + parent lineage).

The DecisionEngine never imports this module. The RuntimeMonitor
never requires it. Recording is composed around enforcement,
not into it.
"""

from __future__ import annotations

import os
import random
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .decision import DecisionResult
from .decision_graph import DecisionGraph
from .decision_record import (
    GENESIS_HASH,
    DecisionRecord,
    build_record,
    build_record_v02,
)
from .execution_record import (
    ExecutionEvent,
    build_execution_event,
    require_honest_outcome_status,
)
from .trace import AgentAction

HYBRID_RECORDS_ENV = "PV_HYBRID_RECORDS"


def hybrid_records_from_env(value: str | None = None) -> bool:
    """``PV_HYBRID_RECORDS``: 1/true/yes signs every record Ed25519 +
    ML-DSA-65 (ADR 0058); unset, 0/false/no keeps record envelopes Ed25519.
    Anything else is refused rather than guessed."""
    raw = value if value is not None else os.getenv(HYBRID_RECORDS_ENV, "")
    choice = raw.strip().lower()
    if choice in ("1", "true", "yes"):
        return True
    if choice in ("", "0", "false", "no"):
        return False
    raise ValueError(f"{HYBRID_RECORDS_ENV} must be 1 or 0, not {raw!r}")


class EnvelopeMap:
    """record_hash -> envelope, for the recorder and the API.

    Without a store that keeps envelopes, every envelope lives here: nothing
    else holds them. With one, only the ``cache_size`` most recent stay in
    memory and older ones are read back from the store, so memory no longer
    grows with the log: a hybrid envelope is about 11 KB (ADR 0058), and
    holding every one would cost that much per decision ever made."""

    DEFAULT_CACHE_SIZE = 4096

    def __init__(self, store: Any = None, cache_size: int = DEFAULT_CACHE_SIZE) -> None:
        self._store = store if getattr(store, "SUPPORTS_ENVELOPES", False) else None
        self._limit = cache_size if self._store is not None else None
        self._recent: OrderedDict[str, dict] = OrderedDict()
        self._lock = threading.Lock()

    def __setitem__(self, record_hash: str, envelope: dict) -> None:
        with self._lock:
            self._recent[record_hash] = envelope
            self._recent.move_to_end(record_hash)
            if self._limit is not None:
                while len(self._recent) > self._limit:
                    self._recent.popitem(last=False)

    def get(self, record_hash: str, default: dict | None = None) -> dict | None:
        with self._lock:
            envelope = self._recent.get(record_hash)
        if envelope is None and self._store is not None:
            envelope = self._store.get_envelope(record_hash)
        return envelope if envelope is not None else default

    def __getitem__(self, record_hash: str) -> dict:
        envelope = self.get(record_hash)
        if envelope is None:
            raise KeyError(record_hash)
        return envelope

    def __contains__(self, record_hash: object) -> bool:
        return isinstance(record_hash, str) and self.get(record_hash) is not None

    def __len__(self) -> int:
        """Every envelope kept: in memory, or in the store when there is one."""
        if self._store is not None:
            count: int = self._store.envelope_count()
            return count
        return self.cached()

    def cached(self) -> int:
        """How many envelopes are held in memory."""
        with self._lock:
            return len(self._recent)


@dataclass
class _ChainState:
    last_decision_id: str | None = None
    last_hash: str = GENESIS_HASH


class DecisionRecorder:
    def __init__(
        self,
        graph: DecisionGraph | None = None,
        store=None,  # optional DecisionStore
        signer=None,  # optional ReceiptSigner
        multi_writer_safe: bool = False,
        hybrid_records: bool | None = None,
    ) -> None:
        """multi_writer_safe: when True, every record() call reads the
        chain head LIVE from the store (via store.get_chain_head) and
        writes with store.append_atomic, instead of trusting in-memory
        state. Required for correctness when multiple OS processes
        share one store -- in-memory chain state is per-process and
        cannot see another process's writes. Requires a store that
        implements get_chain_head/append_atomic (SQLiteDecisionStore).
        Single-process deployments should leave this False (default);
        the in-memory fast path is correct and faster for that case.

        hybrid_records: sign every record and execution event Ed25519 +
        ML-DSA-65 (ADR 0058); None reads PV_HYBRID_RECORDS. It needs a
        signer that holds an ML-DSA key: asked for hybrid, the recorder never
        signs a record with the Ed25519 half alone."""
        self.graph = graph if graph is not None else DecisionGraph()
        self.store = store
        self.signer = signer
        self.multi_writer_safe = multi_writer_safe
        self.hybrid_records = (
            hybrid_records_from_env() if hybrid_records is None else hybrid_records
        )
        if (
            self.hybrid_records
            and signer is not None
            and getattr(signer, "pq_signer", None) is None
        ):
            raise ValueError(
                f"{HYBRID_RECORDS_ENV}=1 signs every record Ed25519 + ML-DSA-65, "
                "but the signer holds no ML-DSA key: set PV_RECEIPT_PQ_SIGNING_KEY"
            )
        self.envelopes = EnvelopeMap(store)
        # opt-in retrospective-replay input capture (composition sets this)
        self.replay_capture: Callable[[str, str, str, dict[str, Any]], None] | None = (
            None
        )
        self._chains: dict[str, _ChainState] = {}
        # Single-writer mode keeps chain heads in memory, but the server runs
        # requests on a thread pool: two decides for one agent read the same
        # head, and the second insert broke the (agent_id, prev_hash) unique
        # index, which surfaced as an HTTP 500. One lock per agent serializes
        # read-head, sign, append, advance-head. Other agents are not held.
        self._chain_locks: dict[str, threading.Lock] = {}
        self._chain_locks_guard = threading.Lock()
        if multi_writer_safe and store is None:
            raise ValueError("multi_writer_safe=True requires a store")
        if multi_writer_safe and not hasattr(store, "get_chain_head"):
            raise ValueError(
                "multi_writer_safe=True requires a store implementing "
                "get_chain_head/append_atomic (e.g. SQLiteDecisionStore)"
            )
        if store is not None:
            self.restore_chains()

    def restore_chains(self) -> int:
        """Rebuild the in-memory graph and per-agent chain heads from the
        store. Without this, a process restart would chain the next
        record from GENESIS instead of the last persisted hash — a
        chain break in our own audit trail. Returns records restored."""
        restored = self.store.load_graph()
        # adopt the restored graph wholesale (verified record-by-record
        # inside load_graph via graph.add / add_execution)
        self.graph = restored
        count = 0
        for rec in restored:
            chain = self._chains.setdefault(rec.agent_id, _ChainState())
            chain.last_decision_id = rec.decision_id
            chain.last_hash = rec.record_hash
            count += 1
        return count

    def record(
        self,
        action: AgentAction,
        result: DecisionResult,
        anchor_hash: str | None = None,
        *,
        execution_action: dict[str, Any] | None = None,
        dispatch_context: dict[str, Any] | None = None,
    ) -> DecisionRecord:
        """Persist a sealed decision.

        When both ``execution_action`` and ``dispatch_context`` are
        supplied, emits bound DRP 0.2; audit-only serializers cannot mint.
        Otherwise emits DRP 0.1
        (audit-only; cannot authorize). Partial binding is refused.
        """
        if (execution_action is None) ^ (dispatch_context is None):
            raise ValueError(
                "execution_action and dispatch_context must both be "
                "provided for DRP 0.2, or both omitted for audit-only DRP 0.1"
            )
        if self.multi_writer_safe:
            return self._record_multi_writer_safe(
                action,
                result,
                anchor_hash,
                execution_action=execution_action,
                dispatch_context=dispatch_context,
            )
        with self._chain_lock(action.agent_id):
            return self._record_single_writer(
                action,
                result,
                anchor_hash,
                execution_action=execution_action,
                dispatch_context=dispatch_context,
            )

    def _chain_lock(self, agent_id: str) -> threading.Lock:
        with self._chain_locks_guard:
            lock = self._chain_locks.get(agent_id)
            if lock is None:
                lock = self._chain_locks[agent_id] = threading.Lock()
            return lock

    def _record_single_writer(
        self,
        action: AgentAction,
        result: DecisionResult,
        anchor_hash: str | None,
        *,
        execution_action: dict[str, Any] | None,
        dispatch_context: dict[str, Any] | None,
    ) -> DecisionRecord:
        """One process, in-memory chain heads; called under the agent's lock."""
        is_fresh_chain = action.agent_id not in self._chains
        chain = self._chains.setdefault(action.agent_id, _ChainState())

        if execution_action is not None and dispatch_context is not None:
            rec = build_record_v02(
                action,
                result,
                execution_action=execution_action,
                dispatch_context=dispatch_context,
                parent_decision=chain.last_decision_id,
                prev_hash=chain.last_hash,
                anchor_hash=anchor_hash if is_fresh_chain else None,
                request_id=getattr(action, "request_id", None),
            )
        else:
            rec = build_record(
                action,
                result,
                parent_decision=chain.last_decision_id,
                prev_hash=chain.last_hash,
                anchor_hash=anchor_hash if is_fresh_chain else None,
                request_id=getattr(action, "request_id", None),
            )
        # Audit set 4 ordering: sign first (pure function of the
        # sealed record), then persist record AND envelope in ONE
        # store transaction, then update the in-memory graph/heads.
        # A store failure leaves memory untouched; a memory failure
        # after commit leaves the store -- the source of truth --
        # complete, repaired by restore_chains() on restart. The old
        # order (graph -> store -> sign) could commit a record whose
        # envelope lived only in memory.
        env_dict = self._envelope(rec)
        if self.store is not None:
            if env_dict is not None and getattr(
                self.store, "SUPPORTS_ENVELOPES", False
            ):
                self.store.append(rec, envelope=env_dict)
            else:
                self.store.append(rec)
        self.graph.add(rec)
        if env_dict is not None:
            self.envelopes[rec.record_hash] = env_dict

        chain.last_decision_id = rec.decision_id
        chain.last_hash = rec.record_hash
        if self.replay_capture is not None:
            try:
                self.replay_capture(
                    rec.decision_id,
                    action.agent_id,
                    action.capability,
                    getattr(action, "arguments", {}),
                )
            except Exception:
                pass  # replay capture is diagnostic; never breaks recording
        return rec

    def _record_multi_writer_safe(
        self,
        action: AgentAction,
        result: DecisionResult,
        anchor_hash: str | None = None,
        max_retries: int = 20,
        *,
        execution_action: dict[str, Any] | None = None,
        dispatch_context: dict[str, Any] | None = None,
    ) -> DecisionRecord:
        """Chain head is read fresh from the store on every call --
        never trusts in-memory state, since another process may have
        written since this process last checked. On a lost race
        (store.append_atomic returns False because another writer
        claimed this agent's chain from the same prev_hash first),
        re-reads the now-updated head and retries."""
        for attempt in range(max_retries):
            last_decision_id, last_hash = self.store.get_chain_head(action.agent_id)
            is_fresh_chain = last_decision_id is None
            if execution_action is not None and dispatch_context is not None:
                rec = build_record_v02(
                    action,
                    result,
                    execution_action=execution_action,
                    dispatch_context=dispatch_context,
                    parent_decision=last_decision_id,
                    prev_hash=last_hash,
                    anchor_hash=anchor_hash if is_fresh_chain else None,
                    request_id=getattr(action, "request_id", None),
                )
            else:
                rec = build_record(
                    action,
                    result,
                    parent_decision=last_decision_id,
                    prev_hash=last_hash,
                    anchor_hash=anchor_hash if is_fresh_chain else None,
                    request_id=getattr(action, "request_id", None),
                )
            env_dict = self._envelope(rec)
            if self.store.append_atomic(rec, envelope=env_dict):
                if env_dict is not None:
                    self.envelopes[rec.record_hash] = env_dict
                # Deliberately do NOT call self.graph.add(rec) here.
                # In multi-writer mode, this recorder's local in-memory
                # graph cannot be kept consistent with what OTHER
                # writers have committed -- it would need its own
                # synchronization, which is out of scope. The store is
                # the source of truth; call restore_chains() or
                # store.load_graph() to get a fresh, correct view when
                # you need one (e.g. for verify_chain or queries).
                return rec
            # lost the race -- brief randomized backoff before retrying
            # so competing writers don't immediately re-collide in
            # lockstep (a thundering herd), then re-read the updated
            # chain head
            time.sleep(random.uniform(0.001, 0.01) * (attempt + 1))
        raise RuntimeError(
            f"append_atomic failed {max_retries} times for agent "
            f"{action.agent_id!r} -- unexpectedly high write contention"
        )

    def report_outcome(
        self,
        decision_id: str,
        status: str,
        detail: str = "",
        *,
        response_digest: str = "",
        dispatched: bool | None = None,
    ) -> ExecutionEvent:
        """Executor feedback: append an ExecutionEvent anchored to the
        decision it reports on. Does NOT touch the decision chain —
        events chain off their decision's hash, not the agent chain.

        When ``dispatched`` is False, ``status='ok'`` is refused: that
        would be false execution evidence.
        """
        if dispatched is not None:
            require_honest_outcome_status(dispatched=dispatched, status=status)
        if self.multi_writer_safe:
            # The in-memory graph is deliberately unpopulated in this
            # mode; the store is authoritative (audit set 4). The
            # graph.get path would KeyError on every outcome here.
            d = self.store.get_decision(decision_id)
            if d is None:
                raise KeyError(decision_id)
            event = build_execution_event(
                agent_id=d["agent_id"],
                decision_id=d["decision_id"],
                decision_hash=d["record_hash"],
                status=status,
                detail=detail,
                response_digest=response_digest,
            )
            # UNIQUE(decision_ref) makes duplicate outcomes a
            # database-level ValueError across processes
            env_dict = self._sign_execution(event)
            self._append_event(event, env_dict)
            if env_dict is not None:
                self.envelopes[event.record_hash] = env_dict
            return event
        decision = self.graph.get(decision_id)
        event = build_execution_event(
            agent_id=decision.agent_id,
            decision_id=decision.decision_id,
            decision_hash=decision.record_hash,
            status=status,
            detail=detail,
            response_digest=response_digest,
        )
        env_dict = self._sign_execution(event)
        if self.store is not None:
            # durability + DB uniqueness first
            self._append_event(event, env_dict)
        self.graph.add_execution(event)
        if env_dict is not None:
            self.envelopes[event.record_hash] = env_dict
        return event

    def _sign_execution(self, event: ExecutionEvent) -> dict | None:
        """Execution events carry the evidence that a BLOCK was (or was
        not) honoured, so they are signed exactly like decisions. An
        unsigned event could be rewritten or deleted by anyone holding
        the export without the verifier noticing."""
        return self._envelope(event)

    def _envelope(self, record: Any) -> dict | None:
        """The detached envelope for a sealed record or event: bound
        Ed25519 + ML-DSA-65 with hybrid records on, else Ed25519; None
        unsigned. Both refuse an unsealed or tampered record (Rule 4)."""
        if self.signer is None:
            return None
        if self.hybrid_records:
            envelope: dict = self.signer.sign_record_hybrid(record)
            return envelope
        return self.signer.sign_record(record).to_dict()

    def _append_event(self, event: ExecutionEvent, env_dict: dict | None) -> None:
        if env_dict is not None and getattr(self.store, "SUPPORTS_ENVELOPES", False):
            self.store.append(event, envelope=env_dict)
        else:
            self.store.append(event)
