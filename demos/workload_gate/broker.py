"""One trusted compute owner. A caller can request a ticketed action, never a shell."""

from __future__ import annotations

import base64
import contextlib
import sys
import threading
import time
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any, Self

from nacl.public import SealedBox
from nacl.signing import SigningKey, VerifyKey

from agent_dna.authority_v01 import canonicalize, strict_json_loads
from agent_dna.enterprise.protocol import digest, public_bytes

from .ledger import Ledger
from .protocol import (
    Compute,
    DeniedError,
    Doc,
    Envelope,
    Launch,
    Model,
    Policy,
    Revoke,
    Ticket,
    Write,
    authenticate,
    now_ms,
    require,
    sha,
)
from .rules import Plan, ancestors, descendants, reserve
from .runtime import Process, preflight
from .witness import Remote


class Broker:
    """Single-host research implementation. Only the supervisor owns these objects."""

    def __init__(
        self,
        path: Path,
        policy: Policy,
        key: SigningKey,
        witness_url: str,
        modules: Mapping[str, bytes],
        weights: Mapping[str, bytes],
    ):
        self._policy = Policy.model_validate(
            strict_json_loads(canonicalize(policy.model_dump()))
        )
        require(
            self._policy.isolation == "wasm" or sys.platform == "linux",
            "isolation_unavailable",
        )
        self._modules = {k: bytes(v) for k, v in modules.items()}
        self._weights = {k: bytes(v) for k, v in weights.items()}
        require(
            {k: sha(v) for k, v in self._weights.items()} == policy.weights,
            "weight_pin",
        )
        require(
            set(self._modules) == set(policy.limit.modules)
            and all(sha(b) == k for k, b in self._modules.items()),
            "module_pin",
        )
        self._workers: dict[str, Process] = {}
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._db = Ledger(path, self._policy, key, Remote(witness_url, self._policy))
        try:
            with self._transaction() as state:
                live = [
                    k
                    for k, v in state["jobs"].items()
                    if v["state"] in ("running", "starting")
                ]
                if live:
                    for job in live:
                        state["jobs"][job]["state"] = "lost"
                    self._db.record(state, "lost", "restart", jobs=sorted(live))
            self._monitor = threading.Thread(target=self._watch, daemon=True)
            self._monitor.start()
        except BaseException:
            self._db.close()
            raise

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _halt(self) -> None:
        self._stop.set()
        for w in self._workers.values():
            w.kill()
        self._workers.clear()

    def close(self) -> None:
        with self._lock:
            try:
                if not self._stop.is_set():
                    with self._transaction() as s:
                        self._stop_jobs(s, set(self._workers), "closed")
            finally:
                self._halt()
                self._db.close()
        self._monitor.join(timeout=3)

    @contextlib.contextmanager
    def _transaction(self) -> Iterator[Doc]:
        with self._lock:
            if self._stop.is_set():
                raise RuntimeError("broker stopped")
            try:
                self._db.conn.execute("BEGIN IMMEDIATE")
                yield self._db.read()
            except BaseException:
                self._halt()
                raise
            finally:
                if self._db.conn.in_transaction:
                    self._db.conn.rollback()

    def _stop_jobs(
        self, state: Doc, targets: set[str], reason: str, **fields: Any
    ) -> None:
        for name in targets:
            worker = self._workers.pop(name, None)
            if worker:
                worker.kill()
            if state["jobs"][name]["state"] in ("running", "starting"):
                state["jobs"][name]["state"] = reason
        if targets:
            self._db.record(state, reason, min(targets), jobs=sorted(targets), **fields)

    def _watch(self) -> None:
        while not self._stop.wait(0.025):
            try:
                with self._lock:
                    if self._stop.is_set():
                        return
                    dead = [job for job, w in self._workers.items() if not w.alive()]
                    if dead:
                        with self._transaction() as s:
                            targets = set().union(*(descendants(s, j) for j in dead))
                            expired = any(self._workers[j].left() <= 0 for j in dead)
                            self._stop_jobs(
                                s, targets, "expired" if expired else "worker_lost"
                            )
            except Exception:
                with self._lock:
                    self._halt()
                return

    def export(self) -> Doc:
        with self._transaction():
            return self._db.export()

    def drain_and_export(self) -> Doc:
        """Use after intake has closed and all requests have finished."""
        with self._transaction() as state:
            self._stop_jobs(state, set(self._workers), "closed")
            return self._db.export()

    def status(self) -> Doc:
        with self._transaction() as state:
            return state

    def _validate_live(self, chain: list[str]) -> None:
        for job in chain:
            require(
                job in self._workers and self._workers[job].alive(), "inactive_lineage"
            )

    def _plan(self, e: Envelope, state: Doc, data: bytes) -> tuple[Ticket, Plan]:
        at = now_ms()
        t = authenticate(self._policy, e, at)
        a = t.action
        plan = reserve(self._policy, state, t, at, data)
        self._validate_live(plan.chain)
        if isinstance(a, Launch):
            preflight(self._modules[a.module])
        if isinstance(a, Model) and a.kind == "infer":
            require(len(self._weights[a.model]) == 4, "unsupported_weights")
        if isinstance(a, Compute) or (isinstance(a, Model) and a.kind == "infer"):
            require(not self._workers[a.job].busy.locked(), "busy")
        require(now_ms() < t.expires, "outside_window")
        return t, plan

    def submit(self, request: Doc, data: bytes = b"") -> Doc:
        """Strict parsing errors are transport failures. Semantic refusals are witnessed."""
        e = Envelope.model_validate(strict_json_loads(canonicalize(request)))
        if not isinstance(data, bytes):
            raise TypeError("expected immutable data")
        with self._transaction() as s:
            try:
                t, plan = self._plan(e, s, data)
            except DeniedError as exc:
                # The tentative plan may already have assigned several counters.
                self._db.record(
                    self._db.read(),
                    "denied",
                    e.ticket.nonce,
                    request_hash=digest(e),
                    reason=str(exc),
                )
                return {"ok": False, "reason": str(exc)}
            a = t.action
            if isinstance(a, Revoke):
                self._stop_jobs(
                    s, descendants(s, a.job), "revoked", request=e.model_dump()
                )
                return {"ok": True, "state": "revoked"}
            if isinstance(a, Write) or (isinstance(a, Model) and a.kind != "infer"):
                return self._data(e, s, a, plan, data)
            start_by = time.monotonic_ns() + (t.expires - now_ms()) * 1_000_000
            self._db.record(
                s,
                "admitted",
                t.nonce,
                request=e.model_dump(),
                charge=plan.charge.model_dump(),
            )
            self._validate_live(plan.chain)
            require(
                now_ms() < t.expires and time.monotonic_ns() < start_by,
                "expired_before_dispatch",
            )
            if isinstance(a, Launch):
                w = Process(t.expires, start_by)
                self._workers[plan.job] = w
                w.start(self._modules[a.module], a.device)
            else:
                w = self._workers[plan.job]
                require(w.busy.acquire(blocking=False), "busy")
        # The lock is released while guest code runs. Revocation can interrupt it.
        return self._execute(t, w, plan.job, start_by)

    def _execute(self, t: Ticket, w: Process, job: str, deadline: int) -> Doc:
        a = t.action
        answer: Doc = {}
        try:
            try:
                if isinstance(a, Launch):
                    require(w.receive() == b"ready\n", "not_ready")
                    outcome = "started"
                elif isinstance(a, Compute):
                    answer["output"] = w.invoke(a.value, t.expires, deadline)
                    outcome = "computed"
                elif isinstance(a, Model) and a.value is not None:
                    weight = int.from_bytes(self._weights[a.model], "big", signed=True)
                    answer["prediction"] = w.invoke(
                        a.value, t.expires, deadline, weight
                    )
                    outcome = "inferred"
                else:
                    raise ValueError("unsupported operation")
            except (OSError, ValueError, TimeoutError):
                return self._failed(t, w, job)
            with self._transaction() as state:
                row = state["jobs"][job]
                if row["state"] not in ("starting", "running"):
                    return {"ok": False, "reason": row["state"]}
                row["state"] = "running"
                self._validate_live(ancestors(state, job, now_ms()))
                require(
                    now_ms() < t.expires and time.monotonic_ns() < deadline,
                    "expired_result",
                )
                self._db.record(
                    state,
                    outcome,
                    t.nonce,
                    result_hash=digest(answer),
                )
                if (
                    not w.alive()
                    or now_ms() >= t.expires
                    or time.monotonic_ns() >= deadline
                ):
                    return {"ok": False, "reason": "expired_result"}
                return {"ok": True, "job": job, **answer}
        finally:
            if isinstance(a, (Compute, Model)):
                w.busy.release()

    def _failed(self, t: Ticket, w: Process, job: str) -> Doc:
        with self._transaction() as state:
            if self._workers.get(job) is not w:
                return {"ok": False, "reason": state["jobs"][job]["state"]}
            reason = "expired" if w.left() <= 0 else "worker_failed"
            self._stop_jobs(state, descendants(state, job), reason, request_id=t.nonce)
            return {"ok": False, "reason": reason}

    def _data(
        self, e: Envelope, state: Doc, a: Write | Model, plan: Plan, data: bytes
    ) -> Doc:
        t = e.ticket
        result: Doc = {"ok": True}
        if isinstance(a, Write):
            state["datasets"][a.dataset] = self._db.blob(data)
            result["version"] = a.content
        else:
            # Deliver only ciphertext. The destination key is pinned by policy.
            key = (
                self._policy.recipients[a.destination]
                if a.destination
                else self._policy.agents[t.actor]
            )
            box = SealedBox(VerifyKey(public_bytes(key)).to_curve25519_public_key())
            encrypted = box.encrypt(self._weights[a.model])
            state["outbox"][t.nonce] = self._db.blob(encrypted)
            result["sealed"] = base64.b64encode(encrypted).decode()

        def live() -> None:
            self._validate_live(plan.chain)
            require(now_ms() < t.expires, "expired_before_commit")

        self._db.record(
            state,
            a.kind,
            t.nonce,
            request=e.model_dump(),
            before_commit=live,
            result_hash=digest(result),
        )
        return result
