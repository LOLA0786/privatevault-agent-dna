"""Checkpoints on a schedule, made by the log service itself (ADR 0056).

With ``PV_CHECKPOINT_EVERY=1`` the API sequences what has arrived and signs a
version 2 checkpoint every second, or as soon as
``PV_CHECKPOINT_EVERY_RECORDS`` records (default 1000) are waiting, whichever
comes first. With ``PV_RECEIPT_PQ_SIGNING_KEY`` set the signature is hybrid,
Ed25519 and ML-DSA-65. The newest one is served at
``GET /v1/audit/checkpoint/latest``; ``python -m agent_dna.publisher --latest``
takes it to witnesses and create-only storage. Every decision is then under
an ML-DSA signature that someone else holds within about the interval.

It runs beside the request path, never in it. A round costs one leaf hash and
about one node hash per new record (``agent_dna.log_tree``), then one
signature, whatever the size of the log. A round that fails (a signing outage,
the database briefly away) is logged and counted and the next one tries
again: checkpoints are evidence, not authorization, so decisions do not stop
for them, and the failure shows in ``GET /v1/runtime``.

Several instances on one PostgreSQL each run it; the sequencing lock keeps
the tree single, a round finding a checkpoint younger than most of the
interval skips signing, and the store keeps only checkpoints larger than
the largest it holds.
"""

from __future__ import annotations

import logging
import math
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from . import log_tree
from .checkpoint import assemble_checkpoint

EVERY_ENV = "PV_CHECKPOINT_EVERY"
EVERY_RECORDS_ENV = "PV_CHECKPOINT_EVERY_RECORDS"
DEFAULT_EVERY_RECORDS = 1000
KEEP = 100  # newest scheduled checkpoints kept; history lives in the sinks
POLL_SECONDS = 0.1

_log = logging.getLogger("agent_dna.checkpointer")


@dataclass(frozen=True)
class Schedule:
    every: float  # seconds between checkpoints
    every_records: int  # records waiting that trigger one early; 0 = never


def schedule_from_env(env: Mapping[str, str]) -> Schedule | None:
    """``PV_CHECKPOINT_EVERY`` (seconds) and ``PV_CHECKPOINT_EVERY_RECORDS``.
    Unset or 0 turns scheduled checkpoints off. A value that is not a plain
    number in range refuses, so a typo cannot quietly turn them off."""
    raw = env.get(EVERY_ENV, "").strip()
    if raw in ("", "0"):
        return None
    try:
        every = float(raw)
    except ValueError:
        raise ValueError(
            f"{EVERY_ENV} must be a number of seconds, not {raw!r}"
        ) from None
    if not math.isfinite(every) or not 0.1 <= every <= 86400:
        raise ValueError(
            f"{EVERY_ENV} must be between 0.1 and 86400 seconds, not {raw}"
        )
    raw_records = env.get(EVERY_RECORDS_ENV, "").strip() or str(DEFAULT_EVERY_RECORDS)
    if not raw_records.isdigit():
        raise ValueError(
            f"{EVERY_RECORDS_ENV} must be a whole number, not {raw_records!r}"
        )
    return Schedule(every=every, every_records=int(raw_records))


def describe(schedule: Schedule | None, signer: Any) -> tuple[str, str]:
    """(status, detail) for the composition manifest."""
    if schedule is None:
        return (
            "not_configured",
            "checkpoints are made only when GET /v1/audit/checkpoint is called; "
            f"{EVERY_ENV}=1 makes one every second, so every decision is under a "
            "signed checkpoint within about a second (ADR 0056)",
        )
    if signer is None:
        signature = "unsigned (no receipt signing key)"
    elif getattr(signer, "pq_signer", None) is not None:
        signature = "signed hybrid Ed25519 + ML-DSA-65"
    else:
        signature = "signed Ed25519 only (PV_RECEIPT_PQ_SIGNING_KEY adds ML-DSA-65)"
    trigger = (
        f" or when {schedule.every_records} records wait"
        if schedule.every_records
        else ""
    )
    return (
        "attached",
        f"a version 2 checkpoint every {schedule.every:g} s{trigger}, {signature}; "
        "served at GET /v1/audit/checkpoint/latest for the publisher (ADR 0056)",
    )


class Checkpointer:
    """The scheduled rounds, on one background thread."""

    def __init__(
        self,
        store: Any,
        signer: Any,
        schedule: Schedule,
        *,
        origin: str | None = None,
        clock: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
        poll: float = POLL_SECONDS,
    ) -> None:
        self.store = store
        self.signer = signer
        self.schedule = schedule
        self.origin = origin
        self._clock = clock
        self._wall = wall
        self._poll = poll
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.rounds = 0
        self.made = 0
        self.failures = 0
        self.last_error: str | None = None
        self.last_checkpoint: dict[str, Any] | None = None

    # ---- one round -----------------------------------------------------------

    def tick(self) -> dict[str, Any] | None:
        """Sequence what has arrived; sign and keep a checkpoint if the tree
        grew. Returns the checkpoint made, or None."""
        state = log_tree.sequence(self.store)
        if state.size == 0:
            return None  # an empty log has nothing to commit to
        latest = self.store.log_latest_checkpoint()
        if latest is not None:
            if latest["record_count"] >= state.size:
                return None  # nothing new since the last one
            young = (
                self._wall() - float(latest["created_at"]) < 0.9 * self.schedule.every
            )
            waiting = state.size - int(latest["record_count"])
            if young and not (
                self.schedule.every_records and waiting >= self.schedule.every_records
            ):
                return None  # another instance made one moments ago
        checkpoint = assemble_checkpoint(
            state.tally,
            root_hash=state.root(),
            signer=self.signer,
            now=self._wall(),
            version=2,
            origin=self.origin,
        )
        if not self.store.log_store_checkpoint(checkpoint, keep=KEEP):
            return None  # a larger one was kept meanwhile
        return checkpoint

    # ---- the thread ------------------------------------------------------------

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("the checkpointer is already running")
        self._thread = threading.Thread(
            target=self._run, name="pv-checkpointer", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
            self._thread = None

    def _due(self, next_at: float) -> bool:
        if self._clock() >= next_at:
            return True
        if not self.schedule.every_records:
            return False
        return bool(self.store.log_pending_count() >= self.schedule.every_records)

    def _run(self) -> None:
        next_at = self._clock() + self.schedule.every
        while not self._stop.wait(self._poll):
            try:
                if not self._due(next_at):
                    continue
                made = self.tick()
            except Exception as exc:  # evidence, not authorization: retry next round
                with self._lock:
                    self.rounds += 1
                    self.failures += 1
                    first = self.last_error is None
                    self.last_error = f"{type(exc).__name__}: {exc}"
                if first or self.failures % 60 == 0:
                    _log.warning(
                        "checkpoint round failed (%d so far): %s", self.failures, exc
                    )
            else:
                with self._lock:
                    self.rounds += 1
                    if made is not None:
                        self.made += 1
                        self.last_checkpoint = made
                        self.last_error = None
            next_at = self._clock() + self.schedule.every

    def status(self) -> dict[str, Any]:
        with self._lock:
            last = self.last_checkpoint
            return {
                "every_seconds": self.schedule.every,
                "every_records": self.schedule.every_records,
                "rounds": self.rounds,
                "made": self.made,
                "failures": self.failures,
                "last_error": self.last_error,
                "last_record_count": None if last is None else last["record_count"],
                "last_created_at": None if last is None else last["created_at"],
            }
