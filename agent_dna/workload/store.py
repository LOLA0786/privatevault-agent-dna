"""What was launched, until when, and a signed record of how it ended.

One SQLite file on the gate's host. The gate writes a workload down before the
cluster creates it, so nothing it admitted can run without being known here.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable, Mapping
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from nacl.signing import SigningKey

from agent_dna.authority_v01 import CANONICALIZATION, sha256_digest, sign_document
from agent_dna.key_custody import Ed25519Signer
from agent_dna.multi_org_budget import TwoPhaseBudgetLedger

RECORD_SPEC = "pv-workload-record/0.1-experimental"
GENESIS = "sha256:" + "0" * 64

# Workload states. PENDING: written down, permit not claimed yet.
PENDING, ADMITTED, RUNNING, STOPPING, ENDED = (
    "PENDING",
    "ADMITTED",
    "RUNNING",
    "STOPPING",
    "ENDED",
)
# Record events.
STARTED, EXTENDED, STOPPED = "STARTED", "EXTENDED", "STOPPED"
NODE_SILENT, STRAY_STOPPED = "NODE_SILENT", "STRAY_STOPPED"
NETWORK_RESTORED = "NETWORK_RESTORED"
ENFORCEMENT_OFF, ENFORCEMENT_ON = "ENFORCEMENT_OFF", "ENFORCEMENT_ON"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS workloads (
    permit_id     TEXT PRIMARY KEY,
    agent         TEXT NOT NULL,
    namespace     TEXT NOT NULL,
    name          TEXT NOT NULL,
    parameters    TEXT NOT NULL,
    action_digest TEXT NOT NULL,
    authorization TEXT NOT NULL,
    job_uid       TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    ends_at       TEXT NOT NULL,
    state         TEXT NOT NULL,
    reason        TEXT,
    stop_asked_at TEXT,
    receipt       TEXT,
    reservations  TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_workload_per_name
    ON workloads (namespace, name) WHERE state <> 'ENDED';
CREATE TABLE IF NOT EXISTS workload_pods (
    uid       TEXT PRIMARY KEY,
    permit_id TEXT NOT NULL,
    node      TEXT NOT NULL,
    gone_by   TEXT NOT NULL,
    stopped   INTEGER NOT NULL DEFAULT 0,
    lost_at   TEXT,
    heard     TEXT,
    silent    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS enforcement_gaps (
    reason    TEXT NOT NULL,
    namespace TEXT NOT NULL,
    PRIMARY KEY (reason, namespace)
);
CREATE TABLE IF NOT EXISTS workload_records (
    sequence INTEGER PRIMARY KEY,
    digest   TEXT NOT NULL,
    record   TEXT NOT NULL
);
"""


def stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def moment(text: str) -> datetime:
    return datetime.fromisoformat(text)


def cost(parameters: Mapping[str, Any]) -> dict[str, int]:
    """What the approved maximum uses, in core-seconds and GPU-seconds."""
    pods, seconds = parameters["parallelism"], parameters["max_runtime_seconds"]
    used = {
        "core_seconds": -(-pods * parameters["cpu_millis"] * seconds // 1000),
        "gpu_seconds": pods * parameters["gpus"] * seconds,
    }
    return {resource: amount for resource, amount in used.items() if amount}


class WorkloadStore:
    def __init__(
        self,
        path: str | Path,
        *,
        receiver_id: str,
        signing_key: SigningKey | Ed25519Signer,
        key_id: str,
    ) -> None:
        self.receiver_id, self.key_id = receiver_id, key_id
        self._signing_key = signing_key
        self._lock = threading.RLock()
        self._db = sqlite3.connect(
            str(path), isolation_level=None, check_same_thread=False
        )
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(_SCHEMA)
        self._budget = TwoPhaseBudgetLedger(self._db)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ----------------------------------------------------------- workloads

    def open(self) -> list[dict[str, Any]]:
        with self._lock, closing(self._db.cursor()) as cur:
            rows = cur.execute(
                "SELECT * FROM workloads WHERE state <> ? ORDER BY created_at", (ENDED,)
            ).fetchall()
        return [self._row(row) for row in rows]

    def get(self, permit_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM workloads WHERE permit_id = ?", (permit_id,)
            ).fetchone()
        return None if row is None else self._row(row)

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        found = dict(row)
        for field in ("parameters", "reservations", "authorization"):
            found[field] = json.loads(found[field])
        return found

    def reserve(
        self,
        authorization: Mapping[str, Any],
        parameters: Mapping[str, Any],
        *,
        job_uid: str,
        budget: Mapping[str, Any],
        now: datetime,
    ) -> str | None:
        """Write the workload down and hold its budget. A refusal, or None.

        A permit already written down is left alone: the gate's single-use
        claim is what decides between two uses of it."""
        permit_id = authorization["execution_authorization_id"]
        agent = authorization["action"]["subject_key_id"]
        with self._lock:
            if self.get(permit_id) is not None:
                return None
            for other in self.open():
                if (other["namespace"], other["name"]) == (
                    parameters["namespace"],
                    parameters["name"],
                ):
                    return "a workload with this name has not ended yet"
            held: list[str] = []
            for resource, amount in cost(parameters).items():
                limit = budget.get(resource, 0)
                refusal = f"{amount} {resource} is over the budget of {limit}"
                if limit:
                    hold = f"{permit_id}:{resource}:{uuid4().hex}"
                    result = self._budget.reserve(
                        decision_id=hold,
                        link_hash=f"{agent}:{budget['period']}:{resource}",
                        budget=limit,
                        amount=amount,
                    )
                    if result.ok:
                        held.append(hold)
                        continue
                    used = (result.reserved + result.committed) // 100
                    refusal = (
                        f"{result.reason}: {amount} {resource} asked, "
                        f"{used} of {limit} already used"
                    )
                self._settle(held, "release")
                return refusal
            self._db.execute(
                "INSERT INTO workloads VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,NULL,NULL,?)",
                (
                    permit_id,
                    agent,
                    parameters["namespace"],
                    parameters["name"],
                    json.dumps(dict(parameters)),
                    authorization["action_digest"],
                    json.dumps(dict(authorization)),
                    job_uid,
                    stamp(now),
                    authorization["expires_at"],
                    PENDING,
                    json.dumps(held),
                ),
            )
        return None

    def admit(self, permit_id: str, *, job_uid: str, receipt: str) -> None:
        with self._lock:
            changed = self._db.execute(
                "UPDATE workloads SET state = ?, job_uid = ?, receipt = ? "
                "WHERE permit_id = ? AND state = ?",
                (ADMITTED, job_uid, receipt, permit_id, PENDING),
            )
            if changed.rowcount != 1:
                raise RuntimeError("an admitted workload was not written down")

    def forget(self, permit_id: str) -> None:
        """Drop a workload whose permit was never claimed."""
        with self._lock:
            row = self.get(permit_id)
            if row is not None and row["state"] == PENDING:
                self._settle(row["reservations"], "release")
                self._db.execute(
                    "DELETE FROM workloads WHERE permit_id = ?", (permit_id,)
                )

    def started(self, workload: Mapping[str, Any], now: datetime) -> None:
        with self._lock:
            self._set(workload["permit_id"], state=RUNNING)
            self._record(STARTED, None, workload, now)

    def extend(
        self,
        workload: Mapping[str, Any],
        authorization: Mapping[str, Any],
        *,
        receipt: str,
        now: datetime,
    ) -> None:
        """The workload now lives as long as this newer permit."""
        with self._lock:
            self._set(
                workload["permit_id"],
                ends_at=authorization["expires_at"],
                authorization=json.dumps(dict(authorization)),
            )
            self._record(
                EXTENDED,
                None,
                dict(workload)
                | {
                    "permit_id": authorization["execution_authorization_id"],
                    "action_digest": authorization["action_digest"],
                    "receipt": receipt,
                    "ends_at": authorization["expires_at"],
                },
                now,
            )

    def stopping(
        self, workload: Mapping[str, Any], reason: str, now: datetime
    ) -> dict[str, Any]:
        with self._lock:
            self._set(
                workload["permit_id"],
                state=STOPPING,
                reason=reason,
                stop_asked_at=stamp(now),
            )
            return self.get(workload["permit_id"]) or {}

    def ended(
        self,
        workload: Mapping[str, Any],
        reason: str,
        now: datetime,
        *,
        cluster_ended_at: str | None = None,
    ) -> None:
        """Nothing of the workload is left in the cluster. Its whole approved
        maximum is charged, however long it ran. ``now`` is when this gate saw
        that; ``cluster_ended_at`` is what the cluster says about it."""
        with self._lock:
            self._set(workload["permit_id"], state=ENDED, reason=reason)
            self._db.execute(
                "DELETE FROM workload_pods WHERE permit_id = ?",
                (workload["permit_id"],),
            )
            self._settle(workload["reservations"], "commit")
            about = dict(workload) | {"cluster_ended_at": cluster_ended_at}
            self._record(STOPPED, reason, about, now)

    def node_silent(self, workload: Mapping[str, Any], now: datetime) -> None:
        """What follows is an end that no node confirmed."""
        self._record(NODE_SILENT, None, workload, now)

    # ---------------------------------------------------------------- pods

    def pod_seen(
        self, workload: Mapping[str, Any], uid: str, node: str, gone_by: datetime
    ) -> None:
        """A node has this Pod. ``gone_by`` is when it will have stopped it even
        if nobody can reach it."""
        with self._lock:
            self._db.execute(
                "INSERT OR IGNORE INTO workload_pods (uid, permit_id, node, gone_by) "
                "VALUES (?,?,?,?)",
                (uid, workload["permit_id"], node, stamp(gone_by)),
            )

    def pods(self, permit_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM workload_pods WHERE permit_id = ?", (permit_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def pod_stopped(self, uid: str) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE workload_pods SET stopped = 1 WHERE uid = ?", (uid,)
            )

    def pod_lost(self, uid: str, now: datetime, *, heard: str, silent: bool) -> None:
        """It left the list and its node had not said that it stopped. ``heard``
        is the node's last sign of life by then."""
        with self._lock:
            self._db.execute(
                "UPDATE workload_pods SET lost_at = ?, heard = ?, silent = ? "
                "WHERE uid = ?",
                (stamp(now), heard, int(silent), uid),
            )

    def _set(self, permit_id: str, **values: str) -> None:
        names = ", ".join(f"{name} = ?" for name in values)
        self._db.execute(
            f"UPDATE workloads SET {names} WHERE permit_id = ?",  # noqa: S608 - fixed names
            (*values.values(), permit_id),
        )

    def _settle(self, reservations: list[str], how: str) -> None:
        for hold in reservations:
            getattr(self._budget, how)(decision_id=hold, receipt_id=f"end:{hold}")

    # ------------------------------------------------------------- records

    def stray_stopped(
        self, kind: str, namespace: str, name: str, uid: str, now: datetime
    ) -> None:
        """Something that ran with no permit, found and stopped."""
        self._record(
            STRAY_STOPPED,
            "NO_PERMIT",
            {"namespace": namespace, "name": f"{kind}/{name}", "job_uid": uid},
            now,
        )

    def network_restored(
        self, reason: str, namespace: str, name: str, uid: str, now: datetime
    ) -> None:
        about = {"namespace": namespace, "name": name}
        self._record(NETWORK_RESTORED, reason, about | {"job_uid": uid}, now)

    def enforcement(self, gaps: Iterable[tuple[str, str]], now: datetime) -> None:
        """Record what stopped or started to hold since the last call. ``gaps``
        is all that does not hold now: a reason, and a namespace or nothing."""
        current = set(gaps)
        with self._lock:
            rows = self._db.execute("SELECT reason, namespace FROM enforcement_gaps")
            known = {(row["reason"], row["namespace"]) for row in rows.fetchall()}
            for event, changed, sql in (
                (
                    ENFORCEMENT_OFF,
                    current - known,
                    "INSERT INTO enforcement_gaps VALUES (?,?)",
                ),
                (
                    ENFORCEMENT_ON,
                    known - current,
                    "DELETE FROM enforcement_gaps WHERE reason = ? AND namespace = ?",
                ),
            ):
                for reason, namespace in sorted(changed):
                    self._db.execute(sql, (reason, namespace))
                    about = {"namespace": namespace, "name": "", "job_uid": ""}
                    self._record(event, reason, about, now)

    def _record(
        self, event: str, reason: str | None, about: Mapping[str, Any], now: datetime
    ) -> None:
        with self._lock:
            last = self._db.execute(
                "SELECT sequence, digest FROM workload_records "
                "ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            record = sign_document(
                {
                    "spec": RECORD_SPEC,
                    "canonicalization": CANONICALIZATION,
                    "receiver_id": self.receiver_id,
                    "sequence": 1 if last is None else last["sequence"] + 1,
                    "previous_record_digest": GENESIS
                    if last is None
                    else last["digest"],
                    "recorded_at": stamp(now),
                    "event": event,
                    "reason": reason,
                    "namespace": about["namespace"],
                    "name": about["name"],
                    "job_uid": about["job_uid"],
                    "execution_authorization_id": about.get("permit_id"),
                    "action_digest": about.get("action_digest"),
                    "admission_receipt_digest": about.get("receipt"),
                    "permit_expires_at": about.get("ends_at"),
                    "stop_asked_at": about.get("stop_asked_at"),
                    "cluster_ended_at": about.get("cluster_ended_at"),
                    "record_key_id": self.key_id,
                },
                self._signing_key,
                signature_field="signature",
            )
            self._db.execute(
                "INSERT INTO workload_records VALUES (?,?,?)",
                (
                    record["sequence"],
                    sha256_digest(record),
                    json.dumps(record, sort_keys=True),
                ),
            )

    def records(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT record FROM workload_records ORDER BY sequence"
            ).fetchall()
        return [json.loads(row["record"]) for row in rows]
