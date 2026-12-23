"""Stops work whose permission has ended, and work that never had any.

``tick`` compares the cluster with what the gate admitted and acts on the
difference. It is safe to run it at any time and after any interruption. A
workload is recorded as stopped when none of its Pods are left, not when a stop
was asked for.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from typing import Any

from agent_dna.receiver.gate import ReceiverGate
from agent_dna.revocation_list import RECEIVER_PERMIT_REVOKED
from agent_dna.workload.job import GRACE_SECONDS
from agent_dna.workload.kube import Cluster
from agent_dna.workload.network import NetworkKeeper
from agent_dna.workload.store import (
    ADMITTED,
    PENDING,
    RUNNING,
    WorkloadStore,
    moment,
)

log = logging.getLogger("privatevault.workload")

# How long the cluster may take to create a Job after the gate admitted it.
CREATE_WITHIN = timedelta(seconds=30)

COMPLETED = "COMPLETED"
FAILED = "FAILED"
DEADLINE = "RUNTIME_LIMIT"
EXPIRED = "PERMIT_EXPIRED"
REVOKED = "PERMIT_REVOKED"
DELETED = "DELETED"
# Admitted, and no round of the reaper saw it. It may have failed to be created,
# or have come and gone between two rounds, so it is charged like the others.
NOT_SEEN = "NOT_SEEN"
# The guard gave up: the cluster does not enforce network policies.
NETWORK_OPEN = "NETWORK_OPEN"


def _alive(pod: Mapping[str, Any]) -> bool:
    return pod.get("status", {}).get("phase") not in ("Succeeded", "Failed")


def _ended_at(job: Mapping[str, Any] | None) -> str | None:
    """When the cluster says the Job ended."""
    for condition in (job or {}).get("status", {}).get("conditions") or []:
        if condition["type"] in ("Complete", "Failed"):
            return condition.get("lastTransitionTime")
    return None


def _finished(job: Mapping[str, Any]) -> str | None:
    for condition in job.get("status", {}).get("conditions") or []:
        if condition.get("status") != "True":
            continue
        if condition["type"] == "Complete":
            return COMPLETED
        if condition["type"] == "Failed":
            late = condition.get("reason") == "DeadlineExceeded"
            return DEADLINE if late else FAILED
    return None


def _guard_failed(pod: Mapping[str, Any]) -> bool:
    guards = pod.get("status", {}).get("initContainerStatuses") or []
    ends = [guard.get("state", {}).get("terminated") or {} for guard in guards]
    return any(end.get("reason") == "Error" for end in ends)


def _job_of(pod: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """The uid and name of the Job a Pod came from. The label stays when the
    owner has been taken off."""
    metadata = pod["metadata"]
    for owner in metadata.get("ownerReferences") or []:
        if owner.get("kind") == "Job":
            return owner["uid"], owner["name"]
    labels = metadata.get("labels") or {}
    return (
        labels.get("batch.kubernetes.io/controller-uid"),
        labels.get("batch.kubernetes.io/job-name"),
    )


class Reaper:
    def __init__(
        self,
        gate: ReceiverGate,
        store: WorkloadStore,
        cluster: Cluster,
        network: NetworkKeeper,
        namespaces: Iterable[str],
    ) -> None:
        self.gate, self.store, self.cluster = gate, store, cluster
        self.network = network
        self.namespaces = tuple(namespaces)
        self._strays: dict[str, tuple[str, str, str]] = {}

    def tick(self, now: datetime) -> None:
        # The cluster is read first and the store after it. The gate writes a
        # workload down before the cluster has it, so an admitted one that shows
        # in this list is always in the store, and is never taken for a stray.
        for namespace in self.namespaces:
            try:
                self.network.tick(namespace, now)
            except Exception as exc:  # work is stopped all the same
                log.warning("the network of %s: %s", namespace, exc)
            jobs = {j["metadata"]["uid"]: j for j in self.cluster.jobs(namespace)}
            every_pod = self.cluster.pods(namespace)
            pods = [pod for pod in every_pod if _alive(pod)]
            workloads = [w for w in self.store.open() if w["namespace"] == namespace]
            for workload in workloads:
                mine = [p for p in every_pod if _job_of(p)[0] == workload["job_uid"]]
                job = jobs.get(workload["job_uid"])
                self._follow(workload, job, mine, now)
            self._stop_strays(namespace, workloads, jobs, pods, now)

    # ---------------------------------------------------------- one workload

    def _follow(
        self,
        workload: dict[str, Any],
        job: Mapping[str, Any] | None,
        every_pod: list[dict[str, Any]],
        now: datetime,
    ) -> None:
        pods = [pod for pod in every_pod if _alive(pod)]
        if workload["state"] in (PENDING, ADMITTED) and job is None and not pods:
            self._not_created(workload, now)
            return
        if workload["state"] == PENDING:
            return  # the gate is still answering
        if workload["state"] == ADMITTED:
            self.store.started(workload, now)
            workload["state"] = RUNNING
        if workload["state"] == RUNNING:
            reason = self._over(workload, job, now)
            if reason is None:
                return
            if reason == FAILED and any(_guard_failed(pod) for pod in every_pod):
                reason = NETWORK_OPEN
            workload = self.store.stopping(workload, reason, now)
        self._stop(workload, job, pods, now)

    def _stop(
        self,
        workload: dict[str, Any],
        job: Mapping[str, Any] | None,
        pods: list[dict[str, Any]],
        now: datetime,
    ) -> None:
        running = job is not None and _finished(job) is None
        if job is not None and running:
            self._delete_job(job)
        for pod in pods:
            self._delete_pod(pod)
        if not pods and not running:
            self.store.ended(
                workload, workload["reason"], now, cluster_ended_at=_ended_at(job)
            )

    def _not_created(self, workload: dict[str, Any], now: datetime) -> None:
        since = moment(workload["created_at"])
        if now - since < CREATE_WITHIN:
            return
        ea = workload["authorization"]
        if workload["state"] == PENDING and not self.gate.ledger.is_consumed(
            ea["organisation_id"], ea["execution_authorization_id"]
        ):
            self.store.forget(workload["permit_id"])
        else:
            self.store.ended(workload, NOT_SEEN, now)

    def _over(
        self, workload: Mapping[str, Any], job: Mapping[str, Any] | None, now: datetime
    ) -> str | None:
        """Why this running workload is over, or None while it is not."""
        if job is None:
            return DELETED
        finished = _finished(job)
        if finished:
            return finished
        ends = moment(workload["ends_at"])
        if now >= ends - timedelta(seconds=GRACE_SECONDS):
            return EXPIRED  # asked early enough to be gone when it expires
        latest = workload["authorization"]
        first = latest | {"execution_authorization_id": workload["permit_id"]}
        for permit in (latest, first):
            # A list that is too old stops new work, not running work: a permit
            # that nobody renews ends it within minutes anyway.
            refusal = self.gate.revocations and self.gate.revocations.refusal(
                permit, now=now
            )
            if refusal and refusal[0] == RECEIVER_PERMIT_REVOKED:
                return REVOKED
        return None

    # -------------------------------------------------------------- strays

    def _stop_strays(
        self,
        namespace: str,
        workloads: list[dict[str, Any]],
        jobs: Mapping[str, Mapping[str, Any]],
        pods: list[dict[str, Any]],
        now: datetime,
    ) -> None:
        """Work with no admitted workload behind it: started while the gate was
        not asked, or left behind."""
        known = {w["job_uid"] for w in [*workloads, *self.store.open()]}
        seen: dict[str, tuple[str, str, str]] = {}
        for uid, job in jobs.items():
            if uid not in known and _finished(job) is None:
                seen[uid] = ("job", namespace, job["metadata"]["name"])
                self._delete_job(job)
        for pod in pods:
            if _job_of(pod)[0] not in known:
                uid = pod["metadata"]["uid"]
                seen[uid] = ("pod", namespace, pod["metadata"]["name"])
                self._delete_pod(pod)
        for uid, (kind, where, name) in list(self._strays.items()):
            if where == namespace and uid not in seen:
                self.store.stray_stopped(kind, where, name, uid, now)
                del self._strays[uid]
        self._strays |= seen

    def _delete_job(self, job: Mapping[str, Any]) -> None:
        metadata = job["metadata"]
        if not metadata.get("deletionTimestamp"):
            self.cluster.delete_job(
                metadata["namespace"], metadata["name"], metadata["uid"]
            )

    def _delete_pod(self, pod: Mapping[str, Any]) -> None:
        metadata = pod["metadata"]
        if not metadata.get("deletionTimestamp"):
            self.cluster.delete_pod(
                metadata["namespace"], metadata["name"], metadata["uid"]
            )
