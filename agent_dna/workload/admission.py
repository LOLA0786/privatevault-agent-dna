"""The receiver inside the cluster's API server.

Kubernetes asks this gate before it creates or changes a workload in a governed
namespace (a validating admission webhook that fails closed). The caller cannot
skip it: the API server makes the call, whoever sent the request and with
whatever client.

A Job is admitted when ``ReceiverGate`` admits the permit in its annotation for
exactly the parameters the Job stands for. Every other way to start a container
is refused, except the Pods the Job controller makes for an admitted Job.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from agent_dna.authority_v01 import sha256_digest
from agent_dna.receiver.gate import ReceiverDecision, ReceiverGate
from agent_dna.receiver.permit_header import PERMIT_HEADER, decode_permit_header
from agent_dna.wire_serialization_v01 import (
    WIRE_SERIALIZATION_JSON_PARAMETERS_V01,
    serialize_parameters_wire,
)
from agent_dna.workload.enforcement import Enforcement
from agent_dna.workload.job import (
    GRACE_SECONDS,
    PERMIT_ANNOTATION,
    UnboundFieldError,
    read_extension,
    read_job,
)
from agent_dna.workload.network import NetworkKeeper
from agent_dna.workload.store import ADMITTED, RUNNING, WorkloadStore, moment

LAUNCH, EXTEND = "cluster.launch_job", "cluster.extend_job"

# Kubernetes stops a Job at its own deadline, counted from when its controller
# first saw it, and gives it GRACE_SECONDS to exit. The permit must cover both,
# so the work is over before the permit is, even if this gate is not running.
MARGIN_SECONDS = GRACE_SECONDS + 5

_SYSTEM = "system:serviceaccount:kube-system:"
JOB_CONTROLLER = _SYSTEM + "job-controller"
NAMESPACE_CONTROLLER = _SYSTEM + "namespace-controller"
# Parts of Kubernetes that update Jobs and Pods as they run and end.
CONTROLLERS = frozenset(
    _SYSTEM + name
    for name in (
        "job-controller",
        "generic-garbage-collector",
        "namespace-controller",
        "pod-garbage-collector",
        "ttl-after-finished-controller",
    )
)
_METHODS = {"CREATE": "POST", "UPDATE": "PUT", "DELETE": "DELETE", "CONNECT": "POST"}


def launch_path(namespace: str) -> str:
    return f"/apis/batch/v1/namespaces/{namespace}/jobs"


def job_path(namespace: str, name: str) -> str:
    return f"{launch_path(namespace)}/{name}"


@dataclass(frozen=True)
class _Asked:
    """The request being judged, for the checks that run inside the gate."""

    capability: str
    username: str
    parameters: Mapping[str, Any]
    job_uid: str
    authorization: Mapping[str, Any]
    now: datetime


class WorkloadGate:
    """Judges AdmissionReview requests. ``gate`` is a shipped ``ReceiverGate``;
    this class adds its own local checks to it, which can only refuse."""

    def __init__(
        self,
        gate: ReceiverGate,
        store: WorkloadStore,
        network: NetworkKeeper,
        enforcement: Enforcement,
        *,
        identity: str,
        agents: Mapping[str, str],
        budgets: Mapping[str, Mapping[str, Any]],
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.gate, self.store, self.clock = gate, store, clock
        self.network, self.enforcement = network, enforcement
        self.identity = identity
        self.agents, self.budgets = agents, budgets
        self._asked: ContextVar[_Asked | None] = ContextVar("asked", default=None)
        gate.local_checks = (*gate.local_checks, self._check)

    # -------------------------------------------------------------- review

    def review(self, document: Any) -> dict[str, Any]:
        """The answer to one AdmissionReview. Anything unexpected is a no."""
        uid = ""
        try:
            request = document["request"]
            uid = str(request["uid"])
            refusal = self._judge(request)
        except Exception as exc:  # fail closed on anything unexpected
            refusal = f"the gate could not judge this request ({type(exc).__name__})"
        response: dict[str, Any] = {"uid": uid, "allowed": refusal is None}
        if refusal is not None:
            response["status"] = {
                "code": 403,
                "message": f"PrivateVault refused: {refusal}",
            }
        return {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "response": response,
        }

    def _judge(self, request: Mapping[str, Any]) -> str | None:
        if request.get("dryRun"):
            return "a dry run would use the permit, so it is not judged"
        group, resource = request["resource"]["group"], request["resource"]["resource"]
        if (group, resource) == ("batch", "jobs"):
            return self._judge_job(request)
        if (group, resource) == ("", "pods") and self._may_touch_pod(request):
            return None
        if "networkpolic" in resource:  # also those of Calico and Cilium
            if self._may_touch_network(request):
                return None
            return self._refuse(request, "only this gate opens or closes the network")
        if request.get("subResource") in ("portforward", "proxy"):
            return self._refuse(request, "no connection may be made into a workload")
        return self._refuse(request, "only a Job with a permit can start work here")

    def _judge_job(self, request: Mapping[str, Any]) -> str | None:
        system = request["userInfo"]["username"] in CONTROLLERS
        what = (request.get("subResource") or "", request["operation"])
        if what == ("", "CREATE"):
            return self._launch(request)
        if what == ("", "UPDATE"):
            return self._update(request, system=system)
        if what == ("", "DELETE"):
            return self._delete(request, system=system)
        if what == ("status", "UPDATE") and system:
            return None
        return self._refuse(request, "only Kubernetes writes how a Job is doing")

    def _may_touch_pod(self, request: Mapping[str, Any]) -> bool:
        if request.get("subResource"):
            return False
        if request["operation"] == "CREATE":
            return self._is_admitted_pod(request)
        if request["operation"] == "UPDATE":
            return request["userInfo"]["username"] in CONTROLLERS
        return bool(request["operation"] == "DELETE")  # stopping needs no permit

    def _may_touch_network(self, request: Mapping[str, Any]) -> bool:
        username, operation = request["userInfo"]["username"], request["operation"]
        if username == self.identity:
            # The gate makes no policies of other kinds. It takes them out.
            ours = request["resource"]["group"] == "networking.k8s.io"
            return ours or operation != "CREATE"
        return username == NAMESPACE_CONTROLLER and operation == "DELETE"

    # --------------------------------------------------------- the receiver

    def _ask(
        self,
        request: Mapping[str, Any],
        method: str,
        path: str,
        capability: str,
        parameters: Mapping[str, Any],
        now: datetime,
    ) -> ReceiverDecision:
        """Put one action to the receiver gate, as the bytes the permit binds."""
        metadata = request["object"]["metadata"]
        permit = metadata.get("annotations", {}).get(PERMIT_ANNOTATION)
        headers = [("content-type", "application/json")]
        token = self._asked.set(None)
        try:
            if permit is not None:
                headers.append((PERMIT_HEADER, permit))
                try:
                    # Read before it is verified. The checks that use it run
                    # after the gate has verified this same header.
                    self._asked.set(
                        _Asked(
                            capability,
                            request["userInfo"]["username"],
                            parameters,
                            metadata["uid"],
                            decode_permit_header(permit),
                            now,
                        )
                    )
                except ValueError:
                    pass  # the gate refuses it, and the local check would too
            return self.gate.check(
                method=method,
                path=path,
                headers=headers,
                body=serialize_parameters_wire(
                    parameters, serialization=WIRE_SERIALIZATION_JSON_PARAMETERS_V01
                ),
                received_at=now,
            )
        finally:
            self._asked.reset(token)

    def _refuse(self, request: Mapping[str, Any], why: str) -> str:
        """Refuse, with a signed receipt for what was sent."""
        namespace, name = request.get("namespace", ""), request.get("name", "")
        resource = request["resource"]
        prefix = "/api" if not resource["group"] else f"/apis/{resource['group']}"
        path = f"{prefix}/{resource['version']}/namespaces/{namespace}/"
        sub = request.get("subResource")
        if request["operation"] == "CREATE" and not sub:
            name = ""  # a create is sent to the collection
        path += "/".join(part for part in (resource["resource"], name, sub) if part)
        sent = request.get("object") or {}
        permit = (sent.get("metadata", {}).get("annotations") or {}).get(
            PERMIT_ANNOTATION
        )
        decision = self.gate.check(
            method=_METHODS.get(request["operation"], "?"),
            path=path,
            headers=[] if permit is None else [(PERMIT_HEADER, permit)],
            body=json.dumps(sent, sort_keys=True).encode(),
            received_at=self.clock(),
        )
        return f"{decision.reason_code or 'NOT_GOVERNED'}: {why}"

    @staticmethod
    def _said(decision: ReceiverDecision) -> str:
        return f"{decision.reason_code}: {decision.detail}"

    # --------------------------------------------------------------- launch

    def _launch(self, request: Mapping[str, Any]) -> str | None:
        job, now = request["object"], self.clock()
        try:
            parameters = read_job(job, guard=self.network.rules.guard)
        except UnboundFieldError as exc:
            return self._refuse(request, str(exc))
        path = launch_path(parameters["namespace"])
        decision = self._ask(request, "POST", path, LAUNCH, parameters, now)
        ea = decision.authorization
        permit_id = None if ea is None else ea["execution_authorization_id"]
        if decision.admitted and permit_id and decision.receipt:
            self.store.admit(
                permit_id,
                job_uid=job["metadata"]["uid"],
                receipt=sha256_digest(decision.receipt),
            )
            self.network.open(self.store.get(permit_id) or {})
            return None
        # Another copy of this request may hold the claim. Then the workload
        # is that one's, and stays.
        if ea is not None and not self.gate.ledger.is_consumed(
            ea["organisation_id"], ea["execution_authorization_id"]
        ):
            self.store.forget(ea["execution_authorization_id"])
        return self._said(decision)

    def _check(  # noqa: C901 - ordered refusals
        self, action: Mapping[str, Any], dispatch: Mapping[str, Any]
    ) -> str | None:
        """Runs inside the receiver gate, after the permit is verified and
        before it is claimed. May only refuse."""
        asked = self._asked.get()
        if asked is None:
            return "the request did not come through the cluster"
        if action["action"] != asked.capability:
            return f"the permit is for {action['action']}, not {asked.capability}"
        if self.agents.get(asked.username) != action["subject_key_id"]:
            return (
                f"the permit is for {action['subject_key_id']}, and the cluster "
                f"authenticated {asked.username}"
            )
        ea, p = asked.authorization, asked.parameters
        ends = moment(ea["expires_at"])
        if asked.capability == EXTEND:
            workload = self._workload(p["job_uid"], RUNNING, ADMITTED)
            if workload is None:
                return "there is no running workload to extend"
            if workload["agent"] != action["subject_key_id"]:
                return "the workload belongs to another agent"
            if p["deadline_seconds"] > workload["parameters"]["max_runtime_seconds"]:
                return "the deadline is above the approved maximum runtime"
            began = moment(workload["created_at"])
        else:
            began = asked.now
        left = int((ends - began).total_seconds())
        if left < p["deadline_seconds"] + MARGIN_SECONDS:
            return (
                "the workload could outlive its permit: it may run "
                f"{p['deadline_seconds']}s, needs {MARGIN_SECONDS}s to stop, and the "
                f"permit covers {left}s"
            )
        if asked.capability == EXTEND:
            return None
        shut = self.enforcement.refusal(p["namespace"])
        shut = shut or self.network.rules.refusal(p["egress"])
        shut = shut or self.network.problem(p["namespace"])
        if shut:
            return shut
        budget = self.budgets.get(action["subject_key_id"])
        if budget is None:
            return f"no budget is set for {action['subject_key_id']}"
        return self.store.reserve(
            ea, p, job_uid=asked.job_uid, budget=budget, now=asked.now
        )

    # ------------------------------------------------------ update, delete

    def _workload(self, job_uid: str, *states: str) -> dict[str, Any] | None:
        for workload in self.store.open():
            if workload["job_uid"] == job_uid and workload["state"] in states:
                return workload
        return None

    def _update(self, request: Mapping[str, Any], *, system: bool) -> str | None:
        old, new, now = request["oldObject"], request["object"], self.clock()
        if system and old.get("spec") == new.get("spec"):
            return None  # Kubernetes keeps its own finalizers and owners
        try:
            asked = read_extension(old, new)
        except UnboundFieldError as exc:
            return self._refuse(request, str(exc))
        if not asked:
            return None
        path = job_path(asked["namespace"], asked["name"])
        decision = self._ask(request, "PATCH", path, EXTEND, asked, now)
        workload = self._workload(asked["job_uid"], RUNNING, ADMITTED)
        if not decision.admitted:
            return self._said(decision)
        if workload is None or not decision.authorization or not decision.receipt:
            return "the workload ended while its extension was judged"
        self.store.extend(
            workload,
            decision.authorization,
            receipt=sha256_digest(decision.receipt),
            now=now,
        )
        return None

    def _delete(self, request: Mapping[str, Any], *, system: bool) -> str | None:
        """Stopping work needs no permit. Leaving its Pods behind is not that."""
        options = request.get("options") or {}
        orphans = options.get("propagationPolicy") == "Orphan"
        if not system and (orphans or options.get("orphanDependents")):
            return self._refuse(request, "deleting a Job must also stop its Pods")
        return None

    def _is_admitted_pod(self, request: Mapping[str, Any]) -> bool:
        if request["userInfo"]["username"] != JOB_CONTROLLER:
            return False
        owners = request["object"]["metadata"].get("ownerReferences") or []
        return (
            len(owners) == 1
            and owners[0]["kind"] == "Job"
            and self._workload(owners[0]["uid"], ADMITTED, RUNNING) is not None
        )
