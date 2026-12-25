"""A workload gate with a test issuer, and a cluster that is a Python object.

The admission reviews are what Kubernetes 1.33 sends for the same request: the
Job as received, plus the metadata, labels and selector the API server adds.
The real cluster is in ``proof/workload_gate``.
"""

from __future__ import annotations

import atexit
import copy
import functools
import ipaddress
import itertools
import socket
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from nacl.signing import SigningKey

from agent_dna.authority_v01 import (
    CANONICALIZATION,
    TRUST_SPEC,
    encode_public_key,
    sha256_digest,
)
from agent_dna.execution_v01 import (
    EXECUTION_AUTHORIZATION_SPEC,
    sha256_bytes_digest,
    sign_execution_authorization,
)
from agent_dna.receiver.gate import ReceiverGate
from agent_dna.receiver.ledger import ReceiverLedger
from agent_dna.receiver.permit_header import encode_permit_header
from agent_dna.revocation_list import RevocationListCache, build_revocation_list
from agent_dna.wire_serialization_v01 import serialize_parameters_wire
from agent_dna.workload.admission import (
    EXTEND,
    JOB_CONTROLLER,
    LAUNCH,
    WorkloadGate,
    job_path,
    launch_path,
)
from agent_dna.workload.canary import canary_listener
from agent_dna.workload.enforcement import Enforcement, read_webhook
from agent_dna.workload.job import GRACE_SECONDS, Canary, Guard, job_manifest
from agent_dna.workload.kube import PluginPolicy
from agent_dna.workload.network import (
    NetworkKeeper,
    NetworkRules,
    deny_policy,
)
from agent_dna.workload.reaper import Reaper
from agent_dna.workload.store import WorkloadStore

ORG = "lab.example"
RECEIVER = "cluster.lab.example"
CLUSTER = "https://kubernetes.lab.example"
AGENT, USER = "research-agent", "system:serviceaccount:agents:research"
OTHER, OTHER_USER = "other-agent", "system:serviceaccount:agents:other"
IMAGE = "registry.example/train@sha256:" + "ab" * 32
JSON = "pv-json-parameters/0.1"
GATE = "system:serviceaccount:privatevault-system:workload-gate"
STORE = {"host": "store.example", "ip": "10.1.2.3", "port": 443}


@functools.cache
def canary_port() -> int:
    """One listener for the whole test run."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
    listener = canary_listener("127.0.0.1", port)
    listener.__enter__()
    atexit.register(listener.__exit__, None, None, None)
    return port


GUARD = Guard(
    "registry.example/guard@sha256:" + "cd" * 32, (Canary("127.0.0.1", canary_port()),)
)
WEBHOOK = read_webhook(Path(__file__).parents[2] / "deploy/workload-gate/webhook.yaml")
RULES = NetworkRules(GUARD, (ipaddress.IPv4Network("10.43.0.0/16"),))
T0 = datetime(2026, 12, 23, 10, 0, 0, tzinfo=UTC)


def parameters(**changes: Any) -> dict[str, Any]:
    return {
        "namespace": "research",
        "name": "train-1",
        "image": IMAGE,
        "command": ["python", "train.py"],
        "parallelism": 2,
        "cpu_millis": 500,
        "memory_mib": 1024,
        "gpus": 0,
        "egress": [],
        "deadline_seconds": 60,
        "max_runtime_seconds": 600,
    } | changes


class Revoked:
    def __init__(self) -> None:
        self.rows: list[tuple[str, str]] = []

    def revocation_rows(self) -> tuple[list[tuple[str, str]], dict[str, str]]:
        return self.rows, {}


class FakeCluster:
    """Holds Jobs and Pods. A deleted Pod stays until ``exit`` is called."""

    def __init__(self) -> None:
        self.job_list: dict[str, dict[str, Any]] = {}
        self.pod_list: dict[str, dict[str, Any]] = {}
        self.policy_list: dict[str, dict[str, Any]] = {}
        self.plugin_list: list[PluginPolicy] = []
        # Each node's last sign of life. The test moves it on.
        self.heard: dict[str, str] = {}
        self.hook: dict[str, Any] | None = copy.deepcopy(WEBHOOK)
        self.namespace_labels = {"privatevault.io/governed": "true"}
        self.graces: list[int] = []

    def jobs(self, namespace: str) -> list[dict[str, Any]]:
        return copy.deepcopy(list(self.job_list.values()))

    def pods(self, namespace: str) -> list[dict[str, Any]]:
        return copy.deepcopy(list(self.pod_list.values()))

    def delete_job(self, namespace: str, name: str, uid: str) -> None:
        self.job_list.pop(uid, None)

    def webhook(self, name: str) -> dict[str, Any] | None:
        assert name == WEBHOOK["metadata"]["name"]
        return copy.deepcopy(self.hook)

    def labels(self, namespace: str) -> dict[str, str]:
        return dict(self.namespace_labels)

    def delete_pod(
        self, namespace: str, name: str, uid: str, *, grace: int = GRACE_SECONDS
    ) -> None:
        self.graces.append(grace)
        self.pod_list[uid]["metadata"]["deletionTimestamp"] = "now"

    def node_heard(self, node: str) -> str:
        return self.heard.get(node, "")

    def policies(self, namespace: str) -> list[dict[str, Any]]:
        return copy.deepcopy(list(self.policy_list.values()))

    def write_policy(self, policy: dict[str, Any], *, replace: bool) -> None:
        name = policy["metadata"]["name"]
        assert replace == (name in self.policy_list)
        uid = {"uid": str(uuid.uuid4())}
        self.policy_list[name] = policy | {"metadata": policy["metadata"] | uid}

    def delete_policy(self, policy: Mapping[str, Any]) -> None:
        about = policy["metadata"]
        assert self.policy_list[about["name"]]["metadata"]["uid"] == about["uid"]
        del self.policy_list[about["name"]]

    def plugin_policies(self, namespace: str) -> list[PluginPolicy]:
        return list(self.plugin_list)

    def delete_plugin_policy(self, policy: PluginPolicy) -> None:
        self.plugin_list.remove(policy)

    def exit(self) -> None:
        """The node confirms that deleted Pods have stopped."""
        self.pod_list = {
            uid: pod
            for uid, pod in self.pod_list.items()
            if "deletionTimestamp" not in pod["metadata"]
        }


class Lab:
    def __init__(self, folder: Path, **budget: int) -> None:
        self.now, self.folder = T0, folder
        self.key, self.receipt_key = SigningKey.generate(), SigningKey.generate()
        self.bundle = {
            "spec": TRUST_SPEC,
            "canonicalization": CANONICALIZATION,
            "organisation_id": ORG,
            "bundle_version": 1,
            "pinned_at": "2026-01-01T00:00:00Z",
            "keys": [
                {
                    "key_id": "issuer",
                    "principal": f"runtime@{ORG}",
                    "algorithm": "ed25519",
                    "public_key": encode_public_key(self.key),
                    "usages": ["execution_authorization_signer"],
                }
            ],
        }
        self.revoked, self.revocations = Revoked(), RevocationListCache(self.bundle)
        self.publish()
        self.budget = {"period": "2026-12", "core_seconds": 100_000} | budget
        self.cluster, self._serial = FakeCluster(), itertools.count(1)
        self.cluster.write_policy(deny_policy("research"), replace=False)
        self.start()

    def start(self) -> None:
        """Also a restart: everything comes back from the same files."""
        self.gate = ReceiverGate(
            receiver_id=RECEIVER,
            destinations=frozenset({CLUSTER}),
            trust_bundle=self.bundle,
            ledger=ReceiverLedger(self.folder / "receipts.db"),
            receipt_signing_key=self.receipt_key,
            receipt_key_id="gate-01",
            revocations=self.revocations,
        )
        self.store = WorkloadStore(
            self.folder / "workloads.db",
            receiver_id=RECEIVER,
            signing_key=self.receipt_key,
            key_id="gate-01",
        )
        self.network = NetworkKeeper(self.store, self.cluster, RULES)
        self.enforcement = Enforcement(
            self.store,
            self.cluster,
            self.network,
            webhook=WEBHOOK,
            namespaces=["research"],
        )
        self.enforcement.tick(self.now)
        self.admission = WorkloadGate(
            self.gate,
            self.store,
            self.network,
            self.enforcement,
            identity=GATE,
            agents={USER: AGENT, OTHER_USER: OTHER},
            budgets={AGENT: self.budget},
            clock=lambda: self.now,
        )
        self.reaper = Reaper(
            self.gate, self.store, self.cluster, self.network, ["research"]
        )

    def publish(self, *rows: tuple[str, str]) -> None:
        self.revoked.rows.extend(rows)
        self.revocations.update(
            build_revocation_list(
                self.revoked,
                organisation_id=ORG,
                signing_key=self.key,
                signer_key_id="issuer",
                validity=timedelta(hours=1),
                now=self.now,
            ),
            now=self.now,
        )

    def later(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)

    # -------------------------------------------------------------- permits

    def permit(
        self,
        p: dict[str, Any],
        *,
        capability: str = LAUNCH,
        operation: str | None = None,
        agent: str = AGENT,
        seconds: int = 120,
        key: SigningKey | None = None,
        **dispatch: str,
    ) -> dict[str, Any]:
        wire = serialize_parameters_wire(p, serialization=JSON)
        action = {
            "subject_principal": f"{agent}@{ORG}",
            "subject_key_id": agent,
            "action": capability,
            "resource": f"namespace:{p['namespace']}",
            "parameters": p,
        }
        same = sha256_digest({"test": 1})
        stamp = "%Y-%m-%dT%H:%M:%SZ"
        return sign_execution_authorization(
            {
                "spec": EXECUTION_AUTHORIZATION_SPEC,
                "canonicalization": CANONICALIZATION,
                "execution_authorization_id": "eauth-" + uuid.uuid4().hex,
                "organisation_id": ORG,
                "request_id": "r-" + uuid.uuid4().hex,
                "issued_at": self.now.strftime(stamp),
                "not_before": self.now.strftime(stamp),
                "expires_at": (self.now + timedelta(seconds=seconds)).strftime(stamp),
                "nonce": uuid.uuid4().hex,
                "decision_receipt_digest": sha256_digest({"d": uuid.uuid4().hex}),
                "authority_receipt_digest": same,
                "approval_artifact_digest": None,
                "action": action,
                "action_digest": sha256_digest(action),
                "dispatch": {
                    "transport": "https",
                    "destination": CLUSTER,
                    "operation": operation or f"POST {launch_path(p['namespace'])}",
                    "wire_content_type": "application/json",
                    "wire_content_encoding": "identity",
                    "tool_id": "kubernetes",
                    "tool_schema_digest": same,
                    "tool_artifact_digest": same,
                    "credential_audience": RECEIVER,
                    "idempotency_key_digest": same,
                    "retry_policy_digest": same,
                    "serialization": JSON,
                }
                | dispatch,
                "expected_wire_bytes_digest": sha256_bytes_digest(wire),
                "expected_wire_bytes_length": len(wire),
                "expected_peer_identity_digest": same,
                "state_snapshot_digest": same,
                "policy_bundle_digest": same,
                "trust_bundle_digest": sha256_digest(self.bundle),
                "obligations_digest": same,
                "max_uses": 1,
                "signer_key_id": "issuer",
            },
            key or self.key,
        )

    # ------------------------------------------------------------- requests

    def received(self, job: dict[str, Any]) -> dict[str, Any]:
        """The Job as the API server hands it to the gate."""
        job = copy.deepcopy(job)
        uid, name = str(uuid.uuid4()), job["metadata"].get("name")
        labels = {
            "batch.kubernetes.io/controller-uid": uid,
            "batch.kubernetes.io/job-name": name,
            "controller-uid": uid,
            "job-name": name,
        }
        job["metadata"] |= {
            "uid": uid,
            "generation": 1,
            "creationTimestamp": "2026-12-23T10:00:00Z",
            "managedFields": [{"manager": "kubectl"}],
        }
        job["spec"].setdefault(
            "selector", {"matchLabels": {"batch.kubernetes.io/controller-uid": uid}}
        )
        template = job["spec"]["template"].setdefault("metadata", {})
        template["creationTimestamp"] = None
        own = template.get("labels", {})
        template["labels"] = labels | own
        # A Job that brings no labels gets those of its Pods.
        job["metadata"].setdefault("labels", dict(template["labels"]))
        job["status"] = {}
        return job

    def ask(
        self,
        operation: str,
        resource: str,
        obj: Any,
        *,
        old: Any = None,
        user: str = USER,
        sub: str = "",
        group: str = "batch",
        **extra: Any,
    ) -> str | None:
        """The gate's answer: None when allowed, else the message."""
        uid = f"review-{next(self._serial)}"
        meta = (obj or old or {}).get("metadata", {})
        answer = self.admission.review(
            {
                "request": {
                    "uid": uid,
                    "resource": {"group": group, "version": "v1", "resource": resource},
                    "subResource": sub,
                    "operation": operation,
                    "namespace": "research",
                    "name": meta.get("name", ""),
                    "userInfo": {"username": user},
                    "object": obj,
                    "oldObject": old,
                    "dryRun": False,
                }
                | extra
            }
        )["response"]
        assert answer["uid"] == uid
        return None if answer["allowed"] else answer["status"]["message"]

    def submit(
        self, p: dict[str, Any], permit: dict[str, Any] | None, **ask: Any
    ) -> tuple[str | None, dict[str, Any]]:
        """Send a Job. When it is admitted, the cluster creates it and its Pods."""
        header = None if permit is None else encode_permit_header(permit)
        job = self.received(job_manifest(p, guard=GUARD, permit=header))
        refusal = self.ask("CREATE", "jobs", job, **ask)
        if refusal is None:
            self.cluster.job_list[job["metadata"]["uid"]] = job
            for n in range(p["parallelism"]):
                pod = self.pod(job, f"{p['name']}-{n}")
                assert (
                    self.ask("CREATE", "pods", pod, user=JOB_CONTROLLER, group="")
                    is None
                )
                self.cluster.pod_list[pod["metadata"]["uid"]] = pod
        return refusal, job

    def launch(self, p: dict[str, Any], **permit: Any) -> dict[str, Any]:
        refusal, job = self.submit(p, self.permit(p, **permit))
        assert refusal is None, refusal
        self.reaper.tick(self.now)
        return job

    @staticmethod
    def pod(job: dict[str, Any], name: str) -> dict[str, Any]:
        owner = {"kind": "Job", "name": job["metadata"]["name"]}
        return {
            "metadata": {
                "name": name,
                "namespace": "research",
                "uid": str(uuid.uuid4()),
                "ownerReferences": [owner | {"uid": job["metadata"]["uid"]}],
                "labels": dict(job["spec"]["template"]["metadata"]["labels"]),
            },
            "status": {"phase": "Running"},
        }

    def extend(
        self,
        job: dict[str, Any],
        deadline: int,
        *,
        ask: dict[str, Any] | None = None,
        **p: Any,
    ) -> str | None:
        """Ask for a later deadline with a new permit for it."""
        meta = job["metadata"]
        asked = {
            "namespace": meta["namespace"],
            "name": meta["name"],
            "job_uid": meta["uid"],
            "deadline_seconds": deadline,
        }
        permit = self.permit(
            asked,
            capability=EXTEND,
            operation=f"PATCH {job_path(meta['namespace'], meta['name'])}",
            **p,
        )
        new = copy.deepcopy(job)
        new["spec"]["activeDeadlineSeconds"] = deadline
        new["metadata"]["annotations"]["privatevault.io/permit"] = encode_permit_header(
            permit
        )
        refusal = self.ask("UPDATE", "jobs", new, old=job, **(ask or {}))
        if refusal is None:
            self.cluster.job_list[meta["uid"]] = new
        return refusal

    def state(self) -> list[tuple[str, str]]:
        return [(w["name"], w["state"]) for w in self.store.open()]

    def events(self) -> list[tuple[str, str | None]]:
        return [(r["event"], r["reason"]) for r in self.store.records()]
