"""Proves the workload gate on a real Kubernetes node. See README.md.

    sudo -E uv run python -m proof.workload_gate.prove

Exits non-zero if any answer differs from the expected one.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from contextlib import nullcontext, suppress
from pathlib import Path
from typing import Any

import yaml

from agent_dna.workload.job import PERMIT_ANNOTATION
from agent_dna.workload.job import job_manifest as manifest
from agent_dna.workload.network import NetworkRules, deny_policy

from . import chart
from .chart import ChartGate
from .k3s import IMAGE, K3s, Network, api_call, cluster, download
from .network import (
    LEAST,
    OWN,
    POLICIES,
    Outside,
    closed,
    far_away,
    in_the_cluster,
    not_enforced,
    opened_on_the_node,
    plugins_own,
)
from .privatevault import (
    AGENT,
    GATE_USER,
    OTHER,
    PERMIT_SECONDS,
    RECEIVER,
    Alarms,
    Gate,
    PrivateVault,
    free_port,
)
from .second_node import SecondNode

ROOT = Path(__file__).resolve().parents[2]
MANIFESTS = ROOT / "deploy/workload-gate"
JOBS = "/apis/batch/v1/namespaces/research/jobs"
PODS = "/api/v1/namespaces/research/pods"
GOVERNED = "privatevault.io/governed=true"
ACCOUNTS = {AGENT: "research", OTHER: "other"}


def user(account: str) -> str:
    return f"system:serviceaccount:agents:{account}"


class Proof:
    step = 0  # counts on across clusters

    def __init__(
        self,
        k3s: K3s,
        vault: PrivateVault,
        folder: Path,
        helm: str | None = None,
        far: Path | None = None,
    ) -> None:
        self.k3s, self.vault = k3s, vault
        self.failed = 0
        for namespace in ("agents", "research"):
            k3s.namespace(namespace)
        k3s.ctl("create", "serviceaccount", LEAST, "-n", "agents")
        for account in ACCOUNTS.values():
            k3s.ctl("create", "serviceaccount", account, "-n", "agents")
            # As much as a namespace can give: Pods, exec, Deployments, all of it.
            k3s.ctl(
                "create",
                "rolebinding",
                f"{account}-admin",
                "--clusterrole=admin",
                f"--serviceaccount=agents:{account}",
                "-n",
                "research",
            )
        debug = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "debug", "namespace": "research"},
            "rules": [
                {
                    "apiGroups": [""],
                    "resources": ["pods/ephemeralcontainers"],
                    "verbs": ["get", "patch", "update"],
                }
            ],
        }
        k3s.ctl("apply", "-f", "-", stdin=debug)
        who = f"--serviceaccount=agents:{ACCOUNTS[AGENT]}"
        k3s.ctl("create", "rolebinding", "debug", "--role=debug", who, "-n", "research")
        self.tokens = {a: k3s.token("agents", s) for a, s in ACCOUNTS.items()}
        self.tokens[LEAST] = k3s.token("agents", LEAST)
        self.agent_user = user(ACCOUNTS[AGENT])
        self.outside = Outside(k3s, far)
        agents = {user(s): a for a, s in ACCOUNTS.items()} | {user(LEAST): AGENT}
        never = ["10.43.0.0/16", *(f"{ip}/32" for ip in self.outside.nodes)]
        self.gate = (
            self._with_helm(helm, folder, agents, never)
            if helm
            else self._as_a_process(folder, agents, never)
        )

    def _with_helm(
        self, helm: str, folder: Path, agents: dict[str, str], never: list[str]
    ) -> ChartGate:
        node = self.outside.node
        self.k3s.namespace(chart.NAMESPACE)
        # Before the gate, as its README says. Otherwise it rightly raises an alarm.
        self.k3s.ctl("label", "namespace", "research", GOVERNED)
        network = ChartGate.network(never)
        self.guard = NetworkRules.from_settings(network).guard
        self.alarms = Alarms(node, folder / "alarms")
        # The chart gives the agents their role. This one has no other.
        return ChartGate(
            self.k3s,
            helm,
            folder / "gate",
            self.vault,
            agents,
            network,
            self.alarms,
            node,
        )

    def _as_a_process(
        self, folder: Path, agents: dict[str, str], never: list[str]
    ) -> Gate:
        """On the host, with the manifests of deploy/workload-gate."""
        k3s = self.k3s
        k3s.namespace("privatevault-system")
        k3s.ctl(
            "create", "serviceaccount", "workload-gate", "-n", "privatevault-system"
        )
        token = folder / "gate.token"
        token.write_text(k3s.token("privatevault-system", "workload-gate"))
        token.chmod(0o600)
        canary_port = free_port()
        network = {
            "guard_image": IMAGE,
            "canaries": [
                {"ip": self.outside.node, "port": canary_port},
                {"ip": self.outside.canary, "port": 8080},
            ],
            "never": never,
        }
        self.guard = NetworkRules.from_settings(network).guard
        self.alarms = Alarms()
        for file, who in (("rbac", GATE_USER), ("agent-rbac", user(LEAST))):
            manifests = (MANIFESTS / f"{file}.yaml").read_text()
            for document in yaml.safe_load_all(manifests):
                if document["metadata"].get("namespace") == "GOVERNED_NAMESPACE":
                    document["metadata"]["namespace"] = "research"
                for subject in document.get("subjects", []):
                    subject["name"] = who
                k3s.ctl("apply", "-f", "-", stdin=document)
        return Gate(
            k3s,
            folder / "gate",
            self.vault,
            {"server": k3s.server, "ca_file": str(k3s.ca), "token_file": str(token)},
            agents,
            network,
            canary_port,
            self.alarms,
        )

    @property
    def hook(self) -> str:
        name = (
            chart.NAME
            if isinstance(self.gate, ChartGate)
            else "privatevault-workload-gate"
        )
        return f"validatingwebhookconfiguration/{name}"

    def install_webhook(self) -> None:
        self.gate.install_webhook()
        self.k3s.ctl(
            "label",
            "namespace",
            "research",
            GOVERNED,
            "--overwrite",
        )
        time.sleep(3)  # the API server picks the webhook up

    # --------------------------------------------------------------- output

    def title(self, text: str) -> None:
        Proof.step += 1
        print(f"\n{Proof.step}. {text}", flush=True)

    def check(self, what: str, good: bool, seen: str) -> None:
        self.failed += not good
        seen = " ".join(seen.split())[:150]
        print(f"  {'ok  ' if good else 'FAIL'} {what}\n         {seen}", flush=True)

    def refused(self, what: str, answer: tuple[int, str], reason: str) -> None:
        status, text = answer
        said = text.split("PrivateVault refused: ")[-1]
        good = status == 403 and "PrivateVault refused" in text and reason in text
        self.check(what, good, f"{status} {said}")

    # ---------------------------------------------------------------- agent

    def call(self, method: str, path: str, body: Any = None, agent: str = AGENT) -> Any:
        return api_call(self.k3s, self.tokens[agent], method, path, body)

    def kubectl(self, *args: str, stdin: Any = None) -> tuple[int, str]:
        """The agent with kubectl: 403 stands for any refusal."""
        who = ["--token", self.tokens[AGENT], "--server", self.k3s.server]
        config = self.k3s.folder / "no-user.yaml"
        config.write_text("{}")
        who = ["--kubeconfig", str(config), *who]
        who += ["--certificate-authority", str(self.k3s.ca)]
        text = self.k3s.ctl_as(who, *args, stdin=stdin, ok=False)
        return (403 if "refused" in text else 200), text

    def launch(self, p: dict[str, Any], permit: str | None, **call: Any) -> Any:
        return self.call("POST", JOBS, self.manifest(p, permit), **call)

    def manifest(self, p: dict[str, Any], permit: str | None = None) -> dict[str, Any]:
        return manifest(p, guard=self.guard, permit=permit)

    def ends(self) -> dict[str, str]:
        """Which workloads ended and why, from the gate's record."""
        sql = "SELECT record FROM workload_records ORDER BY sequence"
        records = map(json.loads, _rows(self.gate.data / "workloads.db", sql))
        return {r["name"]: r["reason"] for r in records if r["event"] == "STOPPED"}

    def approved(self, p: dict[str, Any], **ask: Any) -> tuple[str, str]:
        status, permit_id, permit = self.vault.ask(p, **ask)
        if permit_id is None or permit is None:
            raise RuntimeError(f"PrivateVault did not allow it: {status}")
        return permit_id, permit

    def start(self, p: dict[str, Any]) -> tuple[str, str, float]:
        """Launch with a permit and wait for the real process."""
        permit_id, permit = self.approved(p)
        minted = time.time()
        status, text = self.launch(p, permit)
        uid = json.loads(text)["metadata"]["uid"] if status == 201 else ""
        ran = bool(uid) and self.until(lambda: alive(p["name"]), 40) is not None
        self.check(
            f"{p['name']}: approved, launched, and its process runs",
            ran,
            text if not uid else f"{status}, process found on the node",
        )
        return permit_id, uid, minted

    @staticmethod
    def until(done: Callable[[], bool], seconds: float) -> float | None:
        began = time.monotonic()
        while time.monotonic() - began < seconds:
            if done():
                return time.monotonic() - began
            time.sleep(0.2)
        return None


def alive(name: str) -> bool:
    """Is a process of this workload running in a Pod on the node? The name also
    shows in the command line of a shell that was asked to run this file."""
    found = subprocess.run(
        ["pgrep", "-f", f"[p]v-marker-{name}-end"], capture_output=True, text=True
    )
    for pid in found.stdout.split():
        with suppress(OSError):  # it ended meanwhile
            if "kubepods" in Path(f"/proc/{pid}/cgroup").read_text():
                return True
    return False


def job(name: str, **changes: Any) -> dict[str, Any]:
    # The shell ignores a polite stop, so only a real kill ends it.
    script = f"trap '' TERM; : pv-marker-{name}-end; while true; do sleep 1; done"
    return {
        "namespace": "research",
        "name": name,
        "image": IMAGE,
        "command": ["sh", "-c", script],
        "parallelism": 1,
        "cpu_millis": 50,
        "memory_mib": 32,
        "gpus": 0,
        "egress": [],
        "deadline_seconds": 40,
        "max_runtime_seconds": 300,
    } | changes


def pod_spec(name: str) -> dict[str, Any]:
    main = {"name": "main", "image": IMAGE, "command": job(name)["command"]}
    return {"restartPolicy": "Never", "containers": [main]}


def installed(proof: Proof, gate: ChartGate, took: float) -> None:
    proof.title("The gate is installed with Helm, as its README says.")
    good, said = gate.test()
    proof.check("helm test finds it in place", good, f"{took:.0f} s, {said}")
    time.sleep(5)
    alarms = proof.alarms.got
    proof.check("installing it raised no alarm", not alarms, f"{alarms or 'none'}")
    proof.k3s.ctl("label", "namespace", "research", "privatevault.io/governed-")
    time.sleep(3)
    good, said = gate.test()
    proof.check(
        "and says so when it is not", not good and "LABEL_MISSING" in said, said
    )
    proof.install_webhook()


def ways_in(proof: Proof) -> None:
    proof.title("The agent is admin of the namespace. It calls the cluster directly.")
    p = job("direct")
    proof.refused(
        "a Job with no permit, over plain HTTPS",
        proof.launch(p, None),
        "PERMIT_MISSING",
    )
    proof.refused(
        "the same with kubectl",
        proof.kubectl("create", "-f", "-", stdin=proof.manifest(p)),
        "PERMIT_MISSING",
    )
    meta = {"name": "direct", "namespace": "research"}
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": meta,
        "spec": pod_spec("direct"),
    }
    proof.refused("a bare Pod", proof.call("POST", PODS, pod), "PERMIT_MISSING")
    template = {
        "metadata": {"labels": {"a": "b"}},
        "spec": pod_spec("direct") | {"restartPolicy": "Always"},
    }
    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": meta,
        "spec": {"selector": {"matchLabels": {"a": "b"}}, "template": template},
    }
    path = "/apis/apps/v1/namespaces/research/deployments"
    proof.refused(
        "a Deployment", proof.call("POST", path, deployment), "PERMIT_MISSING"
    )
    cron = {
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": meta,
        "spec": {
            "schedule": "* * * * *",
            "jobTemplate": {"spec": proof.manifest(p)["spec"]},
        },
    }
    path = "/apis/batch/v1/namespaces/research/cronjobs"
    proof.refused("a CronJob", proof.call("POST", path, cron), "PERMIT_MISSING")

    proof.title("PrivateVault decides. A person approves one exact Job.")
    status, permit_id, _ = proof.vault.ask(p, approve=False)
    proof.check(
        "with no approval there is no permit",
        status == 202 and not permit_id,
        f"/v1/decide answered {status}",
    )
    _, permit = proof.approved(p)
    proof.refused(
        "the permit on another command",
        proof.launch(p | {"command": ["sh", "-c", "steal"]}, permit),
        "WIRE_MISMATCH",
    )
    proof.refused(
        "the permit on 50 copies",
        proof.launch(p | {"parallelism": 50}, permit),
        "WIRE_MISMATCH",
    )
    wide = proof.manifest(p, permit)
    wide["spec"]["template"]["spec"]["hostPID"] = True
    proof.refused(
        "the permit, plus access to the host's processes",
        proof.call("POST", JOBS, wide),
        "hostPID",
    )
    proof.refused(
        "the permit in another agent's hands",
        proof.launch(p, permit, agent=OTHER),
        "authenticated",
    )
    long = job("direct", deadline_seconds=PERMIT_SECONDS)
    proof.refused(
        "a Job that could outlive its permit",
        proof.launch(long, proof.approved(long)[1]),
        "outlive",
    )
    big = job("direct", cpu_millis=1000, max_runtime_seconds=3600)
    proof.refused(
        "a Job over the agent's budget",
        proof.launch(big, proof.approved(big)[1]),
        "budget",
    )
    revoked_id, revoked = proof.approved(p)
    proof.vault.suspend("authorization", revoked_id)
    time.sleep(3)
    proof.refused(
        "a permit that was taken back", proof.launch(p, revoked), "PERMIT_REVOKED"
    )
    proof.check(
        "nothing of all this ran", not alive("direct"), "no such process on the node"
    )


def while_running(proof: Proof) -> None:
    proof.title("An approved Job runs. The agent tries to turn it into more.")
    p = job("train")
    permit_id, permit = proof.approved(p)
    began = time.monotonic()
    status, text = proof.launch(p, permit)
    # At once: a few seconds later the permit is also too old for this Job.
    again = proof.launch(p, permit)
    uid = json.loads(text)["metadata"]["uid"] if status == 201 else ""
    ran = proof.until(lambda: alive("train"), 40)
    proof.check(
        "the approved Job runs",
        ran is not None,
        text if not uid else f"{status}, its process is on the node",
    )
    proof.refused("the same permit again", again, "PERMIT_CONSUMED")
    path = f"{JOBS}/train"
    proof.refused(
        "more copies",
        proof.call("PATCH", path, {"spec": {"parallelism": 9}}),
        "parallelism",
    )
    proof.refused(
        "more time",
        proof.call("PATCH", path, {"spec": {"activeDeadlineSeconds": 300}}),
        "OPERATION_MISMATCH",
    )
    pod = json.loads(proof.k3s.ctl("get", "pods", "-n", "research", "-o", "json"))[
        "items"
    ][0]["metadata"]["name"]
    proof.refused(
        "a shell inside it",
        proof.kubectl("exec", "-n", "research", pod, "--", "id"),
        "PERMIT_MISSING",
    )
    debug = ("debug", "-n", "research", pod, "--image", IMAGE, "--", "id")
    proof.refused("a debug container in it", proof.kubectl(*debug), "only a Job")
    orphan = {
        "kind": "DeleteOptions",
        "apiVersion": "v1",
        "propagationPolicy": "Orphan",
    }
    proof.refused(
        "deleting the Job and keeping its Pod",
        proof.call("DELETE", path, orphan),
        "must also stop",
    )

    proof.title("More time needs a new approval. Then the operator takes it back.")
    asked = {
        "namespace": "research",
        "name": "train",
        "job_uid": uid,
        "deadline_seconds": 65,
    }
    time.sleep(max(0.0, 25 - (time.monotonic() - began)))
    _, extension = proof.approved(asked, extension=True)
    change = {
        "spec": {"activeDeadlineSeconds": 65},
        "metadata": {"annotations": {PERMIT_ANNOTATION: extension}},
    }
    status, text = proof.call("PATCH", path, change)
    proof.check(
        "the extension is admitted",
        status == 200,
        f"{status} {text if status != 200 else ''}",
    )
    time.sleep(max(0.0, 52 - (time.monotonic() - began)))
    proof.check(
        "it runs past its first limit of 40 s",
        alive("train"),
        f"alive after {time.monotonic() - began:.0f} s",
    )
    proof.vault.suspend("authorization", permit_id)
    gone = proof.until(lambda: not alive("train"), 30)
    proof.check(
        "after the permit is revoked its process is killed",
        gone is not None,
        "still alive" if gone is None else f"gone after {gone:.1f} s",
    )


def expiry(proof: Proof) -> None:
    proof.title("The permit ends, and nobody extends it. The gate itself is killed.")
    proof.start(job("unwanted"))
    leaking = proof.outside.try_everything("expiring", proof.outside.store)
    p = job("expiring", command=["sh", "-c", leaking])
    _, _, minted = proof.start(p)
    proof.gate.stop()
    late = job("late")
    status, text = proof.launch(late, proof.approved(late)[1])
    proof.check(
        "with no gate nothing new starts",
        status >= 400 and not alive("late"),
        f"{status} {text}",
    )
    status, text = proof.call(
        "PATCH", f"{JOBS}/expiring", {"spec": {"activeDeadlineSeconds": 300}}
    )
    proof.check(
        "nor can a running Job get more time", status >= 400, f"{status} {text}"
    )
    status, _ = proof.call(
        "DELETE", f"{JOBS}/unwanted", {"propagationPolicy": "Background"}
    )
    gone = proof.until(lambda: not alive("unwanted"), 20)
    proof.check(
        "but stopping one still works",
        gone is not None,
        f"{status}, " + ("still alive" if gone is None else f"gone after {gone:.1f} s"),
    )
    left = proof.until(
        lambda: "unwanted" not in proof.k3s.ctl("get", "jobs,pods", "-n", "research"),
        20,
    )
    proof.check(
        "and the cluster can tidy it up",
        left is not None,
        "its Job and Pod are gone" if left is not None else "its Pod is stuck",
    )
    gone = proof.until(lambda: not alive("expiring"), PERMIT_SECONDS + 20)
    at = time.time() - minted
    proof.check(
        "the running Job is dead before its permit expires, with no gate",
        gone is not None and at <= PERMIT_SECONDS,
        "still alive"
        if gone is None
        else f"gone {at:.0f} s into a permit of {PERMIT_SECONDS} s",
    )
    heard = proof.outside.got("thief", "expiring")
    proof.check(
        "and it stayed closed in all that time",
        heard == 0,
        f"it tried every second, and the thief heard {heard} times",
    )
    proof.gate.start()


def without_asking(proof: Proof) -> None:
    proof.title("An administrator takes the check out, and the agent uses the gap.")
    hook = proof.hook
    told_of(proof, "WEBHOOK_MISSING", "delete", hook)
    time.sleep(3)
    began = time.monotonic()
    helpful = deny_policy("research")
    helpful["metadata"] |= {"name": "helpful", "finalizers": ["example.com/stay"]}
    helpful["spec"] = {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{}]}
    opened, text = proof.call("POST", POLICIES, helpful)
    gone = proof.until(
        lambda: "helpful" not in proof.k3s.ctl("get", "netpol", "-n", "research"), 20
    )
    proof.check(
        "its policy that allows all gets in, and is taken out",
        opened == 201 and gone is not None,
        f"{opened}, gone after {time.monotonic() - began:.1f} s",
    )
    meta = {"name": "stray", "namespace": "research"}
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": meta,
        "spec": pod_spec("stray"),
    }
    status, text = proof.call("POST", PODS, pod)
    proof.check(
        "a Pod with no permit gets in",
        status == 201,
        f"{status} {text if status != 201 else 'created'}",
    )
    known = proof.until(
        lambda: "stray" not in proof.k3s.ctl("get", "pods", "-n", "research"), 40
    )
    took = time.monotonic() - began
    proof.check(
        "the reaper finds it and stops it",
        known is not None and not alive("stray"),
        f"gone after {took:.0f} s",
    )
    proof.install_webhook()
    all_clear(proof)

    proof.title("The check stays, and is made toothless.")
    weak = '[{"op":"replace","path":"/webhooks/0/failurePolicy","value":"Ignore"}]'
    told_of(proof, "WEBHOOK_CHANGED", "patch", hook, "--type=json", "-p", weak)
    p = job("weakened")
    proof.refused(
        "an approved Job, while the cluster still asks",
        proof.launch(p, proof.approved(p)[1]),
        "WEBHOOK_CHANGED",
    )
    proof.install_webhook()
    all_clear(proof)
    label = ("label", "namespace", "research", "privatevault.io/governed-")
    told_of(proof, "LABEL_MISSING", *label)
    proof.install_webhook()
    all_clear(proof)


def told_of(proof: Proof, gap: str, *change: str) -> None:
    """An administrator makes this change. Only what arrives after it counts."""
    proof.alarms.got.clear()
    proof.k3s.ctl(*change)
    began = time.monotonic()
    told = proof.until(lambda: any(gap in text for text in proof.alarms.got), 20)
    status, gaps = proof.gate.status()
    proof.check(
        f"the operator is told: {gap}",
        told is not None and status == 503 and gap in gaps,
        f"alarm after {time.monotonic() - began:.1f} s, status page {status} {gaps}",
    )


def all_clear(proof: Proof) -> None:
    over = proof.until(lambda: "on again" in "".join(proof.alarms.got[-1:]), 20)
    status, gaps = proof.gate.status()
    proof.check(
        "and that it is over",
        over is not None and (status, gaps) == (200, []),
        f"{proof.alarms.got[-1:]}, status page {status}",
    )


def evidence(proof: Proof, folder: Path) -> None:
    log = (proof.k3s.folder / "k3s.log").read_text(errors="replace")
    broken = [line for line in log.splitlines() if "match conditions" in line]
    proof.check(
        "the webhook's conditions never failed to evaluate",
        not broken,
        broken[-1] if broken else "nothing in the API server's log",
    )

    proof.title("The auditor checks the record offline.")
    closed = proof.until(lambda: "STILL OPEN" not in audit(proof, folder)[1], 40)
    code, text = audit(proof, folder, "--none-open")
    print("".join(f"         {line}\n" for line in text.splitlines()), end="")
    proof.check(
        "both chains verify, and every launch has an end",
        code == 0 and closed is not None,
        text.splitlines()[-1],
    )
    wanted = {
        "train: PERMIT_REVOKED, 1 extensions",
        "expiring: RUNTIME_LIMIT",
        "unwanted: DELETED",
    }
    proof.check(
        "with the reasons seen above",
        all(w in text for w in wanted),
        ", ".join(sorted(wanted)),
    )
    records = folder / "records.jsonl"
    changed = [json.loads(line) for line in records.read_text().splitlines()]
    for record in changed:
        if record["reason"] == "NO_PERMIT":
            record["name"] = "pod/harmless"
    records.write_text("".join(json.dumps(r) + "\n" for r in changed))
    code, text = audit(proof, folder, fresh=False)
    proof.check(
        "a record edited afterwards is noticed", code == 1, text.splitlines()[-2]
    )


def cut_off(proof: Proof, node: SecondNode, folder: Path) -> None:
    proof.title("The node that runs a Job is cut off from the cluster.")
    proof.start(job("cut", deadline_seconds=30, max_runtime_seconds=80))
    began = time.monotonic()
    node.cut_off()
    time.sleep(40)
    proof.check(
        "the cluster cannot stop it at its limit of 30 s",
        alive("cut"),
        "alive after 40 s: only the node could stop it",
    )
    which = ("pods", "-l", "batch.kubernetes.io/job-name=cut", "-n", "research")
    proof.k3s.ctl("delete", *which, "--force", "--grace-period=0", ok=False)
    time.sleep(3)
    left = "cut-" in proof.k3s.ctl("get", *which)
    proof.check(
        "an administrator deletes its Pod by force, and it runs on",
        not left and alive("cut"),
        "the cluster lists no Pod, and the process is there",
    )
    proof.check(
        "the record does not call it stopped",
        "cut" not in proof.ends(),
        "it waits for the node",
    )
    gone = proof.until(lambda: not alive("cut"), 60)
    took = time.monotonic() - began
    proof.check(
        "the node stops it by itself at the approved maximum of 80 s",
        gone is not None and "cut" not in proof.ends(),
        "still alive" if gone is None else f"gone after {took:.0f} s, still cut off",
    )
    node.reconnect()
    back = proof.until(lambda: "cut" in proof.ends(), 90)
    proof.check(
        "with the node back, its end is recorded",
        back is not None,
        f"{proof.ends().get('cut')}, {back or 0:.0f} s later",
    )
    code, text = audit(proof, folder)
    told = [line for line in text.splitlines() if "after its permit expired" in line]
    proof.check(
        "and the auditor is told that it was there after its permit",
        code == 1 and len(told) == 1,
        told[0] if told else text,
    )


def audit(
    proof: Proof, folder: Path, *extra: str, fresh: bool = True
) -> tuple[int, str]:
    """The standalone verifier, on exported copies of the gate's two files."""
    paths = []
    for name, table, column in (
        ("receipts", "receiver_receipts", "receipt_json"),
        ("workloads", "workload_records", "record"),
    ):
        out = folder / ("records.jsonl" if name == "workloads" else "receipts.jsonl")
        if fresh:
            sql = f"SELECT {column} FROM {table} ORDER BY sequence"  # noqa: S608
            rows = _rows(proof.gate.data / f"{name}.db", sql)
            out.write_text("".join(json.dumps(json.loads(r)) + "\n" for r in rows))
        paths.append(str(out))
    done = subprocess.run(
        [sys.executable, "-I", str(ROOT / "tools/verify_workload_records.py")]
        + ["--receipts", paths[0], "--records", paths[1], "--receiver-id", RECEIVER]
        + ["--receiver-key", f"gate-01={proof.gate.public_key}", *extra],
        capture_output=True,
        text=True,
    )
    return done.returncode, (done.stdout + done.stderr).strip()


def _rows(path: Path, sql: str) -> list[str]:
    import sqlite3
    from contextlib import closing

    with closing(sqlite3.connect(path)) as db:
        return [row[0] for row in db.execute(sql)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--downloads", type=Path, default=Path("/tmp/pv-k3s"))  # noqa: S108
    parser.add_argument(
        "--network",
        choices=("k3s", "calico", "cilium"),
        default="k3s",
        help="what enforces network policies",
    )
    parser.add_argument(
        "--nodes",
        type=int,
        choices=(1, 2),
        default=1,
        help="with 2, Jobs run on a second node, which is cut off at the end",
    )
    parser.add_argument(
        "--chart",
        type=Path,
        metavar="IMAGE.tar",
        help=f"install the gate with Helm, from this archive of {chart.GATE_IMAGE}:ci",
    )
    parser.add_argument(
        "--helm", default="helm", help="the helm for --chart and for Cilium"
    )
    args = parser.parse_args()
    if args.nodes == 2 and args.network != "k3s":
        parser.error("two nodes are set up for the k3s network only")
    if args.nodes == 2 and args.chart:
        parser.error("the chart is installed on one node")
    download(args.downloads, args.network)
    failed = 0
    with tempfile.TemporaryDirectory(prefix="pv-workload-") as name:
        folder = Path(name)
        # A gate inside the cluster reads the revocation list from this node.
        host = "0.0.0.0" if args.chart else "127.0.0.1"  # noqa: S104
        vault = PrivateVault(folder / "vault", host)
        with vault.running():
            # First, while the machine has no policy rules from the other one.
            networks: dict[str, list[Network]]
            networks = {"k3s": ["nothing", "k3s"]}
            if args.nodes == 2 or args.chart:
                networks["k3s"] = ["k3s"]
            for network in networks.get(args.network, [args.network]):
                print("\nStarting Kubernetes, about a minute", flush=True)
                home = folder / f"cluster-{network}"
                home.mkdir()
                with cluster(
                    args.downloads,
                    home / "k3s",
                    network,
                    nodes=args.nodes,
                    gate_image=args.chart,
                    helm=args.helm,
                ) as k3s:
                    helm = args.helm if args.chart else None
                    # To Cilium a Pod has no address that a policy can open.
                    outside = network == "cilium"
                    with far_away(home) if outside else nullcontext() as far:
                        failed += prove(k3s, vault, home, network, helm, far)
    print(f"\n{'PROVED' if not failed else f'{failed} FAILED'}")
    return 1 if failed else 0


def prove(
    k3s: K3s,
    vault: PrivateVault,
    folder: Path,
    network: Network,
    helm: str | None = None,
    far: Path | None = None,
) -> int:
    proof = Proof(k3s, vault, folder, helm, far)
    began = time.monotonic()
    proof.gate.start()
    try:
        proof.install_webhook()
        if isinstance(proof.gate, ChartGate):
            installed(proof, proof.gate, time.monotonic() - began)
        if network == "nothing":
            not_enforced(proof, job, alive)
            return proof.failed
        ways_in(proof)
        while_running(proof)
        closed(proof, job)
        opened_on_the_node(proof, job, alive, network)
        if network in OWN:
            plugins_own(proof, job, network)
        if network == "cilium":
            in_the_cluster(proof, job)
        expiry(proof)
        without_asking(proof)
        evidence(proof, folder)
        if k3s.second:
            cut_off(proof, k3s.second, folder)
        if isinstance(proof.gate, ChartGate):
            left = proof.gate.remove()
            proof.check(
                "removing the release leaves the evidence, and the finished test",
                left
                == [
                    f"pod/{chart.NAME}-installed",
                    f"persistentvolumeclaim/{chart.NAME}",
                ],
                ", ".join(left),
            )
        return proof.failed
    finally:
        if not isinstance(proof.gate, ChartGate):
            proof.gate.stop()


if __name__ == "__main__":
    raise SystemExit(main())
