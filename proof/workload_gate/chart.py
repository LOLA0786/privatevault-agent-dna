"""The gate as an operator installs it: from its image, with its Helm chart.

It follows deploy/helm/privatevault-workload-gate/README.md. The keys come from
tools/init_workload_gate.py, the state is on a volume of the cluster, and the API
server reaches the gate through its Service.
"""

from __future__ import annotations

import base64
import json
import ssl
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

from .k3s import IMAGE, K3s
from .privatevault import (
    AGENT,
    CLUSTER,
    OTHER,
    RECEIVER,
    ROOT,
    Alarms,
    PrivateVault,
    read_status,
)

CHART = ROOT / "deploy/helm/privatevault-workload-gate"
NAMESPACE, RELEASE = "privatevault-gate", "pv"
NAME = f"{RELEASE}-workload-gate"
GATE_IMAGE = "privatevault-agent-dna"  # its tag is ci
CANARY_IP, API_IP = "10.43.0.77", "10.43.0.1"


class ChartGate:
    """Has the methods of ``Gate``."""

    def __init__(
        self,
        k3s: K3s,
        helm: str,
        folder: Path,
        vault: PrivateVault,
        agents: dict[str, str],
        network: dict[str, Any],
        alarm: Alarms,
        node: str,
    ) -> None:
        self.k3s, self.helm = k3s, helm
        self._installed = False
        folder.mkdir()
        self.values = [folder / "keys/values.yaml", folder / "values.yaml"]
        (folder / "trust.json").write_text(json.dumps(vault.bundle))
        (folder / "feed.key").write_text(vault.feed_key["key"])
        (folder / "alarm-ca.pem").write_bytes(alarm.ca)
        subprocess.run(
            [sys.executable, str(ROOT / "tools/init_workload_gate.py")]
            + ["--out", str(folder / "keys"), "--release", RELEASE]
            + ["--namespace", NAMESPACE, "--trust-bundle", str(folder / "trust.json")]
            + ["--revocations-key-file", str(folder / "feed.key")]
            + ["--alarm-key-file", str(folder / "feed.key")]
            + ["--alarm-ca-file", str(folder / "alarm-ca.pem")],
            check=True,
            capture_output=True,
        )
        public = (folder / "keys/receipt-key.txt").read_text().strip()
        self.public_key = public.removeprefix("gate-01=")
        made = json.loads(self.values[0].read_text())
        self.ca = made["caBundle"]
        users: dict[str, list[str]] = {AGENT: [], OTHER: []}
        for user, agent in agents.items():
            users[agent].append(user)
        budget = {"period": "2026-12", "core_seconds": 600}
        first, *more = network["canaries"]
        values = {
            "image": {"repository": GATE_IMAGE, "tag": "ci", "pullPolicy": "Never"},
            "governedNamespaces": ["research"],
            "agents": [
                {"name": name, "users": listed, "budget": budget}
                for name, listed in users.items()
            ],
            "receiver": {"id": RECEIVER, "destination": CLUSTER},
            "privatevault": {
                "revocationsUrl": f"http://{node}:{vault.port}/v1/revocations"
            },
            "network": {
                "guardImage": network["guard_image"],
                "canaryIP": first["ip"],
                "moreCanaries": more,
                "never": network["never"],
            },
            "alarm": {"url": alarm.url, "privateCA": True},
        }
        self.values[1].write_text(yaml.safe_dump(values))
        k3s.ctl("apply", "-f", str(folder / "keys/secret.yaml"))

    @staticmethod
    def network(never: list[str]) -> dict[str, Any]:
        return {
            "guard_image": IMAGE,
            "canaries": [{"ip": CANARY_IP, "port": 8080}, {"ip": API_IP, "port": 443}],
            "never": never,
        }

    def _helm(self, *args: str, ok: bool = True) -> str:
        done = subprocess.run(
            [self.helm, "--kubeconfig", str(self.k3s.kubeconfig), "-n", NAMESPACE]
            + list(args),
            capture_output=True,
            text=True,
        )
        if ok and done.returncode:
            state = self.k3s.ctl("get", "pods,events", "-n", NAMESPACE, ok=False)
            raise RuntimeError(f"helm {args[0]}: {done.stderr}\n{state}\n{self.log()}")
        return done.stdout + done.stderr

    def _upgrade(self) -> None:
        files = [part for path in self.values for part in ("-f", str(path))]
        self._helm(
            "upgrade",
            "--install",
            RELEASE,
            str(CHART),
            *files,
            "--wait",
            "--timeout=3m",
        )

    def start(self) -> None:
        if not self._installed:
            self._upgrade()
            self._installed = True
        self.k3s.ctl("scale", f"deployment/{NAME}", "-n", NAMESPACE, "--replicas=1")
        self.k3s.ctl(
            "rollout", "status", f"deployment/{NAME}", "-n", NAMESPACE, "--timeout=55s"
        )

    def stop(self) -> None:
        self.k3s.ctl("scale", f"deployment/{NAME}", "-n", NAMESPACE, "--replicas=0")
        which = ("pod", "-l", "app.kubernetes.io/component=gate", "-n", NAMESPACE)
        self.k3s.ctl("wait", *which, "--for=delete", "--timeout=55s")

    def install_webhook(self) -> None:
        """What an operator does when somebody took it away: the same command."""
        self._upgrade()

    @property
    def data(self) -> Path:
        claim = ("get", "pvc", NAME, "-n", NAMESPACE, "-o")
        volume = self.k3s.ctl(*claim, "jsonpath={.spec.volumeName}")
        spec = json.loads(self.k3s.ctl("get", "pv", volume, "-o", "json"))["spec"]
        return Path((spec.get("hostPath") or spec["local"])["path"])

    def status(self) -> tuple[int, list[str]]:
        service = ("get", "service", NAME, "-n", NAMESPACE)
        ip = self.k3s.ctl(*service, "-o", "jsonpath={.spec.clusterIP}")
        tls = ssl.create_default_context(cadata=base64.b64decode(self.ca).decode())
        tls.check_hostname = False  # reached by its address, from the node
        return read_status(f"https://{ip}/enforcement", tls)

    def log(self) -> str:
        which = f"deployment/{NAME}"
        return self.k3s.ctl("logs", which, "-n", NAMESPACE, "--tail=40", ok=False)

    # ------------------------------------------------- what only this one has

    def test(self) -> tuple[bool, str]:
        said = self._helm("test", RELEASE, "--logs", ok=False)
        lines = [ln for ln in said.splitlines() if "PLACE" in ln or "PROBLEM" in ln]
        return "\nIN PLACE" in f"\n{said}", " ".join(lines) or said[-300:]

    def remove(self) -> list[str]:
        """Uninstall, and say what is left."""
        self._helm("uninstall", RELEASE, "--wait", "--timeout=1m")
        which = ("pod", "-l", "app.kubernetes.io/component", "-n", NAMESPACE)
        self.k3s.ctl("wait", *which, "--for=delete", "--timeout=55s", ok=False)
        kinds = "validatingwebhookconfigurations,deployments,pods,pvc,configmaps"
        left = self.k3s.ctl("get", kinds, "-n", NAMESPACE, "-o", "name").split()
        return [one for one in left if "kube-root-ca" not in one]
