"""The Helm chart says what deploy/workload-gate says, and refuses what is not safe.

Needs ``helm`` (or its path in ``HELM``). Without it the rendering tests are
skipped, except in the CI job that sets ``REQUIRE_HELM``.
"""

from __future__ import annotations

import base64
import copy
import json
import os
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml
from cryptography import x509

from agent_dna.workload.enforcement import Alarm, read_webhook
from agent_dna.workload.installed import problems
from agent_dna.workload.network import NetworkRules
from agent_dna.workload.server import SETTINGS
from tests.receiver._pki import Pki

from .world import WEBHOOK, Lab

ROOT = Path(__file__).parents[2]
CHART = ROOT / "deploy/helm/privatevault-workload-gate"
SHIPPED = ROOT / "deploy/workload-gate"
EXAMPLE = yaml.safe_load((CHART / "ci/example-values.yaml").read_text())
HELM = os.environ.get("HELM") or shutil.which("helm")
needs_helm = pytest.mark.skipif(
    not HELM and "REQUIRE_HELM" not in os.environ, reason="helm is not installed"
)


def render(tmp_path, values):
    (tmp_path / "values.yaml").write_text(yaml.safe_dump(values))
    return subprocess.run(
        [str(HELM), "template", "pv", str(CHART), "-n", "privatevault-gate"]
        + ["-f", str(tmp_path / "values.yaml")],
        capture_output=True,
        text=True,
    )


@pytest.fixture
def rendered(tmp_path):
    done = render(tmp_path, EXAMPLE)
    assert done.returncode == 0, done.stderr
    return [document for document in yaml.safe_load_all(done.stdout) if document]


def one(documents, kind, name="pv-workload-gate", namespace=None):
    (found,) = (
        d
        for d in documents
        if d["kind"] == kind
        and d["metadata"]["name"] == name
        and d["metadata"].get("namespace") == namespace
    )
    return found


@needs_helm
def test_the_cluster_and_the_gate_get_the_shipped_webhook(rendered, tmp_path):
    live = one(rendered, "ValidatingWebhookConfiguration")
    (tmp_path / "webhook.yaml").write_text(
        one(rendered, "ConfigMap")["data"]["webhook.yaml"]
    )
    assert read_webhook(tmp_path / "webhook.yaml") == live
    (hook,), (shipped,) = live["webhooks"], copy.deepcopy(WEBHOOK["webhooks"])
    assert hook.pop("clientConfig") == {
        "service": {
            "name": "pv-workload-gate",
            "namespace": "privatevault-gate",
            "path": "/admit",
            "port": 443,
        },
        "caBundle": EXAMPLE["caBundle"],
    }
    del shipped["clientConfig"]
    assert hook == shipped


@needs_helm
def test_the_rights_are_the_shipped_ones(rendered):
    role, _, lease, _, hook, _ = yaml.safe_load_all((SHIPPED / "rbac.yaml").read_text())
    agent, _ = yaml.safe_load_all((SHIPPED / "agent-rbac.yaml").read_text())
    for namespace in EXAMPLE["governedNamespaces"]:
        assert one(rendered, "Role", namespace=namespace)["rules"] == role["rules"]
        name = "pv-workload-gate-agent"
        assert one(rendered, "Role", name, namespace)["rules"] == agent["rules"]
        (who,) = one(rendered, "RoleBinding", name, namespace)["subjects"]
        assert who["name"] == "system:serviceaccount:agents:research"
    assert one(rendered, "Role", namespace="kube-node-lease")["rules"] == lease["rules"]
    (rule,) = one(rendered, "ClusterRole")["rules"]
    (shipped,) = hook["rules"]
    assert rule == shipped | {"resourceNames": ["pv-workload-gate"]}
    bindings = [d for d in rendered if d["kind"].endswith("Binding")]
    gate = {
        "kind": "ServiceAccount",
        "name": "pv-workload-gate",
        "namespace": "privatevault-gate",
    }
    assert sum(b["subjects"] == [gate] for b in bindings) == 4


@needs_helm
def test_without_a_digest_it_is_the_image_of_the_same_release(tmp_path, rendered):
    def images(values):
        done = render(tmp_path, values)
        assert done.returncode == 0, done.stderr
        pods = [d for d in yaml.safe_load_all(done.stdout) if d and d["kind"] == "Pod"]
        return {c["image"] for d in pods for c in d["spec"]["containers"]}

    repository = "ghcr.io/lola0786/privatevault-agent-dna"
    version = yaml.safe_load((CHART / "Chart.yaml").read_text())["appVersion"]
    image = {"repository": repository, "digest": ""}
    assert images(EXAMPLE | {"image": image}) == {f"{repository}:v{version}"}
    own = images(EXAMPLE | {"image": image | {"tag": "own"}})
    assert own == {f"{repository}:own"}


@needs_helm
def test_the_gate_can_read_its_settings(rendered):
    settings = json.loads(one(rendered, "ConfigMap")["data"]["settings.json"])
    assert set(settings) == SETTINGS
    rules = NetworkRules.from_settings(settings["network"])
    assert [c.ip for c in rules.guard.canaries] == ["10.96.0.77", "10.96.0.1"]
    canary = one(rendered, "Service", "pv-workload-gate-canary")["spec"]
    assert (canary["clusterIP"], canary["ports"][0]["port"]) == ("10.96.0.77", 8080)
    account = "system:serviceaccount:privatevault-gate:pv-workload-gate"
    assert settings["identity"] == account


@needs_helm
def test_there_is_one_gate_with_no_more_than_it_needs(tmp_path):
    pool = {"tolerations": [{"key": "pool", "operator": "Exists"}]}
    done = render(tmp_path, EXAMPLE | pool)
    assert done.returncode == 0, done.stderr
    rendered = [d for d in yaml.safe_load_all(done.stdout) if d]
    gate = one(rendered, "Deployment")["spec"]
    # Two would stop each other's Jobs, also for a moment during an upgrade.
    assert gate["replicas"] == 1 and gate["strategy"] == {"type": "Recreate"}
    claim = one(rendered, "PersistentVolumeClaim")["metadata"]
    assert claim["annotations"] == {"helm.sh/resource-policy": "keep"}
    pods = [
        d["spec"]["template"]["spec"] for d in rendered if d["kind"] == "Deployment"
    ]
    pods += [d["spec"] for d in rendered if d["kind"] == "Pod"]
    assert len(pods) == 3
    for pod in pods:
        # The released image has no other architecture.
        assert pod["nodeSelector"] == {"kubernetes.io/arch": "amd64"}
        assert pod["tolerations"] == [{"key": "pool", "operator": "Exists"}]
        assert pod["securityContext"]["runAsNonRoot"] is True
        for container in pod["containers"]:
            assert container["securityContext"] == {
                "allowPrivilegeEscalation": False,
                "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"]},
            }
    probes = gate["template"]["spec"]["containers"][0]
    assert probes["livenessProbe"]["httpGet"]["path"] == "/healthz"


UNSAFE = {
    "a digest that is none": ({"image": {"digest": "latest"}}, "digest"),
    "no keys": ({"secretName": ""}, "secretName"),
    "no authority": ({"caBundle": ""}, "caBundle"),
    "nothing governed": ({"governedNamespaces": []}, "governedNamespaces"),
    "its own namespace": (
        {"governedNamespaces": ["privatevault-gate"]},
        "cannot be governed",
    ),
    "the system's namespace": (
        {"governedNamespaces": ["kube-system"]},
        "cannot be governed",
    ),
    "no agents": ({"agents": []}, "agents"),
    "one user for two agents": (
        {"agents": [EXAMPLE["agents"][0], EXAMPLE["agents"][0] | {"name": "b"}]},
        "listed for two agents",
    ),
    "no budget": (
        {"agents": [{"name": "a", "users": ["u"]}]},
        "budget",
    ),
    "a guard that can change": (
        {"network": {"guardImage": "busybox:1.36"}},
        "guardImage",
    ),
    "no canary": ({"network": {"canaryIP": ""}}, "canaryIP"),
    "nothing kept shut": ({"network": {"never": []}}, "never"),
    "silence": ({"alarm": {"url": ""}}, "alarm.nobodyIsTold"),
    "an alarm in the clear": ({"alarm": {"url": "http://x.example"}}, "url"),
    "two gates": ({"replicaCount": 2}, "replicaCount"),
    "a misspelt name": ({"network": {"canaryIp": "10.96.0.78"}}, "canaryIp"),
}


@needs_helm
@pytest.mark.parametrize("case", UNSAFE)
def test_what_is_not_safe_does_not_render(tmp_path, case):
    change, says = UNSAFE[case]
    values = copy.deepcopy(EXAMPLE)
    for key, value in change.items():
        if isinstance(value, dict):
            values[key] = values[key] | value
        else:
            values[key] = value
    done = render(tmp_path, values)
    assert done.returncode != 0 and says in done.stderr, done.stderr


# ------------------------------------------------------------------ the tool


def init(tmp_path, *extra, bundle=None):
    good = {"keys": [{"usages": ["execution_authorization_signer"]}]}
    (tmp_path / "trust.json").write_text(json.dumps(bundle or good))
    (tmp_path / "feed.key").write_text("feed-secret")
    return subprocess.run(
        [sys.executable, str(ROOT / "tools/init_workload_gate.py")]
        + ["--out", str(tmp_path / "gate"), "--namespace", "privatevault-gate"]
        + ["--trust-bundle", str(tmp_path / "trust.json")]
        + ["--revocations-key-file", str(tmp_path / "feed.key"), *extra],
        capture_output=True,
        text=True,
    )


def test_the_tool_makes_what_the_chart_mounts(tmp_path):
    done = init(tmp_path)
    assert done.returncode == 0, done.stderr
    out = tmp_path / "gate"
    assert stat.S_IMODE((out / "secret.yaml").stat().st_mode) == 0o600
    secret = yaml.safe_load((out / "secret.yaml").read_text())
    values = yaml.safe_load((out / "values.yaml").read_text())
    assert secret["metadata"]["name"] == values["secretName"]
    data = {name: base64.b64decode(raw) for name, raw in secret["data"].items()}
    assert set(data) == {
        "receipt.key",
        "tls.crt",
        "tls.key",
        "trust-bundle.json",
        "revocations.key",
    }
    ca = x509.load_pem_x509_certificate(base64.b64decode(values["caBundle"]))
    leaf = x509.load_pem_x509_certificate(data["tls.crt"])
    leaf.verify_directly_issued_by(ca)
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert "pv-workload-gate.privatevault-gate.svc" in names.value.get_values_for_type(
        x509.DNSName
    )
    for secret_text in ("feed-secret", data["tls.key"].decode()[30:60]):
        assert secret_text not in done.stdout + done.stderr


def test_the_tool_replaces_nothing_and_wants_a_real_trust_bundle(tmp_path):
    assert init(tmp_path, bundle={"keys": [{"usages": ["other"]}]}).returncode == 1
    assert not (tmp_path / "gate").exists()
    assert init(tmp_path).returncode == 0
    before = (tmp_path / "gate/secret.yaml").read_text()
    assert "refused" in init(tmp_path).stderr
    assert (tmp_path / "gate/secret.yaml").read_text() == before


# ----------------------------------------------------- what runs in the cluster


def test_the_canary_answers_until_it_is_stopped():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    canary = subprocess.Popen(
        [sys.executable, "-m", "agent_dna.workload.canary", str(port)], cwd=ROOT
    )
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail("the canary does not answer")
        canary.send_signal(signal.SIGTERM)
        assert canary.wait(timeout=10) == 0
    finally:
        canary.kill()


def test_the_install_check_names_what_is_wrong(tmp_path):
    settings = {"network": {"canaries": [{"ip": "127.0.0.1", "port": 9}]}}
    (tmp_path / "settings.json").write_text(json.dumps(settings))
    ca = Pki(tmp_path / "pki").ca_cert.read_bytes()
    hook = copy.deepcopy(WEBHOOK)
    hook["webhooks"][0]["clientConfig"] = {
        "service": {"name": "gate", "namespace": "nowhere", "port": 443},
        "caBundle": base64.b64encode(ca).decode(),
    }
    (tmp_path / "webhook.yaml").write_text(yaml.safe_dump(hook))
    found = problems(tmp_path / "settings.json", tmp_path / "webhook.yaml")
    assert len(found) == 2
    assert "canary 127.0.0.1:9 cannot be reached" in found[0]
    assert "the gate does not answer" in found[1]


def test_the_alarm_can_go_to_a_private_authority(tmp_path):
    import http.server
    import threading

    pki = Pki(tmp_path / "pki")
    leaf = pki.leaf("alarms", server=True)
    got = []

    class Receiver(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass

    lab = Lab(tmp_path / "lab") if (tmp_path / "lab").mkdir() is None else None
    lab.cluster.hook = None
    lab.enforcement.tick(lab.now)
    (tmp_path / "key").write_text("k")
    with http.server.HTTPServer(("127.0.0.1", 0), Receiver) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(leaf.cert, leaf.key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"https://127.0.0.1:{server.server_port}/"
        with pytest.raises(OSError):
            Alarm(lab.enforcement, url, str(tmp_path / "key")).tick()
        assert got == []
        Alarm(lab.enforcement, url, str(tmp_path / "key"), str(pki.ca_cert)).tick()
        assert b"WEBHOOK_MISSING" in got[0]
        server.shutdown()
