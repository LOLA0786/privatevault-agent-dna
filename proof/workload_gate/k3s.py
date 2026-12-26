"""A real Kubernetes node (k3s) for the proof, or two. Needs Linux and root.

The binary and its images come from the k3s release on GitHub and are checked
against the digests below. Nothing is installed: everything is in one folder.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import signal
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext, suppress
from functools import partial
from pathlib import Path
from typing import Any, Literal

from . import calico, cilium
from .second_node import SecondNode

VERSION = "v1.33.4+k3s1"
RELEASE = "https://github.com/k3s-io/k3s/releases/download/v1.33.4%2Bk3s1/"
DIGESTS = {
    "k3s": "10da34c350ab8a02e4513a6021046db9e9afecc31bae77419bc6444cbd7b1400",
    "k3s-airgap-images-amd64.tar.zst": "1a3738a77c4a3fef4a85c16d7f2eadcd337605f9279fcddbc3eb4f982fbd2238",
}
_BUSYBOX = "docker.io/rancher/mirrored-library-busybox"
IMAGE = (
    f"{_BUSYBOX}@sha256:"
    "21a5bc93624c80bf8022b7bfad82a3242fa380bb9869300fe5ab4326311ae0ff"
)
_OFF = "traefik,servicelb,metrics-server"
_ADDONS = ("coredns", "local-path-provisioner")
_ALSO_OFF = "local-storage,coredns"  # a gate inside the cluster needs these two

# What enforces network policies: nothing, k3s itself (kube-router), or a plugin.
Network = Literal["nothing", "k3s", "calico", "cilium"]
_PLUGINS = {"calico": calico, "cilium": cilium}


def _fetch(url: str, path: Path) -> None:
    """GitHub is sometimes too busy to answer. A missing file stays missing."""
    part = path.with_name(path.name + ".part")
    for wait in (5, 15, 45, 90, None):
        try:
            urllib.request.urlretrieve(url, part)  # noqa: S310 - https
            part.rename(path)
            return
        except OSError as error:  # an answer such as 503, or a lost connection
            code = getattr(error, "code", 503)
            if wait is None or (code < 500 and code != 429):
                raise
            print(f"{path.name}: {error}. Again in {wait} s", flush=True)
            time.sleep(wait)


def download(folder: Path, network: Network) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    files = {name: (RELEASE, digest) for name, digest in DIGESTS.items()}
    if plugin := _PLUGINS.get(network):
        files |= plugin.FILES
    for name, (release, digest) in files.items():
        path = folder / name
        if not path.exists():
            print(f"Downloading {name}", flush=True)
            _fetch(release + name, path)
        with path.open("rb") as fh:
            found = hashlib.file_digest(fh, "sha256").hexdigest()
        if found != digest:
            raise RuntimeError(f"{name} is not the pinned file: {found}")
    (folder / "k3s").chmod(0o755)


class K3s:
    def __init__(self, binary: Path, folder: Path) -> None:
        self.binary, self.folder = binary, folder
        self.kubeconfig = folder / "admin.yaml"
        self.second: SecondNode | None = None

    def ctl(self, *args: str, stdin: Any = None, ok: bool = True) -> str:
        """kubectl as the cluster administrator."""
        return self.ctl_as([], *args, stdin=stdin, ok=ok)

    def ctl_as(
        self, who: list[str], *args: str, stdin: Any = None, ok: bool = True
    ) -> str:
        done = subprocess.run(
            [str(self.binary), "kubectl", "--kubeconfig", str(self.kubeconfig)]
            + [*who, *args],
            input=None if stdin is None else json.dumps(stdin),
            capture_output=True,
            text=True,
            env=_plain_env(),
            timeout=60,
        )
        if ok and done.returncode:
            raise RuntimeError(f"kubectl {args}: {done.stderr}")
        return done.stdout + done.stderr

    def ready_nodes(self) -> int:
        if not self.kubeconfig.exists():
            return 0
        return self.ctl("get", "nodes", ok=False).count(" Ready ")

    def namespace(self, name: str) -> None:
        self.ctl("create", "namespace", name)
        # Pods are refused until Kubernetes has made this account.
        self.ctl("wait", "serviceaccount/default", "-n", name, "--for=create")

    def token(self, namespace: str, account: str) -> str:
        return self.ctl(
            "create", "token", account, "-n", namespace, "--duration=2h"
        ).strip()

    @property
    def server(self) -> str:
        return "https://127.0.0.1:6443"

    @property
    def ca(self) -> Path:
        path = self.folder / "ca.crt"
        if not path.exists():
            raw = self.ctl("config", "view", "--raw", "-o", "json")
            (cluster,) = json.loads(raw)["clusters"]
            data = cluster["cluster"]["certificate-authority-data"]
            path.write_bytes(base64.b64decode(data))
        return path


def _plain_env() -> dict[str, str]:
    """Without proxy settings: everything here talks to this computer only."""
    skip = ("INVOCATION_ID",)  # k3s would think that systemd started it
    return {
        k: v
        for k, v in os.environ.items()
        if "proxy" not in k.lower() and k not in skip
    }


def _may_lower_oom_score() -> bool:
    """Some hosts do not let even root do this."""
    try:
        score = Path("/proc/self/oom_score_adj")
        was = score.read_text()
        score.write_text("-998")
        score.write_text(was)
    except PermissionError:
        return False
    return True


def _configure_containerd(data: Path, node: Any, extra: str = "") -> None:
    """k3s writes containerd's configuration, and takes changes as a template."""
    config = data / "agent/etc/containerd/config.toml"
    config.parent.mkdir(parents=True, exist_ok=True)
    text = '{{ template "base" . }}\n'
    if not _may_lower_oom_score():
        # The setting for such hosts belongs in a section that the base has.
        section = "[plugins.'io.containerd.cri.v1.runtime']\n"
        with node():
            _wait(config.exists, 90, "containerd was not configured")
        text = config.read_text()
        if text.count(section) != 1:
            raise RuntimeError("unexpected containerd configuration")
        text = text.replace(section, section + "  restrict_oom_score_adj = true\n")
    config.with_name("config-v3.toml.tmpl").write_text(text + extra)


@contextmanager
def _process(binary: Path, folder: Path, flags: list[str]) -> Iterator[None]:
    with (folder / "k3s.log").open("ab") as log:
        server = subprocess.Popen(
            [str(binary), "server", "--data-dir", str(folder / "data")]
            + ["--write-kubeconfig", str(folder / "admin.yaml")]
            + ["--write-kubeconfig-mode", "600", "--disable", _OFF]
            + ["--disable-helm-controller", "--disable-cloud-controller"]
            + flags,
            stdout=log,
            stderr=log,
            env=_plain_env(),
            start_new_session=True,
        )
    try:
        yield
    finally:
        os.killpg(server.pid, signal.SIGTERM)
        server.wait(timeout=60)


def _wait(done: Any, seconds: float, problem: str) -> None:
    end = time.monotonic() + seconds
    while not done():
        if time.monotonic() > end:
            raise RuntimeError(problem)
        time.sleep(0.5)


@contextmanager
def cluster(
    downloads: Path,
    folder: Path,
    network: Network,
    *,
    nodes: int = 1,
    gate_image: Path | None = None,
    helm: str = "helm",
) -> Iterator[K3s]:
    binary = downloads / "k3s"
    archives = [downloads / "k3s-airgap-images-amd64.tar.zst"]
    flags = ["--disable-network-policy"] if network == "nothing" else []
    extra = ""
    if plugin := _PLUGINS.get(network):
        archives += plugin.images(downloads)
        flags += plugin.FLAGS
        extra = (
            "\n[plugins.'io.containerd.cri.v1.runtime'.cni]\n"
            f'  bin_dir = "{folder}/cni/bin"\n'
            f'  conf_dir = "{folder}/cni/net.d"\n'
        )
    if gate_image:
        archives.append(gate_image.resolve())
    _link_images(folder / "data", archives)
    second = SecondNode(binary, folder, _plain_env()) if nodes == 2 else None
    flags += second.server_flags if second else []
    flags += [] if gate_image else ["--disable", _ALSO_OFF]
    with second.wired() if second else nullcontext():
        first = partial(_process, binary, folder, flags)
        _configure_containerd(folder / "data", first, extra)
        with first():
            k3s = K3s(binary, folder)
            k3s.second = second
            try:
                _get_ready(k3s, downloads, network, helm)
            except RuntimeError:
                _explain(k3s)
                raise
            with _joined(k3s, second, archives) if second else nullcontext():
                try:
                    yield k3s
                finally:
                    _empty(k3s, network, inside=gate_image is not None)


def _link_images(data: Path, archives: list[Path]) -> None:
    images = data / "agent/images"
    images.mkdir(parents=True, exist_ok=True)
    for archive in archives:
        (images / archive.name).symlink_to(archive)


@contextmanager
def _joined(k3s: K3s, second: SecondNode, archives: list[Path]) -> Iterator[None]:
    _link_images(second.data, archives)
    _configure_containerd(second.data, second.running)
    with second.running():
        try:
            _wait(lambda: k3s.ready_nodes() == 2, 180, "the second node did not join")
            _name_image([*second.inside(), str(k3s.binary)])
        except RuntimeError:
            print("\n".join(second.log.read_text().splitlines()[-40:]), flush=True)
            _explain(k3s)
            raise
        yield


def _empty(k3s: K3s, network: Network, *, inside: bool) -> None:
    if k3s.second:
        k3s.second.reconnect()
    k3s.ctl("delete", "validatingwebhookconfigurations", "--all", ok=False)
    for namespace in ("research", "agents", "outside"):
        k3s.ctl("delete", "jobs,pods", "--all", "-n", namespace, ok=False)
    if inside:
        for namespace in ("privatevault-gate", "kube-system"):
            which = ("deployments,pods", "--all", "-n", namespace)
            if network not in _PLUGINS or namespace != "kube-system":
                k3s.ctl("delete", *which, ok=False)
    if plugin := _PLUGINS.get(network):
        k3s.ctl("delete", "deployment", *_ADDONS, "-n", "kube-system", ok=False)
        _stop_plugin(k3s, plugin.CONTROLLER, plugin.AGENT)
        plugin.leave()


def _name_image(k3s: list[str]) -> None:
    """The Job names the image by digest, so a node must know it by that."""
    tag = [*k3s, "ctr", "images", "tag", f"{_BUSYBOX}:1.36.1", IMAGE]

    def tagged() -> bool:
        return subprocess.run(tag, capture_output=True).returncode == 0

    _wait(tagged, 120, "a node did not load its images")


def _get_ready(k3s: K3s, downloads: Path, network: Network, helm: str) -> None:
    if plugin := _PLUGINS.get(network):
        items = plugin.manifests(downloads, k3s.folder, helm)
        _start_plugin(k3s, plugin.AGENT, items)

    _wait(lambda: k3s.ready_nodes() >= 1, 180, "Kubernetes did not start")
    _name_image([str(k3s.binary)])


def _explain(k3s: K3s) -> None:
    """The folder is gone afterwards, so print what tells why."""
    print("\n".join((k3s.folder / "k3s.log").read_text().splitlines()[-40:]))
    if k3s.kubeconfig.exists():
        system = ("-n", "kube-system")
        print(k3s.ctl("get", "pods", "-A", "-o", "wide", ok=False))
        print(k3s.ctl("get", "events", *system, ok=False)[-4000:])
        for plugin in _PLUGINS.values():
            node = ("logs", f"daemonset/{plugin.AGENT}", *system, "--tail=60")
            print(k3s.ctl(*node, ok=False), flush=True)


def _start_plugin(k3s: K3s, agent: str, items: list[dict[str, Any]]) -> None:
    def answers() -> bool:
        up = k3s.kubeconfig.exists()
        return up and k3s.ctl("get", "--raw", "/readyz", ok=False) == "ok"

    _wait(answers, 90, "the API server did not start")
    everything = {"apiVersion": "v1", "kind": "List", "items": items}
    k3s.ctl("apply", "--server-side", "-f", "-", stdin=everything)
    node = ("get", "daemonset", agent, "-n", "kube-system")
    count = (*node, "-o", "jsonpath={.status.numberReady}")
    _wait(lambda: k3s.ctl(*count) == "1", 300, f"{agent} did not start")


def _stop_plugin(k3s: K3s, controller: str, agent: str) -> None:
    """Containers outlive k3s, and this one would go on writing firewall rules.
    Its own network plugin takes the other Pod down, so it goes last."""

    def running(name: str) -> bool:
        return name in k3s.ctl("get", "pods", "-n", "kube-system", ok=False)

    def containers() -> bytes:
        tasks = [str(k3s.binary), "ctr", "tasks", "ls", "-q"]
        return subprocess.run(tasks, capture_output=True).stdout

    with suppress(RuntimeError):  # the proof is over, so this decides nothing
        for kind, name in (("deployment", controller), ("daemonset", agent)):
            k3s.ctl("delete", kind, name, "-n", "kube-system", ok=False)
            _wait(lambda name=name: not running(name), 60, f"{name} did not stop")
        _wait(lambda: not containers(), 30, "containers are left")


def api_call(
    k3s: K3s, token: str, method: str, path: str, body: Any = None
) -> tuple[int, str]:
    """A plain HTTPS request to the Kubernetes API, with no client library."""
    import ssl

    http = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(
            context=ssl.create_default_context(cafile=str(k3s.ca))
        ),
    )
    kind = "merge-patch+json" if method == "PATCH" else "json"
    request = urllib.request.Request(  # noqa: S310 - https, this computer
        k3s.server + path,
        data=None if body is None else json.dumps(body).encode(),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": f"application/{kind}",
        },
        method=method,
    )
    try:
        with http.open(request, timeout=30) as answer:
            return answer.status, answer.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read()).get("message", "")
