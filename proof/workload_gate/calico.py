"""Calico as the network of the proof's node, in place of what k3s brings.

The images and the manifest come from the Calico release on GitHub, checked
against the digest below. The manifest is Calico's own, with two changes: its
files stay in the proof's folder, and what needs eBPF is off: the step that
prepares it, and XDP. The default, iptables, uses neither for the policies here,
and without eBPF on the host XDP fails and retries until new Pods wait for seconds.
"""

from __future__ import annotations

import tarfile
from pathlib import Path
from typing import Any

import yaml

VERSION = "v3.32.2"
ARCHIVE = f"release-{VERSION}.tgz"
RELEASE = f"https://github.com/projectcalico/calico/releases/download/{VERSION}/"
DIGEST = "d88cb7e2f7d56b5a24bd2853300f026bab7b1debd978b0c8a1d560a1707a26fd"
FLAGS = ["--disable-network-policy", "--flannel-backend=none"]
_IMAGES = ("calico-node.tar", "calico-cni.tar", "calico-kube-controllers.tar")
_MANIFEST = "calico-vxlan.yaml"
_MOVED = {
    "cni-bin-dir": "cni/bin",
    "cni-net-dir": "cni/net.d",
    "cni-log-dir": "cni/log",
    "host-local-net-dir": "cni/networks",
    "var-run-calico": "calico/run",
    "var-lib-calico": "calico/lib",
    "policysync": "calico/policysync",
}


def unpack(downloads: Path) -> Path:
    """The few files that are needed, out of an archive of a gigabyte."""
    folder = downloads / f"calico-{VERSION}"
    wanted = {f"images/{name}" for name in _IMAGES} | {f"manifests/{_MANIFEST}"}
    if not all((folder / Path(name).name).exists() for name in wanted):
        folder.mkdir(exist_ok=True)
        with tarfile.open(downloads / ARCHIVE) as archive:
            for name in sorted(wanted):
                source = archive.extractfile(f"release-{VERSION}/{name}")
                if source is None:
                    raise RuntimeError(f"{name} is not in the Calico release")
                part = folder / "part"
                with part.open("wb") as target:
                    while chunk := source.read(1 << 20):
                        target.write(chunk)
                part.rename(folder / Path(name).name)
    return folder


def images(downloads: Path) -> list[Path]:
    return [unpack(downloads) / name for name in _IMAGES]


def containerd(home: Path) -> str:
    """Where the node finds Calico's plugin."""
    return (
        "\n[plugins.'io.containerd.cri.v1.runtime'.cni]\n"
        f'  bin_dir = "{home}/cni/bin"\n'
        f'  conf_dir = "{home}/cni/net.d"\n'
    )


def manifests(downloads: Path, home: Path) -> list[dict[str, Any]]:
    text = (unpack(downloads) / _MANIFEST).read_text()
    text = text.replace("quay.io/calico/", "docker.io/calico/")  # as in the archive
    found = [document for document in yaml.safe_load_all(text) if document]
    for document in found:
        if document["kind"] == "ConfigMap":
            config = document["data"]["cni_network_config"]
            document["data"]["cni_network_config"] = config.replace(
                '"/var/log/calico/cni/cni.log"',
                f'"{home}/cni/log/cni.log", "nodename_file": "{home}/calico/lib/nodename"',
            )
        if document["kind"] == "DaemonSet":
            _keep_in(home, document["spec"]["template"]["spec"])
    return found


def _keep_in(home: Path, pod: dict[str, Any]) -> None:
    for volume in pod["volumes"]:
        if volume["name"] in _MOVED:
            path = home / _MOVED[volume["name"]]
            path.mkdir(parents=True, exist_ok=True)
            volume["hostPath"]["path"] = str(path)
    first = pod["initContainers"]
    pod["initContainers"] = [c for c in first if c["name"] != "ebpf-bootstrap"]
    for container in pod["initContainers"] + pod["containers"]:
        env = container.setdefault("env", [])
        if container["name"] == "install-cni":
            env.append({"name": "CNI_NET_DIR", "value": str(home / "cni/net.d")})
        if container["name"] == "calico-node":
            env.append({"name": "CALICO_IPV4POOL_CIDR", "value": "10.42.0.0/16"})
            env.append({"name": "FELIX_XDPENABLED", "value": "false"})
