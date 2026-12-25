"""Cilium as the network of the proof's node, in place of what k3s brings.

It enforces policies in the kernel, with eBPF, and does the work of kube-proxy
too. GKE's Dataplane V2 is built on it. The images come from the RKE2 release on
GitHub, which mirrors Cilium's, and the chart is Cilium's own. Both are checked
against the digests below.
"""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import yaml

VERSION = "1.20.5"
ARCHIVE = "rke2-images-cilium.linux-amd64.tar.gz"
CHART = f"cilium-{VERSION}.tgz"
FILES = {
    ARCHIVE: (
        "https://github.com/rancher/rke2/releases/download/v1.37.4%2Brke2r1/",
        "a51c484515776ea721bfc47952f92ed6107342e1a681c39c5ca3cfbf3ed6c394",
    ),
    CHART: (
        "https://raw.githubusercontent.com/cilium/charts/master/",
        "0c7592eb75179ecf46dd3ec22145916f0164c4401214ea15afb5b230b1d11a21",
    ),
}
FLAGS = ["--disable-network-policy", "--flannel-backend=none", "--disable-kube-proxy"]
AGENT, CONTROLLER = "cilium", "cilium-operator"
_MIRROR = "docker.io/rancher/mirrored-cilium-"
_IMAGES = (f"{_MIRROR}cilium:v{VERSION}", f"{_MIRROR}operator-generic:v{VERSION}")


def images(downloads: Path) -> list[Path]:
    """The two images that are needed, out of the eleven in the archive."""
    small = downloads / f"cilium-{VERSION}-images.tar"
    if not small.exists():
        part = small.with_suffix(".part")
        with (
            tarfile.open(downloads / ARCHIVE) as archive,
            tarfile.open(part, "w") as to,
        ):
            listed = archive.extractfile("manifest.json")
            every = json.load(listed) if listed else []
            found = [image for image in every if image["RepoTags"][0] in _IMAGES]
            if len(found) != len(_IMAGES):
                raise RuntimeError("the archive does not have Cilium's images")
            wanted = {name for i in found for name in (i["Config"], *i["Layers"])}
            for member in archive:
                if member.name in wanted:
                    to.addfile(member, archive.extractfile(member))
            index, raw = tarfile.TarInfo("manifest.json"), json.dumps(found).encode()
            index.size = len(raw)
            to.addfile(index, io.BytesIO(raw))
        part.rename(small)
    return [small]


def manifests(downloads: Path, home: Path, helm: str) -> list[dict[str, Any]]:
    image = {"tag": f"v{VERSION}", "useDigest": False, "pullPolicy": "Never"}
    values = {
        "image": image | {"repository": f"{_MIRROR}cilium"},
        # The chart adds "-generic" to this name.
        "operator": {
            "replicas": 1,
            "image": image | {"repository": f"{_MIRROR}operator"},
        },
        "ipam": {"mode": "kubernetes"},
        "kubeProxyReplacement": True,
        "k8sServiceHost": "127.0.0.1",
        "k8sServicePort": 6443,
        "cni": {"binPath": f"{home}/cni/bin", "confPath": f"{home}/cni/net.d"},
        "cgroup": {"autoMount": {"enabled": False}, "hostRoot": "/sys/fs/cgroup"},
        # Not needed for policies on addresses and ports.
        "l7Proxy": False,
        "envoy": {"enabled": False},
        "hubble": {"enabled": False},
    }
    done = subprocess.run(
        [helm, "template", "cilium", str(downloads / CHART)]
        + ["--namespace", "kube-system", "--values", "-"],
        input=json.dumps(values),
        capture_output=True,
        text=True,
    )
    if done.returncode:
        raise RuntimeError(f"helm template: {done.stderr}")
    return [document for document in yaml.safe_load_all(done.stdout) if document]


def leave() -> None:
    """Cilium's programs stay in the kernel when it is gone. Take them out."""
    for link in ("cilium_vxlan", "cilium_host"):
        subprocess.run(["ip", "link", "del", link], capture_output=True)
    for path in ("/sys/fs/bpf/cilium", "/sys/fs/bpf/tc", "/run/cilium"):
        shutil.rmtree(path, ignore_errors=True)
    # Its chart puts this one there, for the network cards of Pods.
    Path("/etc/sysctl.d/99-zzz-override_cilium.conf").unlink(missing_ok=True)
