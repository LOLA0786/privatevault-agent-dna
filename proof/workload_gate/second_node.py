"""A second real node on the same machine, which can be cut off.

It is a k3s agent with its own network, mounts and cgroups. One virtual cable
joins it to the first node. Governed Jobs run here: the first node takes only
what names it.
"""

from __future__ import annotations

import os
import signal
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

CONTROL, WORKER = "one", "two"
CONTROL_IP, WORKER_IP = "10.99.0.1", "10.99.0.2"
_NAME = "pv-two"  # of its network and its cgroup
_HERE, _THERE = "pv-one-end", "pv-two-end"
_TOKEN = "two-nodes-on-one-machine"  # noqa: S105 - the cluster lives for minutes
_OWN = "/run/k3s /run/flannel /var/lib/kubelet /var/lib/cni"


def _ip(*args: str, ok: bool = True) -> str:
    done = subprocess.run(["ip", *args], capture_output=True, text=True)
    if ok and done.returncode:
        raise RuntimeError(f"ip {' '.join(args)}: {done.stderr}")
    return done.stdout


class SecondNode:
    server_flags = [
        *("--token", _TOKEN, "--node-name", CONTROL),
        *("--node-ip", CONTROL_IP, "--advertise-address", CONTROL_IP),
        *("--flannel-iface", _HERE, "--node-taint", "only=control:NoSchedule"),
    ]

    def __init__(self, binary: Path, folder: Path, env: dict[str, str]) -> None:
        self.binary, self.folder, self.env = binary, folder, env
        self.data, self.log = folder / "second", folder / "second.log"
        self._pid = 0

    @contextmanager
    def wired(self) -> Iterator[None]:
        self._unplug()
        _ip("netns", "add", _NAME)
        try:
            _ip("link", "add", _HERE, "type", "veth", "peer", "name", _THERE)
            _ip("link", "set", _THERE, "netns", _NAME)
            _ip("addr", "add", f"{CONTROL_IP}/24", "dev", _HERE)
            _ip("link", "set", _HERE, "up")
            inside = ("netns", "exec", _NAME, "ip")
            _ip(*inside, "link", "set", "lo", "up")
            _ip(*inside, "addr", "add", f"{WORKER_IP}/24", "dev", _THERE)
            _ip(*inside, "link", "set", _THERE, "up")
            _ip(*inside, "route", "add", "default", "via", CONTROL_IP)
            yield
        finally:
            for pid in _ip("netns", "pids", _NAME, ok=False).split():
                os.kill(int(pid), signal.SIGKILL)  # what outlived its node
            self._unplug()

    @staticmethod
    def _unplug() -> None:
        _ip("netns", "del", _NAME, ok=False)
        _ip("link", "del", _HERE, ok=False)

    def cut_off(self) -> None:
        _ip("link", "set", _HERE, "down")

    def reconnect(self) -> None:
        _ip("link", "set", _HERE, "up")

    def inside(self) -> list[str]:
        """The start of a command that is to run on this node."""
        return ["nsenter", f"--target={self._pid}", "--mount", "--net"]

    @contextmanager
    def running(self) -> Iterator[None]:
        _make_cgroup()
        # The node proves with this file that it is the one that joined before.
        password = self.folder / "second-password"
        password.mkdir(exist_ok=True)
        agent = (
            f"{self.binary} agent --data-dir {self.data} --token {_TOKEN} "
            f"--server https://{CONTROL_IP}:6443 --node-name {WORKER} "
            f"--node-ip {WORKER_IP} --flannel-iface {_THERE} "
            f"--kubelet-arg=cgroup-root=/{_NAME}"
        )
        script = (
            "mount --make-rprivate / && "
            f"for d in {_OWN}; do mkdir -p $d && mount -t tmpfs tmpfs $d || exit 1; "
            "done; mkdir -p /etc/rancher/node && "
            f"mount --bind {password} /etc/rancher/node && exec {agent}"
        )
        with self.log.open("ab") as log:
            node = subprocess.Popen(
                ["nsenter", f"--net=/run/netns/{_NAME}", "unshare", "--mount"]
                + ["sh", "-c", script],
                stdout=log,
                stderr=log,
                env=self.env,
                start_new_session=True,
            )
        self._pid = node.pid
        try:
            yield
        finally:
            os.killpg(node.pid, signal.SIGTERM)
            try:
                node.wait(timeout=60)
            except subprocess.TimeoutExpired:
                os.killpg(node.pid, signal.SIGKILL)
                node.wait(timeout=10)


def _make_cgroup() -> None:
    """Each kubelet removes what it does not know below its own cgroup."""
    root = Path("/sys/fs/cgroup")
    if (root / "cgroup.controllers").exists():
        (root / _NAME).mkdir(exist_ok=True)
        for controller in (root / "cgroup.controllers").read_text().split():
            with suppress(OSError):  # one that is in use elsewhere
                (root / "cgroup.subtree_control").write_text(f"+{controller}")
        return
    for hierarchy in root.iterdir():
        if (hierarchy / "tasks").exists():
            (hierarchy / _NAME).mkdir(exist_ok=True)
    for name in ("cpuset.cpus", "cpuset.mems"):  # empty in a new cpuset
        value = (root / "cpuset" / name).read_text()
        (root / "cpuset" / _NAME / name).write_text(value)
