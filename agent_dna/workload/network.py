"""A governed namespace has no network, except what a permit names.

Kubernetes adds network policies together, so one that allows undoes one that
denies. This module knows every policy that should exist, and nothing else may.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import socketserver
import threading
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from agent_dna.workload.job import (
    CONTROLLER_LABEL,
    IMAGE_PATTERN,
    Canary,
    Guard,
)
from agent_dna.workload.kube import Cluster
from agent_dna.workload.store import PENDING, WorkloadStore

log = logging.getLogger("privatevault.workload")

DENY = "privatevault-deny-all"
ALLOW = "privatevault-allow-"

# Cloud credentials live at link-local addresses. None of these is a place that
# a person who approves a destination would mean.
_NEVER = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/3"),  # multicast, reserved, broadcast
)


@dataclass(frozen=True)
class NetworkRules:
    """The operator's part: how isolation is tested, and what no permit opens."""

    guard: Guard
    never: tuple[ipaddress.IPv4Network, ...]

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any]) -> NetworkRules:
        if set(settings) != {"guard_image", "canaries", "never"}:
            raise ValueError("network needs guard_image, canaries and never")
        canaries = tuple(Canary(**canary) for canary in settings["canaries"])
        if not 1 <= len(canaries) <= 4:
            raise ValueError("network.canaries must name one to four addresses")
        for canary in canaries:
            ipaddress.IPv4Address(canary.ip)
        if not IMAGE_PATTERN.fullmatch(settings["guard_image"]):
            raise ValueError("network.guard_image must be pinned: name@sha256:digest")
        never = tuple(ipaddress.IPv4Network(net) for net in settings["never"])
        return cls(Guard(settings["guard_image"], canaries), never)

    def refusal(self, egress: Iterable[Mapping[str, Any]]) -> str | None:
        """Why one of these destinations may not be opened by any permit."""
        canaries = {canary.ip for canary in self.guard.canaries}
        for one in egress:
            address = ipaddress.IPv4Address(one["ip"])
            if any(address in net for net in (*_NEVER, *self.never)):
                return f"{address} may not be opened by a permit"
            if one["ip"] in canaries:
                return f"{address} is used to test that the network is closed"
        return None


def deny_policy(namespace: str) -> dict[str, Any]:
    return _policy(namespace, DENY, {}, {"policyTypes": ["Egress", "Ingress"]})


def allow_policy(
    namespace: str, job_uid: str, egress: Iterable[Mapping[str, Any]]
) -> dict[str, Any]:
    rules = [
        {
            "ports": [{"port": one["port"], "protocol": "TCP"}],
            "to": [{"ipBlock": {"cidr": f"{one['ip']}/32"}}],
        }
        for one in egress
    ]
    return _policy(
        namespace,
        ALLOW + job_uid,
        {"matchLabels": {CONTROLLER_LABEL: job_uid}},
        {"egress": rules, "policyTypes": ["Egress"]},
    )


def _policy(
    namespace: str, name: str, pods: dict[str, Any], rest: dict[str, Any]
) -> dict[str, Any]:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {"podSelector": pods} | rest,
    }


def _name(policy: Mapping[str, Any]) -> str:
    return str(policy["metadata"]["name"])


def _is_leftover(policy: Mapping[str, Any]) -> bool:
    """Named and aimed like one of ours. Its workload has ended, so it opens
    nothing: no other Pod gets that label."""
    job_uid = _name(policy).removeprefix(ALLOW)
    aim = {"matchLabels": {CONTROLLER_LABEL: job_uid}}
    return _name(policy) != job_uid and policy["spec"].get("podSelector") == aim


class NetworkKeeper:
    """Keeps the policies of the governed namespaces exactly as they should be."""

    def __init__(
        self, store: WorkloadStore, cluster: Cluster, rules: NetworkRules
    ) -> None:
        self.store, self.cluster, self.rules = store, cluster, rules

    def _wanted(self, namespace: str) -> dict[str, dict[str, Any]]:
        wanted = [deny_policy(namespace)]
        for workload in self.store.open():
            egress = workload["parameters"]["egress"]
            if workload["namespace"] != namespace or not egress:
                continue
            if workload["state"] != PENDING:
                wanted.append(allow_policy(namespace, workload["job_uid"], egress))
        return {_name(policy): policy for policy in wanted}

    def problem(self, namespace: str) -> str | None:
        """Why nothing may start in this namespace now."""
        # Read before the store: a policy made for a workload is written after it.
        found = self.cluster.policies(namespace)
        wanted = self._wanted(namespace)
        names = {_name(policy) for policy in found}
        if DENY not in names:
            return "the namespace has no rule that closes its network"
        for policy in found:
            mine = wanted.get(_name(policy))
            if mine is None and not _is_leftover(policy):
                return f"network policy {_name(policy)} is not from this gate"
            if mine is not None and policy["spec"] != mine["spec"]:
                return f"network policy {_name(policy)} was changed"
        try:
            others = self.cluster.plugin_policies(namespace)
        except PermissionError as exc:
            return str(exc)
        if others:
            return f"network policy {others[0]} is not from this gate"
        return self.silent_canary()

    def silent_canary(self) -> str | None:
        """Without a canary that answers, nobody can tell open from closed."""
        for canary in self.rules.guard.canaries:
            if not _answers(canary):
                return f"canary {canary.ip}:{canary.port} does not answer"
        return None

    def open(self, workload: Mapping[str, Any]) -> None:
        """Open what the permit names. Until then the Pods have no network, so a
        failure here is left to the next round."""
        egress = workload["parameters"]["egress"]
        if not egress:
            return
        policy = allow_policy(workload["namespace"], workload["job_uid"], egress)
        try:
            self.cluster.write_policy(policy, replace=False)
        except Exception as exc:
            log.warning("%s not opened yet: %s", _name(policy), exc)

    def tick(self, namespace: str, now: datetime) -> None:
        found = {_name(p): p for p in self.cluster.policies(namespace)}
        wanted = self._wanted(namespace)
        for name, mine in wanted.items():
            theirs = found.pop(name, None)
            if theirs is not None and theirs["spec"] == mine["spec"]:
                continue
            self.cluster.write_policy(mine, replace=theirs is not None)
            if theirs is not None:
                self._note("CHANGED", theirs, now)
            elif name == DENY:
                self._note("MISSING", mine, now)
        for policy in found.values():
            self.cluster.delete_policy(policy)
            if not _is_leftover(policy):
                self._note("NOT_FROM_GATE", policy, now)
        for other in self.cluster.plugin_policies(namespace):
            self.cluster.delete_plugin_policy(other)
            uid = other.metadata["uid"]
            self.store.network_restored(
                "NOT_FROM_GATE", namespace, str(other), uid, now
            )

    def _note(self, reason: str, policy: Mapping[str, Any], now: datetime) -> None:
        about = policy["metadata"]
        self.store.network_restored(
            reason,
            about["namespace"],
            f"networkpolicy/{about['name']}",
            about.get("uid", ""),
            now,
        )


def _answers(canary: Canary) -> bool:
    try:
        with socket.create_connection((canary.ip, canary.port), timeout=1):
            return True
    except OSError:
        return False


class _Close(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        pass


class _Listener(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


@contextmanager
def canary_listener(host: str, port: int) -> Iterator[None]:
    """Accepts and closes. Pods must be able to reach it when nothing stops them,
    and never can when something does."""
    with _Listener((host, port), _Close) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield
        finally:
            server.shutdown()
