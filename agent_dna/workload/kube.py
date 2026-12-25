"""The calls the gate makes to the Kubernetes API."""

from __future__ import annotations

import json
import logging
import ssl
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from agent_dna.workload.job import GRACE_SECONDS

log = logging.getLogger("privatevault.workload")

_DISCOVERY = "application/json;v=v2;g=apidiscovery.k8s.io;as=APIGroupDiscoveryList"


@dataclass(frozen=True)
class PluginPolicy:
    """A policy of a kind that a network plugin brought, such as Calico."""

    path: str
    metadata: Mapping[str, Any]

    def __str__(self) -> str:
        _, _, group, _, _, _, resource, name = self.path.split("/")
        return f"{resource}.{group}/{name}"


class Cluster(Protocol):
    def jobs(self, namespace: str) -> list[dict[str, Any]]: ...

    def pods(self, namespace: str) -> list[dict[str, Any]]: ...

    def delete_job(self, namespace: str, name: str, uid: str) -> None: ...

    def delete_pod(
        self, namespace: str, name: str, uid: str, *, grace: int = GRACE_SECONDS
    ) -> None: ...

    def webhook(self, name: str) -> dict[str, Any] | None: ...

    def labels(self, namespace: str) -> dict[str, str]: ...

    def node_heard(self, node: str) -> str: ...

    def policies(self, namespace: str) -> list[dict[str, Any]]: ...

    def write_policy(self, policy: dict[str, Any], *, replace: bool) -> None: ...

    def delete_policy(self, policy: Mapping[str, Any]) -> None: ...

    def plugin_policies(self, namespace: str) -> list[PluginPolicy]: ...

    def delete_plugin_policy(self, policy: PluginPolicy) -> None: ...


class KubeCluster:
    """Uses the gate's own identity: a client certificate or a token file."""

    def __init__(
        self,
        server: str,
        *,
        ca_file: str,
        token_file: str | None = None,
        cert_file: str | None = None,
        key_file: str | None = None,
        # Longer than the webhook's 5 s: then a gate that cannot be reached shows
        # as an answer of the API server, which says so.
        timeout: float = 8.0,
    ) -> None:
        if not server.startswith("https://"):
            raise ValueError("the Kubernetes API must be https")
        if (token_file is None) == (cert_file is None):
            raise ValueError("set either a token file or a client certificate")
        self.server, self.timeout = server.rstrip("/"), timeout
        self.token_file = token_file
        context = ssl.create_default_context(cafile=ca_file)
        if cert_file is not None:
            context.load_cert_chain(cert_file, key_file)
        # The API server is addressed directly, never through a proxy.
        self._http = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=context),
        )

    def _call(
        self, method: str, path: str, body: Any = None, accept: str = "application/json"
    ) -> Any:
        kind = "merge-patch+json" if method == "PATCH" else "json"
        headers = {"Accept": accept, "Content-Type": f"application/{kind}"}
        if self.token_file is not None:
            token = Path(self.token_file).read_text(encoding="utf-8").strip()
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(  # noqa: S310 - https checked above
            self.server + path,
            data=None if body is None else json.dumps(body).encode(),
            headers=headers,
            method=method,
        )
        try:
            with self._http.open(request, timeout=self.timeout) as answer:
                return json.loads(answer.read())
        except urllib.error.HTTPError as exc:
            exc.msg = _said(exc) or exc.msg
            raise

    def jobs(self, namespace: str) -> list[dict[str, Any]]:
        path = f"/apis/batch/v1/namespaces/{namespace}/jobs"
        return list(self._call("GET", path)["items"])

    def pods(self, namespace: str) -> list[dict[str, Any]]:
        return list(self._call("GET", f"/api/v1/namespaces/{namespace}/pods")["items"])

    def _delete(self, path: str, uid: str, **options: Any) -> None:
        body = {
            "kind": "DeleteOptions",
            "apiVersion": "v1",
            "preconditions": {"uid": uid},
        }
        try:
            self._call("DELETE", path, body | options)
        except urllib.error.HTTPError as exc:
            if exc.code not in (404, 409):  # gone, or another object by now
                raise

    def delete_job(self, namespace: str, name: str, uid: str) -> None:
        path = f"/apis/batch/v1/namespaces/{namespace}/jobs/{name}"
        self._delete(path, uid, propagationPolicy="Background")

    def delete_pod(
        self, namespace: str, name: str, uid: str, *, grace: int = GRACE_SECONDS
    ) -> None:
        """Ask the node to stop it. Never forced: a forced delete removes the
        Pod from the list before anyone knows that its processes are gone."""
        path = f"/api/v1/namespaces/{namespace}/pods/{name}"
        self._delete(path, uid, gracePeriodSeconds=grace)

    def webhook(self, name: str) -> dict[str, Any] | None:
        kind = "admissionregistration.k8s.io/v1/validatingwebhookconfigurations"
        try:
            return dict(self._call("GET", f"/apis/{kind}/{name}"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise

    def labels(self, namespace: str) -> dict[str, str]:
        found = self._call("GET", f"/api/v1/namespaces/{namespace}")
        return dict(found["metadata"].get("labels") or {})

    def node_heard(self, node: str) -> str:
        """The node's last sign of life, or nothing when there is none to read."""
        leases = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases"
        try:
            lease = self._call("GET", f"{leases}/{node}")
        except urllib.error.HTTPError as exc:
            if exc.code == 403:
                log.warning("the gate has no right to read node leases")
            if exc.code in (403, 404):
                return ""
            raise
        return str(lease["spec"].get("renewTime") or "")

    @staticmethod
    def _policies(namespace: str) -> str:
        return f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies"

    def policies(self, namespace: str) -> list[dict[str, Any]]:
        return list(self._call("GET", self._policies(namespace))["items"])

    def write_policy(self, policy: dict[str, Any], *, replace: bool) -> None:
        path = self._policies(policy["metadata"]["namespace"])
        if replace:
            self._call("PUT", f"{path}/{policy['metadata']['name']}", policy)
            return
        try:
            self._call("POST", path, policy)
        except urllib.error.HTTPError as exc:
            if exc.code != 409:  # there already
                raise

    def delete_policy(self, policy: Mapping[str, Any]) -> None:
        metadata = policy["metadata"]
        path = f"{self._policies(metadata['namespace'])}/{metadata['name']}"
        self._take_out(path, metadata)

    def _take_out(self, path: str, metadata: Mapping[str, Any]) -> None:
        """Delete a policy now. With a finalizer it would stay, and stay open."""
        if metadata.get("finalizers"):
            patch = {"metadata": {"uid": metadata["uid"], "finalizers": None}}
            try:
                self._call("PATCH", path, patch)
            except urllib.error.HTTPError as exc:
                if exc.code not in (404, 409):
                    raise
        self._delete(path, metadata["uid"])

    def plugin_policies(self, namespace: str) -> list[PluginPolicy]:
        found = []
        for group, version, resource in plugin_kinds(
            self._call("GET", "/apis", accept=_DISCOVERY)
        ):
            path = f"/apis/{group}/{version}/namespaces/{namespace}/{resource}"
            try:
                items = self._call("GET", path)["items"]
            except urllib.error.HTTPError as exc:
                if exc.code == 403:
                    what = f"the gate has no right to list {resource}.{group}"
                    raise PermissionError(what) from exc
                raise
            for item in items:
                metadata = item["metadata"]
                found.append(PluginPolicy(f"{path}/{metadata['name']}", metadata))
        return found

    def delete_plugin_policy(self, policy: PluginPolicy) -> None:
        self._take_out(policy.path, policy.metadata)


def _said(refusal: urllib.error.HTTPError) -> str:
    """Kubernetes answers with a Status that names the cause."""
    try:
        return str(json.loads(refusal.read())["message"])[:500]
    except (ValueError, KeyError, TypeError, OSError):
        return ""


def plugin_kinds(discovery: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    """Group, version and resource of every kind of policy that a namespace can
    hold, beside Kubernetes' own. The names are the plugins', so ask the cluster."""
    if discovery["kind"] != "APIGroupDiscoveryList":
        raise ValueError("this needs Kubernetes 1.30 or later")
    kinds: dict[tuple[str, str], str] = {}
    for group in discovery["items"]:
        for version in group["versions"]:
            for one in version.get("resources", []):
                name = one["resource"]
                # Calico only reports what a staged policy would do.
                if "networkpolic" in name and not name.startswith("staged"):
                    if one["scope"] == "Namespaced":
                        key = (group["metadata"]["name"], name)
                        kinds.setdefault(key, version["version"])
    kinds.pop(("networking.k8s.io", "networkpolicies"), None)
    if ("crd.projectcalico.org", "networkpolicies") in kinds:
        # Calico's own API server shows the stored ones a second time.
        kinds.pop(("projectcalico.org", "networkpolicies"), None)
    return [(group, kinds[group, name], name) for group, name in kinds]
