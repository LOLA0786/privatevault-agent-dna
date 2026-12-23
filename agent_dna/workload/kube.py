"""The calls the gate makes to the Kubernetes API."""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Protocol

from agent_dna.workload.job import GRACE_SECONDS


class Cluster(Protocol):
    def jobs(self, namespace: str) -> list[dict[str, Any]]: ...

    def pods(self, namespace: str) -> list[dict[str, Any]]: ...

    def delete_job(self, namespace: str, name: str, uid: str) -> None: ...

    def delete_pod(self, namespace: str, name: str, uid: str) -> None: ...

    def policies(self, namespace: str) -> list[dict[str, Any]]: ...

    def write_policy(self, policy: dict[str, Any], *, replace: bool) -> None: ...

    def delete_policy(self, namespace: str, name: str, uid: str) -> None: ...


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
        timeout: float = 5.0,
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

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.token_file is not None:
            token = Path(self.token_file).read_text(encoding="utf-8").strip()
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(  # noqa: S310 - https checked above
            self.server + path,
            data=None if body is None else json.dumps(body).encode(),
            headers=headers,
            method=method,
        )
        with self._http.open(request, timeout=self.timeout) as answer:
            return json.loads(answer.read())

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

    def delete_pod(self, namespace: str, name: str, uid: str) -> None:
        """Ask the node to stop it. Never forced: a forced delete removes the
        Pod from the list before anyone knows that its processes are gone."""
        path = f"/api/v1/namespaces/{namespace}/pods/{name}"
        self._delete(path, uid, gracePeriodSeconds=GRACE_SECONDS)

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

    def delete_policy(self, namespace: str, name: str, uid: str) -> None:
        self._delete(f"{self._policies(namespace)}/{name}", uid)
