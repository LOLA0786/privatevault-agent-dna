"""Is the cluster still asking the gate? Looked at every round.

A cluster administrator can take the webhook or a namespace's label away. Then
nothing reaches the gate, and silence looks like peace. The gate cannot prevent
it and does not put it back: whoever may write webhooks can see and block every
request in the cluster. It records the gap, says so, and admits nothing.
"""

from __future__ import annotations

import json
import logging
import ssl
import threading
import urllib.request
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from agent_dna.workload.kube import Cluster
from agent_dna.workload.network import NetworkKeeper
from agent_dna.workload.store import WorkloadStore

log = logging.getLogger("privatevault.workload")

WEBHOOK_MISSING, WEBHOOK_CHANGED = "WEBHOOK_MISSING", "WEBHOOK_CHANGED"
LABEL_MISSING, CANARY_SILENT = "LABEL_MISSING", "CANARY_SILENT"
NETWORK_NOT_KEPT, NOT_CHECKED = "NETWORK_NOT_KEPT", "NOT_CHECKED"

# One failed look can be a restart of the API server.
_FAILED_LOOKS = 3


@dataclass(frozen=True)
class Gap:
    reason: str
    namespace: str  # empty for the whole cluster
    detail: str

    def __str__(self) -> str:
        where = f" in {self.namespace}" if self.namespace else ""
        return f"{self.reason}{where}: {self.detail}"


def read_webhook(path: str | Path) -> dict[str, Any]:
    """The webhook as the operator installed it, with nothing left to default."""
    installed = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if any(hook.get("failurePolicy") != "Fail" for hook in installed["webhooks"]):
        raise ValueError("a webhook that does not fail closed enforces nothing")
    return dict(installed)


class Enforcement:
    def __init__(
        self,
        store: WorkloadStore,
        cluster: Cluster,
        network: NetworkKeeper,
        *,
        webhook: Mapping[str, Any],
        namespaces: Iterable[str],
    ) -> None:
        self.store, self.cluster, self.network = store, cluster, network
        self.webhook, self.namespaces = webhook, tuple(namespaces)
        self._failed = 0
        # Nothing is known before the first look, so nothing starts before it.
        self.gaps: tuple[Gap, ...] = (Gap(NOT_CHECKED, "", "not looked at yet"),)

    def tick(self, now: datetime, trouble: Mapping[str, str] | None = None) -> None:
        """``trouble`` is why the network of a namespace could not be kept."""
        try:
            gaps = self._look()
            self._failed = 0
        except Exception as exc:
            self._failed += 1
            log.warning("enforcement not checked: %s", exc)
            if self._failed < _FAILED_LOOKS:
                return
            gaps = [Gap(NOT_CHECKED, "", f"{type(exc).__name__}: {exc}")]
        gaps += [Gap(NETWORK_NOT_KEPT, ns, why) for ns, why in (trouble or {}).items()]
        if set(gaps) - set(self.gaps):
            log.error("enforcement is off: %s", "; ".join(map(str, gaps)))
        self.store.enforcement(((gap.reason, gap.namespace) for gap in gaps), now)
        self.gaps = tuple(gaps)

    def _look(self) -> list[Gap]:
        gaps = []
        name = self.webhook["metadata"]["name"]
        found = self.cluster.webhook(name)
        if found is None:
            gaps.append(Gap(WEBHOOK_MISSING, "", f"{name} is not there"))
        elif found.get("webhooks") != self.webhook["webhooks"]:
            gaps.append(Gap(WEBHOOK_CHANGED, "", f"{name} is not as installed"))
        for namespace in self.namespaces:
            labels = self.cluster.labels(namespace)
            for hook in self.webhook["webhooks"]:
                wanted = hook["namespaceSelector"]["matchLabels"]
                if not wanted.items() <= labels.items():
                    gaps.append(
                        Gap(
                            LABEL_MISSING, namespace, "the webhook skips this namespace"
                        )
                    )
        if silent := self.network.silent_canary():
            gaps.append(Gap(CANARY_SILENT, "", silent))
        return gaps

    def refusal(self, namespace: str) -> str | None:
        for gap in self.gaps:
            if gap.namespace in ("", namespace):
                return f"enforcement is off: {gap}"
        return None


class Alarm:
    """Tells an address of the operator's when gaps appear and when they close."""

    def __init__(
        self,
        enforcement: Enforcement,
        url: str,
        key_file: str,
        ca_file: str | None = None,
    ) -> None:
        parts = urlsplit(url)
        if parts.scheme != "https" and parts.hostname != "127.0.0.1":
            raise ValueError("the alarm goes to https, or to this host")
        self.enforcement, self.url, self.key_file = enforcement, url, key_file
        self._tls = ssl.create_default_context(cafile=ca_file)
        self._told: tuple[Gap, ...] = ()

    def tick(self) -> None:
        """Send what is new. What does not arrive is sent again next time."""
        gaps = self.enforcement.gaps
        if set(gaps) == set(self._told):
            return
        state = "off: " + "; ".join(map(str, gaps)) if gaps else "on again"
        body = {
            "text": f"PrivateVault workload gate: enforcement is {state}",
            "gaps": [vars(gap) for gap in gaps],
        }
        key = Path(self.key_file).read_text(encoding="utf-8").strip()
        request = urllib.request.Request(  # noqa: S310 - checked above
            self.url,
            data=json.dumps(body).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {key}",
            },
        )
        with urllib.request.urlopen(  # noqa: S310 - checked above
            request, timeout=5, context=self._tls
        ):
            self._told = gaps

    def run(self, stop: threading.Event, seconds: float) -> None:
        while not stop.wait(seconds):
            try:
                self.tick()
            except Exception as exc:
                log.warning("the alarm did not arrive: %s", exc)
