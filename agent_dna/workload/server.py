"""Runs the workload gate beside the Kubernetes control plane.

    python -m agent_dna.workload.server config.json

The API server calls ``POST /admit``. A second thread runs the reaper. The
settings are one JSON file; ``docs/WORKLOAD-GATE.md`` lists them. Nothing has a
default that weakens the gate, and a missing setting stops the start.
"""

from __future__ import annotations

import argparse
import json
import logging
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from agent_dna.authority_v01 import strict_json_loads
from agent_dna.key_custody import signer_from_seed_file
from agent_dna.receiver.gate import ReceiverGate
from agent_dna.receiver.ledger import ReceiverLedger
from agent_dna.revocation_list import RevocationListCache
from agent_dna.workload.admission import WorkloadGate
from agent_dna.workload.canary import canary_listener
from agent_dna.workload.enforcement import (
    NOT_CHECKED,
    Alarm,
    Enforcement,
    Gap,
    read_webhook,
)
from agent_dna.workload.kube import KubeCluster
from agent_dna.workload.network import NetworkKeeper, NetworkRules
from agent_dna.workload.reaper import Reaper
from agent_dna.workload.store import WorkloadStore

log = logging.getLogger("privatevault.workload")

SETTINGS = frozenset(
    {
        "receiver_id",
        "destination",
        "trust_bundle_file",
        "receipt_key_file",
        "receipt_key_id",
        "data_directory",
        "namespaces",
        "agents",
        "budgets",
        "revocations",
        "kubernetes",
        "identity",
        "network",
        "canary_listen",
        "webhook_file",
        "alarm",
        "listen",
        "interval_seconds",
    }
)


class Service:
    """The gate, the reaper and the revocation feed, from one settings file."""

    def __init__(self, settings: Mapping[str, Any]) -> None:
        if set(settings) != SETTINGS:
            wrong = sorted(set(settings) ^ SETTINGS)
            raise ValueError(f"missing or unknown settings: {wrong}")
        self.settings = settings
        data = Path(settings["data_directory"])
        bundle = strict_json_loads(Path(settings["trust_bundle_file"]).read_text())
        key = signer_from_seed_file(settings["receipt_key_file"])
        self.revocations = RevocationListCache(bundle)
        self.gate = ReceiverGate(
            receiver_id=settings["receiver_id"],
            destinations=frozenset({settings["destination"]}),
            trust_bundle=bundle,
            ledger=ReceiverLedger(data / "receipts.db"),
            receipt_signing_key=key,
            receipt_key_id=settings["receipt_key_id"],
            revocations=self.revocations,
        )
        self.store = WorkloadStore(
            data / "workloads.db",
            receiver_id=settings["receiver_id"],
            signing_key=key,
            key_id=settings["receipt_key_id"],
        )
        cluster = KubeCluster(**settings["kubernetes"])
        rules = NetworkRules.from_settings(settings["network"])
        network = NetworkKeeper(self.store, cluster, rules)
        self.enforcement = Enforcement(
            self.store,
            cluster,
            network,
            webhook=read_webhook(settings["webhook_file"]),
            namespaces=settings["namespaces"],
        )
        # Null says that nobody is told, so leaving it out is not a slip.
        alarm = settings["alarm"]
        self.alarm = Alarm(self.enforcement, **alarm) if alarm is not None else None
        self.admission = WorkloadGate(
            self.gate,
            self.store,
            network,
            self.enforcement,
            identity=settings["identity"],
            agents=settings["agents"],
            budgets=settings["budgets"],
        )
        self.reaper = Reaper(
            self.gate, self.store, cluster, network, settings["namespaces"]
        )
        self.app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
        self.app.add_api_route("/admit", self._admit, methods=["POST"])
        self.app.add_api_route("/healthz", self._health, methods=["GET"])
        self.app.add_api_route("/enforcement", self._enforcement, methods=["GET"])
        self._last_tick: datetime | None = None

    async def _admit(self, request: Request) -> dict[str, Any]:
        try:
            document = json.loads(await request.body())
        except ValueError:
            document = None  # judged as unreadable, which is a refusal
        return await run_in_threadpool(self.admission.review, document)

    def _health(self) -> dict[str, Any]:
        last = self._last_tick
        return {"last_reaper_run": None if last is None else last.isoformat()}

    def _enforcement(self) -> JSONResponse:
        """For a monitor outside the cluster: 200 only while all is in place."""
        gaps = [vars(gap) for gap in self.enforcement.gaps]
        patience = timedelta(seconds=max(15, 5 * self.settings["interval_seconds"]))
        last = self._last_tick
        if last is None or datetime.now(UTC) - last > patience:
            late = "the gate has not looked at the cluster lately"
            gaps.append(vars(Gap(NOT_CHECKED, "", late)))
        return JSONResponse({"gaps": gaps}, status_code=503 if gaps else 200)

    def step(self) -> None:
        """One round: fetch the revocation list, then compare the cluster."""
        feed = self.settings["revocations"]
        try:
            key = Path(feed["api_key_file"]).read_text(encoding="utf-8").strip()
            self.revocations.refresh(feed["url"], api_key=key)
        except Exception as exc:  # an old list refuses new work by itself
            log.warning("revocation list not refreshed: %s", exc)
        try:
            self.reaper.tick(datetime.now(UTC))
            self._last_tick = datetime.now(UTC)
        except Exception as exc:  # the next round tries again
            log.warning("reaper round failed: %s", exc)
        self.enforcement.tick(datetime.now(UTC), self.reaper.trouble)

    @contextmanager
    def reaping(self) -> Iterator[None]:
        stop = threading.Event()

        def loop() -> None:
            while not stop.is_set():
                self.step()
                stop.wait(self.settings["interval_seconds"])

        worker = threading.Thread(target=loop, name="reaper", daemon=True)
        worker.start()
        if self.alarm:  # on its own, so that a slow receiver holds nothing up
            every = self.settings["interval_seconds"]
            threading.Thread(
                target=self.alarm.run, args=(stop, every), name="alarm", daemon=True
            ).start()
        try:
            yield
        finally:
            stop.set()
            worker.join(timeout=30)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PrivateVault workload gate")
    parser.add_argument("settings", type=Path)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    service = Service(json.loads(args.settings.read_text(encoding="utf-8")))
    listen = service.settings["listen"]
    canary = service.settings["canary_listen"]
    # Null when the canaries run elsewhere, as they do in the Helm chart.
    own = canary_listener(canary["host"], canary["port"]) if canary else nullcontext()
    with own, service.reaping():
        uvicorn.run(
            service.app,
            host=listen["host"],
            port=listen["port"],
            ssl_certfile=listen["cert_file"],
            ssl_keyfile=listen["key_file"],
            log_level="warning",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
