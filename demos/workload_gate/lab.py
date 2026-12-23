"""Synthetic signers and throwaway resources. Never used by the operator entrypoint."""

from __future__ import annotations

import os
import select
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from nacl.signing import SigningKey
from wasmtime import wat2wasm

from agent_dna.authority_v01 import canonicalize, encode_public_key
from agent_dna.enterprise.protocol import digest

from .broker import Broker
from .protocol import Doc, Policy, Ticket, authorize, now_ms, sha


def module(body: str) -> bytes:
    return bytes(
        wat2wasm('(module (func (export "run") (param i32) (result i32) ' + body + "))")
    )


SAFE = module("local.get 0 i32.const 1 i32.add")
LOOP = module("(loop $spin br $spin) i32.const 0")
NETWORK = bytes(
    wat2wasm(
        '(module (import "wasi_snapshot_preview1" "sock_send" (func)) (func (export "run") (param i32) (result i32) local.get 0))'
    )
)
WEIGHT = (3).to_bytes(4, "big")
RIGHTS = [
    "spawn",
    "compute",
    "write.train",
    "read.classifier",
    "transfer.classifier.partner",
    "infer.classifier",
]


class Lab:
    def __init__(
        self, root: Path, compute: int = 100000, predictions: int = 4, gpu: int = 0
    ):
        self.root = root
        self.path = root / "ledger.sqlite"
        self.keys = {
            name: SigningKey.generate()
            for name in (
                "operator",
                "broker",
                "witness",
                "controller",
                "alice",
                "bob",
                "carol",
                "partner",
                "other",
            )
        }
        self.modules = {sha(b): b for b in (SAFE, LOOP, NETWORK)}
        self.weights = {"classifier": WEIGHT}
        self.policy = Policy.model_validate(
            {
                "spec": "pv-workload-policy/1",
                "isolation": "wasm+seccomp" if sys.platform == "linux" else "wasm",
                "realm": "test",
                "root": "controller",
                "issuer": self.pub("operator"),
                "broker": self.pub("broker"),
                "witness": self.pub("witness"),
                "agents": {
                    k: self.pub(k) for k in ["controller", "alice", "bob", "carol"]
                },
                "recipients": {k: self.pub(k) for k in ["partner", "other"]},
                "weights": {"classifier": sha(WEIGHT)},
                "limit": {
                    "rights": RIGHTS + (["cuda"] if gpu else []),
                    "modules": list(self.modules),
                    "ceiling": {
                        "compute_ms": compute,
                        "gpu_ms": gpu,
                        "inferences": predictions,
                    },
                    "depth": 3,
                },
                "max_workers": 6,
                "max_lease_ms": 30000,
            }
        )
        self.url = ""

    def pub(self, name: str) -> str:
        return encode_public_key(self.keys[name])

    def broker(self) -> Broker:
        return Broker(
            self.path,
            self.policy,
            self.keys["broker"],
            self.url,
            self.modules,
            self.weights,
        )

    @contextmanager
    def witness(self) -> Iterator[subprocess.Popen[str]]:
        cfg = self.root / "policy.json"
        cfg.write_bytes(canonicalize(self.policy.model_dump()))
        secret = self.root / "witness.seed"
        fd = os.open(secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(bytes(self.keys["witness"]))
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "demos.workload_gate.witness",
                str(cfg),
                str(self.root / "witness.sqlite"),
                str(secret),
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            if proc.stdout is None or not select.select([proc.stdout], [], [], 15)[0]:
                raise RuntimeError("witness startup timeout")
            self.url = proc.stdout.readline().strip()
            if not self.url.startswith("http://127.0.0.1:"):
                raise RuntimeError("witness failed to bind")
            yield proc
        finally:
            proc.terminate()
            proc.wait(timeout=4)
            if proc.stdout:
                proc.stdout.close()
            secret.unlink()

    def ticket(
        self,
        nonce: str,
        actor: str,
        action: Doc,
        ttl: int = 1500,
        issued: int | None = None,
    ) -> Doc:
        at = now_ms() if issued is None else issued
        t = Ticket.model_validate(
            dict(
                spec="pv-workload-ticket/1",
                domain=digest(self.policy),
                nonce=nonce,
                actor=actor,
                issued=at,
                expires=at + ttl,
                action=action,
            )
        )
        return authorize(t, self.keys["operator"], self.keys[actor])

    def launch(
        self,
        nonce: str = "main",
        subject: str = "alice",
        parent: str | None = None,
        actor: str = "controller",
        ttl: int = 20000,
        raw: bytes = SAFE,
        depth: int = 2,
        rights: list[str] | None = None,
        device: str = "cpu",
        **limits: int,
    ) -> Doc:
        grant = self.policy.limit.model_dump()
        grant["depth"] = depth
        if rights is not None:
            grant["rights"] = rights
        grant["ceiling"].update(limits)
        return self.ticket(
            nonce,
            actor,
            dict(
                kind="launch",
                parent=parent,
                subject=subject,
                grant=grant,
                module=sha(raw),
                device=device,
            ),
            ttl,
        )

    def compute(
        self, nonce: str, value: int, job: str = "main", actor: str = "alice"
    ) -> Doc:
        return self.ticket(nonce, actor, dict(kind="compute", job=job, value=value))

    def model(
        self,
        nonce: str,
        kind: str = "infer",
        job: str = "main",
        actor: str = "alice",
        ttl: int = 1500,
        **changes: object,
    ) -> Doc:
        values: Doc = dict(kind=kind, job=job, model="classifier", content=sha(WEIGHT))
        if kind == "infer":
            values["value"] = 6
        return self.ticket(nonce, actor, values | changes, ttl)

    def write(self, nonce: str, data: bytes, previous: str | None = None) -> Doc:
        return self.ticket(
            nonce,
            "alice",
            dict(
                kind="write",
                job="main",
                dataset="train",
                previous=previous,
                content=sha(data),
            ),
        )

    def revoke(self, job: str = "main") -> Doc:
        return self.ticket("stop-" + job, "controller", dict(kind="revoke", job=job))


def await_stop(b: Broker, job: str, timeout: float = 5) -> str:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        state: str = b.status()["jobs"][job]["state"]
        if state not in ("starting", "running"):
            return state
        time.sleep(0.025)
    raise RuntimeError(f"worker {job} still live")
