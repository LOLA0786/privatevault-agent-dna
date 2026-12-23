"""Broker on a private, operator-owned JSON-lines pipe. No signers for grants here."""

from __future__ import annotations

import argparse
import base64
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import BoundedSemaphore, Lock

from nacl.signing import SigningKey

from agent_dna.authority_v01 import strict_json_loads

from .broker import Broker
from .protocol import Doc, Policy, require

MAX_LINE = 1500000


def open_broker(config: Path, database: Path, witness_url: str) -> Broker:
    policy = Policy.model_validate(
        strict_json_loads((config / "policy.json").read_bytes())
    )
    seed = config / "broker.seed"
    if seed.stat().st_mode & 0o077:
        raise PermissionError("broker key requires owner-only access")
    modules = {
        k: (config / "modules" / (k + ".wasm")).read_bytes()
        for k in policy.limit.modules
    }
    weights = {k: (config / "weights" / k).read_bytes() for k in policy.weights}
    return Broker(
        database, policy, SigningKey(seed.read_bytes()), witness_url, modules, weights
    )


def handle(broker: Broker, line: bytes) -> Doc:
    if len(line) > MAX_LINE:
        raise ValueError("oversize")
    frame = strict_json_loads(line)
    require(
        isinstance(frame, dict) and set(frame) == {"request", "payload"},
        "invalid_frame",
    )
    return broker.submit(
        frame["request"], base64.b64decode(frame["payload"], validate=True)
    )


def pipe(broker: Broker) -> None:
    # Independent request threads let an operator revoke a running computation.
    output = Lock()
    slots = BoundedSemaphore(8)

    def work(index: int, line: bytes) -> None:
        try:
            try:
                result = handle(broker, line)
            except ValueError:
                result = {"ok": False, "reason": "refused"}
            except Exception:
                result = {"ok": False, "reason": "unavailable"}
            with output:
                print(json.dumps({"line": index, "result": result}), flush=True)
        finally:
            slots.release()

    with ThreadPoolExecutor(8) as pool:
        for i in range(1, 2**63):
            line = sys.stdin.buffer.readline(MAX_LINE + 1)
            if not line:
                return
            if len(line) > MAX_LINE:
                raise SystemExit("request too large")
            slots.acquire()
            pool.submit(work, i, line)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("config", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("witness")
    parser.add_argument("--export", type=Path)
    args = parser.parse_args()
    with open_broker(args.config, args.database, args.witness) as receiver:
        pipe(receiver)
        if args.export:
            with args.export.open("x", encoding="utf-8") as stream:
                json.dump(receiver.drain_and_export(), stream, allow_nan=False)
