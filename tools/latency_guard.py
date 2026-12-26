#!/usr/bin/env python3
"""Decision latency with checkpoints every second, on a large log (ADR 0056).

Fills a SQLite log with genuine sealed, signed records (100,000 by default),
starts the real API in this process with hybrid Ed25519 + ML-DSA-65 keys,
and times POST /v1/decide in alternating blocks with the checkpointer
stopped and running every ``--every`` seconds. It fails when running it
costs more than this budget:

    p99 with checkpoints  <= p99 without x 1.20 + 1.0 ms
    p50 with checkpoints  <= p50 without x 1.10 + 0.3 ms
    every checkpoint round   finishes within 250 ms
    every decision           is under a kept checkpoint within the interval
                             plus one second of being made

Both sides run in one process, interleaved, so a slower or busier machine
moves them together and only the difference is judged. For contrast it also
times, once, the checkpoint the old way (export and hash the whole log).

The log is kept in RAM (``/dev/shm``). Every SQLite commit syncs to disk,
and on a shared CI runner how long a sync takes varies far more than
anything a code change does: one runner's decisions reached a p99 of 32 ms
with no checkpoints at all. In RAM a sync returns at once, so what is judged
is what the checkpointer costs decisions: CPU, the GIL and SQLite's write
lock. ``--on-disk`` measures with the log on disk instead. Without
``/dev/shm``, or without room in it, the guard says so and uses disk. Either
way the log is deleted when the run ends.

    python tools/latency_guard.py                       # 100,000 records
    python tools/latency_guard.py --records 20000 --out latency.json
    python tools/latency_guard.py --on-disk             # the disk counts too
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import platform
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

BUDGET = {
    "p99_ratio": 1.20,
    "p99_slack_ms": 1.0,
    "p50_ratio": 1.10,
    "p50_slack_ms": 0.3,
    "round_ms": 250.0,
    "coverage_slack_s": 1.0,
}
AGENTS = 50
RAM_DIR = Path("/dev/shm")
# 100,000 records and their hybrid envelopes take about 290 MB; leave room.
BYTES_PER_RECORD = 4096
RAM_HEADROOM = 64 * 1024 * 1024


def _is_tmpfs(path: Path) -> bool:
    try:
        mounts = Path("/proc/mounts").read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    return any(
        len(fields) >= 3 and fields[1] == str(path) and fields[2] == "tmpfs"
        for fields in (line.split() for line in mounts)
    )


def ram_problem(records: int, ram_dir: Path | None = None) -> str | None:
    """Why the log cannot be kept in RAM here, or None when it can."""
    ram = RAM_DIR if ram_dir is None else ram_dir
    if not ram.is_dir():
        return f"{ram} does not exist here"
    if not _is_tmpfs(ram):
        return f"{ram} is not a RAM file system (tmpfs)"
    if not os.access(ram, os.W_OK):
        return f"{ram} is not writable"
    need = records * BYTES_PER_RECORD + RAM_HEADROOM
    free = shutil.disk_usage(ram).free
    if free < need:
        return f"{ram} has {free // 2**20} MB free and {need // 2**20} MB is needed"
    return None


def workdir_for(records: int, on_disk: bool) -> tuple[Path, str]:
    """A fresh folder for the log, and where it is: "ram" or "disk"."""
    if not on_disk:
        problem = ram_problem(records)
        if problem is None:
            return Path(tempfile.mkdtemp(prefix="pv-latency-", dir=RAM_DIR)), "ram"
        print(f"the log cannot be kept in RAM: {problem}; using disk", flush=True)
    return Path(tempfile.mkdtemp(prefix="pv-latency-")), "disk"


def _fill(path: Path, records: int, signer: Any) -> float:
    """``records`` sealed, signed decisions over AGENTS chains, in one
    transaction. Returns the seconds the tree took to take them in."""
    from agent_dna import log_tree
    from agent_dna.decision_record import GENESIS_HASH, PROTOCOL_VERSION, DecisionRecord
    from agent_dna.sqlite_store import SQLiteDecisionStore

    store = SQLiteDecisionStore(path)
    heads = {f"bulk-agent-{a}": (None, GENESIS_HASH) for a in range(AGENTS)}
    agents = list(heads)
    rows, envelopes = [], []
    start = time.time() - records * 0.001
    for i in range(records):
        agent = agents[i % AGENTS]
        parent, prev_hash = heads[agent]
        record = DecisionRecord(
            decision_id=f"bulk-{i}",
            parent_decision=parent,
            agent_id=agent,
            capability="crm.read_contact",
            decision="allow",
            triggered_by="baseline",
            reason="bulk fill for tools/latency_guard.py",
            severity="info",
            drift_score=0.0,
            evidence=[],
            evidence_strength=0.0,
            arguments_digest="0" * 64,
            outcome="pending",
            timestamp=start + i * 0.001,
            prev_hash=prev_hash,
            protocol_version=PROTOCOL_VERSION,
        ).seal()
        heads[agent] = (record.decision_id, record.record_hash)
        d = record.to_dict()
        body = json.dumps(d, sort_keys=True, separators=(",", ":"))
        rows.append(
            (
                "decision",
                d["decision_id"],
                agent,
                d["capability"],
                d["decision"],
                None,
                d["prev_hash"],
                d["record_hash"],
                body,
            )
        )
        envelope = signer.sign_record(record).to_dict()
        envelopes.append(
            (d["record_hash"], agent, json.dumps(envelope, sort_keys=True))
        )
    conn = store._conn
    conn.executemany(
        "INSERT INTO records (kind, record_id, agent_id, capability, decision, "
        "decision_ref, prev_hash, record_hash, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.executemany(
        "INSERT INTO envelopes (record_hash, agent_id, envelope) VALUES (?, ?, ?)",
        envelopes,
    )
    conn.commit()
    began = time.perf_counter()
    log_tree.sequence(store)
    took = time.perf_counter() - began
    store.close()
    return took


def _stats(samples: list[float]) -> dict[str, float]:
    ordered = sorted(samples)

    def pct(q: float) -> float:
        return ordered[min(len(ordered) - 1, int(len(ordered) * q))] * 1000

    return {
        "n": len(ordered),
        "p50_ms": round(pct(0.50), 3),
        "p95_ms": round(pct(0.95), 3),
        "p99_ms": round(pct(0.99), 3),
        "max_ms": round(ordered[-1] * 1000, 3),
        "mean_ms": round(statistics.fmean(ordered) * 1000, 3),
    }


def run(args: argparse.Namespace) -> dict[str, Any]:
    workdir, where = workdir_for(args.records, args.on_disk)
    print(
        f"the log is kept {'in RAM' if where == 'ram' else 'on disk'}: {workdir}",
        flush=True,
    )
    try:
        result = measure(args, workdir)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    result["database"] = {"on": where, "path": str(workdir / "pv.db")}
    return result


def measure(args: argparse.Namespace, workdir: Path) -> dict[str, Any]:  # noqa: C901 - one linear benchmark
    from agent_dna.signer import ReceiptSigner, generate_keypair

    keys = generate_keypair()
    pq_seed = os.urandom(32).hex()
    signer = ReceiptSigner(seed_hex=keys["signing_key"], pq_seed_hex=pq_seed)
    db = workdir / "pv.db"
    print(f"filling a log with {args.records:,} signed records ...", flush=True)
    fill_started = time.perf_counter()
    sequenced_in = _fill(db, args.records, signer)
    print(
        f"  filled in {time.perf_counter() - fill_started:.1f} s; the tree took them in "
        f"{sequenced_in:.2f} s (a one-time cost when an existing log is upgraded)",
        flush=True,
    )
    os.environ.update(
        PV_DB_PATH=str(db),
        PV_ALLOW_NO_AUTH="1",
        PV_RECEIPT_SIGNING_KEY=keys["signing_key"],
        PV_TRUSTED_PUBLIC_KEYS=keys["public_key"],
        PV_RECEIPT_PQ_SIGNING_KEY=pq_seed,
    )
    for name in ("PV_CHECKPOINT_EVERY", "PV_DATABASE_URL", "PV_API_KEYS_FILE"):
        os.environ.pop(name, None)
    import logging

    logging.disable(logging.WARNING)
    from fastapi.testclient import TestClient

    import agent_dna.api.server as server
    from agent_dna import log_tree
    from agent_dna.checkpoint import build_checkpoint
    from agent_dna.checkpointer import Checkpointer, Schedule

    importlib.reload(server)
    started = time.perf_counter()
    client = TestClient(server.app)
    client.__enter__()
    startup_s = time.perf_counter() - started
    store = server.state["store"]
    body = {
        "agent_id": "latency-guard",
        "capability": "crm.read_contact",
        "timestamp": 1751700000,
    }

    def decide(n: int, into: list[float]) -> None:
        for _ in range(n):
            began = time.perf_counter()
            response = client.post("/v1/decide", json=body)
            into.append(time.perf_counter() - began)
            if response.status_code != 200:
                raise SystemExit(f"/v1/decide answered {response.status_code}")

    decide(args.warmup, [])
    samples: dict[str, list[float]] = {"off": [], "on": []}
    rounds_ms: list[float] = []
    lags: list[float] = []
    covered = True
    for round_no in range(args.rounds):
        for mode in ("off", "on") if round_no % 2 == 0 else ("on", "off"):
            if mode == "off":
                decide(args.decisions, samples["off"])
                continue
            checkpointer = Checkpointer(
                store, server.state["signer"], Schedule(args.every, 1000)
            )
            tick = checkpointer.tick

            def timed_tick(tick=tick):
                began = time.perf_counter()
                try:
                    return tick()
                finally:
                    rounds_ms.append((time.perf_counter() - began) * 1000)

            checkpointer.tick = timed_tick  # type: ignore[method-assign]
            checkpointer.start()
            decide(args.decisions, samples["on"])
            last_decision = time.monotonic()
            total = int(
                store._conn.execute("SELECT count(*) FROM records").fetchone()[0]
            )
            deadline = last_decision + args.every + BUDGET["coverage_slack_s"]
            while time.monotonic() < deadline:
                latest = store.log_latest_checkpoint()
                if latest and latest["record_count"] >= total:
                    break
                time.sleep(0.01)
            else:
                covered = False
            lags.append(time.monotonic() - last_decision)
            checkpointer.stop()
            if checkpointer.failures:
                raise SystemExit(f"checkpoint rounds failed: {checkpointer.last_error}")

    size = log_tree.current(store).size
    began = time.perf_counter()
    export = store.export_jsonl(workdir / "export.jsonl")
    with open(export, encoding="utf-8") as lines:
        build_checkpoint(lines, signer=server.state["signer"], version=2)
    old_way_ms = (time.perf_counter() - began) * 1000
    client.__exit__(None, None, None)

    off, on = _stats(samples["off"]), _stats(samples["on"])
    limits = {
        "p99_ms": round(
            off["p99_ms"] * BUDGET["p99_ratio"] + BUDGET["p99_slack_ms"], 3
        ),
        "p50_ms": round(
            off["p50_ms"] * BUDGET["p50_ratio"] + BUDGET["p50_slack_ms"], 3
        ),
        "round_ms": BUDGET["round_ms"],
        "coverage_s": args.every + BUDGET["coverage_slack_s"],
    }
    worst_round = max(rounds_ms) if rounds_ms else 0.0
    failures = []
    if on["p99_ms"] > limits["p99_ms"]:
        failures.append(
            f"p99 {on['p99_ms']} ms with checkpoints > {limits['p99_ms']} ms"
        )
    if on["p50_ms"] > limits["p50_ms"]:
        failures.append(
            f"p50 {on['p50_ms']} ms with checkpoints > {limits['p50_ms']} ms"
        )
    if worst_round > limits["round_ms"]:
        failures.append(
            f"a checkpoint round took {worst_round:.1f} ms > {limits['round_ms']} ms"
        )
    if not covered or not rounds_ms:
        failures.append(
            f"decisions were not all under a kept checkpoint within {limits['coverage_s']} s"
        )
    return {
        "format": "pv-latency-guard/1",
        "records_filled": args.records,
        "log_size_at_end": size,
        "every_seconds": args.every,
        "decisions_per_block": args.decisions,
        "rounds": args.rounds,
        "startup_s": round(startup_s, 2),
        "upgrade_sequencing_s": round(sequenced_in, 2),
        "decide_without_checkpoints": off,
        "decide_with_checkpoints": on,
        "checkpoint_rounds": {
            "n": len(rounds_ms),
            "median_ms": round(statistics.median(rounds_ms), 3) if rounds_ms else None,
            "max_ms": round(worst_round, 3),
        },
        "coverage_lag_s": round(max(lags), 3) if lags else None,
        "checkpoint_the_old_way_ms": round(old_way_ms, 1),
        "limits": limits,
        "budget": BUDGET,
        "within_budget": not failures,
        "failures": failures,
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "cpus": os.cpu_count(),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--records", type=int, default=100_000)
    parser.add_argument("--decisions", type=int, default=1000, help="per block")
    parser.add_argument("--rounds", type=int, default=2, help="pairs of blocks")
    parser.add_argument("--warmup", type=int, default=300)
    parser.add_argument("--every", type=float, default=1.0, help="seconds")
    parser.add_argument("--out", help="write the result as JSON here")
    parser.add_argument(
        "--on-disk",
        action="store_true",
        help="keep the log on disk instead of in RAM, so the disk counts too",
    )
    args = parser.parse_args(argv)
    result = run(args)
    off, on = result["decide_without_checkpoints"], result["decide_with_checkpoints"]
    rounds = result["checkpoint_rounds"]
    place = "in RAM" if result["database"]["on"] == "ram" else "on disk"
    print(
        f"POST /v1/decide on a {result['log_size_at_end']:,}-record log {place}, "
        f"{on['n']} decisions per side:"
    )
    print(
        f"  without checkpoints  p50 {off['p50_ms']:7.2f} ms   p99 {off['p99_ms']:7.2f} ms"
    )
    print(
        f"  checkpoint every {result['every_seconds']:g} s  p50 {on['p50_ms']:7.2f} ms   p99 {on['p99_ms']:7.2f} ms"
    )
    print(
        f"  checkpoint rounds: {rounds['n']}, median {rounds['median_ms']} ms, "
        f"worst {rounds['max_ms']} ms; every decision covered within "
        f"{result['coverage_lag_s']} s"
    )
    print(
        f"  the same checkpoint the old way (export and hash all): {result['checkpoint_the_old_way_ms']:.0f} ms"
    )
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    if result["failures"]:
        for failure in result["failures"]:
            print(f"OVER BUDGET: {failure}")
        return 1
    print("within budget")
    return 0


if __name__ == "__main__":
    sys.exit(main())
