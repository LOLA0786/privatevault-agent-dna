#!/usr/bin/env python3
"""
What signing every record Ed25519 + ML-DSA-65 costs a decision (ADR 0058).

Methodology (stated so the numbers can be checked, not just cited):
  - N decisions recorded through DecisionRecorder.record() into a fresh
    SQLite store per configuration: sealing, signing and the store write,
    which is the part of POST /v1/decide that signing changes. The policy
    engine runs before the timer starts; HTTP is not included.
  - Configurations: Ed25519 alone; hybrid with ML-DSA through OpenSSL
    (pyca/cryptography); hybrid with ML-DSA in Rust (pv_runtime, libcrux),
    skipped when the wheel is not installed. Every hybrid signature is
    checked by OpenSSL before it is used, in both hybrid configurations.
  - Wall clock (time.perf_counter_ns), single process, one thread, after a
    warm-up of 100 decisions. p50 and p99 per decision; bytes are the
    canonical JSON of the envelope and the store's growth per decision.
  - Machine, Python, OpenSSL and the ML-DSA code libcrux picked are printed
    with the result: these numbers are this machine's, not universal.

Run: python3 tools/bench_record_signing.py [N]   (default N=2000)
"""

from __future__ import annotations

import itertools
import json
import platform
import secrets
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent_dna.advisory import AdvisorySignal, Severity  # noqa: E402
from agent_dna.decision import DecisionEngine  # noqa: E402
from agent_dna.decision_recorder import DecisionRecorder  # noqa: E402
from agent_dna.grants import GrantRegistry  # noqa: E402
from agent_dna.pq_signing import native_mldsa  # noqa: E402
from agent_dna.signer_python import ReceiptSigner, generate_keypair  # noqa: E402
from agent_dna.sqlite_store import SQLiteDecisionStore  # noqa: E402
from agent_dna.trace import AgentAction  # noqa: E402

WARMUP = 100
AGENTS = ("refund-agent", "crm-agent", "treasury-agent")


class _Scorer:
    def score(self, action, prev=None):
        return AdvisorySignal(
            agent_id=action.agent_id,
            capability=action.capability,
            drift_score=0.0,
            severity=Severity.INFO,
            reasons=[],
        )


def _configurations() -> list[tuple[str, bool, str | None]]:
    rows: list[tuple[str, bool, str | None]] = [
        ("Ed25519 alone", False, None),
        ("Ed25519 + ML-DSA-65, OpenSSL", True, "openssl"),
    ]
    if native_mldsa() is not None:
        rows.append(("Ed25519 + ML-DSA-65, Rust (libcrux)", True, "rust"))
    return rows


def _percentile(samples: list[float], fraction: float) -> float:
    ordered = sorted(samples)
    return ordered[min(len(ordered) - 1, int(fraction * len(ordered)))]


def run(n: int, hybrid: bool, backend: str | None, workdir: Path) -> dict:
    import os

    if backend is not None:
        os.environ["PV_MLDSA_BACKEND"] = backend
    signer = ReceiptSigner(
        seed_hex=generate_keypair()["signing_key"],
        pq_seed_hex=secrets.token_bytes(32).hex() if hybrid else "",
    )
    db = workdir / f"{'hybrid' if hybrid else 'ed25519'}-{backend}.db"
    store = SQLiteDecisionStore(db)
    recorder = DecisionRecorder(store=store, signer=signer, hybrid_records=hybrid)
    registry = GrantRegistry()
    for agent in AGENTS:
        registry.grant(agent_id=agent, capability="refund.issue", granted_by="bench")
    engine = DecisionEngine(scorer=_Scorer(), authorizer=registry)
    clock = itertools.count(1)
    start = time.time()
    samples: list[float] = []
    envelope_bytes = 0
    size_before = 0
    for i in range(WARMUP + n):
        if i == WARMUP:
            size_before = db.stat().st_size
        action = AgentAction(
            agent_id=AGENTS[i % len(AGENTS)],
            capability="refund.issue",
            timestamp=start + next(clock),
        )
        result = engine.decide(action)
        began = time.perf_counter_ns()
        record = recorder.record(action, result)
        elapsed = time.perf_counter_ns() - began
        if i >= WARMUP:
            samples.append(elapsed / 1e6)
            envelope = recorder.envelopes[record.record_hash]
            envelope_bytes += len(json.dumps(envelope, separators=(",", ":")))
    store.close()
    pq_signer = signer.pq_signer
    return {
        "p50": statistics.median(samples),
        "p99": _percentile(samples, 0.99),
        "envelope": envelope_bytes / n,
        "store": (db.stat().st_size - size_before) / n,
        "backend": getattr(pq_signer, "backend", "-") if pq_signer else "-",
    }


def main(argv: list[str]) -> int:
    n = int(argv[1]) if len(argv) > 1 else 2000
    native = native_mldsa()
    print(f"machine : {platform.machine()} {platform.processor() or ''}".rstrip())
    print(f"python  : {platform.python_version()}")
    from cryptography.hazmat.backends.openssl import backend as openssl

    print(f"openssl : {openssl.openssl_version_text()}")
    print(f"libcrux : {native.mldsa_backend() if native else 'not installed'}")
    print(f"records : {n} per configuration, after {WARMUP} warm-up\n")
    header = f"{'configuration':<38}{'p50 ms':>8}{'p99 ms':>8}{'envelope B':>12}{'store B':>10}"
    print(header)
    print("-" * len(header))
    with tempfile.TemporaryDirectory() as tmp:
        for name, hybrid, backend in _configurations():
            row = run(n, hybrid, backend, Path(tmp))
            print(
                f"{name:<38}{row['p50']:>8.3f}{row['p99']:>8.3f}"
                f"{row['envelope']:>12.0f}{row['store']:>10.0f}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
