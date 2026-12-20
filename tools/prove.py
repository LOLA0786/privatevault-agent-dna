#!/usr/bin/env python3
"""prove.py -- one command that re-runs every claim gate and seals the result.

    python tools/prove.py [-o proof-of-run.json]

What it runs, in order:
  1. the full pytest suite (every test nodeid is captured, not just counts)
  2. the adversarial corpus (tools/run_adversarial.py)
  3. the stdlib audit verifier against a fresh LIVE export generated
     through the real engine
  4. the stdlib validation verifier against the canonical vector
  5. the stdlib Discovery Loop verifier against its canonical vector
  6. hashes of the precedence contract and canonical vectors

Output: a sealed envelope {body, report_hash} in the same canonical-
JSON + SHA-256 pattern as decision records and pv-validation/1. The
body embeds the git commit, a dirty-tree flag, interpreter and
platform, wall-clock timings, and the complete list of passed tests.

What this does and does not prove. The seal makes the report
tamper-evident after the fact; it does not make the run trustworthy
to a third party -- a self-issued attestation never can. The honest
protocol for an outside reviewer is: clone the pinned commit, run
this command, diff the body (minus timestamps) against ours. The
value of this file is that it turns "the suite passes" from a
sentence into a reproducible artifact with a stable shape.

Exit code 0 iff every gate passed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTRACT = ROOT / "spec" / "contracts" / "precedence-order.json"
VECTOR = ROOT / "spec" / "validation" / "vectors" / "valid_report.json"
DISCOVERY_VECTOR = (
    ROOT / "spec" / "discovery-loop-v1" / "vectors" / "no-change-report.json"
)


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def seal(body: dict) -> dict:
    return {
        "body": body,
        "report_hash": hashlib.sha256(canonical(body).encode()).hexdigest(),
    }


def sha256_file(path: Path) -> str | None:
    if not path.exists():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git_state() -> dict:
    def run(*args):
        try:
            return subprocess.run(
                ["git", *args], cwd=ROOT, text=True, capture_output=True
            ).stdout.strip()
        except FileNotFoundError:
            return ""

    return {
        "commit": run("rev-parse", "HEAD") or None,
        "dirty": bool(run("status", "--porcelain")),
    }


FAILURE_DETAIL_LIMIT = 40_000  # characters of pytest's failure section in the log


def failure_details(out: str, limit: int = FAILURE_DETAIL_LIMIT) -> str:
    """Pytest's ``FAILURES`` and ``ERRORS`` sections (tracebacks), for the CI
    log. The sealed report keeps only one line per failure; without this a
    red run, including an intermittent one, cannot be diagnosed afterwards."""
    start = None
    for marker in ("= FAILURES =", "= ERRORS ="):
        i = out.find(marker)
        if i != -1 and (start is None or i < start):
            start = i
    if start is None:
        return ""
    start = out.rfind("\n", 0, start) + 1
    # -rA adds PASSES (captured output of passing tests) and pytest may add a
    # warnings summary; the failure section ends at whichever comes first.
    ends = [
        out.find(marker, start)
        for marker in ("= PASSES =", "warnings summary", "short test summary info")
    ]
    found = [e for e in ends if e != -1]
    end = out.rfind("\n", 0, min(found)) + 1 if found else -1
    section = out[start : end if end != -1 else None].rstrip()
    if len(section) > limit:
        section = "[... earlier failure detail cut ...]\n" + section[-limit:]
    return section


class _ProofCases:
    """Keep complete node IDs, including spaces and punctuation in parameters."""

    def __init__(self, path: Path):
        self.path = path
        self.outcomes: dict[str, str] = {}
        self.pending: set[str] = set()
        self.duplicate_selection = False

    def pytest_collection_finish(self, session):
        self.pending = {item.nodeid for item in session.items}
        self.duplicate_selection = len(self.pending) != len(session.items)

    def pytest_collectreport(self, report):
        if report.failed or report.skipped:
            self.outcomes[report.nodeid] = report.outcome

    def pytest_runtest_logreport(self, report):
        # A teardown error supersedes the call result, never count a case twice.
        if report.when == "call" or report.failed or report.skipped:
            if self.outcomes.get(report.nodeid) != "failed":
                self.outcomes[report.nodeid] = report.outcome
            self.pending.discard(report.nodeid)

    def pytest_sessionfinish(self):
        if self.duplicate_selection:
            print("Duplicate test IDs in collection", file=sys.stderr)
            return
        if self.pending:
            # A truncated run must not appear complete.
            print(f"Missing results for {len(self.pending)} cases", file=sys.stderr)
            return
        results = {"passed": [], "failed": [], "skipped": []}
        for nodeid, outcome in self.outcomes.items():
            results[outcome].append(nodeid)
        self.path.write_text(json.dumps(results), encoding="utf-8")


def pytest_addoption(parser):
    parser.addoption("--pv-case-file", default=None, help="proof case report path")


def pytest_configure(config):
    path = config.getoption("--pv-case-file")
    if path:
        config.pluginmanager.register(_ProofCases(Path(path)))


def run_pytest() -> dict:
    """Capture case IDs through pytest hooks and keep stdout for diagnostics."""
    t0 = time.time()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "cases.json"
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-rA",
                "--color=no",
                "-p",
                "tools.prove",
                "--pv-case-file",
                str(path),
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )
        try:
            cases = json.loads(path.read_text(encoding="utf-8"))
            passed, failed, skipped = (
                cases[k] for k in ("passed", "failed", "skipped")
            )
            if not all(
                isinstance(group, list)
                and all(isinstance(x, str) and x.strip() for x in group)
                for group in (passed, failed, skipped)
            ):
                raise ValueError("invalid case list")
            ids = passed + failed + skipped
            if len(ids) != len(set(ids)):
                raise ValueError("case report repeats a test ID")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"pytest case report unavailable: {exc}", file=sys.stderr)
            passed, failed, skipped = [], [], []
    out = proc.stdout
    if proc.returncode != 0:
        details = failure_details(out)
        if details:
            # To the log only: the sealed report's format does not change.
            print(details, file=sys.stderr, flush=True)
    # "FAILED <nodeid> - <first line of the error>", printed so a red CI run
    # names the test without downloading anything
    failed_lines = re.findall(r"^FAILED\s+.*$", out, re.M)
    tail = out.strip().splitlines()[-1] if out.strip() else ""
    return {
        "passed": len(passed),
        "failed": len(failed),
        "skipped": len(skipped),
        "summary_line": tail,
        "duration_s": round(time.time() - t0, 2),
        "failed_tests": failed,  # empty on a green run
        "failed_lines": [line[:300] for line in failed_lines],
        "passed_tests": sorted(passed),  # the full claim ledger
        "ok": proc.returncode == 0 and not failed and len(passed) > 0,
    }


def run_adversarial() -> dict:
    t0 = time.time()
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "run_adversarial.py")],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    m = re.search(
        r"RESULT:\s+(\d+)\s+passed,\s+(\d+)\s+failed,\s+(\d+)\s+total", proc.stdout
    )
    passed, failed, total = (int(x) for x in m.groups()) if m else (0, -1, 0)
    return {
        "passed": passed,
        "failed": failed,
        "total": total,
        "duration_s": round(time.time() - t0, 2),
        "ok": proc.returncode == 0 and failed == 0 and passed == total > 0,
    }


def run_validation_verifier() -> dict:
    if not VECTOR.exists():
        return {"ok": False, "error": "canonical vector missing"}
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "verify_validation.py"), str(VECTOR)],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    return {
        "ok": proc.returncode == 0,
        "verdict_line": proc.stdout.strip().splitlines()[-1]
        if proc.stdout.strip()
        else "",
    }


def run_discovery_verifier() -> dict:
    if not DISCOVERY_VECTOR.exists():
        return {"ok": False, "error": "canonical discovery vector missing"}
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "verify_discovery.py"),
            str(DISCOVERY_VECTOR),
        ],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    return {
        "ok": proc.returncode == 0,
        "verdict_line": proc.stdout.strip().splitlines()[-1]
        if proc.stdout.strip()
        else "",
    }


def run_audit_verifier() -> dict:
    """Generate a small live export through the real engine, then
    verify it with the stdlib auditor -- proving the two agree on the
    wire format right now, not just in vectors."""
    import tempfile

    tmp = Path(tempfile.mkdtemp(prefix="pv_prove_"))
    export = tmp / "export.jsonl"
    gen = (
        f"import sys; sys.path.insert(0, {str(ROOT)!r})\n"
        "from agent_dna.composition import RuntimeConfig, "
        "build_production_runtime\n"
        f"rt = build_production_runtime(RuntimeConfig(db_path={str(tmp / 'prove.db')!r}))\n"
        "from agent_dna.trace import AgentAction\n"
        "mon = rt.monitor()\n"
        "for i in range(5):\n"
        "    mon.process(AgentAction(agent_id='prove-agent',"
        " capability='crm.read_contact', timestamp=float(i)))\n"
        f"rt.store.export_jsonl({str(export)!r})\n"
    )
    g = subprocess.run(
        [sys.executable, "-c", gen], cwd=ROOT, text=True, capture_output=True
    )
    if g.returncode != 0 or not export.exists():
        return {
            "ok": False,
            "note": "mandatory live audit export generation failed",
            "generator_error": (g.stderr or "").strip()[-300:],
        }
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "verify_records.py"), str(export)],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    return {
        "ok": proc.returncode == 0,
        "records": sum(1 for _ in export.open()),
        "verdict_line": proc.stdout.strip().splitlines()[-1]
        if proc.stdout.strip()
        else "",
    }


def run_latency_guard() -> dict:
    """tools/latency_guard.py on a 20,000-record log: the numbers, sealed."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "latency.json"
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "latency_guard.py"),
                "--records",
                "20000",
                "--decisions",
                "500",
                "--out",
                str(out),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=600,
        )
        if not out.exists():
            tail = (proc.stdout + proc.stderr).strip().splitlines()[-3:]
            return {"note": "latency guard did not run: " + " | ".join(tail)}
        result = json.loads(out.read_text())
    on, off = result["decide_with_checkpoints"], result["decide_without_checkpoints"]
    place = "in RAM" if result.get("database", {}).get("on") == "ram" else "on disk"
    result["summary"] = (
        f"p99 {off['p99_ms']} ms -> {on['p99_ms']} ms with checkpoints every "
        f"{result['every_seconds']:g} s on {result['log_size_at_end']:,} records "
        f"{place}; {'within' if result['within_budget'] else 'OVER'} budget"
    )
    return result


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Re-run every claim gate and seal a pv-proof-of-run/1 envelope."
    )
    ap.add_argument("-o", "--out", default="proof-of-run.json")
    args = ap.parse_args()

    started = time.time()
    print("== 1/5 pytest (full suite) ==", flush=True)
    pytest_res = run_pytest()
    print(f"   {pytest_res['summary_line']}")
    for line in pytest_res.get("failed_lines", []):
        print(f"   {line}")
    print("== 2/5 adversarial corpus ==", flush=True)
    adv = run_adversarial()
    print(f"   {adv['passed']}/{adv['total']} passed")
    print("== 3/5 audit verifier on live export ==", flush=True)
    audit = run_audit_verifier()
    print(f"   {audit.get('verdict_line') or audit.get('note')}")
    if audit.get("generator_error"):
        print(f"   {audit['generator_error']}")
    print("== 4/5 validation verifier on canonical vector ==", flush=True)
    val = run_validation_verifier()
    print(f"   {val.get('verdict_line', val)}")
    print("== 5/5 discovery verifier on canonical vector ==", flush=True)
    discovery = run_discovery_verifier()
    print(f"   {discovery.get('verdict_line', discovery)}")

    print("== latency with one-second checkpoints (recorded, ADR 0056) ==", flush=True)
    latency = run_latency_guard()
    print(f"   {latency.get('summary') or latency.get('note')}")

    gates_ok = all(
        [
            pytest_res["ok"],
            adv["ok"],
            val["ok"],
            discovery["ok"],
            audit["ok"] is True,  # Mandatory evidence must explicitly pass.
        ]
    )

    body = {
        "format": "pv-proof-of-run/1",
        "started_at": started,
        "finished_at": time.time(),
        "git": git_state(),
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
        },
        "pinned_artifacts": {
            "precedence_contract_sha256": sha256_file(CONTRACT),
            "validation_vector_sha256": sha256_file(VECTOR),
            "discovery_vector_sha256": sha256_file(DISCOVERY_VECTOR),
        },
        "gates": {
            "pytest": pytest_res,
            "adversarial": adv,
            "audit_verifier": audit,
            "validation_verifier": val,
            "discovery_verifier": discovery,
        },
        "all_gates_passed": gates_ok,
        # Recorded, not gated: a busy laptop must not fail the proof. The
        # 100,000-record run in CI's latency job is the gate (ADR 0056).
        "latency_guard": latency,
        "reproduction": "clone the commit above, run: python tools/prove.py",
    }
    envelope = seal(body)
    Path(args.out).write_text(json.dumps(envelope, indent=2, sort_keys=True))

    n = pytest_res["passed"]
    print(
        f"\nVERDICT: {'PASS' if gates_ok else 'FAIL'} "
        f"({n} tests, {adv['passed']}/{adv['total']} adversarial, "
        f"verifiers ok={val['ok'] and discovery['ok']})"
    )
    print(f"sealed: {args.out}  report_hash={envelope['report_hash'][:16]}…")
    if body["git"]["dirty"]:
        print(
            "note: working tree is dirty; the commit hash does not fully pin what ran"
        )
    return 0 if gates_ok else 1


if __name__ == "__main__":
    sys.exit(main())
