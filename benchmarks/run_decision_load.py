#!/usr/bin/env python3
"""Start the decision service and run the Locust harness twice.

Once with Ed25519 receipts, once with PV_HYBRID_RECORDS=1 (Ed25519 plus
ML-DSA-65 on every record). Both runs use the same keys. Prints a JSON
object of the numbers Locust wrote, plus the machine it ran on. It does
not fill in a percentile Locust did not report.

Requires Locust. From the repository root:

    uv run --with locust python benchmarks/run_decision_load.py

Signing seeds are passed to the child process and are not printed.
"""

from __future__ import annotations

import json
import os
import platform
import secrets
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from nacl.encoding import HexEncoder
from nacl.signing import SigningKey

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.decide_load import parse_locust_stats  # noqa: E402


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_ready(port: int, log_path: Path) -> None:
    deadline = time.time() + 30
    url = f"http://127.0.0.1:{port}/ready"
    last = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except OSError as exc:
            last = str(exc)
        time.sleep(0.2)
    log = log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
    raise RuntimeError(f"service on {port} did not become ready ({last})\n{log}")


def _hardware() -> dict[str, str]:
    cpu = "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        cpu = platform.processor() or "unknown"
    mem = "unknown"
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "cpu": cpu,
        "cpu_count": str(os.cpu_count() or 0),
        "mem_total": mem,
    }


def _keys() -> dict[str, str]:
    signing = SigningKey.generate()
    return {
        "PV_RECEIPT_SIGNING_KEY": signing.encode(encoder=HexEncoder).decode(),
        "PV_TRUSTED_PUBLIC_KEYS": signing.verify_key.encode(
            encoder=HexEncoder
        ).decode(),
        "PV_RECEIPT_PQ_SIGNING_KEY": secrets.token_hex(32),
    }


def _run_once(name: str, hybrid: bool, keys: dict[str, str], work: Path) -> dict:
    port = _free_port()
    database = work / f"{name}.db"
    log_path = work / f"{name}.log"
    csv_prefix = work / name
    env = os.environ.copy()
    env.update(keys)
    env.update(
        {
            "PV_ALLOW_NO_AUTH": "1",
            "PV_DB_PATH": str(database),
            "PV_HYBRID_RECORDS": "1" if hybrid else "0",
        }
    )
    env.pop("PV_PROFILE_TRACES", None)
    env.pop("PV_API_KEYS_FILE", None)
    with log_path.open("w", encoding="utf-8") as log:
        server = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "agent_dna.api.server:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--workers",
                "1",
            ],
            cwd=ROOT,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
    try:
        _wait_ready(port, log_path)
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "locust",
                "-f",
                str(ROOT / "benchmarks" / "locustfile.py"),
                "--headless",
                "-u",
                "10",
                "-r",
                "10",
                "-t",
                "30s",
                "--host",
                f"http://127.0.0.1:{port}",
                "--csv",
                str(csv_prefix),
                "--only-summary",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr[-2000:] or proc.stdout[-2000:])
        stats = parse_locust_stats(Path(str(csv_prefix) + "_stats.csv"))
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
    stats["hybrid_records"] = hybrid
    return stats


def main() -> int:
    work = Path(os.environ.get("PV_LOAD_WORK", "/tmp/pv-decide-load"))
    work.mkdir(parents=True, exist_ok=True)
    keys = _keys()
    report = {
        "hardware": _hardware(),
        "users": 10,
        "spawn_rate": 10,
        "duration_s": 30,
        "wait": "none",
        "endpoint": "POST /v1/decide",
        "capability": "crm.read_contact",
        "store": "sqlite",
        "runs": [
            _run_once("ed25519", False, keys, work),
            _run_once("hybrid", True, keys, work),
        ],
    }
    text = json.dumps(report, indent=2, sort_keys=True)
    print(text)
    (work / "results.json").write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
