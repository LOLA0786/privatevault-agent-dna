"""The decision log, checked at the end of a run the way an auditor would.

Every call the agent made left a record in PrivateVault's decision log:
signed Ed25519 + ML-DSA-65, covered within about a second by a checkpoint
that the witness countersigned (ADRs 0054 to 0057). This module takes what
an auditor would be handed:

    * the signed export (``GET /v1/audit/export/signed``): the records and a
      manifest of their SHA-256, signed with both keys;
    * the envelopes (``GET /v1/audit/envelopes``), one signature per record;
    * the newest witnessed checkpoint the publisher wrote;

and runs ``tools/verify_records.py`` over them with the log's two keys and
the witness's pinned, then again with one byte of one record changed. It
also measures, from the run itself, how long each record waited for a
witnessed checkpoint covering it, and the decide round trips the agent saw.
"""

from __future__ import annotations

import io
import json
import os
import statistics
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from demos.live_checkout import config as cfg

VERIFIER = cfg.REPO / "tools" / "verify_records.py"
PUBLISHED_LOG = "published.jsonl"


def _get(url: str, api_key: str, timeout_s: float = 30.0) -> bytes:
    # The services are on this machine: no HTTP(S)_PROXY from the shell.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(url, headers={"X-API-Key": api_key})
    with opener.open(request, timeout=timeout_s) as response:
        data: bytes = response.read()
        return data


def fetch_audit(privatevault_url: str, api_key: str, out: Path) -> dict[str, Path]:
    """The signed export's two files and the envelopes, into ``out``."""
    out.mkdir(parents=True, exist_ok=True)
    signed = _get(privatevault_url + "/v1/audit/export/signed", api_key)
    with zipfile.ZipFile(io.BytesIO(signed)) as bundle:
        for name in ("records.jsonl", "manifest.json"):
            (out / name).write_bytes(bundle.read(name))
    (out / "envelopes.jsonl").write_bytes(
        _get(privatevault_url + "/v1/audit/envelopes", api_key)
    )
    return {
        "records": out / "records.jsonl",
        "manifest": out / "manifest.json",
        "envelopes": out / "envelopes.jsonl",
    }


def newest_bundle(sink: Path, origin: str) -> tuple[int, Path] | None:
    """The publisher names bundles ``<size, 12 digits>-<hash>.json``."""
    files = sorted((sink / origin).glob("[0-9]" * 12 + "-*.json"))
    return (int(files[-1].name[:12]), files[-1]) if files else None


def wait_for_bundle(
    sink: Path, origin: str, size: int, timeout_s: float
) -> tuple[int, Path] | None:
    deadline = time.monotonic() + timeout_s
    while True:
        newest = newest_bundle(sink, origin)
        if newest is not None and newest[0] >= size:
            return newest
        if time.monotonic() >= deadline:
            return newest
        time.sleep(0.2)


def publications(sink: Path) -> list[tuple[float, int]]:
    path = sink / PUBLISHED_LOG
    if not path.exists():
        return []
    entries = [json.loads(line) for line in path.read_text().splitlines() if line]
    return sorted((float(e["t"]), int(e["tree_size"])) for e in entries)


def coverage(
    records: list[dict[str, Any]], published: list[tuple[float, int]]
) -> list[float]:
    """Seconds from each record's timestamp to the first witnessed checkpoint
    that covers it (record ``i`` is covered once a tree holds ``i + 1``)."""
    waits = []
    for index, record in enumerate(records):
        stamp = record.get("timestamp")
        first = next((t for t, size in published if size > index), None)
        if isinstance(stamp, (int, float)) and first is not None:
            waits.append(max(0.0, first - float(stamp)))
    return waits


def _tamper(data: bytes) -> bytes:
    """Change one byte inside the first record's reason text."""
    marker = b'"reason":"'
    at = data.find(marker)
    if at < 0:
        raise ValueError("no record reason to change")
    j = at + len(marker)
    return data[:j] + (b"x" if data[j : j + 1] != b"x" else b"y") + data[j + 1 :]


def _verify(args: list[str]) -> tuple[int, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    proc = subprocess.run(
        [sys.executable, "-I", str(VERIFIER), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def _line(output: str, prefix: str) -> str:
    return next((x for x in output.splitlines() if x.startswith(prefix)), "")


def _stats(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"n": 0}
    return {
        "n": len(values),
        "median": round(statistics.median(values), 3),
        "max": round(max(values), 3),
    }


def check(
    run_dir: Path,
    privatevault_url: str,
    *,
    decide_ms: list[float],
    timeout_s: float = 20.0,
) -> dict[str, Any] | None:
    """The auditor's check; None for a run directory made before it existed."""
    ready = json.loads((run_dir / "READY").read_text(encoding="utf-8"))
    if "decision_pq_key_id" not in ready:
        return None
    origin = ready["log_origin"]
    sink = run_dir / "checkpoints"
    result: dict[str, Any] = {
        "log": origin,
        "decision_public_key": ready["decision_public_key"],
        "pq_key_id": ready["decision_pq_key_id"],
        "witness": ready["log_witness"],
        "decide_ms": _stats(decide_ms),
    }
    api_key = (run_dir / "api-key-auditor.txt").read_text(encoding="utf-8").strip()
    files = fetch_audit(privatevault_url, api_key, run_dir / "audit")
    records = [
        json.loads(line) for line in files["records"].read_text().splitlines() if line
    ]
    manifest = json.loads(files["manifest"].read_text())
    result.update(
        records=len(records),
        decisions=sum(1 for r in records if r.get("kind") == "decision"),
        manifest_signature=(manifest.get("signature") or {}).get("algorithm"),
        audit_dir=str(run_dir / "audit"),
    )
    if not records:
        result.update(ok=False, problem="the log is empty: run the agent first")
        return result
    newest = wait_for_bundle(sink, origin, len(records), timeout_s)
    if newest is None or newest[0] < len(records):
        covered = 0 if newest is None else newest[0]
        result.update(
            ok=False,
            problem=(
                f"no witnessed checkpoint covers all {len(records)} records after "
                f"{timeout_s:.0f} s (newest covers {covered}); is the publisher "
                "running? see logs/publisher.log"
            ),
        )
        return result
    size, bundle = newest
    witness_key = f"{ready['log_witness']}={ready['log_witness_public_key']}:{ready['log_witness_pq_key_id']}"

    def verify(records_file: Path) -> tuple[int, str]:
        return _verify(
            [
                str(records_file),
                "--envelopes",
                str(files["envelopes"]),
                "--trusted-key",
                ready["decision_public_key"],
                "--trusted-pq-key-id",
                ready["decision_pq_key_id"],
                "--checkpoint",
                str(bundle),
                "--witness-key",
                witness_key,
                "--min-witnesses",
                "1",
                "--manifest",
                str(files["manifest"]),
                "--require-hybrid-records",
            ]
        )

    ok_code, ok_out = verify(files["records"])
    tampered = run_dir / "audit" / "records-tampered.jsonl"
    tampered.write_bytes(_tamper(files["records"].read_bytes()))
    bad_code, bad_out = verify(tampered)
    result.update(
        ok=ok_code == 0 and bad_code != 0,
        tree_size=size,
        bundle=str(bundle),
        verdict=_line(ok_out, "VERDICT"),
        origin=_line(ok_out, "origin"),
        completeness=_line(ok_out, "completeness"),
        custody=_line(ok_out, "custody"),
        ok_output=ok_out,
        tampered_verdict=_line(bad_out, "VERDICT"),
        tampered_first_failure=next(
            (x.strip() for x in bad_out.splitlines() if x.strip().startswith("FAIL")),
            "",
        ),
        tampered_output=bad_out,
        coverage_s=_stats(coverage(records, publications(sink))),
    )
    return result


def main(argv: list[str] | None = None) -> int:
    """``make audit``: the check alone, against the running services."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Check the decision log as an auditor."
    )
    parser.add_argument("--run-dir", default=None)
    args = parser.parse_args(argv)
    if args.run_dir:
        os.environ["PV_LIVE_RUN_DIR"] = args.run_dir
    run_dir = cfg.run_dir()
    if not (run_dir / "READY").exists():
        print(f"no run directory at {run_dir}; run bootstrap.py first", file=sys.stderr)
        return 2
    try:
        result = check(run_dir, cfg.url("privatevault"), decide_ms=[])
    except OSError as exc:
        print(
            f"the API is not answering at {cfg.url('privatevault')}: {exc}",
            file=sys.stderr,
        )
        return 2
    if result is None:
        print("this run directory predates the decision log check; bootstrap again")
        return 2
    from demos.live_checkout.agent import print_decision_log

    print_decision_log(result)
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
