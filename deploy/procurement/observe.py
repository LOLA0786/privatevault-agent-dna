"""Bounded observation of an operator-selected staging installation. No failover commands."""

import argparse
import json
import math
import secrets
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx2

from .store import https


def observe(client, count, agent, key):
    samples = []
    for _ in range(count):
        start = time.monotonic()
        row: dict[str, Any] = dict(at=time.time(), ok=False)
        try:
            if key:
                execution = secrets.token_hex(12)
                response = client.post(
                    "/v1/decide",
                    headers={"X-API-Key": key},
                    json={
                        "execution_id": execution,
                        "agent_id": agent,
                        "capability": "crm.read",
                        "timestamp": row["at"],
                        "arguments": {"customer": "synthetic-01"},
                    },
                )
                row["execution"] = execution
                if response.status_code == 200:
                    record = response.json()["record"]
                    row.update(
                        ok=record["decision"] == "allow", record=record["record_hash"]
                    )
            else:
                response = client.get("/ready")
                row["ok"] = (
                    response.status_code == 200
                    and response.json().get("status") == "ready"
                    and response.json().get("auth_enabled") is True
                    and response.json().get("signing_enabled") is True
                )
            row["status"] = response.status_code
        except (
            httpx2.TransportError,
            KeyError,
            ValueError,
            AttributeError,
            TypeError,
        ) as error:
            row["error"] = type(error).__name__
        elapsed = time.monotonic() - start
        row["ms"] = round(1000 * elapsed, 2)
        samples.append(row)
        print(json.dumps(row), flush=True)
        time.sleep(max(0, 0.5 - elapsed))
    ms = sorted(row["ms"] for row in samples if row["ok"])
    print(
        json.dumps(
            dict(
                count=count,
                successes=len(ms),
                failed=count - len(ms),
                p99_ms=ms[math.ceil(0.99 * len(ms)) - 1] if ms else None,
            )
        )
    )
    return len(ms) == count


def main():
    p = argparse.ArgumentParser()
    p.add_argument("staging_origin")
    p.add_argument(
        "--count", type=int, default=60, choices=range(1, 601), metavar="1..600"
    )
    p.add_argument("--write-synthetic", type=Path, metavar="KEY_FILE")
    p.add_argument("--agent", default="operator")
    args = p.parse_args()
    https(args.staging_origin)
    if urlsplit(args.staging_origin).path:
        p.error("Use a bare HTTPS origin")
    key = None
    if args.write_synthetic:
        if args.write_synthetic.stat().st_mode & 0o077:
            p.error("Use a private key file")
        key = args.write_synthetic.read_text().strip()
        if not key:
            p.error("Missing key")
    with httpx2.Client(
        base_url=args.staging_origin, timeout=3, trust_env=False, follow_redirects=False
    ) as client:
        return int(not observe(client, args.count, args.agent, key))


if __name__ == "__main__":
    raise SystemExit(main())
