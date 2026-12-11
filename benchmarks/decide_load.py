"""Payload and result parsing for the /v1/decide load harness.

Locust is optional. This module does not import it, so a unit test can
check the request body and the stats parser without installing Locust.
`benchmarks/locustfile.py` is the Locust entry point.
"""

from __future__ import annotations

import csv
import time
import uuid
from pathlib import Path
from typing import Any


def decide_body() -> dict[str, Any]:
    """One mintable POST /v1/decide body for the synthetic allow path.

    `crm.read_contact` is in the synthetic profile the service ships, so
    a healthy process answers 200. The shape matches `tests/decide_binding.py`.
    """
    arguments = {"note": "load"}
    return {
        "agent_id": "load-agent",
        "capability": "crm.read_contact",
        "timestamp": time.time(),
        "arguments": arguments,
        "request_id": uuid.uuid4().hex,
        "execution_action": {
            "subject_principal": "load-agent@load.example",
            "subject_key_id": "load-agent",
            "action": "crm.read_contact",
            "resource": "resource:default",
            "parameters": dict(arguments),
        },
        "dispatch_context": {
            "adapter": "https",
            "transport": "https",
            "operation": "GET /v1/resource",
            "destination": "example.test",
            "wire_content_type": "application/json",
            "serialization": "pv-json-parameters/0.1",
        },
    }


def parse_locust_stats(path: Path) -> dict[str, float]:
    """Read a Locust `*_stats.csv` row for POST /v1/decide.

    Returns the counts and percentiles Locust wrote. It does not invent
    a number the file does not contain.
    """
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    chosen = next(
        (
            row
            for row in rows
            if row.get("Name") == "/v1/decide" and row.get("Type") == "POST"
        ),
        None,
    )
    if chosen is None:
        raise ValueError(f"{path} has no POST /v1/decide row")

    def number(column: str) -> float:
        raw = chosen.get(column, "")
        if raw is None or raw == "":
            raise ValueError(f"{path} row has no {column}")
        return float(raw)

    return {
        "requests": number("Request Count"),
        "failures": number("Failure Count"),
        "requests_per_s": number("Requests/s"),
        "p50_ms": number("50%"),
        "p95_ms": number("95%"),
        "p99_ms": number("99%"),
    }
