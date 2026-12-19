"""Locust file for POST /v1/decide.

    uv run --with locust locust -f benchmarks/locustfile.py --headless \\
        -u 10 -r 10 -t 30s --host http://127.0.0.1:8765

The service has to be up already. `benchmarks/run_decision_load.py`
starts it, once without hybrid records and once with them.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from decide_load import decide_body  # noqa: E402
from locust import HttpUser, constant, task  # noqa: E402


class DecideUser(HttpUser):
    wait_time = constant(0)

    @task
    def decide(self) -> None:
        self.client.post("/v1/decide", json=decide_body(), name="/v1/decide")
