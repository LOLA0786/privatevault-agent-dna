"""The MCP Control demo runs end to end and turns out as it says (ADR 0059).

Every launch in it goes through the real pv wrap, gateway and signed ledger;
demos/mcp_control/demo.py exits 0 only when the approved server started, the
four others were refused for their own reasons, the report's ledgers passed
the standalone verifier, and a rewritten refusal failed it.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_the_demo_turns_out_as_it_says(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
    env["NO_COLOR"] = "1"
    done = subprocess.run(
        [sys.executable, "-m", "demos.mcp_control", "--out", str(tmp_path / "run")],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    for line in (
        "approved files       ✓ started  MCP_LAUNCH_APPROVED",
        "one byte changed     ✗ refused  MCP_ARTIFACT_CHANGED",
        "unapproved server    ✗ refused  MCP_NOT_ALLOWLISTED",
        "expired allowlist    ✗ refused  MCP_ALLOWLIST_EXPIRED",
        "edited allowlist     ✗ refused  MCP_ALLOWLIST_SIGNATURE",
        "caught  VERDICT: FAIL",
    ):
        assert line in done.stdout
    report = tmp_path / "run" / "report"
    assert (report / "report.html").is_file()
    assert sorted(p.name for p in (report / "evidence").glob("*.records.jsonl")) == [
        "my-server.records.jsonl",
        "notes.records.jsonl",
        "weather.records.jsonl",
    ]
