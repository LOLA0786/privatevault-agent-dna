"""The MCP Control demo runs end to end and turns out as it says (ADR 0059).

Every launch in it goes through the real pv wrap, gateway and signed ledger;
demos/mcp_control/demo.py exits 0 only when the approved server started, the
four others were refused for their own reasons, the report's ledgers passed
the standalone verifier, and a rewritten refusal failed it. The report names
the copies the expired and edited refusals were checked against, says what
each ledger record is, points at every launch's record from launches.csv,
and shows no path or machine name of the machine that ran it.
"""

from __future__ import annotations

import csv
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
    assert (
        "notes: 5 records (3 launches, 1 tool-call decision, 1 execution); "
        "VERDICT: PASS" in done.stdout
    )
    copies = sorted(
        p.name for p in (report / "evidence" / "other-allowlists").iterdir()
    )
    assert copies == ["edited-allowlist.json", "expired-allowlist.json"]
    with (report / "launches.csv").open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert [row["code"] for row in rows] == [
        "MCP_LAUNCH_APPROVED",
        "MCP_ARTIFACT_CHANGED",
        "MCP_NOT_ALLOWLISTED",
        "MCP_ALLOWLIST_EXPIRED",
        "MCP_ALLOWLIST_SIGNATURE",
    ]
    assert [row["allowlist_file"].rpartition("/")[2] for row in rows] == [
        "allowlist.json",
        "allowlist.json",
        "allowlist.json",
        "expired-allowlist.json",
        "edited-allowlist.json",
    ]
    page = (report / "report.html").read_text()
    assert "/opt/acme/mcp/notes/1.0.0" in page
    assert str(tmp_path) not in page and sys.executable not in page
    assert "3 launch decisions<br>1 tool-call decision (read_note)" in page
