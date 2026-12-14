"""The decoy lab end to end (ADR 0068): examples/decoy_lab.

Claims -> tests:
  - A scripted attacker that dumps the bank's stores and then uses what it
    took is blocked at the first use of a planted value, through the
    agent's own tool, within milliseconds; every later action of that agent
    is refused; the stolen payout key leads to the simulator, which records
    the mule account; the incidents name the stores that leaked; the bank's
    own reader and batch agents raise no alarm; the run leaves the
    environment as it found it
    -> test_the_lab_blocks_at_the_first_use_and_names_the_leak
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _lab():
    spec = importlib.util.spec_from_file_location(
        "decoy_lab", ROOT / "examples" / "decoy_lab" / "lab.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


def test_the_lab_blocks_at_the_first_use_and_names_the_leak(tmp_path, monkeypatch):
    for name in ("PV_DECOYS_FILE", "PV_DECOY_KEY", "PV_DB_PATH", "PV_API_KEYS_FILE"):
        monkeypatch.delenv(name, raising=False)
    lines: list[str] = []
    result = _lab().run_lab(tmp_path, fast=True, say=lines.append)

    assert result.rows_stolen == 420 and result.decoys_stolen == 20
    assert result.blocked_at_first_use
    assert result.block_latency_ms < 1000
    assert result.allowed_before_block + 1 + result.blocked_after == 210
    assert result.blocked_after == 209 - result.allowed_before_block
    assert result.incident_id and result.incident_id.startswith("inc-")
    assert result.leaked_stores == ["config-repo", "crm-leads"]
    assert result.payouts_attempted == 3 and result.mule_recorded
    assert result.expected_reads_passed == 1 and result.quiet_stops == 1
    assert "Not filed" in result.report and "991100223344" in result.report
    assert any("BLOCKED" in line for line in lines)
    assert "PV_DECOYS_FILE" not in os.environ
