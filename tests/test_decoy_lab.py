"""The decoy lab end to end (ADR 0068): examples/decoy_lab.

Claims -> tests:
  - A scripted attacker that dumps the bank's stores, leaves alone the rows
    that look unusual, and uses the rest is refused at the first use of a
    planted value, through the agent's own tool, within milliseconds, with a
    reply that names no trap; every later action of that agent is refused;
    the stolen payout key leads to the simulator, which records the mule
    account; the incidents name the stores that leaked; the bank's own
    reader and batch agents raise no alarm; the run leaves the environment
    as it found it
    -> test_the_lab_blocks_at_the_first_use_and_names_the_leak
  - Planted rows drawn the way the bank's real rows are cannot be filtered
    out: an attacker that ranks rows by how unusual they look does no better
    than chance; the same attacker picks out fakes drawn differently, so it
    is a real test (review H5)
    -> test_planted_rows_cannot_be_filtered_out[*]
"""

from __future__ import annotations

import importlib.util
import os
import random
import sys
from pathlib import Path

import pytest

from agent_dna.decoys import DecoyKey, DecoyRegistry
from tests.decoy_world import new_seed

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
    assert result.filtered_decoys_kept >= 5  # filtering did not get rid of them
    assert result.blocked_at_first_use
    assert result.block_latency_ms < 1000
    used = int(210 * 0.8)
    assert result.allowed_before_block + 1 + result.blocked_after == used
    assert result.incident_id and result.incident_id.startswith("inc-")
    assert result.leaked_stores == ["config-repo", "crm-leads"]
    assert result.payouts_attempted == 3 and result.mule_recorded
    assert result.expected_reads_passed == 1 and result.quiet_stops == 1
    assert not result.replies_named_the_trap
    assert "Not filed" in result.report and "991100223344" in result.report
    assert any("refused in" in line for line in lines)
    assert "PV_DECOYS_FILE" not in os.environ


@pytest.mark.parametrize("store", ["crm-leads", "loan-applications"])
def test_planted_rows_cannot_be_filtered_out(store):
    lab = _lab()
    for seed in (1, 2, 3):
        for well, low, high in ((True, 0.0, 0.62), (False, 0.9, 1.0)):
            registry = DecoyRegistry(DecoyKey.from_ref(new_seed()))
            registry.add_store(store)
            rows, planted = lab.plant_store(
                registry, random.Random(seed), store, real=2000, planted=100, well=well
            )
            assert len(rows) == 2100 and len(planted) == 100
            scores = lab.filtering_attacker(rows)
            marks = [str(next(iter(r.values()))) in planted for r in rows]
            measured = lab.auc(scores, marks)
            assert low <= measured <= high, (store, seed, well, measured)
