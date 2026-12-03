"""The committed hybrid checkpoint signature vectors (ADR 0050, ADR 0051)
hold under the independent verifier, cover both envelope forms and both
verdicts, and a damaged vector set is reported rather than half-checked."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

from agent_dna.pq_signing import MLDSASigner

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "spec" / "test-vectors" / "hybrid"
CHECK = ROOT / "tools" / "check_hybrid_vectors.py"


def _check(vectors: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECK), str(vectors)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_every_hybrid_vector_case_holds():
    done = _check(VECTORS)
    assert done.returncode == 0, done.stdout + done.stderr
    cases = json.loads((VECTORS / "manifest.json").read_text())["cases"]
    assert f"{len(cases)}/{len(cases)} cases held" in done.stdout


def test_the_vectors_cover_both_forms_and_both_verdicts():
    cases = json.loads((VECTORS / "manifest.json").read_text())["cases"]
    files = {case["checkpoint"] for case in cases}
    assert any("bound" in name for name in files)
    assert any("parallel" in name for name in files)
    assert {case["exit_code"] for case in cases} == {0, 1}
    assert {case["pin_pq_key_id"] for case in cases} == {True, False}


def test_the_vectors_use_the_published_test_keys():
    keys = json.loads((VECTORS / "keys.json").read_text())
    manifest = json.loads((VECTORS / "manifest.json").read_text())
    assert manifest["trusted_key"] == keys["ed25519_public_key"]
    assert MLDSASigner(keys["ml_dsa_65_seed"]).key_id == keys["ml_dsa_65_key_id"]
    assert manifest["trusted_pq_key_id"] == keys["ml_dsa_65_key_id"]


def test_a_damaged_vector_set_is_reported_not_half_checked(tmp_path):
    damaged = tmp_path / "hybrid"
    shutil.copytree(VECTORS, damaged)
    target = damaged / "checkpoint-bound.json"
    target.write_text(target.read_text().replace('"record_count"', '"record_count" '))
    done = _check(damaged)
    assert done.returncode == 2
    assert "checkpoint-bound.json does not match SHA256SUMS" in done.stdout
