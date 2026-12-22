"""Every single-file example runs to the end, from any folder.

``enterprise_payment_closure_demo.py`` crashed for weeks because nothing ran
it. An example is documentation: one that does not run teaches the wrong thing.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = sorted((ROOT / "examples").glob("*.py"))


def _run(path: Path, folder: Path) -> subprocess.CompletedProcess[str]:
    # Some write into the current folder; keep that out of the checkout.
    env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
    return subprocess.run(
        [sys.executable, str(path)],
        cwd=folder,
        env=env | {"PYTHONPATH": str(ROOT)},
        capture_output=True,
        text=True,
        timeout=120,
    )


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.stem)
def test_example_runs(path, tmp_path):
    done = _run(path, tmp_path)
    assert done.returncode == 0, (done.stdout + done.stderr)[-2000:]


def test_the_payment_closure_example_accepts_only_the_honest_chain(tmp_path):
    out = _run(ROOT / "examples/enterprise_payment_closure_demo.py", tmp_path).stdout
    assert out.count("[ACCEPTED]") == 1 and out.count("[REFUSED ]") == 4
    assert "The mock bank acknowledged the instruction" in out


def test_a_crashing_example_is_caught(tmp_path):
    broken = tmp_path / "broken.py"
    broken.write_text("raise SystemExit('missing field')")
    assert _run(broken, tmp_path).returncode != 0
