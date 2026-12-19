"""The witnessed-log demo runs end to end, every outcome holds, and the two
verifier commands it prints work when pasted into a shell as printed."""

from __future__ import annotations

import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "witnessed_log_demo.py"
PASTE_HEADER = "paste these lines as they are:"


@pytest.fixture(scope="module")
def demo(tmp_path_factory) -> tuple[Path, str]:
    cwd = tmp_path_factory.mktemp("witness-demo-run")
    done = subprocess.run(
        [sys.executable, str(DEMO)],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    return cwd, done.stdout


def test_every_outcome_holds(demo):
    _, out = demo
    assert "Every outcome held" in out
    assert "FAIL" not in out
    for refusal in (
        "refuses: rewrite and extend",
        "refuses: fork",
        "refuses: roll back",
    ):
        assert out.count(refusal) == 2  # both witnesses
    assert "verify_records.py: PASS, witnessed by 2 of 2" in out
    assert "the same decision with one field changed fails" in out


@pytest.mark.parametrize("shell", ["sh", "zsh"])
def test_the_printed_commands_run_as_pasted(demo, shell):
    path = shutil.which(shell)
    if path is None:
        pytest.skip(f"{shell} is not installed")
    cwd, out = demo
    block = out.split(PASTE_HEADER, 1)[1].strip()
    assert not set("<>#") & set(block)
    lines = block.splitlines()
    assert len(lines) == 2
    script = []
    for line in lines:
        assert line.startswith("uv run python ")
        script.append(
            shlex.quote(sys.executable)
            + line.removeprefix("uv run python")
            + '; echo "exit=$?"'
        )
    done = subprocess.run(
        [path, "-c", "\n".join(script)],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    verdicts = [line for line in done.stdout.splitlines() if line.startswith("VERDICT")]
    assert verdicts == ["VERDICT: PASS", "VERDICT: PASS"], done.stdout + done.stderr
    assert "exit=1" not in done.stdout
