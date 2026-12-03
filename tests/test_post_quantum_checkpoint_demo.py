"""The post-quantum checkpoint demo runs end to end, and the commands it
prints for re-running the checks work when pasted into a shell as printed.

The second test exists because a command line with placeholders such as
``<key id>`` is a redirect to a shell: zsh rejects the whole paste and runs
nothing. The demo prints real values instead, and this runs them.
"""

from __future__ import annotations

import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "post_quantum_checkpoint_demo.py"
PASTE_HEADER = "paste these lines as they are:"


def _run_demo(cwd: Path) -> str:
    done = subprocess.run(
        [sys.executable, str(DEMO)],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


@pytest.fixture(scope="module")
def demo(tmp_path_factory) -> tuple[Path, str]:
    cwd = tmp_path_factory.mktemp("pq-demo-run")
    return cwd, _run_demo(cwd)


def test_every_verdict_holds_and_the_forgery_only_passes_ed25519(demo):
    _, out = demo
    assert "All 7 verdicts came out as expected" in out
    assert "both halves verified" in out
    assert "the forgery is accepted" in out
    assert "is signed with Ed25519 only" in out
    assert "has an invalid ML-DSA-65 signature over the bound message" in out
    assert "why the ML-DSA key id must be pinned" in out
    assert "is co-signed by untrusted ML-DSA key" in out
    assert "payment.release    require_approval, not executed" in out
    assert "payment.release    allow, executed" in out


def test_the_logs_are_left_for_rerunning(demo):
    cwd, _ = demo
    for name in ("records.jsonl", "envelopes.jsonl", "checkpoint.json"):
        assert (cwd / "pq-demo" / "honest" / name).is_file()
        assert (cwd / "pq-demo" / "forged" / name).is_file()


@pytest.mark.parametrize("shell", ["sh", "zsh"])
def test_the_printed_commands_run_as_pasted(demo, shell):
    path = shutil.which(shell)
    if path is None:
        pytest.skip(f"{shell} is not installed")
    cwd, out = demo
    block = out.split(PASTE_HEADER, 1)[1].strip()
    # Nothing a shell would read as a redirect or (in interactive zsh,
    # which has no comments by default) pass along as arguments.
    assert not set("<>#") & set(block)
    lines = block.splitlines()
    assert len(lines) == 4
    script = []
    for line in lines:
        if line.startswith("uv run python "):
            # uv is not what is under test; run the same line on this interpreter.
            line = shlex.quote(sys.executable) + line.removeprefix("uv run python")
            line += '; echo "exit=$?"'
        script.append(line)
    done = subprocess.run(
        [path, "-c", "\n".join(script)],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    verdicts = [line for line in done.stdout.splitlines() if line.startswith("VERDICT")]
    exits = [line for line in done.stdout.splitlines() if line.startswith("exit=")]
    assert verdicts == ["VERDICT: PASS", "VERDICT: FAIL"], done.stdout + done.stderr
    assert exits == ["exit=0", "exit=1"]
    assert "both halves verified" in done.stdout
    assert "is signed with Ed25519 only" in done.stdout
