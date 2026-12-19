"""The tip does not carry the transactions extract or Rust build output.

History still does, until the owner runs scripts/purge-history.sh --apply.
The dry run must not rewrite anything.
"""

from __future__ import annotations

import csv
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _tracked() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.splitlines()


def test_transactions_csv_and_rust_target_are_not_tracked():
    tracked = _tracked()
    assert "data/amlsim/transactions.csv" not in tracked
    assert [path for path in tracked if path.startswith("rust/target/")] == []
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "data/amlsim/transactions.csv" in ignore
    assert "*.rlib" in ignore


def test_purge_script_dry_run_does_not_rewrite_history():
    before = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    result = subprocess.run(
        ["bash", "scripts/purge-history.sh"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    after = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    script = (ROOT / "scripts" / "purge-history.sh").read_text(encoding="utf-8")
    assert before == after
    assert "Dry run" in result.stdout
    assert "git filter-repo" in result.stdout
    assert "git filter-repo" in script
    assert "--force" in script
    assert "does not push" in script


def test_amlsim_sample_generator_is_deterministic(tmp_path):
    out_a = tmp_path / "a.csv"
    out_b = tmp_path / "b.csv"
    command = [
        sys.executable,
        str(ROOT / "tools" / "generate_amlsim_sample.py"),
        "--rows",
        "200",
        "--transfers",
        "150",
        "--seed",
        "3",
        "--force",
    ]
    subprocess.run([*command, "--out", str(out_a)], check=True, cwd=ROOT)
    subprocess.run([*command, "--out", str(out_b)], check=True, cwd=ROOT)
    assert out_a.read_bytes() == out_b.read_bytes()
    rows = list(csv.DictReader(out_a.open(encoding="utf-8")))
    assert len(rows) == 200
    assert sum(row["TX_TYPE"] == "TRANSFER" for row in rows) == 150
    assert set(rows[0]) == {
        "TX_ID",
        "SENDER_ACCOUNT_ID",
        "RECEIVER_ACCOUNT_ID",
        "TX_TYPE",
        "TX_AMOUNT",
        "TIMESTAMP",
        "IS_FRAUD",
        "ALERT_ID",
    }
