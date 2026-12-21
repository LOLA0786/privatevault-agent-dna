"""demos/receiver_lab runs end to end against the unmodified receiver gate."""

from pathlib import Path

import pytest

from demos.receiver_lab.scenarios import run

ROOT = Path(__file__).resolve().parents[1]


def test_receiver_lab_admits_one_remedy_per_case(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # run() raises on any unexpected decision, count, state or verifier result.
    run(ROOT, tmp_path / "lab")
    out = capsys.readouterr().out
    assert "split OK 2 receipts (2 admitted, 0 refused)" in out
    assert "shared OK 31 receipts (6 admitted, 25 refused)" in out
    assert "PASS" in out
