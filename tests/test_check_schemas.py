"""tools/check_schemas.sh tries a failed download again, and nothing else."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "tools/check_schemas.sh"
GOOD = (
    "Summary: 9 resources found in 1 file - Valid: 9, Invalid: 0, Errors: 0, Skipped: 0"
)
LOST = (
    "Summary: 9 resources found in 1 file - Valid: 7, Invalid: 0, Errors: 2, Skipped: 0"
)
WRONG = (
    "Summary: 9 resources found in 1 file - Valid: 6, Invalid: 1, Errors: 2, Skipped: 0"
)
# Says the next line of "answers" on each call, and fails unless it is the good one.
FAKE = """\
#!/bin/bash
echo "$*" >> "$FAKE/calls"
said=$(sed -n "$(wc -l < "$FAKE/calls")p" "$FAKE/answers")
echo "$said"; [[ "$said" == *"Invalid: 0, Errors: 0"* ]]
"""


@pytest.mark.parametrize(
    ("answers", "code", "calls"),
    [
        ([GOOD], 0, 1),
        ([LOST, LOST, GOOD], 0, 3),
        ([LOST] * 9, 1, 5),
        ([WRONG, GOOD], 1, 1),
        ([LOST, WRONG, GOOD], 1, 2),
        (["it crashed", GOOD], 1, 1),
    ],
)
def test_only_a_failed_download_is_tried_again(tmp_path, answers, code, calls):
    fake = tmp_path / "kubeconform"
    fake.write_text(FAKE)
    fake.chmod(0o755)
    (tmp_path / "answers").write_text("\n".join(answers) + "\n")
    done = subprocess.run(
        ["bash", str(SCRIPT), "a.yaml", "b.yaml"],
        env=os.environ | {"KUBECONFORM": str(fake), "FAKE": str(tmp_path), "WAIT": "0"},
        capture_output=True,
        text=True,
    )
    made = (tmp_path / "calls").read_text().splitlines()
    assert (done.returncode, len(made)) == (code, calls), done.stdout + done.stderr
    assert all("-strict" in call and call.endswith("a.yaml b.yaml") for call in made)
