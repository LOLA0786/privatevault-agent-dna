"""The pilot scope promises what is here, and says what is not."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCOPE = (ROOT / "docs/PILOT-SCOPE.md").read_text("utf-8")
PLAIN = " ".join(SCOPE.split())


def rows(title: str) -> list[list[str]]:
    part = SCOPE.split(f"## {title}")[1].split("\n## ")[0]
    found = [
        [cell.strip() for cell in line.strip("|").split("|")]
        for line in part.splitlines()
        if line.startswith("| ")
    ]
    return [row for row in found if set(row[0]) - set("-")]


def test_every_exercise_names_a_test_that_exists():
    exercises = rows("4. What is tried, and what you should see")[1:]
    assert len(exercises) == 8
    for doing, _, tests in exercises:
        file, named = None, re.findall(r"`([^`]*)::(test_\w+)`", tests)
        assert named, doing
        for path, name in named:
            file = path or file  # "::test_x" means the file before it
            assert re.search(
                rf"^(async )?def {name}\(", (ROOT / file).read_text(), re.M
            ), (doing, name)


def test_what_is_not_built_yet_is_said():
    """Take a line out of the list when it is built, in the same pull request."""
    assert "**Not built yet**" in SCOPE
    kit = (ROOT / "network/receiver_kit/config.py").read_text()
    assert "PV_LEDGER_PATH is a file path; it looks like a database URL" in kit
    assert "a second receiver host" in PLAIN and "**one host**" in SCOPE
    transactions = (ROOT / "agent_dna/receiver/transactions.py").read_text()
    assert "(organisation_id, operation, key)" in transactions  # so not across routes
    assert "holding one invoice across two routes" in PLAIN


def test_the_licence_is_the_one_in_the_repository():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["license"] == "BUSL-1.1"
    assert "Using it in production needs a paid licence" in PLAIN
    # The fee has to cover the use that the licence does not give.
    assert "for using PrivateVault on this one route until the pilot ends" in PLAIN
    assert "Apache" not in PLAIN


def test_the_blanks_are_blank():
    """Hours, fee and names are agreed with each customer. A template has none."""
    for title in ("1. What is in it", "6. Data, and who answers"):
        assert all(row[1] == "______" for row in rows(title))
    assert "Fee: ______." in PLAIN
    assert not re.search(r"(₹|Rs\.? ?|\$)\d", PLAIN)


def test_the_readme_starts_with_the_route():
    readme = (ROOT / "README.md").read_text("utf-8")
    first = re.findall(r"^## (.+)$", readme, re.M)[0]
    assert first == "Start with one payment route"
    part = readme.split(f"## {first}")[1].split("\n---")[0]
    assert "is a mock" in part and "docs/PILOT-SCOPE.md" in part
