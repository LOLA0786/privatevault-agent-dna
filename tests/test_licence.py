"""Production use is paid, and the code stays visible (ADR 0083).

A licence that one file calls paid and another calls free is worth nothing, so every place
that names it is held to LICENSE. The parts that an auditor needs stay open.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LICENSE = (ROOT / "LICENSE").read_text("utf-8")
PAGE = (ROOT / "LICENSING.md").read_text("utf-8")
PLUGIN = ROOT / "integrations/claude-code/privatevault"
# From "Terms" on, as published by SPDX (license-list-data, text/BUSL-1.1.txt) on
# 29 December 2026. The licence may not be changed in any other way than its parameters.
TERMS = "418989f0e58e9be45720f11d0bba6bf7ff7b61da68753918b784754dc22b011b"
# The licence of this repository up to 0.7.0, byte for byte.
BEFORE = "b2e8615f9a07396e25249541a6f541fa33013350b40fab70e6021338865a2efc"


def parameters() -> dict[str, str]:
    block = LICENSE.split("\nParameters\n")[1].split("\nFor a commercial license")[0]
    joined = re.sub(r"\n {10,}", " ", block)
    return {
        name: value.strip()
        for name, value in (line.split(":", 1) for line in joined.split("\n") if line)
    }


def test_the_terms_are_word_for_word():
    terms = LICENSE[LICENSE.index("\nTerms\n") + 1 :]
    assert hashlib.sha256(terms.encode()).hexdigest() == TERMS
    assert LICENSE.startswith("Business Source License 1.1\n")


def test_what_the_licence_says_of_us():
    said = parameters()
    assert said["Licensor"] == "Pentaprime Solutions, Inc."
    assert "version 0.8.0 or later" in said["Licensed Work"]
    assert "LICENSING.md lists as open are not included" in said["Licensed Work"]
    assert said["Additional Use Grant"] == "None"
    assert said["Change Date"].startswith("Four years from the date")
    assert said["Change License"] == "Apache License, Version 2.0"


def test_every_place_names_the_same_licence():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    plugin = json.loads((PLUGIN / ".claude-plugin/plugin.json").read_text())
    assert project["license"] == plugin["license"] == "BUSL-1.1"
    # The plugin is copied to a user's machine by itself.
    assert (PLUGIN / "LICENSE").read_text("utf-8") == LICENSE
    readme = (ROOT / "README.md").read_text("utf-8")
    badge = re.search(r"\[!\[License: ([^\]]+)\]", readme)
    assert badge and badge[1] == "BUSL-1.1"
    pages = {name: (ROOT / name).read_text("utf-8") for name in SAID_BY}
    for name, words in SAID_BY.items():
        assert words in " ".join(pages[name].split()), name


SAID_BY = {
    "LICENSING.md": "**Using it in production needs a paid licence**",
    "README.md": "Using it in production needs a paid licence",
    "docs/PILOT-SCOPE.md": "Using it in production needs a paid licence",
    "docs/VERSIONS.md": "using them in production needs a paid licence",
    "docs/PYPI.md": "from 0.8.0 free to read and test, and paid in production",
    "THIRD_PARTY_NOTICES.md": "is under the Business Source License 1.1",
}


@pytest.mark.parametrize("name", ["README.md", "LICENSING.md", "docs/PYPI.md"])
def test_nobody_calls_it_open_source(name):
    text = (ROOT / name).read_text("utf-8")
    for found in re.finditer(r"open[ -]source", text, re.I):
        assert "not an " in text[: found.start()][-10:], name


def open_parts() -> list[Path]:
    rows = PAGE.split("## What stays open")[1].split("\n## ")[0]
    named = [
        path
        for row in re.findall(r"^\| (`.+?) \|", rows, re.M)
        for path in re.findall(r"`([^`\s]+)`", row)
    ]
    found = [match for path in named for match in ROOT.glob(path.rstrip("/"))]
    assert len(found) >= len(named) >= 6
    return found


def test_what_is_open_stands_alone():
    """Nobody can check a record for free if the check needs the paid part."""
    verifiers = [path for path in open_parts() if path.name.startswith("verify_")]
    names = {path.name for path in verifiers}
    assert {"verify_records.py", "verify_receiver_receipts.py"} <= names
    for file in verifiers:
        for node in ast.walk(ast.parse(file.read_text("utf-8"))):
            if isinstance(node, ast.Import):
                roots = {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                roots = {(node.module or "").split(".")[0]}
            else:
                continue
            assert not roots & {"agent_dna", "api", "agents"}, file


def test_the_npm_packages_are_as_the_page_says():
    for folder in ("privatevault-gate", "sdk/typescript"):
        package = json.loads((ROOT / folder / "package.json").read_text())
        assert package["license"] == "MIT" and f"`{folder}/`" in PAGE


def test_what_was_published_before_stays_as_it_was():
    apache = (ROOT / "LICENSES/Apache-2.0.txt").read_bytes()
    assert hashlib.sha256(apache).hexdigest() == BEFORE
    part = " ".join(PAGE.split("## What was published before")[1].split())
    assert "Version 0.7.0 and everything before it are under [Apache-2.0]" in part
    assert "That stays so, also in production." in part
