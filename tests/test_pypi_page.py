"""The page people see on PyPI: its links work there, and its commands exist."""

from __future__ import annotations

import importlib
import re
import shlex
import tomllib
from pathlib import Path

import pytest

from agent_dna.cli import build_parser

ROOT = Path(__file__).resolve().parents[1]
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
PAGE = (ROOT / PROJECT["readme"]).read_text("utf-8")
BLOB = "https://github.com/LOLA0786/privatevault-agent-dna/blob/master/"


def test_links_are_whole_and_lead_to_files_that_exist():
    links = re.findall(r"\]\(([^)]+)\)", PAGE)
    assert links
    for link in links:
        assert link.startswith("https://"), link
        if link.startswith(BLOB):
            assert (ROOT / link.removeprefix(BLOB)).is_file(), link


COMMANDS = [
    words[1:]
    for block in re.findall(r"```bash\n(.*?)```", PAGE, re.DOTALL)
    for line in block.splitlines()
    for start in re.findall(r"(?:^|-- )((?:pv|uvx privatevault) .*)", line)
    if (words := shlex.split(start.replace("uvx privatevault", "pv"), comments=True))
]


@pytest.mark.parametrize("words", COMMANDS, ids=" ".join)
def test_its_commands_exist(words):
    build_parser().parse_args(words)


def test_the_name_and_the_extras_on_the_page_are_the_package_s():
    assert f"pip install {PROJECT['name']} " in PAGE
    for extra in re.findall(r"privatevault\[([\w-]+)\]", PAGE):
        assert extra in PROJECT["optional-dependencies"]
    commands = PROJECT["scripts"]
    assert commands["pv"] == commands[PROJECT["name"]]


@pytest.mark.parametrize("name", ["server", "enterprise"])
def test_the_old_name_of_the_service_is_the_same_module(name):
    old = importlib.import_module(f"api.{name}")
    assert old is importlib.import_module(f"agent_dna.api.{name}")
