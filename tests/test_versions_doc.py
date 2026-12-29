"""docs/VERSIONS.md says what the newest release has and what it does not have yet.

The published package itself is looked at by tools/published.py, once a week in GitHub:
these tests use no network.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

from agent_dna.cli import build_parser
from tools import published

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "docs/VERSIONS.md").read_text("utf-8")
RECORD = (ROOT / "deploy/procurement/PACK-2-RELEASE.md").read_text("utf-8")
VERSION, RELEASED, LATER = published.documented(PAGE)


def command_names() -> set[str]:
    (action,) = [a for a in build_parser()._actions if a.dest == "group"]
    return set(action.choices)


def test_every_command_is_in_one_of_the_two_lists():
    assert command_names() == RELEASED | LATER
    assert not RELEASED & LATER


def test_the_readme_offers_no_later_command_without_saying_so():
    """Its first lines install the newest release."""
    readme = (ROOT / "README.md").read_text("utf-8")
    offered = set()
    for part in re.split(r"^## ", readme, flags=re.M):
        named = {c for c in LATER if re.search(rf"\b(pv|privatevault) {c}\b", part)}
        assert not named or "docs/VERSIONS.md" in part, sorted(named)
        offered |= named
    assert offered, "the check found no command to look at"
    assert "`privatevault up`" in readme


def test_the_package_page_offers_only_what_is_released():
    """docs/PYPI.md is the page of the newest release on PyPI."""
    page = (ROOT / "docs/PYPI.md").read_text("utf-8")
    offered = set(re.findall(r"^pv ([a-z-]+)", page, re.M))
    assert offered and offered <= RELEASED
    assert "Pipe Viewer" in page and "Pipe Viewer" in PAGE


def test_the_newest_release_is_recorded():
    recorded = published.section(RECORD, VERSION)
    assert recorded.startswith("Published")
    assert "../../docs/VERSIONS.md" in recorded
    source = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    later = published.section(RECORD, source)
    assert source == VERSION or not later.startswith("Published")


FILES = {name.format(v=VERSION): name for name in published.PAGES}


def recorded_files() -> tuple[str, dict[str, str]]:
    section = published.section(RECORD, VERSION)
    image = re.search(r"`(ghcr\.io/\S+@sha256:[0-9a-f]{64})`", section)
    files = {
        name: re.search(rf"/{re.escape(name)}\)[^`]*`([0-9a-f]{{64}})`", section)[1]
        for name in FILES
    }
    return image[1], files


def test_what_the_weekly_check_would_say():
    image, files = recorded_files()
    pypi = {name: files[name] for name in files if name.startswith("privatevault")}
    assert len(pypi) == 2

    def wrong(version=VERSION, pypi=pypi, image=image, files=files, record=RECORD):
        return published.differences(version, pypi, image, files, PAGE, record)

    assert wrong() == []
    assert published.table(VERSION, image, files) in RECORD

    other = "0" * 64
    wheel = next(name for name in files if name.endswith(".whl"))
    (line,) = wrong(pypi=pypi | {wheel: other})
    assert "different files" in line
    (line,) = wrong(files=files | {"sbom.cdx.json": other})
    assert "sbom.cdx.json" in line and "not in the release record" in line
    assert "the image" in wrong(image=image[:-1] + "0")[0]
    # The next release is out, and nobody has touched the pages.
    assert len(wrong(version="99.0.0")) == 2 + 1 + len(files)
    unpublished = RECORD.replace(
        f"## Published v{VERSION} ·", f"## v{VERSION} · prepared, not published ·"
    )
    assert any("does not call" in line for line in wrong(record=unpublished))


@pytest.mark.parametrize("missing", ["newest release is", "has these commands:"])
def test_a_page_that_the_check_cannot_read(missing):
    with pytest.raises(SystemExit, match=re.escape("docs/VERSIONS.md")):
        published.documented(PAGE.replace(missing, "x"))
