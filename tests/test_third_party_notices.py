"""THIRD_PARTY_NOTICES.md: the code by others in the repository, the package
and the image, with the notices its licences require.

Claims -> tests:
  - the noble notice names the pinned versions and is the licence the bundle
    carries (tools/browser_check/build.mjs writes the bundle's banner from the
    installed packages, and CI's browser-check job rebuilds the bundle)
    -> test_noble_notice_is_the_bundled_licence
  - a file copied from another project ("Copied from <owner>/<repo>
    <version>") has a notice that names the file and the version, with the
    upstream notice or licence -> test_copied_files_have_a_notice
  - a copied file without one is caught
    -> test_negative_control_copied_file_without_notice
  - every repository path the notices name exists, so removing a file means
    removing its notice -> test_paths_the_notices_name_exist
  - every package the image installs by default under a GNU licence, with
    its extras and dependencies, is in the notices
    -> test_gnu_licensed_image_packages_are_listed
  - a GNU-licensed package missing from the notices is caught
    -> test_negative_control_unlisted_gnu_package
  - the package and the image ship the notices
    -> test_the_package_and_the_image_ship_the_notices
"""

from __future__ import annotations

import importlib.metadata as metadata
import json
import re
import subprocess
import tomllib
from pathlib import Path

from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parent.parent
NOTICES = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
BUNDLE = ROOT / "agent_dna" / "mcp_control" / "browser" / "crypto.js"
ARG = re.compile(r'^ARG\s+\w+="([^"]*)"', re.M)
GNU = re.compile(r"\b[AL]?GPL|GNU (Affero |Lesser )?General Public")


def _dist(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _ascii(text: str) -> str:
    return text.translate({0x201C: '"', 0x201D: '"', 0x2018: "'", 0x2019: "'"})


def _section(heading: str, notices: str) -> str:
    (section,) = [
        part
        for part in re.split(r"^## ", notices, flags=re.M)
        if part.startswith(heading)
    ]
    return section


def _text_blocks(section: str) -> list[str]:
    return re.findall(r"```text\n(.*?)\n```", section, flags=re.S)


COPIED = re.compile(r"^\W*Copied from ([\w.-]+/[\w.-]+) (\d[\w.-]*)\s*$", re.M)
THIS_FILE = "tests/test_third_party_notices.py"  # names an example copy below


def _tracked_text() -> dict[str, str]:
    listed = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    files: dict[str, str] = {}
    for relative in listed:
        path = ROOT / relative
        if relative == THIS_FILE or not path.is_file():
            continue
        try:
            files[relative] = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
    return files


def copied_files(files: dict[str, str]) -> dict[str, tuple[str, str]]:
    """{path: (upstream, version)} for each file that says it was copied."""
    return {
        path: match for path, text in files.items() for match in COPIED.findall(text)
    }


def without_notice(copied: dict[str, tuple[str, str]], notices: str) -> list[str]:
    sections = re.split(r"^## ", notices, flags=re.M)[1:]
    return sorted(
        path
        for path, (_upstream, version) in copied.items()
        if not any(
            f"`{path}`" in section
            and version in section.splitlines()[0]
            and _text_blocks(section)
            for section in sections
        )
    )


def named_paths(notices: str) -> list[str]:
    """Repository paths the notices name in backticks."""
    return sorted(
        {
            token.rstrip("/")
            for token in re.findall(r"`([^`\s]+)`", notices)
            if "/" in token and not token.startswith("/") and "<" not in token
        }
    )


def image_distributions(
    dockerfile: str, requirements: str
) -> dict[str, metadata.Distribution]:
    """What the image installs by default, with extras and dependencies, as
    installed here (the dev extra installs all of it)."""
    pending = [
        Requirement(line.strip())
        for line in requirements.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    for value in ARG.findall(dockerfile):
        pending += [Requirement(r) for r in value.split() if re.match(r"[A-Za-z]", r)]
    found: dict[str, metadata.Distribution] = {}
    seen: set[tuple[str, frozenset[str]]] = set()
    while pending:
        requirement = pending.pop()
        key = (_dist(requirement.name), frozenset(requirement.extras))
        if key in seen:
            continue
        seen.add(key)
        dist = metadata.distribution(requirement.name)
        found[key[0]] = dist
        for line in dist.requires or []:
            dependency = Requirement(line)
            if dependency.marker is None or any(
                dependency.marker.evaluate({"extra": extra})
                for extra in (requirement.extras or {""})
            ):
                pending.append(dependency)
    return found


def gnu_licensed(dist: metadata.Distribution) -> bool:
    meta = dist.metadata
    declared = [
        meta.get("License-Expression") or "",
        meta.get("License") or "",
        *(c for c in meta.get_all("Classifier") or [] if c.startswith("License ::")),
    ]
    return any(GNU.search(text) for text in declared)


def unlisted(
    distributions: dict[str, metadata.Distribution], notices: str
) -> list[str]:
    headings = re.findall(r"^## (.+)$", notices, flags=re.M)

    def listed(name: str) -> bool:
        word = re.compile(rf"(?<![\w-]){re.escape(name)}(?![\w-])")
        return any(word.search(heading) for heading in headings)

    return sorted(
        name
        for name, dist in distributions.items()
        if gnu_licensed(dist) and not listed(name)
    )


def _image() -> dict[str, metadata.Distribution]:
    return image_distributions(
        (ROOT / "Dockerfile").read_text(encoding="utf-8"),
        (ROOT / "requirements.txt").read_text(encoding="utf-8"),
    )


def test_noble_notice_is_the_bundled_licence():
    package = json.loads(
        (ROOT / "tools" / "browser_check" / "package.json").read_text()
    )
    noble = {
        name: version
        for name, version in package["dependencies"].items()
        if name.startswith("@noble/")
    }
    assert len(noble) == 3
    section = _section("@noble/", NOTICES)
    for name, version in noble.items():
        assert f"{name} {version}" in section.splitlines()[0]

    banner = BUNDLE.read_text(encoding="utf-8").split("*/", 1)[0]
    copyrights = dict(
        re.findall(
            r"^(@noble/[\w-]+) [\d.]+: (Copyright \(c\) .+)$", banner, flags=re.M
        )
    )
    assert set(copyrights) == set(noble)
    terms = banner[banner.index("The MIT License") :].strip()

    (licence,) = _text_blocks(section)
    lines = _ascii(licence).splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("Copyright (c) "))
    assert lines[at] == copyrights["@noble/hashes"] == copyrights["@noble/curves"]
    assert f"`{copyrights['@noble/post-quantum']}`" in _ascii(section)
    assert lines[at + 1] == ""
    assert "\n".join(lines[:at] + lines[at + 2 :]).strip() == terms


def test_copied_files_have_a_notice():
    # No minimum: with every copied file removed (and its section, which
    # test_paths_the_notices_name_exist then requires) this still passes.
    assert without_notice(copied_files(_tracked_text()), NOTICES) == []


def test_negative_control_copied_file_without_notice():
    copied = copied_files({"tools/x.py": "# Copied from someone/elsewhere 2.0.1\n"})
    assert copied == {"tools/x.py": ("someone/elsewhere", "2.0.1")}
    assert without_notice(copied, NOTICES) == ["tools/x.py"]


def test_paths_the_notices_name_exist():
    paths = named_paths(NOTICES)
    assert "agent_dna/mcp_control/browser/crypto.js" in paths
    assert [path for path in paths if not (ROOT / path).exists()] == []


def test_gnu_licensed_image_packages_are_listed():
    found = _image()
    assert {"fastapi", "psycopg", "psycopg-binary", "psycopg-pool", "boto3"} <= set(
        found
    )
    assert unlisted(found, NOTICES) == []


def test_negative_control_unlisted_gnu_package():
    found = _image()
    without = re.sub(r"^## psycopg.*$", "## Something else", NOTICES, flags=re.M)
    assert unlisted(found, without) == ["psycopg", "psycopg-binary", "psycopg-pool"]


def test_the_package_and_the_image_ship_the_notices():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]
    shipped = {
        "LICENSE",
        "LICENSING.md",
        "LICENSES/Apache-2.0.txt",
        "THIRD_PARTY_NOTICES.md",
    }
    assert set(project["license-files"]) == shipped
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    copies = [
        line.split() for line in dockerfile.splitlines() if line.startswith("COPY ")
    ]
    copied = {word.rstrip("/") for words in copies for word in words}
    assert {path.split("/")[0] for path in shipped} <= copied
