#!/usr/bin/env python3
"""Hold what is published against what this repository says about it.

    python tools/published.py            # check, exit 1 with the differences
    python tools/published.py --record   # the table for the release record

Standard library only, and it needs the network. It looks at the newest release on PyPI
and at the same one on GitHub, and says where they differ from:

  - docs/VERSIONS.md: the newest version, and which commands it has;
  - deploy/procurement/PACK-2-RELEASE.md: the hash of every file, and of the image.

Then it installs that version from PyPI into an empty environment, runs it
(tools/release_smoke.py) and runs the server commands of docs/PYPI.md. It does not pull the
image, and it does not check signatures: the release record has those commands.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "LOLA0786/privatevault-agent-dna"
DOWNLOADS = f"https://github.com/{REPO}/releases/download"
PAGES = {
    "privatevault-{v}-py3-none-any.whl": "Wheel",
    "privatevault-{v}.tar.gz": "Source distribution",
    "sbom.cdx.json": "Wheel inventory",
    "sbom-image.spdx.json": "Image inventory",
    "SHA256SUMS": "SHA256SUMS",
}


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as answer:  # noqa: S310 - https only
        return bytes(answer.read())


def newest() -> tuple[str, dict[str, str]]:
    """The version on PyPI and the hash of each file there."""
    found = json.loads(fetch("https://pypi.org/pypi/privatevault/json"))
    return found["info"]["version"], {
        item["filename"]: item["digests"]["sha256"] for item in found["urls"]
    }


def github(version: str) -> tuple[str, dict[str, str]]:
    """The image and the hash of each file of the release, all downloaded."""
    base = f"{DOWNLOADS}/v{version}"
    image = fetch(f"{base}/image-digest.txt").decode().strip()
    return image, {
        name.format(v=version): hashlib.sha256(
            fetch(f"{base}/{name.format(v=version)}")
        ).hexdigest()
        for name in PAGES
    }


def table(version: str, image: str, files: dict[str, str]) -> str:
    base = f"{DOWNLOADS}/v{version}"
    rows = [f"| Image, from [image-digest.txt]({base}/image-digest.txt) | `{image}` |"]
    for name, title in PAGES.items():
        name = name.format(v=version)
        rows.append(f"| [{title}]({base}/{name}) · SHA-256 | `{files[name]}` |")
    return "\n".join(rows)


def section(record: str, version: str) -> str:
    found = [s for s in record.split("\n## ") if f"v{version} ·" in s[:40]]
    return found[0] if len(found) == 1 else ""


def documented(page: str) -> tuple[str, set[str], set[str]]:
    """The version docs/VERSIONS.md calls newest, its commands, and the later ones."""
    version = re.search(r"newest release is \*\*(\S+)\*\*", page)
    has = re.search(r"\S+ has these commands: ([^.]+)\.", page)
    if version is None or has is None:
        raise SystemExit("docs/VERSIONS.md does not name a version and its commands")
    rows = [line.split("|")[2] for line in page.splitlines() if line.startswith("| ")]
    return (
        version[1],
        set(re.findall(r"`([a-z-]+)`", has[1])),
        set(re.findall(r"`([a-z-]+)`", " ".join(rows))),
    )


def differences(
    version: str,
    pypi: dict[str, str],
    image: str,
    files: dict[str, str],
    versions_page: str,
    record: str,
) -> list[str]:
    wrong = []
    said, _, _ = documented(versions_page)
    if said != version:
        wrong.append(f"docs/VERSIONS.md calls {said} the newest, PyPI has {version}")
    for name, digest in pypi.items():
        if files.get(name) != digest:
            wrong.append(f"{name}: PyPI and the GitHub release have different files")
    recorded = section(record, version)
    if not recorded.startswith("Published"):
        wrong.append(f"the release record does not call v{version} published")
    for name, value in [("the image", image), *files.items()]:
        if f"`{value}`" not in recorded:
            wrong.append(f"{name}: {value} is not in the release record")
    return wrong


def commands(executable: Path) -> set[str]:
    text = subprocess.run(
        [str(executable), "--help"], capture_output=True, text=True, check=True
    ).stdout
    found = re.search(r"\{([a-z,-]+)\}", re.sub(r"\s+", "", text))
    return set(found[1].split(",")) if found else set()


def install_and_run(version: str, page: str) -> list[str]:
    wrong = []
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        venv.create(folder / "venv", with_pip=True)
        python = folder / "venv/bin/python"
        subprocess.run(
            [python, "-m", "pip", "install", "-q", f"privatevault=={version}"],
            check=True,
        )
        has = commands(folder / "venv/bin/privatevault")
        _, said, later = documented(page)
        if has != said:
            wrong.append(f"commands: only one side has {sorted(has ^ said)}")
        if has & later:
            wrong.append(f"{sorted(has & later)} are released, and the page says not")
        smoke = [sys.executable, str(ROOT / "tools/release_smoke.py")]
        smoke += ["--version", version, "--python", str(python)]
        if subprocess.run(smoke).returncode:
            wrong.append("tools/release_smoke.py failed")
        for line in re.findall(
            r"^pv (init .+)$", (ROOT / "docs/PYPI.md").read_text("utf-8"), re.M
        ):
            ran = subprocess.run(
                [folder / "venv/bin/privatevault", *line.split()],
                cwd=folder,
                env={**os.environ, "HOME": name},  # it writes keys into the home
                capture_output=True,
                text=True,
            )
            if ran.returncode:
                wrong.append(f"docs/PYPI.md: pv {line}: {ran.stderr.strip()[-200:]}")
    return wrong


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--record", action="store_true", help="print the table")
    args = parser.parse_args(argv)
    version, pypi = newest()
    image, files = github(version)
    if args.record:
        print(table(version, image, files))
        return 0
    page = (ROOT / "docs/VERSIONS.md").read_text("utf-8")
    record = (ROOT / "deploy/procurement/PACK-2-RELEASE.md").read_text("utf-8")
    wrong = differences(version, pypi, image, files, page, record)
    wrong += install_and_run(version, page)
    for line in wrong:
        print(f"WRONG {line}")
    print(f"{'FAIL' if wrong else 'OK'} v{version}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
