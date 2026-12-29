"""Validate release inputs, the installed image packages and the packaged assets."""

from __future__ import annotations

import argparse
import json
import subprocess
import tarfile
import tomllib
import zipfile
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[2]
LOCK = ROOT / "deploy/image/requirements.lock"
EXPORT = [
    "uv",
    "export",
    "--locked",
    "--no-dev",
    "--no-emit-project",
    "--extra",
    "postgres",
    "--extra",
    "kms-aws",
    "--no-header",
    "--no-annotate",
    "--format",
    "requirements-txt",
]


def refresh_lock(write: bool = False) -> None:
    data = subprocess.check_output(EXPORT, cwd=ROOT)
    if write:
        LOCK.write_bytes(data)
    elif LOCK.read_bytes() != data:
        raise ValueError(
            "image lock is stale, run python deploy/image/check.py --refresh"
        )


def pinned_requirements(
    text: str, *, current_platform: bool
) -> set[tuple[str, Version]]:
    pins = set()
    for line in text.splitlines():
        if not line or line.startswith((" ", "#")):
            continue
        req = Requirement(line.removesuffix("\\").strip())
        if current_platform and req.marker and not req.marker.evaluate():
            continue
        specs = list(req.specifier)
        name = canonicalize_name(req.name)
        if len(specs) != 1 or specs[0].operator != "==":
            raise ValueError(f"expected an exact pin for {name}")
        pins.add((name, Version(specs[0].version)))
    return pins


def expected_packages() -> dict[str, Version]:
    pins = pinned_requirements(LOCK.read_text(encoding="utf-8"), current_platform=True)
    wanted = dict(pins)
    if len(pins) != len(wanted):
        raise ValueError("conflicting pins for the same image package")
    if not {"fastapi", "boto3", "psycopg", "psycopg-pool"} <= wanted.keys():
        raise ValueError("incomplete default image dependency set")
    return wanted


def verify_packages(items: list[dict[str, str]]) -> None:
    expected = expected_packages()
    installed = {}
    for row in items:
        name = canonicalize_name(row["name"])
        if name in installed:
            raise ValueError(f"duplicate installation of {name}")
        installed[name] = Version(row["version"])
    # pip belongs to the digest-pinned Python 3.12 base.
    unexpected = set(installed) - expected.keys() - {"pip"}
    mismatches = {k for k, v in expected.items() if installed.get(k) != v}
    if unexpected or mismatches:
        raise ValueError(
            f"unexpected {sorted(unexpected)}, missing or changed {sorted(mismatches)}"
        )
    print(f"Matched {len(expected)} locked runtime packages")


def verify_wheel_sbom(doc: dict) -> None:
    # The cross-platform export includes packages guarded by environment markers.
    data = subprocess.check_output(
        [
            "uv",
            "export",
            "--locked",
            "--no-dev",
            "--no-emit-project",
            "--format",
            "requirements-txt",
        ],
        cwd=ROOT,
        text=True,
    )
    expected = pinned_requirements(data, current_platform=False)
    if doc.get("bomFormat") != "CycloneDX" or not expected:
        raise ValueError("expected a CycloneDX inventory and a nonempty export")
    actual = [
        (canonicalize_name(row["name"]), Version(row["version"]))
        for row in doc["components"]
    ]
    found = set(actual)
    if expected != found or len(found) != len(actual):
        raise ValueError(
            f"wheel inventory mismatch, missing {sorted(expected - found)}, "
            f"extra {sorted(found - expected)}, duplicates {len(actual) - len(found)}"
        )
    print(f"Matched {len(expected)} locked wheel dependencies across platforms")


def verify_sbom(doc: dict) -> None:
    if doc.get("spdxVersion") != "SPDX-2.3":
        raise ValueError("expected an SPDX 2.3 image inventory")
    found = set()
    for pkg in doc["packages"]:
        if any(
            ref.get("referenceLocator", "").startswith("pkg:pypi/")
            for ref in pkg.get("externalRefs", [])
        ):
            found.add((canonicalize_name(pkg["name"]), Version(pkg["versionInfo"])))
    missing = set(expected_packages().items()) - found
    if missing:
        raise ValueError(f"image inventory does not contain {sorted(missing)}")
    print("Inventory contains the locked Python runtime")


def verify_dist(dist: Path) -> None:
    (wheel,) = dist.glob("*.whl")
    (source,) = dist.glob("*.tar.gz")
    licences = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"][
        "license-files"
    ]
    assets = list(licences)
    for pattern in (
        "agent_dna/**/*.py",
        "agent_dna/quickstart/*.json",
        "agent_dna/mcp_control/browser/*.js",
        "agent_dna/mcp_control/browser/*.html",
    ):
        assets.extend(p.relative_to(ROOT).as_posix() for p in ROOT.glob(pattern))
    with zipfile.ZipFile(wheel) as wh, tarfile.open(source) as sd:
        for name in assets:
            original = (ROOT / name).read_bytes()
            path = name
            if name in licences:
                (path,) = [
                    p
                    for p in wh.namelist()
                    if p.endswith(".dist-info/licenses/" + name)
                ]
            entry = sd.extractfile(source.name.removesuffix(".tar.gz") + "/" + name)
            if entry is None or original != entry.read() or original != wh.read(path):
                raise ValueError(f"package data mismatch for {name}")
        for name in wh.namelist() + sd.getnames():
            if (
                "agent_dna/governance/packs/" in name
                or "agent_dna/governance/sources/" in name
            ):
                raise ValueError(
                    f"checkout-only example in Python distribution: {name}"
                )
    print(f"Both archives match {len(assets)} source and data files")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--refresh", action="store_true")
    mode.add_argument("--check-lock", action="store_true")
    mode.add_argument("--installed", type=Path)
    mode.add_argument("--sbom", type=Path)
    mode.add_argument("--wheel-sbom", type=Path)
    mode.add_argument("--dist", type=Path)
    args = parser.parse_args()
    if args.installed:
        verify_packages(json.loads(args.installed.read_text(encoding="utf-8")))
    elif args.wheel_sbom:
        verify_wheel_sbom(json.loads(args.wheel_sbom.read_text(encoding="utf-8")))
    elif args.sbom:
        verify_sbom(json.loads(args.sbom.read_text(encoding="utf-8")))
    elif args.dist:
        verify_dist(args.dist)
    else:
        refresh_lock(args.refresh)


if __name__ == "__main__":
    main()
