"""Release inventory checks for the default CPython image and the wheel."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from deploy.image import check

ROOT = Path(__file__).resolve().parents[1]


def _rows():
    return [
        {"name": k, "version": str(v)} for k, v in check.expected_packages().items()
    ]


def test_installed_packages_match_the_default_profile():
    rows = _rows()
    check.verify_packages(rows + [{"name": "pip", "version": "25.0"}])
    assert not {"pytest", "mypy", "ruff"} & {r["name"] for r in rows}
    assert {"psycopg", "boto3", "fastapi"} <= {r["name"] for r in rows}


def test_reject_missing_changed_duplicate_and_unexpected_packages():
    rows = _rows()
    for bad in (
        rows[1:],
        rows + [rows[0]],
        [{**rows[0], "version": "0.0.0"}] + rows[1:],
        rows + [{"name": "unexpected", "version": "1"}],
    ):
        with pytest.raises(ValueError):
            check.verify_packages(bad)


def test_spdx_inventory_must_contain_the_locked_python_packages():
    packages = [
        {
            "name": row["name"],
            "versionInfo": row["version"],
            "externalRefs": [{"referenceLocator": "pkg:pypi/" + row["name"]}],
        }
        for row in _rows()
    ]
    doc = {"spdxVersion": "SPDX-2.3", "packages": packages}
    check.verify_sbom(doc)
    with pytest.raises(ValueError):
        check.verify_sbom({**doc, "packages": packages[1:]})
    with pytest.raises(ValueError):
        check.verify_sbom({"packages": packages})


def test_stale_export_is_rejected(monkeypatch):
    monkeypatch.setattr(check.subprocess, "check_output", lambda *a, **k: b"old export")
    with pytest.raises(ValueError, match="stale"):
        check.refresh_lock()


def test_hashed_image_install_and_separate_artifact_inventories():
    docker = (ROOT / "Dockerfile").read_text()
    assert "--require-hashes --only-binary=:all: -r requirements.lock" in docker
    assert "python -m pip check" in docker
    for workflow in ("ci", "release"):
        text = (ROOT / ".github" / "workflows" / (workflow + ".yml")).read_text()
        assert "deploy/image/check.py --installed" in text
        assert "deploy/image/check.py --check-lock" in text
        assert "deploy/image/check.py --dist" in text
        assert "deploy/image/check.py --wheel-sbom" in text
        assert "uv export --locked --no-dev --no-emit-project" in text
    release = yaml.safe_load(text)
    steps = release["jobs"]["build"]["steps"]
    subjects = {
        s["with"]["sbom-path"]: s["with"]
        for s in steps
        if "sbom-path" in s.get("with", {})
    }
    assert subjects["dist/sbom.cdx.json"]["subject-path"] == "dist/*.whl"
    assert (
        subjects["dist/sbom-image.spdx.json"]["subject-digest"]
        == "${{ steps.image.outputs.sha }}"
    )
    assert subjects["dist/sbom-image.spdx.json"]["push-to-registry"] is True
    assert text.index("--sbom dist/sbom-image.spdx.json") < text.index("sha256sum *")
    assert all(
        re.search(r"@[0-9a-f]{40}$", step["uses"]) for step in steps if "uses" in step
    )


def test_cross_platform_wheel_sbom_matches_the_runtime_export(monkeypatch):
    def export(cmd, **kwargs):
        assert "--no-dev" in cmd and "--no-emit-project" in cmd
        assert "--all-extras" not in cmd
        return "one==1\ntwo==2 ; sys_platform == 'win32'\n"

    monkeypatch.setattr(check.subprocess, "check_output", export)
    rows = [{"name": "one", "version": "1"}, {"name": "two", "version": "2"}]
    doc = {"bomFormat": "CycloneDX", "components": rows}
    check.verify_wheel_sbom(doc)
    for bad in (
        rows[:1],
        rows + rows,
        rows + [{"name": "pytest", "version": "8"}],
        [rows[0], {"name": "two", "version": "4"}],
    ):
        with pytest.raises(ValueError, match="inventory mismatch"):
            check.verify_wheel_sbom({**doc, "components": bad})
