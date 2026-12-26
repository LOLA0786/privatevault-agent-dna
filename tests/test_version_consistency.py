"""Published package, API, document and chart versions must stay aligned."""

import json
import re
import tomllib
from pathlib import Path

from agent_dna import __version__
from api.server import app
from proof.upgrade import LAST_RELEASE

ROOT = Path(__file__).resolve().parents[1]


def _read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_product_versions_match():
    package_version = tomllib.loads(_read("pyproject.toml"))["project"]["version"]
    lock = json.loads(_read("dashboard/package-lock.json"))

    assert package_version == "0.7.0"
    found = {
        "api": app.version,
        "package": __version__,
        "dashboard": json.loads(_read("dashboard/package.json"))["version"],
        "dashboard lock": lock["version"],
        "dashboard lock root": lock["packages"][""]["version"],
    }
    for path, pattern in {
        "docs/API-SURFACE.md": r"^Version (\S+)\. ",
        "dashboard/src/App.jsx": r"platform · v([\d.]+)<",
        "deploy/helm/privatevault/Chart.yaml": r'^appVersion: "(.+)"$',
        "deploy/helm/privatevault-workload-gate/Chart.yaml": r'^appVersion: "(.+)"$',
        "deploy/helm/privatevault-workload-gate/README.md": r"TAG=v(\S+)$",
        "deploy/partners/campfire-blackbox/partner-pack/API.yaml": r"^  version: (\S+)$",
        "uv.lock": r'name = "privatevault"\nversion = "(.+)"',
    }.items():
        match = re.search(pattern, _read(path), re.MULTILINE)
        found[path] = match[1] if match else None
    assert found == dict.fromkeys(found, package_version)


def test_the_version_has_release_notes_with_its_limits():
    version = tomllib.loads(_read("pyproject.toml"))["project"]["version"]
    notes = " ".join(_read(f"docs/releases/v{version}.md").split())
    for limit in (
        "Do not use it to move production money unattended",
        "| Penetration test | Not done. |",
        "| SOC 2 and ISO 27001 | Not done and not in progress. |",
        "Not validated against a live tenant",
        "on one host with SQLite",
        "has not been validated together with Kubernetes",
    ):
        assert limit in notes, limit
    assert f"\n## {version}" in _read("CHANGELOG.md")


def test_the_upgrade_is_proved_from_the_release_before():
    versions = [
        tuple(map(int, path.stem[1:].split(".")))
        for path in (ROOT / "docs/releases").glob("v*.md")
    ]
    assert LAST_RELEASE == "v{}.{}.{}".format(*sorted(versions)[-2])


def test_the_chart_asks_for_the_tag_a_release_publishes():
    """The image is pushed under the git tag, and a git tag starts with v.
    CI renders the chart; this ties its default to the release workflow."""
    workflow = _read(".github/workflows/release.yml")
    assert 'if [ "$EVENT" = push ]; then TAG="$REF_NAME"' in workflow
    assert 'if not tag.startswith("v")' in workflow
    helpers = _read("deploy/helm/privatevault/templates/_helpers.tpl")
    assert '(default (printf "v%s" .Chart.AppVersion) .Values.image.tag)' in helpers
    values = _read("deploy/helm/privatevault/values.yaml")
    assert re.search(r'^  tag: ""$', values, re.MULTILINE)
