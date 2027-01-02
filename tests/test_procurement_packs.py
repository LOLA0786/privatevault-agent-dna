"""The procurement packs say what the code does.

Every check names a sentence, table or command in deploy/procurement/*.md and
compares it with the code it describes. When one fails, correct the page (or
the code), not the test.
"""

from __future__ import annotations

import ast
import json
import re
import shlex
import tomllib
from pathlib import Path

import pytest
import yaml

from agent_dna import apikeys, key_custody
from tests.test_docs_structure import broken_links, served_routes

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "deploy" / "procurement"
PAGES = {p.name: p.read_text(encoding="utf-8") for p in sorted(FOLDER.glob("*.md"))}
INSTALL, OPERATIONS, RELEASE, IDENTITY, QUESTIONS, SUPPORT = (
    PAGES[f"PACK-{name}.md"]
    for name in (
        "2-INSTALL",
        "2-OPERATIONS",
        "2-RELEASE",
        "3-IDENTITY",
        "4-QUESTIONNAIRE",
        "4-SUPPORT",
    )
)
VALUES = yaml.safe_load(
    (ROOT / "deploy/helm/privatevault/values.yaml").read_text(encoding="utf-8")
)
CODE = "\n".join(
    path.read_text(encoding="utf-8")
    for folder in ("agent_dna", "api", "deploy", "tools")
    for path in (ROOT / folder).rglob("*")
    if path.suffix in {".py", ".sh", ".yaml", ".tpl"}
    and "node_modules" not in path.parts
)


def _row(page: str, start: str) -> str:
    """The table row whose first cell starts with ``start``."""
    (row,) = [line for line in page.splitlines() if line.startswith(f"| {start}")]
    return row


def _source(name: str) -> str:
    return (FOLDER / name).read_text(encoding="utf-8")


# ---- every page ---------------------------------------------------------------


@pytest.mark.parametrize("name", PAGES)
def test_links_files_and_settings_exist(name):
    page = PAGES[name]
    links = [t for t in broken_links(FOLDER / name, page) if "mailto:" not in t]
    assert links == []
    # Shell variables the pages define for their own commands are not settings.
    settings = set(re.findall(r"\bPV_[A-Z0-9_]*[A-Z0-9]\b", page)) - {"PV_HOME"}
    assert {s for s in settings if s not in CODE} == set()
    for module in re.findall(r"python -m ((?:deploy|agent_dna|tools)[\w.]+)", page):
        assert (ROOT / (module.replace(".", "/") + ".py")).is_file(), module
    for path in re.findall(r"(?:python |bash )((?:tools|deploy)/[\w/.-]+)", page):
        assert (ROOT / path).is_file(), path


def test_named_routes_are_served():
    served = {
        route.split(" ", 1)[1]
        for route in served_routes((ROOT / "agent_dna/api/server.py").read_text())
    }
    desk = {"/people/", "/scim/v2/", "/people/callback"}
    for name, page in PAGES.items():
        for route in re.findall(r"`(?:GET |POST )?(/(?:v1|ready)[\w/]*)`", page):
            assert route in served, (name, route)
    assert all(path in "".join(PAGES.values()) for path in desk)
    assert '"/people/callback"' in _source("oidc.py")


# ---- pack 2: install -----------------------------------------------------------


def test_the_local_trial_leaves_what_the_install_page_lists(tmp_path):
    from deploy.procurement import trial

    out = tmp_path / "evidence"
    trial.run(out)
    listed = re.search(r"Keep (.+?) together\.", INSTALL)[1]
    files = {f.rstrip("/") for f in re.findall(r"`([^`]+)`", listed)}
    assert files == {p.name for p in out.iterdir()}
    evidence = json.loads((out / "evidence.json").read_text())
    assert evidence["export_verified"] is True
    restored = evidence["restore"]
    assert restored["verified"] is True and restored["origin_verified"] is True
    assert restored["chains_verified"] > 0 and restored["problems"] == []
    for field in ("export_verified", "restore.verified", "restore.origin_verified"):
        assert f"`{field}`" in INSTALL
    assert "`crm.read` to return 200 and `crm.delete` to return 403" in INSTALL


def test_the_docker_trial_and_compose_file_are_as_described():
    script = _source("trial.sh")
    assert "runs with no external network" in INSTALL and "--network none" in script
    assert "docker rm -fv" in script  # the container and its anonymous volume
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    service = compose["services"]["privatevault"]
    assert "publishes port 8000, mounts `pv_data` at `/data`" in INSTALL
    assert service["ports"] == ["8000:8000"]
    assert service["volumes"] == ["pv_data:/data"]  # and no key file
    assert "/ready" in str(service["healthcheck"])


# ---- pack 2: operations --------------------------------------------------------


def test_the_settings_table_is_what_the_profile_tool_writes(tmp_path):
    from tools.init_secure_profile import provision

    out = tmp_path / "profile"
    provision(
        out,
        org="trial.example",
        agents=[],
        grants=[{"agent_id": "operator", "capability": "crm.read"}],
        baseline_from_grants=True,
    )
    lines = shlex.split((out / "secure.env").read_text(), comments=True)
    written = dict(line.split("=", 1) for line in lines)
    table = OPERATIONS[OPERATIONS.index("| Settings emitted by") :].split("\n\n")[0]
    first_cells = " ".join(row.split("|")[1] for row in table.splitlines()[2:])
    listed = set(re.findall(r"`(PV_\w+)(?:=[^`]*)?`", first_cells))
    assert listed == set(written)
    for name, value in re.findall(r"`(PV_\w+)=([^`]+)`", first_cells):
        assert written[name] == value
    assert "New operations file is empty" in table
    assert json.loads((out / "operations.json").read_text())["operations"] == []


def test_the_capacity_table_is_the_charts_defaults():
    default = _row(OPERATIONS, "Default API")
    assert f"Pool size {VALUES['postgres']['poolSize']} per pod" in default
    assert VALUES["replicaCount"] == 2 and "Two replicas" in default
    assert VALUES["podDisruptionBudget"] == {"enabled": True, "minAvailable": 1}
    assert VALUES["networkPolicy"]["enabled"] and VALUES["topologySpread"]["enabled"]
    sizing = _row(OPERATIONS, "Sizing")
    requests, limits = VALUES["resources"]["requests"], VALUES["resources"]["limits"]
    assert f"{requests['cpu']} CPU and {requests['memory']} memory" in sizing
    assert f"memory limit {limits['memory']}" in sizing
    ci = yaml.safe_load(
        (ROOT / "deploy/helm/privatevault/ci/postgres-values.yaml").read_text()
    )["resources"]["requests"]
    assert f"request {ci['cpu']} and {ci['memory']}" in sizing
    chart = (ROOT / "deploy/helm/privatevault/Chart.yaml").read_text()
    assert "Kubernetes 1.27 or later" in OPERATIONS and ">=1.27.0" in chart


def test_the_helm_command_sets_values_the_chart_has():
    command = OPERATIONS[OPERATIONS.index("helm install pv") :].split("```")[0]
    keys = re.findall(r"--set(?:-string)? ([\w.]+)=", command)
    assert len(keys) >= 6
    for key in keys:
        node = VALUES
        for part in key.split("."):
            assert part in node, key
            node = node[part]
    mounted = {
        *(v for k, v in VALUES["secrets"].items() if k.endswith("Key")),
        VALUES["config"]["grantsKey"],
        VALUES["config"]["trustBundleKey"],
    }
    assert mounted <= set(re.findall(r"--from-file=([\w.-]+)=", OPERATIONS))


def test_key_custody_and_measurements():
    keys = _row(OPERATIONS, "Keys") + _row(QUESTIONS, "11")
    assert (key_custody.AWS_PREFIX, key_custody.GCP_PREFIX) == ("awskms:", "gcpkms:")
    assert "AWS KMS and GCP KMS" in keys
    source = (ROOT / "agent_dna/key_custody.py").read_text().lower()
    assert "vault transit" not in source and "pkcs#11" not in source
    envelope = (ROOT / "agent_dna/envelope_custody.py").read_text()
    assert "class VaultTransit" in envelope and "does not sign" in keys
    assert "sign" not in {
        node.name
        for item in ast.walk(ast.parse(envelope))
        if isinstance(item, ast.ClassDef) and item.name == "VaultTransit"
        for node in item.body
        if isinstance(node, ast.FunctionDef)
    }
    measured = (ROOT / "docs/benchmarks/MULTI-INSTANCE.md").read_text()
    assert "| 2 | 8 | 200 |" in measured  # instances, concurrency, requests a second
    assert "200 requests a second at concurrency 8" in OPERATIONS


def test_the_observer_and_exports_have_the_stated_limits():
    assert "at most two sequential requests per second" in OPERATIONS
    assert "time.sleep(max(0, 0.5 - elapsed))" in _source("observe.py")
    formats = (ROOT / "tools/siem_export.py").read_text()
    assert 'choices=("ecs", "cef")' in formats
    assert "`--format cef`" in OPERATIONS


def test_no_unpublished_release_is_presented_as_evidence():
    """The current version is either recorded in full or marked unpublished,
    and the questionnaire agrees."""
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    (section,) = [s for s in RELEASE.split("\n## ") if f"v{version} ·" in s[:40]]
    table = [line for line in section.splitlines() if line.startswith("| ")][1:]
    answer = _row(QUESTIONS, "03")
    if section.startswith("Published"):
        assert "Pending" not in section and f"v{version}" in answer
        assert "not published" not in answer
        hashes = re.findall(r"`(?:\S+@sha256:)?([0-9a-f]{64})`", "\n".join(table))
        assert len(hashes) == len(set(hashes)) == 6  # the image and five files
        assert f"No release after v{version} has been published" in RELEASE
    else:
        assert "prepared, not published" in section
        assert all(row.endswith("| Pending |") for row in table)
        assert f"v{version} is prepared but not published" in answer


# ---- pack 3: identity ----------------------------------------------------------


def test_identity_limits_are_the_constants():
    from deploy.procurement import store

    facts = {
        f"{store.IDLE // 60}-minute idle": store.IDLE % 60 == 0,
        f"{store.SESSION // 60}-minute absolute": store.SESSION % 60 == 0,
        f"past {store.FRESH} seconds": True,
        f"up to {store.SKEW} seconds": True,
        "5-minute login transaction": "now() + 300" in _source("oidc.py"),
        "max 100 results per page": "min(100," in _source("scim.py"),
        "inner archives at 50 MB": "50_000_000" in _source("portal.py"),
        "in total to 100 MB": "100_000_000" in _source("audit.py"),
        "up to 8 connections": "max_size=8" in _source("pg.py"),
        "within 30 seconds of each other": store.SKEW == 30,
    }
    for text, true in facts.items():
        assert true and text in IDENTITY, text
    table = {r.split("|")[1].strip() for r in IDENTITY.splitlines() if "| " in r}
    assert {role.capitalize() for role in store.ROLES} <= table
    sample = json.loads(_source("identity.example.json"))
    assert sample["thresholds"] == {"crm.read/INR": 5000} and "`crm.read/INR`" in (
        IDENTITY
    )


def test_the_launcher_reads_the_settings_the_identity_page_sets():
    launcher = _source("runtime.py")
    commands = "\n".join(re.findall(r"```bash\n(.*?)```", IDENTITY, re.DOTALL))
    exported = set(re.findall(r"export (PV_(?:PEOPLE|OIDC|SCIM)\w+)", commands))
    assert len(exported) == 7
    assert {name for name in exported if f'"{name}"' not in launcher} == set()


# ---- pack 4 --------------------------------------------------------------------


def test_scopes_and_assurance_answers():
    narrow = apikeys.VALID_SCOPES - {"full", "audit"}
    words = {7: "seven"}
    assert f"{words[len(narrow)]} narrow scopes" in _row(QUESTIONS, "12")
    assert "`peers:exchange`" in SUPPORT and "peers:exchange" in narrow
    security = (ROOT / "SECURITY.md").read_text()
    assert "72 hours" in security and "72-hour" in _row(QUESTIONS, "24")
    readiness = (ROOT / "docs/ENTERPRISE-READINESS.md").read_text()
    for area, answer in (("Pen test", "29"), ("SOC 2 / ISO 27001", "28")):
        assert _row(readiness, area).split("|")[2].strip().startswith("Not started")
        assert "not started" in _row(QUESTIONS, answer)
    assert "**not started**" in SUPPORT


def test_what_the_runtime_stores_is_said_plainly():
    """Records hold a digest of the arguments; permits hold the parameters."""
    records = (ROOT / "agent_dna/decision_record.py").read_text()
    assert "arguments_digest: str" in records
    assert "authorization_json" in (ROOT / "agent_dna/sqlite_store.py").read_text()
    scope = " ".join((ROOT / "docs/PILOT-SCOPE.md").read_text().split())
    assert "stores digests only" not in scope
    assert "A minted permit stores the action's parameters" in scope
    assert "action arguments" in _row(SUPPORT, "Decisions")
