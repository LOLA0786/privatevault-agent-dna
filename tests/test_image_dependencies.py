"""The Docker image installs what the deployments it serves need.

The Helm chart runs the image on PostgreSQL by default, and its signing
keys may live in AWS KMS. Both need packages that are optional extras in
pyproject.toml. The first kind install found every pod failing at start-up
because the image lacked the PostgreSQL driver.

The A2A gateway was the next lesson: it imported httpx, which the tests
had only because the dev extra installs it, and the image smoke test was the
first to run it without (mcp 2.x brings httpx2). So the code the image ships
is now held to what the image installs.

Claims -> tests:
  - every package of the `postgres` and `kms-aws` extras is installed by
    default -> test_image_installs_the_extras_deployments_need
  - a Dockerfile without one is caught -> test_negative_control_missing_driver
  - every third-party package that agent_dna/ and api/ import when a module
    loads is installed by the image, with its dependencies
    -> test_shipped_code_imports_only_what_the_image_installs
  - an import only the dev extra satisfies is caught
    -> test_negative_control_dev_only_import
"""

from __future__ import annotations

import ast
import importlib.metadata as metadata
import re
import sys
import tomllib
from collections.abc import Iterable
from pathlib import Path

from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parent.parent
NEEDED_EXTRAS = ("postgres", "kms-aws")
ARG = re.compile(r'^ARG\s+\w+="([^"]*)"', re.M)


def _name(requirement: str) -> str:
    return re.split(r"[\[<>=!~ ;]", requirement.strip(), maxsplit=1)[0].lower()


def needed() -> set[str]:
    extras = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]["optional-dependencies"]
    return {_name(r) for extra in NEEDED_EXTRAS for r in extras[extra]}


def installed_by_default(dockerfile: str, requirements: str) -> set[str]:
    names = {
        _name(line)
        for line in requirements.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    for value in ARG.findall(dockerfile):
        names.update(_name(r) for r in value.split())
    return names


def test_image_installs_the_extras_deployments_need():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert {"psycopg", "psycopg-pool", "boto3"} <= needed()
    assert needed() - installed_by_default(dockerfile, requirements) == set()


def test_negative_control_missing_driver():
    dockerfile = 'ARG PV_KMS_PACKAGES="boto3>=1.40"\n'
    assert needed() - installed_by_default(dockerfile, "fastapi>=0.115\n") == {
        "psycopg",
        "psycopg-pool",
    }


# Module-level imports the image does not satisfy, on purpose.
OPTIONAL_IMPORTS = {
    # The Rust runtime wheel: agent_dna/signer.py imports this module only
    # when the Rust signer is selected and the wheel is present.
    "agent_dna/signer_bridge.py": {"pv_runtime"},
    # A deprecated shim pointing at experimental/, which the image does not
    # ship; nothing in agent_dna or api imports it.
    "agent_dna/adapters_policy/git_bundle.py": {"experimental"},
}
IMPORT_ERRORS = {"ImportError", "ModuleNotFoundError"}


def _dist(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _guarded(handler: ast.ExceptHandler) -> bool:
    caught = handler.type
    names = caught.elts if isinstance(caught, ast.Tuple) else [caught]
    return any(isinstance(n, ast.Name) and n.id in IMPORT_ERRORS for n in names)


def module_level_imports(source: str) -> set[str]:
    """Top-level packages a module imports when it loads: not inside a
    function, not under ``if TYPE_CHECKING``, not in a ``try`` that catches
    ImportError (an optional dependency)."""
    found: set[str] = set()

    def walk(body: Iterable[ast.stmt], optional: bool) -> None:
        for node in body:
            if isinstance(node, ast.Import) and not optional:
                found.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and not optional:
                if node.level == 0 and node.module:
                    found.add(node.module.split(".")[0])
            elif isinstance(node, ast.Try):
                guarded = any(_guarded(h) for h in node.handlers)
                walk(node.body, optional or guarded)
                for handler in node.handlers:
                    walk(handler.body, optional)
                walk(node.orelse, optional)
                walk(node.finalbody, optional)
            elif isinstance(node, ast.If) and "TYPE_CHECKING" not in ast.unparse(
                node.test
            ):
                walk(node.body, optional)
                walk(node.orelse, optional)

    walk(ast.parse(source).body, False)
    return found


def image_packages(dockerfile: str, requirements: str) -> set[str]:
    """Every distribution the image installs: its requirements and Dockerfile
    packages, and theirs, as installed here."""
    pending = [
        line.strip()
        for line in requirements.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    for value in ARG.findall(dockerfile):
        pending += [r for r in value.split() if re.match(r"[A-Za-z]", r)]
    seen: set[str] = set()
    while pending:
        requirement = Requirement(pending.pop())
        if requirement.marker and not requirement.marker.evaluate({"extra": ""}):
            continue
        name = _dist(requirement.name)
        if name in seen:
            continue
        seen.add(name)
        try:
            pending += metadata.requires(requirement.name) or []
        except metadata.PackageNotFoundError:
            pass
    return seen


def missing_from_image(
    files: Iterable[tuple[str, str]], installed: set[str]
) -> dict[str, set[str]]:
    """{file: imports the image does not install}."""
    owners = metadata.packages_distributions()
    first_party = {"agent_dna", "api", "__future__"}
    missing: dict[str, set[str]] = {}
    for name, source in files:
        for module in module_level_imports(source):
            if module in sys.stdlib_module_names or module in first_party:
                continue
            if module in OPTIONAL_IMPORTS.get(name, set()):
                continue
            if not {_dist(d) for d in owners.get(module, [])} & installed:
                missing.setdefault(name, set()).add(module)
    return missing


def _installed() -> set[str]:
    return image_packages(
        (ROOT / "Dockerfile").read_text(encoding="utf-8"),
        (ROOT / "requirements.txt").read_text(encoding="utf-8"),
    )


def test_shipped_code_imports_only_what_the_image_installs():
    shipped = sorted(
        [*(ROOT / "agent_dna").rglob("*.py"), *(ROOT / "api").rglob("*.py")]
    )
    files = [
        (path.relative_to(ROOT).as_posix(), path.read_text(encoding="utf-8"))
        for path in shipped
    ]
    assert len(files) > 200
    assert missing_from_image(files, _installed()) == {}


def test_negative_control_dev_only_import():
    installed = _installed()
    assert "httpx2" in installed and "httpx" not in installed
    module = "import json\nimport httpx\n\ntry:\n    import boto3\nexcept ImportError:\n    boto3 = None\n"
    assert missing_from_image([("agent_dna/x.py", module)], installed) == {
        "agent_dna/x.py": {"httpx"}
    }
    lazy = "def f():\n    import httpx\n"
    assert missing_from_image([("agent_dna/y.py", lazy)], installed) == {}
