"""The wheel installs on Debian without replacing distro PyJWT.

Debian bookworm ships python3-jwt 2.6.0 and trixie ships 2.10.1. Neither
package can be uninstalled by pip (no RECORD file), so a pin of PyJWT>=2.10
on the core install forces a virtualenv. The core dependencies do not
require PyJWT. cryptography accepts trixie's 43.0.0. The mcp extra still
needs PyJWT>=2.10.1, which is the MCP SDK's own requirement; trixie's
2.10.1 satisfies it and bookworm's 2.6.0 does not.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _project() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]


def _name(requirement: str) -> str:
    return (
        requirement.split("[", 1)[0].split(">", 1)[0].split("=", 1)[0].strip().lower()
    )


def test_core_install_does_not_require_pyjwt_or_mcp():
    names = {_name(item) for item in _project()["dependencies"]}
    assert "pyjwt" not in names
    assert "mcp" not in names
    cryptography = next(
        item for item in _project()["dependencies"] if _name(item) == "cryptography"
    )
    assert cryptography.startswith("cryptography>=")
    floor = cryptography.split(">=", 1)[1].split(",", 1)[0]
    assert tuple(int(part) for part in floor.split(".")) <= (43, 0, 0)


def test_the_integrations_extra_does_not_pin_pyjwt():
    extra = _project()["optional-dependencies"]["integrations"]
    assert all(_name(item) != "pyjwt" for item in extra)


def test_the_mcp_extra_is_optional_and_declared():
    project = _project()
    extras = project["optional-dependencies"]
    assert any(_name(item) == "mcp" for item in extras["mcp"])
    assert any(_name(item) == "mcp" for item in extras["dev"])
    requirements = list(project["dependencies"])
    for items in extras.values():
        requirements.extend(items)
    assert all(not item.lower().startswith("pyjwt") for item in requirements)
