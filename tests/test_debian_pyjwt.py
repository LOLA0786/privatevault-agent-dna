"""cryptography accepts Debian stable, and we do not pin PyJWT ourselves.

Debian trixie ships cryptography 43.0.0 and python3-jwt 2.10.1. A direct
pin of PyJWT>=2.10 on top of that is what forced a virtualenv. mcp is a
core dependency because the runtime imports it; it brings PyJWT as its own
requirement (trixie satisfies it). The integrations extra does not add a
PyJWT pin.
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


def test_cryptography_accepts_debian_stable_and_pyjwt_is_not_pinned():
    deps = _project()["dependencies"]
    names = {_name(item) for item in deps}
    assert "mcp" in names
    assert "pyjwt" not in names
    cryptography = next(item for item in deps if _name(item) == "cryptography")
    floor = cryptography.split(">=", 1)[1].split(",", 1)[0]
    assert tuple(int(part) for part in floor.split(".")) <= (43, 0, 0)
    requirements = list(deps)
    for extra, items in _project()["optional-dependencies"].items():
        if extra == "pilot":
            continue
        requirements.extend(items)
    assert all(not item.lower().startswith("pyjwt") for item in requirements)
