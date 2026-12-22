"""Shared pytest fixtures and suite bootstrap."""

from __future__ import annotations

import os
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_TESTS_DIR = Path(__file__).resolve().parent


def _prefer_local_tests_package() -> None:
    """Prefer this repo's ``tests`` package over ambient PYTHONPATH shadows."""
    root = str(_REPO_ROOT)
    while root in sys.path:
        sys.path.remove(root)
    sys.path.insert(0, root)

    existing = sys.modules.get("tests")
    if existing is None:
        return

    existing_paths = [Path(p).resolve() for p in getattr(existing, "__path__", [])]
    if _TESTS_DIR.resolve() in existing_paths:
        return

    for name in list(sys.modules):
        if name == "tests" or name.startswith("tests."):
            del sys.modules[name]


_prefer_local_tests_package()


@pytest.fixture(autouse=True, scope="session")
def _suite_opts_into_no_auth():
    """The suite boots API instances without a real key file. Since
    0.2.1 the API fails closed on missing auth config, so the suite
    opts in explicitly -- the same deliberate choice docker-compose and
    the CI smoke test make. Tests that exercise the auth gate itself
    override this with monkeypatch.delenv.
    """
    os.environ.setdefault("PV_ALLOW_NO_AUTH", "1")
    yield


# A post-quantum key exported in the developer's shell (ADR 0050) must not
# reach the suite: beside an Ed25519 key it turns every checkpoint hybrid,
# and without one it changes the runtime's signing status. Tests that need
# the key set it with monkeypatch. Removed at import, before any test module
# loads.
os.environ.pop("PV_RECEIPT_PQ_SIGNING_KEY", None)
# Likewise PV_REQUIRE_PQ_TLS (ADR 0055): on an OpenSSL without ML-KEM it
# would refuse every API start in the suite. Tests that need it set it.
os.environ.pop("PV_REQUIRE_PQ_TLS", None)


# ---- PostgreSQL (tests/pg_support.py) -------------------------------------

_PG_ADMIN_URL = os.environ.get("TEST_DATABASE_URL", "")


def _with_db(url: str, dbname: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, f"/{dbname}", parts.query, ""))


@contextmanager
def _database():
    import psycopg

    name = f"pvtest_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(_PG_ADMIN_URL, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    try:
        yield _with_db(_PG_ADMIN_URL, name)
    finally:
        with psycopg.connect(_PG_ADMIN_URL, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture
def dsn():
    with _database() as url:
        yield url


@pytest.fixture
def second_dsn():
    with _database() as url:
        yield url


@pytest.fixture
def third_dsn():
    with _database() as url:
        yield url
