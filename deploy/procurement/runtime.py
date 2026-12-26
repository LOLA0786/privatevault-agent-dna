"""Dedicated ASGI launcher, run from a source checkout.

One worker with SQLite, or several replicas when both the runtime and the
identity store are on PostgreSQL (``PV_DATABASE_URL`` and
``PV_PEOPLE_DATABASE_URL``, two separate databases).
"""

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI
from nacl.signing import SigningKey
from starlette.middleware.trustedhost import TrustedHostMiddleware

from agent_dna.api import server

from .portal import create
from .store import Directory, Gate


def credential(name):
    path = Path(os.environ[name])
    if not path.is_file() or path.stat().st_mode & 0o077:
        raise ValueError("Use private credential files")
    return path.read_text().strip()


def install(cfg, store, secret, token, signer, key):
    runtime = server.state
    engine = runtime["engine"]
    core = getattr(engine, "engine", engine)
    bridge = core.approvals
    if (
        bridge is None
        or bridge.policy is None
        or bridge.organisation_id != cfg["organisation"]
    ):
        raise ValueError("Pin the matching approver bundle and approval policy")
    if (
        not runtime["signer"]
        or not runtime["apikeys"].enabled
        or not runtime["apikeys"].verify_exact_scope(key, "audit")
    ):
        raise ValueError("Signed runtime and dedicated audit key required")
    if bytes(signer.verify_key).hex() in os.getenv("PV_TRUSTED_PUBLIC_KEYS", "").split(
        ","
    ):
        raise ValueError("Use a separate identity export seed")
    portal = create(store, bridge, secret, token, signer, key)
    portal.add_middleware(
        TrustedHostMiddleware, allowed_hosts=[urlsplit(cfg["origin"]).hostname]
    )
    core.approvals = Gate(store, bridge)
    return portal


@asynccontextmanager
async def lifespan(app):
    if (
        os.getenv("PV_SECURE_PROFILE") != "1"
        or os.getenv("PV_ALLOW_NO_AUTH", "0") != "0"
    ):
        raise ValueError("Pilot requires the authenticated secure profile")
    cfg = json.loads(Path(os.environ["PV_PEOPLE_CONFIG"]).read_text())
    store = open_store(cfg)
    try:
        async with serving(app, cfg, store):
            yield
    finally:
        store.close()


def open_store(cfg):
    """Both stores on SQLite, or both on PostgreSQL. Never a mix: replicas
    that share approvals but not identities would each check their own."""
    people, runtime = (
        os.getenv(name) for name in ("PV_PEOPLE_DATABASE_URL", "PV_DATABASE_URL")
    )
    if bool(people) != bool(runtime):
        raise ValueError(
            "Set PV_DATABASE_URL and PV_PEOPLE_DATABASE_URL together, or neither"
        )
    if people:
        from .pg import same_database

        if os.getenv("PV_PEOPLE_DB"):
            raise ValueError("Set PV_PEOPLE_DB or PV_PEOPLE_DATABASE_URL, not both")
        if same_database(people, runtime):
            raise ValueError("Use a separate identity database")
        return Directory(None, cfg, dsn=people)
    path = Path(os.environ["PV_PEOPLE_DB"])
    if path.resolve() == Path(os.environ["PV_DB_PATH"]).resolve():
        raise ValueError("Use a separate identity database")
    return Directory(path, cfg)


@asynccontextmanager
async def serving(app, cfg, store):
    async with server.app.router.lifespan_context(server.app):
        # Two connection strings can name one database through an alias.
        if store.server is not None:
            from .pg import holds_runtime

            if holds_runtime(store.server):
                raise ValueError("Use a separate identity database")
        app.state.portal = install(
            cfg,
            store,
            credential("PV_OIDC_SECRET_FILE"),
            credential("PV_SCIM_TOKEN_FILE"),
            SigningKey(bytes.fromhex(credential("PV_PEOPLE_SEED_FILE"))),
            credential("PV_PEOPLE_AUDIT_FILE"),
        )
        yield


app = FastAPI(lifespan=lifespan, openapi_url=None, docs_url=None, redoc_url=None)


async def dispatch(scope, receive, send):
    portal = app.state.portal
    target = portal if scope["path"].startswith(("/people/", "/scim/")) else server.app
    await target(scope, receive, send)


app.mount("/", dispatch)
