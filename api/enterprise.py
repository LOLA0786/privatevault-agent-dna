"""Dedicated demo listener. Never inherits the server's optional no-auth mode."""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from agent_dna.authority_v01 import strict_json_loads
from agent_dna.enterprise.audit import decode_checkpoint
from agent_dna.enterprise.decide import Operation
from agent_dna.enterprise.receiver import Receiver

PREFIX = "/v1/demo/enterprise"
SCOPES = frozenset({"admit", "outcome", "revocations", "audit", "checkpoint"})
MAX_BODY = 65536


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_app(
    receiver: Receiver, token_hashes: Mapping[str, str], *, per_minute: int = 60
) -> FastAPI:
    """One random 256-bit API credential per purpose. Supply only its SHA-256 pin."""
    pins = dict(token_hashes)
    if (
        set(pins) != SCOPES
        or len(set(pins.values())) != len(SCOPES)
        or any(
            not re.fullmatch(r"[a-f0-9]{64}", v) or v == token_hash("")
            for v in pins.values()
        )
        or type(per_minute) is not int
        or per_minute < 1
    ):
        raise ValueError("require independent credential pins and positive quota")
    app = FastAPI(
        title="PrivateVault enterprise DEMO",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    _protect(app, receiver, pins, per_minute)

    @app.post(PREFIX + "/{operation}")
    async def write(operation: Operation, request: Request) -> JSONResponse:
        data = await _read_body(request)
        try:
            body = strict_json_loads(bytes(data).decode("utf-8"))
            if not isinstance(body, dict):
                raise ValueError("object required")
            result = await run_in_threadpool(receiver.submit, operation, body)
        except ValueError as exc:
            raise HTTPException(400, "malformed enterprise document") from exc
        return JSONResponse(result, status_code=200 if result["ok"] else 403)

    @app.get(PREFIX + "/audit")
    def audit() -> dict[str, Any]:
        return receiver.export()[0]

    @app.get(PREFIX + "/checkpoint")
    def checkpoint(since: int = 0) -> dict[str, Any]:
        try:
            pack, proof = receiver.export(since=since)
        except ValueError as exc:
            raise HTTPException(400, "invalid checkpoint request") from exc
        return {
            "checkpoint": decode_checkpoint(pack["checkpoint_json"]),
            "consistency_proof": proof,
        }

    return app


def _protect(
    app: FastAPI, receiver: Receiver, pins: dict[str, str], per_minute: int
) -> None:
    @app.middleware("http")
    async def protect(request: Request, call_next: Any) -> Any:
        path = request.url.path
        scope = path.removeprefix(PREFIX + "/")
        if scope not in SCOPES or path != PREFIX + "/" + scope:
            return JSONResponse({"error": "unknown route"}, status_code=404)
        values = request.headers.getlist("x-api-key")
        if len(values) != 1 or not hmac.compare_digest(
            pins[scope], token_hash(values[0])
        ):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            if not await run_in_threadpool(receiver.take, scope, per_minute):
                return JSONResponse({"error": "rate limited"}, status_code=429)
            response = await call_next(request)
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-PrivateVault-Status"] = "demo"
            return response
        except Exception:
            return JSONResponse(
                {"error": "receiver unavailable", "admitted": False}, status_code=503
            )


async def _read_body(request: Request) -> bytearray:
    if (
        request.headers.get("content-type", "").split(";")[0].strip().lower()
        != "application/json"
    ):
        raise HTTPException(415, "expected JSON")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > MAX_BODY:
            raise HTTPException(413, "request too large")
        data.extend(chunk)
    return data
