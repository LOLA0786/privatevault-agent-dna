"""The data gate over HTTP: every answer leaves at the same moment (ADR 0080).

A yes has the fields. A no is one text and says nothing: not that the person exists, not
which field is empty, not which one may be asked for, not how full a count is. Because a
fast no and a slow no would say it too, each answer leaves ``answer_after_ms`` after its
request came, whatever happened in between. What is not done by then is a no.
"""

from __future__ import annotations

import json
import secrets
import time
from typing import Any

import anyio

from agent_dna.observability.logger import get_logger
from agent_dna.receiver.asgi import (
    Receive,
    Scope,
    Send,
    read_body,
    request_headers,
    request_target,
)
from agent_dna.receiver.tls import client_certificate

from .gate import DataGate, reference
from .ledger import DataLogError

_log = get_logger("pv.data")


class DataGateApp:
    def __init__(self, gate: DataGate) -> None:
        self.gate = gate

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await _lifespan(receive, send)
            return
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        begin = time.monotonic()
        fields: dict[str, str | bool] | None = None
        ref: str | None = None
        with anyio.move_on_after(self.gate.rules.answer_after):
            body = await read_body(receive, self.gate.gate.max_body_bytes)
            fields, ref = await anyio.to_thread.run_sync(
                self._decide, scope, body, begin, abandon_on_cancel=True
            )
        # Never below zero: when it is late already, newer versions of anyio raise.
        left = begin + self.gate.rules.answer_after - time.monotonic()
        await anyio.sleep(max(left, 0))
        await _answer(send, fields, ref or secrets.token_hex(8))

    def _decide(
        self, scope: Scope, body: bytes | None, begin: float
    ) -> tuple[dict[str, str | bool] | None, str | None]:
        gate, method, path = self.gate.gate, scope["method"], request_target(scope)
        ref: str | None = None
        try:
            if body is None:
                refused = gate.refuse_unread_body(method=method, path=path)
                return None, reference(refused.receipt)
            decision = gate.check(
                method=method,
                path=path,
                headers=request_headers(scope),
                body=body,
                presenter_certificate=client_certificate(scope),
            )
            ref = reference(decision.receipt)
            return self.gate.hand_out(decision, path, begin=begin), ref
        except Exception as exc:  # the log, or a fault of ours: nothing goes out
            why = str(exc) if isinstance(exc, DataLogError) else ""  # no values in here
            _log.error("nothing handed out: %s %s", type(exc).__name__, why)
            return None, ref


async def _lifespan(receive: Receive, send: Send) -> None:
    while True:
        message = await receive()
        if message["type"] == "lifespan.startup":
            await send({"type": "lifespan.startup.complete"})
        elif message["type"] == "lifespan.shutdown":
            await send({"type": "lifespan.shutdown.complete"})
            return


async def _answer(send: Send, fields: dict[str, Any] | None, ref: str) -> None:
    said: dict[str, Any] = {"answer": "no", "ref": ref}
    if fields is not None:
        said = {"answer": "yes", "ref": ref, "fields": fields}
    body = json.dumps(said, sort_keys=True).encode()
    await send(
        {
            "type": "http.response.start",
            "status": 403 if fields is None else 200,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})
