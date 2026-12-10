"""The receiving end: nothing reaches an A2A server without a permit (ADR 0065).

Wrap the server's ASGI app::

    app = A2AReceiver(a2a_app, MessageReceiver(...))   # or A2AReceiver.from_env(a2a_app)

Every JSON-RPC request must carry, in ``params.metadata.privatevault``, the
signed decision that allowed it, as the A2A gateway forwards it:

* a message (``message/send``, ``message/stream``) an allowed
  ``channel.write`` on a channel this agent reads, for exactly these params;
* a task lookup (``tasks/get``, ``tasks/cancel``, ``tasks/resubscribe``,
  ``agent/getAuthenticatedExtendedCard``) an allowed ``channel.read`` of a
  channel this agent answers on, for exactly this method and params.

The permit is checked (``agent_dna.message_permits``), claimed once and
stripped; the server sees the params exactly as PrivateVault decided them,
and ``request.state.privatevault`` says who sent them under which record.
Anything else is refused before the server reads a byte of it, with a signed
receipt either way: a request without a permit, with a permit for other
bytes, an old or replayed one, push notification settings, an unknown
method, a batch, and any POST to a path that is not the JSON-RPC endpoint.
GET requests (the agent card) pass.
"""

from __future__ import annotations

import json
import os
from collections.abc import Awaitable, Callable, Iterable, Mapping
from functools import partial
from typing import Any

import anyio

from ..message_permits import MessageReceiver, MessageRefusedError
from .protocol import (
    GOES_AROUND,
    INVALID_REQUEST,
    MESSAGE_METHODS,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    RECEIVER_REFUSED,
    TASK_METHODS,
    is_push,
    rpc_error,
    strip_permit,
)

Scope = dict[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

DEFAULT_MAX_REQUEST_BYTES = 4 * 1024 * 1024
_PASSING = frozenset({"GET", "HEAD", "OPTIONS"})


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _listed(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


async def _respond(send: Send, status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class A2AReceiver:
    """ASGI middleware in front of an A2A server's JSON-RPC endpoint."""

    def __init__(
        self,
        app: ASGIApp,
        receiver: MessageReceiver,
        *,
        rpc_paths: Iterable[str] = ("/",),
        open_paths: Iterable[str] = (),
        max_request_bytes: int = DEFAULT_MAX_REQUEST_BYTES,
    ) -> None:
        self.app = app
        self.receiver = receiver
        self.rpc_paths = frozenset(rpc_paths)
        self.open_paths = frozenset(open_paths)
        self.max_request_bytes = max_request_bytes

    @classmethod
    def from_env(
        cls, app: ASGIApp, env: Mapping[str, str] | None = None
    ) -> A2AReceiver:
        """PV_RECEIVER_ID, PV_RECEIVER_CHANNELS, PV_RECEIVER_ANSWER_CHANNELS,
        PV_TRUSTED_PUBLIC_KEYS, PV_RECEIVER_TRUSTED_PQ_KEY_IDS,
        PV_RECEIVER_KEY (hex Ed25519 seed), PV_RECEIVER_DB and
        PV_RECEIVER_RPC_PATHS (default "/")."""
        source = os.environ if env is None else env
        missing = [
            name
            for name in (
                "PV_RECEIVER_ID",
                "PV_RECEIVER_CHANNELS",
                "PV_TRUSTED_PUBLIC_KEYS",
                "PV_RECEIVER_KEY",
                "PV_RECEIVER_DB",
            )
            if not source.get(name, "").strip()
        ]
        if missing:
            raise ValueError(f"set {', '.join(missing)} to receive messages")
        receiver = MessageReceiver(
            receiver_id=source["PV_RECEIVER_ID"].strip(),
            accept_channels=_listed(source["PV_RECEIVER_CHANNELS"]),
            answer_channels=_listed(source.get("PV_RECEIVER_ANSWER_CHANNELS", "")),
            trusted_keys=_listed(source["PV_TRUSTED_PUBLIC_KEYS"]),
            trusted_pq_key_ids=_listed(
                source.get("PV_RECEIVER_TRUSTED_PQ_KEY_IDS", "")
            ),
            receipt_key=source["PV_RECEIVER_KEY"].strip(),
            ledger_path=source["PV_RECEIVER_DB"].strip(),
        )
        paths = _listed(source.get("PV_RECEIVER_RPC_PATHS", "/")) or ["/"]
        return cls(app, receiver, rpc_paths=paths)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":
            await _respond(send, 403, {"detail": "only HTTP reaches this agent"})
            return
        path = scope.get("path", "")
        if scope.get("method") in _PASSING or path in self.open_paths:
            await self.app(scope, receive, send)
            return
        if scope.get("method") != "POST" or path not in self.rpc_paths:
            await _respond(
                send,
                403,
                {
                    "detail": "only JSON-RPC with a PrivateVault permit reaches this agent"
                },
            )
            return
        body = await self._body(receive)
        if body is None:
            await _respond(
                send, 413, rpc_error(None, INVALID_REQUEST, "the request is too large")
            )
            return
        call, refusal = await self._admit(body)
        if refusal is not None:
            await _respond(send, 200, refusal)
            return
        assert call is not None
        await self._pass(scope, receive, send, call)

    async def _body(self, receive: Receive) -> bytes | None:
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] != "http.request":
                return b"".join(chunks)
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_request_bytes:
                return None
            chunks.append(chunk)
            if not message.get("more_body", False):
                return b"".join(chunks)

    async def _admit(
        self, body: bytes
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """(the request as the server will see it, None) or (None, the
        JSON-RPC error that refuses it)."""
        try:
            call = json.loads(body, parse_constant=_no_constant)
        except (ValueError, RecursionError):
            return None, rpc_error(None, PARSE_ERROR, "not JSON")
        if not isinstance(call, dict) or not isinstance(call.get("method"), str):
            return None, rpc_error(
                None, INVALID_REQUEST, "one JSON-RPC request, not a batch"
            )
        rpc_id, method = call.get("id"), call["method"]
        if is_push(method):
            return None, rpc_error(
                rpc_id, GOES_AROUND, "push notifications are refused here"
            )
        if method not in MESSAGE_METHODS and method not in TASK_METHODS:
            return None, rpc_error(rpc_id, METHOD_NOT_FOUND, f"{method!r} is refused")
        params, permit = strip_permit(call.get("params"))
        channel = permit.get("channel") if isinstance(permit, dict) else None
        reading = method in TASK_METHODS
        payload = {"method": method, "params": params} if reading else params
        try:
            accepted = await anyio.to_thread.run_sync(
                partial(self.receiver.accept, channel, payload, permit, reading=reading)
            )
        except MessageRefusedError as exc:
            receipt = exc.receipt or {}
            return None, rpc_error(
                rpc_id,
                RECEIVER_REFUSED,
                f"refused: {exc.detail}",
                {"code": exc.code, "receipt_hash": receipt.get("receipt_hash")},
            )
        passed = dict(call)
        if params is None:
            passed.pop("params", None)
        else:
            passed["params"] = params
        passed["_privatevault"] = {
            "record_hash": accepted.record_hash,
            "writer": accepted.writer,
            "channel": accepted.channel,
            "operation": accepted.operation,
            "receipt_hash": accepted.receipt["receipt_hash"],
        }
        return passed, None

    async def _pass(
        self, scope: Scope, receive: Receive, send: Send, call: dict[str, Any]
    ) -> None:
        state = call.pop("_privatevault")
        body = json.dumps(call).encode()
        headers = [
            (name, value)
            for name, value in scope.get("headers", [])
            if name.lower() != b"content-length"
        ]
        headers.append((b"content-length", str(len(body)).encode()))
        inner = dict(scope)
        inner["headers"] = headers
        inner["state"] = {**scope.get("state", {}), "privatevault": state}
        delivered = False

        async def replay() -> Message:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(inner, replay, send)
