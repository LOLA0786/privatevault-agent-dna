"""HTTP deployment shapes for ``ReceiverGate``.

``ReceiverGateMiddleware`` wraps any ASGI application (FastAPI, Starlette, ...)
that *is* the system of record. ``ReceiverGateProxy`` is a standalone ASGI
reverse proxy placed in front of a system the operator cannot modify (for
example a core-banking server): run it with uvicorn and make it the only
network path to the upstream.

Both read the full request body (bounded), evaluate the gate off the event
loop, and on refusal answer without touching the downstream system. The
permit header is stripped before forwarding. On admission the response
carries ``X-PV-Receiver-Receipt`` (the signed receipt's digest) and
``X-PV-Receiver-Sequence``. Every answer the gate evaluated, refusals too,
carries the signed receipt in ``X-PV-Receiver-Signed-Receipt``; nothing
behind the gate can set any of the three (ADR 0081).

A refused request is never forwarded. An admitted request whose upstream
call then fails has still consumed its permit; it is not re-admitted
(consistent with ADR 0005: a burned permit is not retried).

For an operation with a declared business transaction key (ADR 0030) both
record the downstream answer against the key's claim: 2xx is EXECUTED, a
status meaning "not acted on" frees the key, and anything else (202, 5xx, a
timeout, an exception, no answer) leaves it INDETERMINATE until an operator
reconciles it. The same goes for the bill of a permit (ADR 0082). For an
operation that ends later (ADR 0084) every answer leaves it INDETERMINATE, and
carries ``X-PV-Receiver-Ends-Later: 1``.

What another company's agent sends goes on with its plain headers and those that its entry names
(ADR 0087). The gate itself says that the body is JSON, and with ``X-PV-Guest`` which company it
is from.

``POST /.well-known/privatevault/permit-outcome`` with a permit in its header asks the gate
itself what became of that permit. Nothing behind the gate sees the question. Nor does it see
``POST /.well-known/privatevault/statement``, which brings what a role has signed (ADR 0085).
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Iterable, MutableMapping
from http.client import HTTPConnection, HTTPSConnection
from typing import Any
from urllib.parse import quote, urlsplit

import anyio

from agent_dna.authority_v01 import sha256_digest
from agent_dna.receiver.gate import ReceiverDecision, ReceiverGate
from agent_dna.receiver.permit_header import PERMIT_HEADER_LOWER
from agent_dna.receiver.receipts import (
    ENDS_LATER_HEADER,
    OUTCOME_METHOD,
    OUTCOME_PATH,
    SIGNED_RECEIPT_HEADER,
    STATEMENT_PATH,
    encode_receipt_header,
)
from agent_dna.receiver.tls import client_certificate

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

RECEIPT_HEADER = "X-PV-Receiver-Receipt"
SEQUENCE_HEADER = "X-PV-Receiver-Sequence"
# Only the gate speaks for the receiver: these are taken off what comes from
# behind it.
_GATES_OWN = frozenset(
    h.lower()
    for h in (
        RECEIPT_HEADER,
        SEQUENCE_HEADER,
        SIGNED_RECEIPT_HEADER,
        ENDS_LATER_HEADER,
    )
)

# ADR 0087. Any other header could mean something to a system that trusts the gate. If a guest
# could call its body a form, that system would read other fields in it than the gate.
GUEST_HEADER = "X-PV-Guest"
_PLAIN = frozenset({"accept", "accept-encoding", "accept-language", "user-agent"})

_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)


def request_target(scope: Scope) -> str:
    raw = scope.get("raw_path")
    path = raw.decode("latin-1") if isinstance(raw, bytes) else scope.get("path", "/")
    # raw_path excludes the query string in ASGI; reattach it verbatim.
    query = scope.get("query_string") or b""
    if query:
        path = f"{path}?{query.decode('latin-1')}"
    return str(path)


def request_headers(scope: Scope) -> list[tuple[str, str]]:
    return [
        (k.decode("latin-1"), v.decode("latin-1")) for k, v in scope.get("headers", [])
    ]


def headers_behind(
    gate: ReceiverGate, decision: ReceiverDecision, headers: list[tuple[str, str]]
) -> list[tuple[str, str]]:
    """What goes on to the system behind the gate."""
    if gate.guests is None:
        return [(k, v) for k, v in headers if k.lower() != PERMIT_HEADER_LOWER]
    passes = _PLAIN | decision.headers
    plain = [(k, v) for k, v in headers if k.lower() in passes]
    if decision.guest is None:
        return plain  # a read without a permit: nobody knows who it is
    return [
        *plain,
        ("content-type", "application/json"),
        # As in a URL, when a name has more than ASCII in it.
        (GUEST_HEADER.lower(), quote(decision.guest, safe=" !&'()*+,.:;=")),
    ]


async def read_body(receive: Receive, limit: int) -> bytes | None:
    """Read the whole body; ``None`` if it exceeds ``limit``."""
    chunks: list[bytes] = []
    size = 0
    over = False
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            break
        chunk = message.get("body", b"") or b""
        size += len(chunk)
        if size > limit:
            over = True
        elif chunk:
            chunks.append(chunk)
        if not message.get("more_body", False):
            break
    return None if over else b"".join(chunks)


async def _respond_json(
    send: Send,
    status: int,
    payload: dict[str, Any],
    extra: Iterable[tuple[bytes, bytes]] = (),
) -> None:
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                *extra,
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


def _refusal_payload(decision: ReceiverDecision) -> dict[str, Any]:
    receipt = decision.receipt
    return {
        "admitted": False,
        "reason_code": decision.reason_code,
        "detail": decision.detail,
        "receipt_digest": None if receipt is None else sha256_digest(receipt),
        "receipt_sequence": None if receipt is None else receipt.get("sequence"),
    }


def _signed_receipt(decision: ReceiverDecision) -> list[tuple[bytes, bytes]]:
    value = decision.receipt and encode_receipt_header(decision.receipt)
    return [(SIGNED_RECEIPT_HEADER.lower().encode(), value.encode())] if value else []


def _receipt_headers(
    gate: ReceiverGate, decision: ReceiverDecision
) -> list[tuple[bytes, bytes]]:
    if decision.receipt is None:
        return []
    later = gate.is_open_ended(decision)
    return [
        *([(ENDS_LATER_HEADER.lower().encode(), b"1")] if later else []),
        *_signed_receipt(decision),
        (RECEIPT_HEADER.lower().encode(), sha256_digest(decision.receipt).encode()),
        (SEQUENCE_HEADER.lower().encode(), str(decision.receipt["sequence"]).encode()),
    ]


async def _evaluate(
    gate: ReceiverGate, scope: Scope, receive: Receive
) -> tuple[ReceiverDecision, bytes]:
    body = await read_body(receive, gate.max_body_bytes)
    if body is None:
        # Bound exceeded; the body was not retained, so the refusal receipt
        # records the empty digest with reason RECEIVER_BODY_TOO_LARGE.
        oversize = await anyio.to_thread.run_sync(
            lambda: gate.refuse_unread_body(
                method=scope["method"], path=request_target(scope)
            )
        )
        return oversize, b""
    presenter = client_certificate(scope)
    decision = await anyio.to_thread.run_sync(
        lambda: gate.check(
            method=scope["method"],
            path=request_target(scope),
            headers=request_headers(scope),
            body=body,
            presenter_certificate=presenter,
        )
    )
    return decision, body


async def _let_in(
    gate: ReceiverGate, scope: Scope, receive: Receive, send: Send
) -> tuple[ReceiverDecision, bytes] | None:
    """The admitted request and its body. None when it ends here: it is refused, or it was
    the question what became of a permit, or a statement. Either way it is answered."""
    own = request_target(scope) if scope["method"] == OUTCOME_METHOD else None
    if own == STATEMENT_PATH and gate.statements is not None:
        said = await read_body(receive, gate.max_body_bytes)
        if said is None:
            status, answer = 413, {"reason_code": None, "detail": "it is too long"}
        else:
            status, answer = await anyio.to_thread.run_sync(gate.take_statement, said)
        await _respond_json(send, status, answer)
        return None
    if own == OUTCOME_PATH:
        if await read_body(receive, 0) is None:
            status, answer = 400, {"word": None, "detail": "the question has no body"}
        else:
            status, answer = await anyio.to_thread.run_sync(
                lambda: gate.permit_outcome(headers=request_headers(scope))
            )
        await _respond_json(send, status, answer)
        return None
    decision, body = await _evaluate(gate, scope, receive)
    if decision.admitted:
        return decision, body
    await _respond_json(
        send,
        decision.http_status,
        _refusal_payload(decision),
        _signed_receipt(decision),
    )
    return None


class ReceiverGateMiddleware:
    """Gate every HTTP request to ``app``; refused requests never reach it."""

    def __init__(self, app: ASGIApp, gate: ReceiverGate) -> None:
        self.app = app
        self.gate = gate

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            if scope["type"] == "lifespan":
                await self.app(scope, receive, send)
                return
            # websockets and anything else cannot carry a bound body: refuse.
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        let_in = await _let_in(self.gate, scope, receive, send)
        if let_in is None:
            return
        decision, body = let_in
        await self._admitted(scope, receive, send, decision, body)

    async def _admitted(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        decision: ReceiverDecision,
        body: bytes,
    ) -> None:
        forwarded = dict(scope)
        forwarded["headers"] = [
            (k.encode("latin-1"), v.encode("latin-1"))
            for k, v in headers_behind(self.gate, decision, request_headers(scope))
        ]
        delivered = False

        async def replay() -> Message:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        extra = _receipt_headers(self.gate, decision)
        status: int | None = None

        async def send_with_receipt(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
                message = dict(message)
                message["headers"] = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.decode("latin-1").lower() not in _GATES_OWN
                ] + extra
            await send(message)

        # ADR 0030: the app's status settles the transaction claim; an
        # exception or no response leaves it INDETERMINATE.
        try:
            await self.app(forwarded, replay, send_with_receipt)
        except BaseException:
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(
                    lambda: self.gate.record_outcome(decision, None)
                )
            raise
        await anyio.to_thread.run_sync(
            lambda: self.gate.record_outcome(decision, status)
        )


class ReceiverGateProxy:
    """Standalone ASGI reverse proxy: gate, then forward to ``upstream``.

    ``upstream`` is a base URL such as ``https://core-banking:8443``. Plain
    ``http`` upstreams require ``allow_http_upstream=True`` (for a loopback
    sidecar inside one pod). Upstream TLS verification is on unless
    ``ca_file`` points at a private CA.
    """

    def __init__(
        self,
        gate: ReceiverGate,
        upstream: str,
        *,
        allow_http_upstream: bool = False,
        ca_file: str | None = None,
        timeout_s: float = 30.0,
        max_response_bytes: int = 8 * 1_048_576,
        idempotency_header: str | None = None,
    ) -> None:
        """``idempotency_header`` (for example ``Idempotency-Key``): on a
        request that claimed a business transaction (ADR 0030), send the
        transaction's opaque reference upstream in this header, replacing
        any the client sent, so the system of record can deduplicate too."""
        parts = urlsplit(upstream)
        if parts.scheme not in {"https", "http"} or not parts.hostname:
            raise ValueError("upstream must be an http(s) base URL")
        if parts.scheme == "http" and not allow_http_upstream:
            raise ValueError("plain http upstream requires allow_http_upstream=True")
        self.gate = gate
        self.scheme = parts.scheme
        self.host = parts.hostname
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.ca_file = ca_file
        self.timeout_s = timeout_s
        self.max_response_bytes = max_response_bytes
        if idempotency_header is not None and (
            not idempotency_header
            or not all(c.isalnum() or c == "-" for c in idempotency_header)
        ):
            raise ValueError("idempotency_header must be an HTTP header name")
        self.idempotency_header = idempotency_header

    def _forward(
        self, method: str, target: str, headers: list[tuple[str, str]], body: bytes
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        if self.scheme == "https":
            import ssl

            ctx = ssl.create_default_context()
            if self.ca_file:
                ctx.load_verify_locations(cafile=self.ca_file)
            conn: HTTPConnection = HTTPSConnection(
                self.host, self.port, timeout=self.timeout_s, context=ctx
            )
        else:
            conn = HTTPConnection(self.host, self.port, timeout=self.timeout_s)
        try:
            out = {k: v for k, v in headers if k.lower() not in _HOP_BY_HOP}
            conn.request(method, target, body=body, headers=out)
            resp = conn.getresponse()
            data = resp.read(self.max_response_bytes + 1)
            if len(data) > self.max_response_bytes:
                raise RuntimeError("upstream response exceeds bound")
            return (
                int(resp.status),
                [(k, v) for k, v in resp.getheaders() if k.lower() not in _HOP_BY_HOP],
                data,
            )
        finally:
            conn.close()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        let_in = await _let_in(self.gate, scope, receive, send)
        if let_in is None:
            return
        decision, body = let_in
        upstream_headers = headers_behind(self.gate, decision, request_headers(scope))
        reference = decision.transaction_reference
        if self.idempotency_header and reference is not None:
            name = self.idempotency_header.lower()
            upstream_headers = [
                (k, v) for k, v in upstream_headers if k.lower() != name
            ] + [(self.idempotency_header, reference)]
        try:
            status, headers, data = await anyio.to_thread.run_sync(
                self._forward,
                scope["method"],
                request_target(scope),
                upstream_headers,
                body,
            )
        except Exception as exc:
            # The permit is consumed; the upstream outcome is unknown. Say so,
            # and keep the transaction claim blocked until reconciled.
            await anyio.to_thread.run_sync(
                lambda: self.gate.record_outcome(decision, None)
            )
            await _respond_json(
                send,
                502,
                {
                    "admitted": True,
                    "upstream": "INDETERMINATE",
                    "detail": type(exc).__name__,
                    "receipt_digest": None
                    if decision.receipt is None
                    else sha256_digest(decision.receipt),
                },
                _receipt_headers(self.gate, decision),
            )
            return
        await anyio.to_thread.run_sync(
            lambda: self.gate.record_outcome(decision, status)
        )
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    *[
                        (k.lower().encode("latin-1"), v.encode("latin-1"))
                        for k, v in headers
                        if k.lower() not in _GATES_OWN
                    ],
                    (b"content-length", str(len(data)).encode("ascii")),
                    *_receipt_headers(self.gate, decision),
                ],
            }
        )
        await send({"type": "http.response.body", "body": data})
