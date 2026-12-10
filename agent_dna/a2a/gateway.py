"""The A2A gateway: agents speak A2A to it, never to each other (ADR 0065).

Each peer agent the gateway fronts is reached at ``/a2a/<peer>``. A caller
says who it is with its PrivateVault key (``X-API-Key``) and agent id
(``X-PV-Agent-Id``); the gateway decides on PrivateVault with that key, so
the caller can only ever speak as itself.

* A message (``message/send``, ``message/stream``) is decided as
  ``channel.write`` on the peer's channel, with the params as the body. An
  ALLOW is forwarded with its permit in ``params.metadata.privatevault``;
  the peer's receiver (``agent_dna.a2a.receiver``) checks it and strips it.
  A hold or a refusal never reaches the peer.
* A look at the peer's tasks (``tasks/get``, ``tasks/cancel``,
  ``tasks/resubscribe``) is decided as ``channel.read`` on the peer's answer
  channel, and only the task id goes on.
* Every answer the peer gives, streamed or not, and its agent card, is
  decided as a ``channel.write`` by the peer on its answer channel before
  the caller sees it.
* Push notification settings are refused: they would have the peer call a
  URL of the caller's choosing, outside the gateway. Unknown methods are
  refused.

The gateway holds the peers' credentials and each peer's own PrivateVault
key for its answers; callers hold neither. It cannot stop agents that reach
each other some other way: the network policy (ADR 0065, part 4) and the
receivers' permit check are what make this the only path.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import uuid
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx2
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from .. import messages as sdk
from ..channels import CHANNEL_READ, CHANNEL_WRITE, normalize_json
from ..messages import (
    UNSIGNED,
    Verdict,
    decide_payload,
    signed_message,
    url_is_trustworthy,
    verdict,
)
from .protocol import (
    CARD_PATHS,
    GOES_AROUND,
    HELD,
    INVALID_REQUEST,
    MESSAGE_METHODS,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    REFUSED,
    REPLY_REFUSED,
    STREAM_METHODS,
    TASK_METHODS,
    UNAUTHENTICATED,
    UNAVAILABLE,
    Problem,
    attach_permit,
    decided_params,
    is_push,
    message_problem,
    rpc_error,
    task_problem,
    task_query,
)

_LOG = logging.getLogger("pv.a2a")

DEFAULT_MAX_REQUEST_BYTES = 4 * 1024 * 1024
CARD_SECONDS = 300.0
_PEER_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z")
_TOP = frozenset(
    {"privatevault", "peers", "max_request_bytes", "timeout_s", "public_url"}
)
_PEER = frozenset({"url", "channel", "headers_env", "answer"})
_ANSWER = frozenset({"channel", "agent_id", "api_key_env"})


class GatewayConfigError(ValueError):
    """The gateway's configuration cannot be used as written."""


@dataclass(frozen=True)
class Answer:
    """Where a peer answers, and the peer's own key to decide its answers."""

    channel: str
    agent_id: str
    api_key: str = field(repr=False)


@dataclass(frozen=True)
class Peer:
    name: str
    url: str
    channel: str
    answer: Answer
    headers: Mapping[str, str] = field(repr=False)


@dataclass(frozen=True)
class GatewayConfig:
    privatevault_url: str
    peers: Mapping[str, Peer]
    max_request_bytes: int = DEFAULT_MAX_REQUEST_BYTES
    timeout_s: float = 30.0
    public_url: str | None = None


def _keys(where: str, raw: Any, allowed: frozenset[str]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise GatewayConfigError(f"{where} must be an object")
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise GatewayConfigError(f"{where}: unknown key(s): {', '.join(unknown)}")
    return raw


def _text(where: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GatewayConfigError(f"{where} must be a non-empty string")
    return value.strip()


def _http_url(where: str, value: Any) -> str:
    url = _text(where, value)
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise GatewayConfigError(f"{where} must be an http or https URL")
    return url


def _env(where: str, name: Any, env: Mapping[str, str]) -> str:
    var = _text(where, name)
    value = env.get(var, "").strip()
    if not value:
        raise GatewayConfigError(f"{where}: environment variable {var} is not set")
    return value


def config_from_dict(raw: Any, env: Mapping[str, str] | None = None) -> GatewayConfig:
    source = os.environ if env is None else env
    top = _keys("the gateway config", raw, _TOP)
    pv = _keys("privatevault", top.get("privatevault"), frozenset({"url"}))
    pv_url = _http_url("privatevault.url", pv.get("url"))
    if not url_is_trustworthy(pv_url):
        raise GatewayConfigError(
            f"privatevault.url {pv_url} is plain http to another machine; a forged "
            "answer could allow anything. Use https, or set PV_ALLOW_INSECURE_URL=1"
        )
    named = top.get("peers")
    if not isinstance(named, dict) or not named:
        raise GatewayConfigError("peers must name at least one peer agent")
    peers: dict[str, Peer] = {}
    for name, spec in named.items():
        if not isinstance(name, str) or not _PEER_NAME.match(name):
            raise GatewayConfigError(
                f"peer name {name!r}: 1 to 63 of a-z 0-9 -, starting with a letter "
                "or digit"
            )
        body = _keys(f"peers.{name}", spec, _PEER)
        answer = _keys(f"peers.{name}.answer", body.get("answer"), _ANSWER)
        headers_env = body.get("headers_env", {})
        if not isinstance(headers_env, dict):
            raise GatewayConfigError(f"peers.{name}.headers_env must be an object")
        peers[name] = Peer(
            name=name,
            url=_http_url(f"peers.{name}.url", body.get("url")),
            channel=_text(f"peers.{name}.channel", body.get("channel")),
            answer=Answer(
                channel=_text(f"peers.{name}.answer.channel", answer.get("channel")),
                agent_id=_text(f"peers.{name}.answer.agent_id", answer.get("agent_id")),
                api_key=_env(
                    f"peers.{name}.answer.api_key_env",
                    answer.get("api_key_env"),
                    source,
                ),
            ),
            headers=MappingProxyType(
                {
                    _text(f"peers.{name}.headers_env", header): _env(
                        f"peers.{name}.headers_env.{header}", var, source
                    )
                    for header, var in headers_env.items()
                }
            ),
        )
    limit = top.get("max_request_bytes", DEFAULT_MAX_REQUEST_BYTES)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1024:
        raise GatewayConfigError("max_request_bytes must be a whole number >= 1024")
    timeout = top.get("timeout_s", 30.0)
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, int | float)
        or timeout <= 0
    ):
        raise GatewayConfigError("timeout_s must be a positive number")
    public = top.get("public_url")
    return GatewayConfig(
        privatevault_url=pv_url.rstrip("/"),
        peers=MappingProxyType(peers),
        max_request_bytes=limit,
        timeout_s=float(timeout),
        public_url=None if public is None else _http_url("public_url", public),
    )


def load_config(
    path: str | Path, env: Mapping[str, str] | None = None
) -> GatewayConfig:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise GatewayConfigError(f"{path}: {exc}") from exc
    return config_from_dict(raw, env)


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _parse(body: bytes) -> Any:
    return json.loads(body, parse_constant=_no_constant)


def _refusal_data(sorted_answer: Verdict) -> dict[str, Any]:
    return {
        "record_hash": sorted_answer.record_hash,
        "decision": sorted_answer.decision,
        "findings": sorted_answer.findings,
    }


def _caller_error(rpc_id: Any, sorted_answer: Verdict) -> dict[str, Any]:
    """The JSON-RPC error for a decision that did not allow the request.
    Everything in it comes from PrivateVault's answer."""
    if sorted_answer.kind == sdk.HELD:
        return rpc_error(
            rpc_id, HELD, sorted_answer.detail, _refusal_data(sorted_answer)
        )
    if sorted_answer.kind == sdk.BLOCKED:
        return rpc_error(
            rpc_id, REFUSED, sorted_answer.detail, _refusal_data(sorted_answer)
        )
    if sorted_answer.kind == sdk.UNAUTHENTICATED:
        return rpc_error(rpc_id, UNAUTHENTICATED, sorted_answer.detail)
    return rpc_error(rpc_id, UNAVAILABLE, sorted_answer.detail)


def _is_reply(reply: Any, upstream_id: str) -> bool:
    """A JSON-RPC answer to the request the gateway sent: a result or an
    error, never both."""
    return (
        isinstance(reply, dict)
        and reply.get("id") == upstream_id
        and ("result" in reply) != ("error" in reply)
    )


def _event(payload: dict[str, Any]) -> bytes:
    return f"data: {json.dumps(payload)}\n\n".encode()


async def _sse_data(response: httpx2.Response) -> AsyncIterator[str]:
    """The data of each server-sent event. Other fields are dropped."""
    lines: list[str] = []
    async for line in response.aiter_lines():
        if line.startswith("data:"):
            lines.append(line[6:] if line.startswith("data: ") else line[5:])
        elif not line and lines:
            yield "\n".join(lines)
            lines = []
    if lines:
        yield "\n".join(lines)


def _call(body: bytes) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """(the JSON-RPC request, None) or (None, the error to answer with)."""
    try:
        call = _parse(body)
    except (ValueError, RecursionError):
        return None, rpc_error(None, PARSE_ERROR, "not JSON")
    if not isinstance(call, dict):
        return None, rpc_error(
            None, INVALID_REQUEST, "one JSON-RPC request, not a batch"
        )
    rpc_id = call.get("id")
    if (
        call.get("jsonrpc") != "2.0"
        or not isinstance(call.get("method"), str)
        or isinstance(rpc_id, bool)
        or not (rpc_id is None or isinstance(rpc_id, str | int))
    ):
        return None, rpc_error(None, INVALID_REQUEST, "not a JSON-RPC 2.0 request")
    method = call["method"]
    if is_push(method):
        return None, rpc_error(
            rpc_id,
            GOES_AROUND,
            "push notifications would have the peer call a URL outside the "
            "gateway; they are refused",
        )
    if method not in MESSAGE_METHODS and method not in TASK_METHODS:
        return None, rpc_error(rpc_id, METHOD_NOT_FOUND, f"{method!r} is not passed on")
    return call, None


def _params_problem(method: str, params: Any) -> Problem | None:
    if method in MESSAGE_METHODS:
        return message_problem(params)
    return task_problem(method, params)


def _arguments(
    peer: Peer, method: str, params: Any
) -> tuple[str, str, Any, dict[str, Any], dict[str, Any]]:
    """(channel, capability, what is decided, its arguments, the params that
    go on). A message is a write on the peer's channel; a task lookup a read
    of its answer channel. Only for params ``_params_problem`` passed."""
    if method in MESSAGE_METHODS:
        body = decided_params(params)
        arguments = {"channel": peer.channel, "body": body}
        return peer.channel, CHANNEL_WRITE, body, arguments, body
    query = task_query(method, params)
    arguments = {"channel": peer.answer.channel, "query": query}
    return peer.answer.channel, CHANNEL_READ, query, arguments, query["params"]


def _rewrite_card(card: Any, url: str) -> Any:
    """The peer's card, pointing at the gateway and offering nothing else."""
    if not isinstance(card, dict):
        return card
    out = dict(card)
    out["url"] = url
    out.pop("additionalInterfaces", None)
    if "preferredTransport" in out:
        out["preferredTransport"] = "JSONRPC"
    return out


class _Gateway:
    def __init__(
        self,
        config: GatewayConfig,
        pv_transport: httpx2.AsyncBaseTransport | None,
        peer_transport: httpx2.AsyncBaseTransport | None,
    ) -> None:
        self.config = config
        self.pv = httpx2.AsyncClient(
            transport=pv_transport, timeout=config.timeout_s, trust_env=False
        )
        self.peers = httpx2.AsyncClient(
            transport=peer_transport, timeout=config.timeout_s, trust_env=False
        )
        self.cards: dict[tuple[str, str], tuple[float, Any]] = {}

    async def close(self) -> None:
        await self.pv.aclose()
        await self.peers.aclose()

    # ---- PrivateVault ------------------------------------------------------

    async def decide(
        self, api_key: str, payload: dict[str, Any]
    ) -> tuple[int | None, Any]:
        try:
            response = await self.pv.post(
                f"{self.config.privatevault_url}/v1/decide",
                json=payload,
                headers={"X-API-Key": api_key},
            )
        except httpx2.HTTPError as exc:
            # The cause goes to the gateway's log, never to the caller.
            _LOG.warning("PrivateVault could not be reached: %s", type(exc).__name__)
            return None, "the connection failed"
        try:
            return response.status_code, response.json()
        except ValueError:
            return response.status_code, "PrivateVault did not answer in JSON"

    async def check_answer(
        self, peer: Peer, method: str, rpc_id: Any, answer: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """(the answer as decided, None) or (None, the caller's error)."""
        refused = f"the answer from {peer.name} was not passed on"
        try:
            body, _ = normalize_json(answer)
        except ValueError:  # two keys that become the same text
            return None, rpc_error(
                rpc_id,
                REPLY_REFUSED,
                f"{refused}: two keys in it are the same text once normalized",
            )
        status, decided = await self.decide(
            peer.answer.api_key,
            decide_payload(
                peer.answer.agent_id,
                CHANNEL_WRITE,
                {"channel": peer.answer.channel, "body": body},
                context={"transport": "a2a", "peer": peer.name, "method": method},
            ),
        )
        sorted_answer = verdict(status, decided, what=f"the answer from {peer.name}")
        if sorted_answer.kind != sdk.ALLOWED:
            return None, rpc_error(
                rpc_id,
                REPLY_REFUSED,
                f"{refused}: {sorted_answer.detail}",
                _refusal_data(sorted_answer),
            )
        return body, None

    # ---- the peer ----------------------------------------------------------

    def card_url(self, request: Request, peer: Peer) -> str:
        base = self.config.public_url or str(request.base_url)
        return f"{base.rstrip('/')}/a2a/{peer.name}"

    async def answer(
        self,
        peer: Peer,
        method: str,
        rpc_id: Any,
        upstream_id: str,
        response: httpx2.Response,
        card_url: str,
    ) -> dict[str, Any]:
        try:
            reply = response.json()
        except (ValueError, RecursionError):
            reply = None
        if not _is_reply(reply, upstream_id):
            return rpc_error(
                rpc_id, UNAVAILABLE, f"{peer.name} did not answer in JSON-RPC"
            )
        body = {k: reply[k] for k in ("result", "error") if k in reply}
        checked, error = await self.check_answer(peer, method, rpc_id, body)
        if error is not None:
            return error
        assert checked is not None
        if method == "agent/getAuthenticatedExtendedCard" and "result" in checked:
            checked["result"] = _rewrite_card(checked["result"], card_url)
        return {"jsonrpc": "2.0", "id": rpc_id, **checked}

    async def relay(
        self,
        peer: Peer,
        method: str,
        rpc_id: Any,
        upstream_id: str,
        response: httpx2.Response,
    ) -> AsyncIterator[bytes]:
        """Each streamed answer, decided before it is passed on. A refused
        one ends the stream with an error in its place."""
        try:
            async for data in _sse_data(response):
                try:
                    reply = json.loads(data, parse_constant=_no_constant)
                except (ValueError, RecursionError):
                    reply = None
                if not _is_reply(reply, upstream_id):
                    yield _event(
                        rpc_error(
                            rpc_id, UNAVAILABLE, f"{peer.name} streamed something else"
                        )
                    )
                    return
                body = {k: reply[k] for k in ("result", "error") if k in reply}
                checked, error = await self.check_answer(peer, method, rpc_id, body)
                if error is not None:
                    yield _event(error)
                    return
                assert checked is not None
                yield _event({"jsonrpc": "2.0", "id": rpc_id, **checked})
        finally:
            await response.aclose()

    async def forward(
        self,
        request: Request,
        peer: Peer,
        method: str,
        rpc_id: Any,
        params: dict[str, Any],
    ) -> Response:
        upstream_id = f"pv-{uuid.uuid4().hex}"
        stream = method in STREAM_METHODS
        headers = dict(peer.headers)
        headers["Accept"] = "text/event-stream" if stream else "application/json"
        outgoing = self.peers.build_request(
            "POST",
            peer.url,
            json={
                "jsonrpc": "2.0",
                "id": upstream_id,
                "method": method,
                "params": params,
            },
            headers=headers,
        )
        try:
            response = await self.peers.send(outgoing, stream=True)
        except httpx2.HTTPError as exc:
            _LOG.warning("%s could not be reached: %s", peer.name, type(exc).__name__)
            return JSONResponse(
                rpc_error(rpc_id, UNAVAILABLE, f"{peer.name} could not be reached")
            )
        kind = response.headers.get("content-type", "")
        if stream and kind.startswith("text/event-stream"):
            return StreamingResponse(
                self.relay(peer, method, rpc_id, upstream_id, response),
                media_type="text/event-stream",
            )
        try:
            await response.aread()
        finally:
            await response.aclose()
        return JSONResponse(
            await self.answer(
                peer,
                method,
                rpc_id,
                upstream_id,
                response,
                self.card_url(request, peer),
            )
        )

    # ---- one JSON-RPC request ----------------------------------------------

    async def handle(self, request: Request, peer: Peer) -> Response:
        body = await self.read(request)
        if body is None:
            return JSONResponse(
                rpc_error(None, INVALID_REQUEST, "the request is too large"),
                status_code=413,
            )
        call, refusal = _call(body)
        if refusal is not None:
            return JSONResponse(refusal)
        assert call is not None
        rpc_id, method = call.get("id"), call["method"]
        api_key = request.headers.get("x-api-key", "").strip()
        agent_id = request.headers.get("x-pv-agent-id", "").strip()
        if not api_key or not agent_id:
            return JSONResponse(
                rpc_error(
                    rpc_id,
                    UNAUTHENTICATED,
                    "say who you are: X-API-Key and X-PV-Agent-Id",
                )
            )
        context = {"transport": "a2a", "peer": peer.name, "method": method}
        problem = _params_problem(method, call.get("params"))
        if problem is not None:
            return JSONResponse(rpc_error(rpc_id, *problem))
        channel, capability, decided, arguments, passed = _arguments(
            peer, method, call.get("params")
        )
        status, answer = await self.decide(
            api_key,
            decide_payload(agent_id, capability, arguments, context=context),
        )
        sorted_answer = verdict(status, answer, what=f"{method} to {peer.name}")
        if sorted_answer.kind != sdk.ALLOWED or sorted_answer.answer is None:
            return JSONResponse(_caller_error(rpc_id, sorted_answer))
        sent = signed_message(channel, decided, sorted_answer.answer)
        if sent is None:
            return JSONResponse(rpc_error(rpc_id, UNAVAILABLE, UNSIGNED))
        permit = {**sent.permit, "channel": channel}
        return await self.forward(
            request, peer, method, rpc_id, attach_permit(passed, permit)
        )

    async def read(self, request: Request) -> bytes | None:
        limit = self.config.max_request_bytes
        chunks: list[bytes] = []
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                return None
            chunks.append(chunk)
        return b"".join(chunks)

    async def card(self, request: Request, peer: Peer, path: str) -> Response:
        key = (peer.name, path)
        cached = self.cards.get(key)
        if cached is not None and time.monotonic() - cached[0] < CARD_SECONDS:
            return JSONResponse(cached[1])
        try:
            response = await self.peers.get(
                urljoin(peer.url, path), headers=dict(peer.headers)
            )
            card = response.json() if response.status_code == 200 else None
        except (httpx2.HTTPError, ValueError):
            card = None
        if not isinstance(card, dict):
            return JSONResponse(
                {"detail": f"{peer.name} has no agent card at {path}"},
                status_code=502,
            )
        checked, error = await self.check_answer(
            peer, "agent-card", None, {"result": card}
        )
        if error is not None:
            return JSONResponse({"detail": error["error"]["message"]}, status_code=502)
        assert checked is not None
        shown = _rewrite_card(checked["result"], self.card_url(request, peer))
        self.cards[key] = (time.monotonic(), shown)
        return JSONResponse(shown)


def create_gateway(
    config: GatewayConfig,
    *,
    pv_transport: httpx2.AsyncBaseTransport | None = None,
    peer_transport: httpx2.AsyncBaseTransport | None = None,
) -> FastAPI:
    """The gateway app. The transports are for tests; by default it reaches
    PrivateVault and the peers over the network, never through a proxy."""
    gateway = _Gateway(config, pv_transport, peer_transport)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await gateway.close()

    app = FastAPI(
        title="PrivateVault A2A gateway",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    def peer_named(name: str) -> Peer | None:
        return config.peers.get(name)

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {"status": "ok", "peers": sorted(config.peers)}

    @app.get("/a2a/{name}/.well-known/{card}")
    async def agent_card(name: str, card: str, request: Request) -> Response:
        peer = peer_named(name)
        path = f"/.well-known/{card}"
        if peer is None or path not in CARD_PATHS:
            return JSONResponse({"detail": "not found"}, status_code=404)
        return await gateway.card(request, peer, path)

    @app.post("/a2a/{name}")
    async def rpc(name: str, request: Request) -> Response:
        peer = peer_named(name)
        if peer is None:
            return JSONResponse(
                rpc_error(None, METHOD_NOT_FOUND, f"no peer named {name!r}"),
                status_code=404,
            )
        return await gateway.handle(request, peer)

    return app
