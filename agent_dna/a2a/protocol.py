"""A2A over JSON-RPC: the methods the gateway and receiver know (ADR 0065).

Only the JSON-RPC binding of A2A is spoken. A method neither side knows is
refused, never passed: a new method could be a new way around.
"""

from __future__ import annotations

from typing import Any

from ..channels import normalize_json

# A message from the caller to the peer: decided as channel.write.
MESSAGE_METHODS = frozenset(
    {"message/send", "message/stream", "tasks/send", "tasks/sendSubscribe"}
)
# A look at what the peer holds: decided as channel.read on its answer
# channel. Only these params reach the peer.
TASK_METHODS: dict[str, tuple[str, ...]] = {
    "tasks/get": ("id", "historyLength"),
    "tasks/cancel": ("id",),
    "tasks/resubscribe": ("id",),
    "agent/getAuthenticatedExtendedCard": (),
}
STREAM_METHODS = frozenset(
    {"message/stream", "tasks/sendSubscribe", "tasks/resubscribe"}
)
# Push notifications have the peer call a URL of the caller's choosing,
# outside the gateway. Refused on both sides.
PUSH_PREFIXES = ("tasks/pushNotificationConfig/", "tasks/pushNotification/")

PERMIT_KEY = "privatevault"
CARD_PATHS = ("/.well-known/agent-card.json", "/.well-known/agent.json")

# JSON-RPC error codes. -32001..-32007 are A2A's own.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
REFUSED = -32050  # PrivateVault blocked the message
HELD = -32051  # PrivateVault held it for a person
UNAVAILABLE = -32052  # PrivateVault, or the peer, could not be reached
GOES_AROUND = -32053  # the method would let traffic bypass the gateway
REPLY_REFUSED = -32054  # the peer's answer was blocked or held
UNAUTHENTICATED = -32055  # the caller did not say who it is
RECEIVER_REFUSED = -32056  # the receiver refused the permit


def rpc_error(
    rpc_id: Any, code: int, message: str, data: dict[str, Any] | None = None
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": rpc_id, "error": error}


def is_push(method: str) -> bool:
    return method.startswith(PUSH_PREFIXES)


class ParamsError(ValueError):
    """params the gateway will not decide on."""


class GoesAroundError(ParamsError):
    """params that would have the peer reach the caller outside the gateway."""


def decided_params(params: Any) -> dict[str, Any]:
    """A message's params in the form PrivateVault decides on and the peer
    receives: every string in NFC, and no empty ``metadata``. The permit
    rides in ``metadata.privatevault``, so a caller may not set it."""
    if not isinstance(params, dict):
        raise ParamsError("params must be an object")
    metadata = params.get("metadata")
    if metadata is not None and not isinstance(metadata, dict):
        raise ParamsError("params.metadata must be an object")
    if isinstance(metadata, dict) and PERMIT_KEY in metadata:
        raise ParamsError(f"params.metadata.{PERMIT_KEY} is the gateway's to set")
    configuration = params.get("configuration")
    if isinstance(configuration, dict) and configuration.get("pushNotificationConfig"):
        raise GoesAroundError("push notifications go around the gateway")
    try:
        normalized, _ = normalize_json(params)
    except ValueError as exc:
        raise ParamsError(str(exc)) from exc
    if normalized.get("metadata") in (None, {}):
        normalized.pop("metadata", None)
    return dict(normalized)


def task_query(method: str, params: Any) -> dict[str, Any]:
    """The params of a task method the gateway passes on, and nothing else:
    an id is a short string, and ``historyLength`` a whole number."""
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise ParamsError("params must be an object")
    kept: dict[str, Any] = {}
    for name in TASK_METHODS[method]:
        if name not in params:
            continue
        value = params[name]
        if name == "id" and not (isinstance(value, str) and 0 < len(value) <= 256):
            raise ParamsError("params.id must be a task id of 1 to 256 characters")
        if name == "historyLength" and (
            isinstance(value, bool) or not isinstance(value, int) or value < 0
        ):
            raise ParamsError("params.historyLength must be a whole number")
        kept[name] = value
    if "id" in TASK_METHODS[method] and "id" not in kept:
        raise ParamsError("params.id is required")
    normalized, _ = normalize_json(kept)
    return {"method": method, "params": normalized}


def attach_permit(params: dict[str, Any], permit: dict[str, Any]) -> dict[str, Any]:
    out = dict(params)
    metadata = dict(out.get("metadata") or {})
    metadata[PERMIT_KEY] = permit
    out["metadata"] = metadata
    return out


def strip_permit(params: Any) -> tuple[Any, Any]:
    """(params as decided, permit). The inverse of ``attach_permit``."""
    if not isinstance(params, dict):
        return params, None
    metadata = params.get("metadata")
    if not isinstance(metadata, dict) or PERMIT_KEY not in metadata:
        return params, None
    out = dict(params)
    rest = {k: v for k, v in metadata.items() if k != PERMIT_KEY}
    if rest:
        out["metadata"] = rest
    else:
        del out["metadata"]
    return out, metadata[PERMIT_KEY]
