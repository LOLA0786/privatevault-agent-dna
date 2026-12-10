"""Send and read agent messages through PrivateVault (ADR 0065).

An agent never hands another agent anything directly. It asks PrivateVault
to decide the write, and delivers the message together with its permit, the
signed decision; the receiver checks the permit before anything reads the
message (``agent_dna.message_permits``)::

    pv = Messages.from_env()                     # PV_ENFORCE_URL, PV_API_KEY, PV_AGENT_ID
    sent = pv.send("payments-desk", {"text": "refund order 1182"})
    post(receiver_url, json=sent.to_dict())      # {"spec", "channel", "body", "permit"}

    # on the receiving side
    accepted = receiver.accept_message(request_json)

A write PrivateVault holds for a person raises ``MessageHeldError``; one it
refuses raises ``MessageBlockedError``; when it cannot be asked,
``PrivateVaultUnavailableError``. Nothing is ever sent unchecked: there is no
fail-open switch here.

``read`` asks before an agent reads a shared channel, such as a memory store
(``channel.read``): only agents the channel names as readers may.
"""

from __future__ import annotations

import ipaddress
import os
import time
import uuid
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from .channels import CHANNEL_READ, CHANNEL_WRITE, normalize_json
from .message_permits import MESSAGE_PERMIT_SPEC

MESSAGE_SPEC = "pv-message/0.1"
URL_ENV = "PV_ENFORCE_URL"
KEY_ENV = "PV_API_KEY"
AGENT_ENV = "PV_AGENT_ID"
DEFAULT_URL = "http://127.0.0.1:8000"
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class MessageError(Exception):
    """A message PrivateVault did not allow, or could not decide."""

    def __init__(
        self,
        detail: str,
        *,
        record_hash: str | None = None,
        response: Any = None,
        status: int | None = None,
    ) -> None:
        super().__init__(detail)
        self.detail = detail
        self.record_hash = record_hash
        self.response = response
        self.status = status


class MessageBlockedError(MessageError):
    """PrivateVault refused the message."""


class MessageHeldError(MessageError):
    """PrivateVault held the message for a person to approve."""


class PrivateVaultUnavailableError(MessageError):
    """PrivateVault could not be asked, or its answer cannot be checked."""


@dataclass(frozen=True)
class SentMessage:
    """An allowed write: deliver ``body`` (the form PrivateVault decided)
    with ``permit``."""

    channel: str
    body: Any
    permit: dict[str, Any]
    record_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "spec": MESSAGE_SPEC,
            "channel": self.channel,
            "body": self.body,
            "permit": self.permit,
        }


def url_is_trustworthy(url: str) -> bool:
    """https anywhere; plain http only to this machine, unless
    PV_ALLOW_INSECURE_URL=1. A forged answer could allow anything."""
    parts = urlsplit(url)
    if parts.scheme == "https":
        return True
    if parts.scheme != "http":
        return False
    host = (parts.hostname or "").lower()
    if host in LOCAL_HOSTS:
        return True
    try:
        if ipaddress.ip_address(host).is_loopback:
            return True
    except ValueError:
        pass
    return os.environ.get("PV_ALLOW_INSECURE_URL", "") == "1"


def decide_payload(
    agent_id: str,
    capability: str,
    arguments: dict[str, Any],
    *,
    context: dict[str, Any] | None = None,
    approval: dict[str, Any] | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "agent_id": agent_id,
        "capability": capability,
        "timestamp": time.time(),
        "arguments": arguments,
        "request_id": request_id or f"msg-{uuid.uuid4().hex}",
        "context": dict(context or {}),
    }
    if approval is not None:
        payload["approval"] = approval
    return payload


def _reason(body: Any) -> str:
    if isinstance(body, dict):
        detail = body.get("detail")
        if isinstance(detail, dict):
            return str(detail.get("detail") or detail.get("reason_code") or detail)
        if detail is not None:
            return str(detail)
        if body.get("reason"):
            return str(body["reason"])
    return "no reason given"


def outcome(status: int | None, body: Any, *, what: str) -> dict[str, Any]:
    """The decide answer for an allowed request, or the error that says why
    it was not allowed. ``what`` names the request in the error."""
    record = body.get("record") if isinstance(body, dict) else None
    record_hash = record.get("record_hash") if isinstance(record, dict) else None
    if status == 200 and isinstance(body, dict) and body.get("decision") == "allow":
        return body
    if status == 202:
        raise MessageHeldError(
            f"PrivateVault held {what} for a person: {_reason(body)}",
            record_hash=record_hash,
            response=body,
            status=status,
        )
    if status == 403 and isinstance(body, dict) and "decision" in body:
        raise MessageBlockedError(
            f"PrivateVault refused {what}: {_reason(body)}",
            record_hash=record_hash,
            response=body,
            status=status,
        )
    if status is None:
        raise PrivateVaultUnavailableError(
            f"PrivateVault could not be asked about {what}: {_reason(body)}",
            response=body,
        )
    raise PrivateVaultUnavailableError(
        f"PrivateVault answered {status} about {what}: {_reason(body)}",
        record_hash=record_hash,
        response=body,
        status=status,
    )


def normalized_body(body: Any) -> Any:
    """The body in the form PrivateVault decides on: every string in NFC."""
    try:
        normalized, _ = normalize_json(body)
    except ValueError as exc:
        raise MessageBlockedError(f"the message cannot be normalized: {exc}") from exc
    return normalized


def sent_message(channel: str, body: Any, answer: dict[str, Any]) -> SentMessage:
    """The permit in an ALLOW answer, with the body it covers."""
    record, envelope = answer.get("record"), answer.get("envelope")
    if not isinstance(record, dict) or not isinstance(envelope, dict):
        raise PrivateVaultUnavailableError(
            "PrivateVault allowed the message but did not sign the decision; "
            "a receiver could not check it. Set PV_RECEIPT_SIGNING_KEY on "
            "PrivateVault.",
            response=answer,
        )
    return SentMessage(
        channel=channel,
        body=body,
        permit={"spec": MESSAGE_PERMIT_SPEC, "record": record, "envelope": envelope},
        record_hash=str(record.get("record_hash")),
    )


class Messages:
    """One agent's messages, decided by one PrivateVault."""

    def __init__(
        self,
        url: str = DEFAULT_URL,
        *,
        api_key: str,
        agent_id: str,
        client: httpx.Client | None = None,
        timeout: float = 8.0,
    ) -> None:
        if client is None and not url_is_trustworthy(url):
            raise ValueError(
                f"{url} is plain http to another machine; a forged answer could "
                "allow anything. Use https, or set PV_ALLOW_INSECURE_URL=1"
            )
        self.url = url.rstrip("/")
        self.agent_id = agent_id
        self._headers = {"X-API-Key": api_key, "Content-Type": "application/json"}
        self._client = client
        self._timeout = timeout

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Messages:
        source = os.environ if env is None else env
        key = source.get(KEY_ENV, "").strip()
        agent = source.get(AGENT_ENV, "").strip()
        if not key or not agent:
            raise ValueError(f"set {KEY_ENV} and {AGENT_ENV} to send messages")
        return cls(source.get(URL_ENV, DEFAULT_URL), api_key=key, agent_id=agent)

    def decide(self, payload: dict[str, Any]) -> tuple[int | None, Any]:
        """POST /v1/decide. (status, body), or (None, error text)."""
        try:
            if self._client is not None:
                response = self._client.post(
                    f"{self.url}/v1/decide", json=payload, headers=self._headers
                )
            else:
                # Not through a proxy: the answer decides what is sent.
                with httpx.Client(timeout=self._timeout, trust_env=False) as client:
                    response = client.post(
                        f"{self.url}/v1/decide", json=payload, headers=self._headers
                    )
        except httpx.HTTPError as exc:
            return None, f"{type(exc).__name__}: {exc}"
        try:
            return response.status_code, response.json()
        except ValueError:
            return response.status_code, response.text[:500]

    def send(
        self,
        channel: str,
        body: Any,
        *,
        context: dict[str, Any] | None = None,
        approval: dict[str, Any] | None = None,
    ) -> SentMessage:
        """Ask PrivateVault to decide this write; the message to deliver."""
        decided = normalized_body(body)
        status, answer = self.decide(
            decide_payload(
                self.agent_id,
                CHANNEL_WRITE,
                {"channel": channel, "body": decided},
                context=context,
                approval=approval,
            )
        )
        allowed = outcome(status, answer, what=f"the message on {channel!r}")
        return sent_message(channel, decided, allowed)

    def read(
        self, channel: str, query: Any, *, context: dict[str, Any] | None = None
    ) -> SentMessage:
        """Ask before reading a shared channel. The permit lets a receiver
        that answers on the channel check the read (``reading=True``)."""
        decided = normalized_body(query)
        status, answer = self.decide(
            decide_payload(
                self.agent_id,
                CHANNEL_READ,
                {"channel": channel, "query": decided},
                context=context,
            )
        )
        allowed = outcome(status, answer, what=f"reading {channel!r}")
        return sent_message(channel, decided, allowed)
