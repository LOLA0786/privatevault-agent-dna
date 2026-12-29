"""One question to a service of the operator, answered in time or not at all.

The guards that are asked (ADR 0078) and the bill book (ADR 0082) are such services. Each
has an address, a token that only it takes, and a time limit. What an answer means is up to
the caller; that there was none is ``NO_ANSWER``, whatever the reason.
"""

from __future__ import annotations

import http.client
import json
import ssl
import threading
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_ANSWER = 64 * 1024
# A service that hangs may take this many of the server's threads and no more. The others
# wait a moment for a free place, so that a burst of payments is not taken for a fault.
AT_ONCE = 16
WAIT_SECONDS = 0.25

# RecursionError: an answer that is nested too deep to read.
NO_ANSWER = (OSError, ValueError, RecursionError, http.client.HTTPException)


class AsksConfigError(ValueError):
    """The address or the token cannot be used. The server does not start."""


@dataclass(frozen=True)
class Asks:
    url: str
    token: str
    timeout_seconds: float
    tls: ssl.SSLContext


def parse_asks(value: Any, where: str) -> Asks:
    if not isinstance(value, dict) or not {"url", "token_file"} <= set(value) <= {
        "url",
        "token_file",
        "ca_file",
        "timeout_seconds",
    }:
        raise AsksConfigError(
            f"{where} has url and token_file, and may have ca_file and timeout_seconds"
        )
    url = value["url"] if isinstance(value["url"], str) else ""
    parts = urlsplit(url)
    nearby = parts.hostname in ("127.0.0.1", "::1", "localhost")
    if (
        parts.scheme not in (("https", "http") if nearby else ("https",))
        or not parts.hostname
        or parts.query
        or parts.fragment
        or "@" in parts.netloc
    ):
        raise AsksConfigError(
            f"{where}.url is https://host/path (http only to this same computer)"
        )
    timeout = value.get("timeout_seconds", 2)
    if type(timeout) not in (int, float) or not 0.1 <= timeout <= 10:
        raise AsksConfigError(f"{where}.timeout_seconds is from 0.1 to 10")
    try:
        token = Path(value["token_file"]).read_text(encoding="ascii").strip()
        tls = ssl.create_default_context(cafile=value.get("ca_file"))
    except (OSError, TypeError, ValueError) as exc:
        raise AsksConfigError(f"{where}: {type(exc).__name__}: {exc}") from exc
    if len(token) < 32 or not token.isprintable() or " " in token:
        raise AsksConfigError(f"{where}.token_file holds 32 characters or more")
    return Asks(url.rstrip("/"), token, float(timeout), tls)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The token is for this address."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class Service:
    def __init__(self, asks: Asks) -> None:
        self._asks = asks
        self._places = threading.BoundedSemaphore(AT_ONCE)
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=asks.tls),
            _NoRedirect(),
        )

    def _call(self, method: str, url: str, body: Any = None) -> bytes:
        if not self._places.acquire(timeout=WAIT_SECONDS):
            raise TimeoutError(f"{AT_ONCE} questions are open")
        try:
            return self._send(method, url, body)
        finally:
            self._places.release()

    def _send(self, method: str, url: str, body: Any) -> bytes:
        request = urllib.request.Request(
            url,
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={
                "Authorization": f"Bearer {self._asks.token}",
                "Content-Type": "application/json",
            },
        )
        end = time.monotonic() + self._asks.timeout_seconds
        read = b""
        with self._opener.open(request, timeout=self._asks.timeout_seconds) as answer:
            while part := answer.read1(MAX_ANSWER):
                read += part
                if len(read) > MAX_ANSWER or time.monotonic() > end:
                    raise ValueError("too long")
        return read
