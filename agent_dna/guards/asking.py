"""Asking a guard about one request (ADR 0078, step 2).

A guard that reports tells what it happened to see. One that is asked has to look at this
request now, such as the vendor book: does the owner know this account? The server sends

    POST {url}
    {"spec": "pv-guard-question/0.1", "question": "<64 hex digits>", "count": true,
     "operations": ["bank-transfer"], "about": {"bank account": ["50100012345678"]},
     "money": {"minor_units": 500000, "currency": "INR"}}

and wants, in time and complete,

    {"spec": "pv-guard-answer/0.1", "question": "<the same>", "codes": []}

``codes`` are those of the operator's file. Anything else is no answer, and no answer is
never good news: the caller holds the request.

A guard that keeps a limit counts a question with ``count`` once and leaves it out when
the same question comes again without, before the permit. If the request is not allowed,
the server takes it back with ``DELETE {url}/{question}``. If that gets lost, the guard
has counted too much, which only holds more.
"""

from __future__ import annotations

import http.client
import json
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any

from agent_dna.observability.logger import get_logger

QUESTION_SPEC = "pv-guard-question/0.1"
ANSWER_SPEC = "pv-guard-answer/0.1"
MAX_ANSWER = 64 * 1024
# A guard that hangs may take this many of the server's threads and no more. The others
# wait a moment for a free place, so that a burst of payments is not taken for a fault.
AT_ONCE = 16
WAIT_SECONDS = 0.25

_log = get_logger("pv.guards")
# RecursionError: an answer that is nested too deep to read.
_NO_ANSWER = (OSError, ValueError, RecursionError, http.client.HTTPException)


@dataclass(frozen=True)
class Asks:
    url: str
    token: str
    timeout_seconds: float
    tls: ssl.SSLContext


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The token is for this address."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class Asker:
    def __init__(self, guard_id: str, asks: Asks, codes: Collection[str]) -> None:
        self.guard_id, self._asks, self._codes = guard_id, asks, frozenset(codes)
        self._places = threading.BoundedSemaphore(AT_ONCE)
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=asks.tls),
            _NoRedirect(),
        )

    def ask(self, question: Mapping[str, Any]) -> list[str] | None:
        """The guard's codes for this request; None when it did not answer."""
        try:
            said = json.loads(self._call("POST", self._asks.url, question))
        except _NO_ANSWER as exc:
            why = f"{type(exc).__name__}: {exc}"
            _log.warning("%s gave no answer: %s", self.guard_id, why)
            return None
        codes = said.get("codes") if isinstance(said, dict) else None
        if (
            not isinstance(codes, list)
            or set(said) != {"spec", "question", "codes"}
            or said["spec"] != ANSWER_SPEC
            or said["question"] != question["question"]
            or not all(isinstance(c, str) and c in self._codes for c in codes)
        ):
            _log.warning("%s gave an answer that cannot be read", self.guard_id)
            return None
        return sorted(set(codes))

    def take_back(self, question: str) -> None:
        """This request was not allowed. Never fails a decision."""
        try:
            self._call("DELETE", f"{self._asks.url}/{question}")
        except _NO_ANSWER as exc:
            _log.warning("%s keeps a count: %s", self.guard_id, type(exc).__name__)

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


@dataclass(frozen=True)
class Counted:
    """What a guard counted for this decide; given back unless it is sealed as an
    ALLOW (``agent_dna.grants.Releasable``)."""

    asker: Asker
    question: str

    def release(self) -> None:
        self.asker.take_back(self.question)
