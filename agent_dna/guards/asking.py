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

import json
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any

from agent_dna.ask_service import NO_ANSWER, Asks, Service
from agent_dna.observability.logger import get_logger

QUESTION_SPEC = "pv-guard-question/0.1"
ANSWER_SPEC = "pv-guard-answer/0.1"

_log = get_logger("pv.guards")


class Asker(Service):
    def __init__(self, guard_id: str, asks: Asks, codes: Collection[str]) -> None:
        super().__init__(asks)
        self.guard_id, self._codes = guard_id, frozenset(codes)

    def ask(self, question: Mapping[str, Any]) -> list[str] | None:
        """The guard's codes for this request; None when it did not answer."""
        try:
            said = json.loads(self._call("POST", self._asks.url, question))
        except NO_ANSWER as exc:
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
        except NO_ANSWER as exc:
            _log.warning("%s keeps a count: %s", self.guard_id, type(exc).__name__)


@dataclass(frozen=True)
class Counted:
    """What a guard counted for this decide; given back unless it is sealed as an
    ALLOW (``agent_dna.grants.Releasable``)."""

    asker: Asker
    question: str

    def release(self) -> None:
        self.asker.take_back(self.question)
