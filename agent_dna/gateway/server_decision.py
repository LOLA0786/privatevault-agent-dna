"""A gateway's calls decided on a PrivateVault server (ADR 0069).

``pv wrap --server`` puts ``ServerDecisionMiddleware`` in front of the
gateway's own middleware. Every call is decided first by the PrivateVault at
``PV_ENFORCE_URL``, as the agent it knows (``PV_API_KEY``, ``PV_AGENT_ID``),
so its suspensions and its check for planted values (ADR 0068) apply to the
call. Its signed record is the call's one evidence trail: the gateway binds
what it sends to that record, and reports there what became of the call
(``POST /v1/outcome``: sent and answered, or indeterminate).

This machine's own decision then runs as a check that can only refuse, and
it seals nothing here, so no record on this machine can disagree with the
server's. A call the server allowed and this machine refuses is not sent,
and the refusal is reported to the server's record as the call's outcome
(``refused``, not sent). A hold here does not count: grants and approvals
are the server's in this mode.

If the server cannot be reached (no answer, or HTTP 502, 503 or 504), calls
are refused, unless the gateway was started with ``on_unreachable="local"``:
then they are decided and sealed on this machine alone, without the server's
suspensions or its check for planted values, and the gateway says so when
that starts and when the server answers again. Any other answer the server
gives (a refusal, a bad key, a fault) is final.
"""

from __future__ import annotations

import sys
import threading
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from agent_dna.connector.models import ToolCallRequest, ToolCallVerdict
from agent_dna.messages import (
    ALLOWED,
    BLOCKED,
    HELD,
    UNAUTHENTICATED,
    Messages,
    decide_payload,
    verdict,
    without_userinfo,
)

REFUSE = "refuse"
LOCAL = "local"
ON_UNREACHABLE = (REFUSE, LOCAL)
# Answers that mean the server, or the way to it, is down, not that it
# decided anything. Every other answer is final.
UNREACHABLE_STATUSES = frozenset({502, 503, 504})
KEPT_RECORDS = 4096  # recent server records the gateway may still bind to
# What a reported outcome says about whether the bytes went out.
DISPATCHED = {"ok": True, "indeterminate": True, "refused": False}


def _stderr(line: str) -> None:
    print(line, file=sys.stderr)


class ServerRecords:
    """The recorder the gateway reads in server mode. The server's record
    of each call it allowed is kept here, for the gateway to bind what it
    sends, and each call's outcome is reported to that record. A call
    decided on this machine because the server could not be reached (only
    with ``on_unreachable="local"``) is sealed and reported here, as
    without a server."""

    def __init__(
        self, messages: Messages, local: Any, warn: Callable[[str], None]
    ) -> None:
        self.messages = messages
        self.local = local
        self._warn = warn
        self._lock = threading.Lock()
        self._records: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._decisions: OrderedDict[str, None] = OrderedDict()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.local, name)

    @property
    def store(self) -> ServerRecords:
        """Where the gateway looks a record up: here, then this machine."""
        return self

    def remember(self, record: dict[str, Any]) -> None:
        with self._lock:
            self._records[str(record["record_hash"])] = record
            self._decisions[str(record["decision_id"])] = None
            while len(self._records) > KEPT_RECORDS:
                self._records.popitem(last=False)
            while len(self._decisions) > KEPT_RECORDS:
                self._decisions.popitem(last=False)

    def get_decision_by_record_hash(self, record_hash: str) -> dict[str, Any] | None:
        with self._lock:
            found = self._records.get(record_hash)
        if found is not None:
            return found
        lookup = getattr(
            getattr(self.local, "store", None), "get_decision_by_record_hash", None
        )
        return lookup(record_hash) if lookup is not None else None

    def report_outcome(
        self,
        decision_id: str,
        status: str,
        detail: str,
        *,
        response_digest: str = "",
        dispatched: bool | None = None,
    ) -> Any:
        with self._lock:
            on_server = decision_id in self._decisions
        if not on_server:
            return self.local.report_outcome(
                decision_id,
                status,
                detail,
                response_digest=response_digest,
                dispatched=dispatched,
            )
        sent = DISPATCHED.get(status) if dispatched is None else dispatched
        payload: dict[str, Any] = {
            "decision_id": decision_id,
            "status": status,
            "detail": detail[:1000],
            "response_digest": response_digest,
        }
        if sent is not None:
            payload["dispatched"] = sent
        answer_status, answer = self.messages.report_outcome(payload)
        if answer_status != 200:
            why = f"HTTP {answer_status}" if answer_status is not None else answer
            self._warn(
                f"could not report the outcome of decision {decision_id} "
                f"({status}) to PrivateVault at {self.messages.shown_url}: "
                f"{without_userinfo(str(why))[:200]}"
            )
            return None
        return answer


class ServerDecisionMiddleware:
    """Decides each call on a PrivateVault server first; this machine's own
    decision can then only refuse. Keeps ConnectorMiddleware's ``handle``
    contract, so it wraps a gateway's middleware the way the approval and
    store wrappers do."""

    def __init__(
        self,
        inner: Any,
        *,
        messages: Messages,
        gateway: str,
        on_unreachable: str = REFUSE,
        warn: Callable[[str], None] | None = None,
    ) -> None:
        if on_unreachable not in ON_UNREACHABLE:
            raise ValueError(
                f"on_unreachable must be one of {', '.join(ON_UNREACHABLE)}"
            )
        self.inner = inner
        self.messages = messages
        self.gateway = gateway
        self.on_unreachable = on_unreachable
        self._warn = warn or _stderr
        self.recorder = ServerRecords(messages, inner.recorder, self._warn)
        self._deciding_here = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    def handle(self, request: ToolCallRequest) -> ToolCallVerdict:
        try:
            return self._handle(request)
        except Exception as exc:  # refuse on any fault, as the middleware does
            return ToolCallVerdict(
                decision="block",
                triggered_by="connector_fault",
                reason=f"{type(exc).__name__}: {exc}",
                agent_id=None,
                record_hash=None,
            )

    def _refused(
        self, triggered_by: str, reason: str, record_hash: str | None
    ) -> ToolCallVerdict:
        return ToolCallVerdict(
            decision="block",
            triggered_by=triggered_by,
            reason=reason,
            agent_id=self.messages.agent_id,
            record_hash=record_hash,
        )

    def _handle(self, request: ToolCallRequest) -> ToolCallVerdict:
        what = f"the call to {request.tool}"
        status, body = self.messages.decide(
            decide_payload(
                self.messages.agent_id,
                str(request.tool),
                dict(request.arguments),
                context={**dict(request.context or {}), "gateway": self.gateway},
            )
        )
        if status is None or status in UNREACHABLE_STATUSES:
            return self._unreachable(request, status, body)
        if self._deciding_here:
            self._deciding_here = False
            self._warn(
                f"PrivateVault at {self.messages.shown_url} answers again: calls are "
                "decided there"
            )
        answer = verdict(status, body, what=what)
        reply = body if isinstance(body, dict) else {}
        if answer.kind == ALLOWED:
            return self._allowed(request, reply, what)
        if answer.kind in (HELD, BLOCKED):
            reason = str(reply.get("reason") or answer.detail)
            if answer.kind == HELD:
                reason += (
                    f" (held by PrivateVault at {self.messages.shown_url}, where it is "
                    "approved; pv approve on this machine does not apply with "
                    "--server)"
                )
            return ToolCallVerdict(
                decision="require_approval" if answer.kind == HELD else "block",
                triggered_by=str(reply.get("triggered_by") or "privatevault"),
                reason=reason,
                agent_id=self.messages.agent_id,
                record_hash=answer.record_hash,
            )
        triggered_by = "identity" if answer.kind == UNAUTHENTICATED else "privatevault"
        return self._refused(triggered_by, answer.detail, None)

    def _allowed(
        self, request: ToolCallRequest, reply: dict[str, Any], what: str
    ) -> ToolCallVerdict:
        record = reply.get("record")
        if not (
            isinstance(record, dict)
            and record.get("record_hash")
            and record.get("decision_id")
        ):
            return self._refused(
                "privatevault",
                f"PrivateVault allowed {what} but sent no record of it; not sent",
                None,
            )
        self.recorder.remember(record)
        here = self.inner.check(request)
        if here.decision == "block":
            self.recorder.report_outcome(
                str(record["decision_id"]),
                "refused",
                f"not sent: refused on this machine: {here.reason}",
                dispatched=False,
            )
            return self._refused(
                here.triggered_by,
                f"refused on this machine after PrivateVault allowed it: {here.reason}",
                str(record["record_hash"]),
            )
        return ToolCallVerdict(
            decision="allow",
            triggered_by=str(reply.get("triggered_by") or ""),
            reason=str(reply.get("reason") or "allowed"),
            agent_id=self.messages.agent_id,
            record_hash=str(record["record_hash"]),
            signed=isinstance(reply.get("envelope"), dict),
        )

    def _unreachable(
        self, request: ToolCallRequest, status: int | None, body: Any
    ) -> ToolCallVerdict:
        why = f"HTTP {status}" if status is not None else str(body)[:200]
        why = without_userinfo(why)  # an error may quote the URL it tried
        if self.on_unreachable == LOCAL:
            if not self._deciding_here:
                self._deciding_here = True
                self._warn(
                    f"PrivateVault at {self.messages.shown_url} cannot be reached ({why}): "
                    "deciding on this machine alone until it answers, without its "
                    "suspensions or its check for planted values "
                    "(--if-server-unreachable local)"
                )
            return self.inner.handle(request)
        return self._refused(
            "privatevault_unreachable",
            f"PrivateVault at {self.messages.shown_url} cannot be reached ({why}); calls "
            "are refused until it can (--if-server-unreachable refuse)",
            None,
        )
