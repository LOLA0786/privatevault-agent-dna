"""What became of one attempt: delivered, admitted, done (ADR 0081).

Three parties know one of these each. The sidecar knows whether the bytes arrived. The
receiver knows whether it let them in. The system of record knows whether it did it. No
one of them may answer for another, so a result keeps three words apart, and says who the
last one is from.

This only reads what is there. It signs nothing and changes no signed record: a dispatch
witness that says ``EXECUTED`` still says so, and still means that the bytes arrived.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from nacl.exceptions import CryptoError

from agent_dna.authority_v01 import AuthorityFormatError, verify_document_signature
from agent_dna.receiver.receipts import (
    ENDS_LATER_HEADER,
    OUTCOME_ADMITTED,
    SIGNED_RECEIPT_HEADER,
    decode_receipt_header,
)
from agent_dna.receiver.transactions import (
    EXECUTED,
    NOT_EXECUTED,
    NOT_EXECUTED_STATUSES,
)

if TYPE_CHECKING:
    from agent_dna.connector.adapters.exact_byte_http import ExactByteDispatchResult

RESULT_SPEC = "pv-result/0.1"


class Delivery(StrEnum):
    NOT_SENT = "NOT_SENT"
    DELIVERED = "DELIVERED"
    UNKNOWN = "UNKNOWN"


class Admission(StrEnum):
    ADMITTED = "ADMITTED"
    REFUSED = "REFUSED"
    # No receipt that was checked. An HTTP status alone cannot say who refused.
    UNKNOWN = "UNKNOWN"


class Effect(StrEnum):
    NO_SUBMISSION = "NO_SUBMISSION_FROM_THIS_ATTEMPT"
    UNCONFIRMED = "UNCONFIRMED"
    PENDING = "PENDING"
    CONFIRMED = "CONFIRMED"
    FAILED = "FAILED"
    REVERSED = "REVERSED"
    UNKNOWN = "UNKNOWN"
    CONFLICT = "CONFLICT"


# Nothing was done, as far as this attempt goes. Everything else may have been.
NOT_DONE = frozenset({Effect.NO_SUBMISSION, Effect.FAILED})

_SAYS = {
    Effect.UNCONFIRMED: (
        "The system of record took the request. Nothing confirms that it is done.",
        "LOOK_UP",
    ),
    Effect.PENDING: (
        "The system of record took the request. It is not done yet.",
        "WAIT",
    ),
    Effect.CONFIRMED: ("Done.", "NOTHING"),
    Effect.FAILED: ("The system of record did not do it.", "NEW_DECISION"),
    Effect.REVERSED: ("It was done and then taken back.", "REVIEW"),
    Effect.UNKNOWN: ("Nobody knows yet whether it was done.", "LOOK_UP"),
    Effect.CONFLICT: ("The records about this contradict each other.", "REVIEW"),
}
_NEXT = {
    "NOTHING": "",
    "WAIT": " Do not send it again. Wait for the outcome.",
    "LOOK_UP": " Do not send it again. Look this one up at the system of record.",
    "REVIEW": " Do not send it again. A person has to look.",
    "NEW_DECISION": " Another attempt needs a new decision.",
}
# The receiver refused because an earlier attempt got in. That one may have been done.
_HELD_BY_ANOTHER = frozenset(
    {
        "RECEIVER_PERMIT_CONSUMED",
        "RECEIVER_DUPLICATE_TRANSACTION",
        "RECEIVER_BILL_TAKEN",
        "RECEIVER_DUPLICATE_DECISION",
        "RECEIVER_DUPLICATE_APPROVAL",
    }
)


@dataclass(frozen=True)
class Result:
    delivery: Delivery
    # None: it was not sent, so nobody was asked.
    admission: Admission | None
    effect: Effect
    # Who the effect is from: sidecar, receipt, answer, provider or operator.
    effect_from: str | None = None
    reason_code: str | None = None

    @property
    def not_done(self) -> bool:
        """This attempt did nothing. False when it did, and when nobody knows."""
        return self.effect in NOT_DONE

    @property
    def next(self) -> str:
        if self.effect is not Effect.NO_SUBMISSION:
            return _SAYS[self.effect][1]
        return "LOOK_UP" if self.reason_code in _HELD_BY_ANOTHER else "NEW_DECISION"

    @property
    def says(self) -> str:
        """One sentence or two for a person or a model, the same everywhere."""
        if self.effect is not Effect.NO_SUBMISSION:
            return _SAYS[self.effect][0] + _NEXT[self.next]
        why = f" ({self.reason_code})" if self.reason_code else ""
        if self.admission is None:
            return f"This attempt was not sent{why}." + _NEXT[self.next]
        said = f"The receiver refused this attempt{why}, so it did nothing."
        if self.next == "LOOK_UP":
            return (
                f"{said} An earlier attempt was let in, and may have been done. Do not "
                "send it again. Look the earlier one up at the system of record."
            )
        return said + _NEXT[self.next]

    def to_dict(self) -> dict[str, Any]:
        return {
            "spec": RESULT_SPEC,
            "delivery": self.delivery.value,
            "admission": None if self.admission is None else self.admission.value,
            "effect": self.effect.value,
            "effect_from": self.effect_from,
            "reason_code": self.reason_code,
            "next": self.next,
            "says": self.says,
        }


def project(
    *,
    delivery: Delivery,
    status: int | None = None,
    admission: Admission = Admission.UNKNOWN,
    provider: Iterable[Effect] = (),
    reason_code: str | None = None,
) -> Result:
    """One result from what is known about one attempt.

    ``status`` is the HTTP status of the answer. ``admission`` comes from a receipt whose
    signature was checked, or from the receiver's own ledger. ``provider`` is every state
    the system of record has reported for this attempt, in any order, repeats included.
    """
    if delivery is not Delivery.DELIVERED and status is not None:
        raise ValueError("an answer means that it was delivered")
    if delivery is Delivery.NOT_SENT and admission is not Admission.UNKNOWN:
        raise ValueError("what was not sent was not let in or refused")
    effect, known_from = _from_answer(delivery, status, admission)
    seen = frozenset(provider)
    if seen:
        reported = _reported(seen)
        if effect is Effect.CONFLICT or (effect in NOT_DONE and reported is not effect):
            # Something was done, and by our own records it was not by this attempt.
            effect, known_from = Effect.CONFLICT, None
        else:
            effect, known_from = reported, "provider"
        if effect in (Effect.UNKNOWN, Effect.CONFLICT):
            known_from = None
    return Result(
        delivery=delivery,
        admission=None if delivery is Delivery.NOT_SENT else admission,
        effect=effect,
        effect_from=known_from,
        reason_code=reason_code,
    )


def _from_answer(
    delivery: Delivery, status: int | None, admission: Admission
) -> tuple[Effect, str | None]:
    if delivery is Delivery.NOT_SENT:
        return Effect.NO_SUBMISSION, "sidecar"
    taken = status is not None and 200 <= status < 300
    if admission is Admission.REFUSED:
        # A gate that refuses never answers 2xx.
        return (Effect.CONFLICT, None) if taken else (Effect.NO_SUBMISSION, "receipt")
    if status == 202:  # RFC 9110: accepted, and processing is not completed
        return Effect.PENDING, "answer"
    if taken:
        return Effect.UNCONFIRMED, "answer"
    if admission is Admission.ADMITTED and status in NOT_EXECUTED_STATUSES:
        return Effect.FAILED, "answer"
    return Effect.UNKNOWN, None


def _reported(seen: frozenset[Effect]) -> Effect:
    """Late, repeated and swapped reports change nothing: only which ones there are."""
    if not seen <= _REPORTABLE | {Effect.UNKNOWN}:
        raise ValueError(f"no system of record reports {sorted(seen - _REPORTABLE)}")
    if Effect.UNKNOWN in seen:
        return Effect.UNKNOWN
    if Effect.FAILED in seen and seen & {Effect.CONFIRMED, Effect.REVERSED}:
        return Effect.CONFLICT
    for effect in (Effect.REVERSED, Effect.CONFIRMED, Effect.FAILED):
        if effect in seen:
            return effect
    return Effect.PENDING


_REPORTABLE = frozenset(
    {Effect.PENDING, Effect.CONFIRMED, Effect.FAILED, Effect.REVERSED}
)


@dataclass(frozen=True)
class ProviderStatuses:
    """What the words of one system of record mean, declared by its operator.

    ``fields`` are names in the JSON answer, dotted for depth. Their values, joined by
    ``/``, are looked up in ``means``. A word that nobody declared is ``UNKNOWN``.
    """

    fields: tuple[str, ...]
    means: Mapping[str, Effect] = field(hash=False)

    def __post_init__(self) -> None:
        if not self.fields or not all(self.fields):
            raise ValueError("name at least one field of the answer")
        wrong = sorted(str(e) for e in self.means.values() if e not in _REPORTABLE)
        if wrong or not self.means:
            raise ValueError(
                f"a word means one of {sorted(_REPORTABLE)}, not {wrong or 'nothing'}"
            )

    def read(self, body: bytes | None) -> Effect:
        try:
            answer = json.loads(body or b"", object_pairs_hook=_no_repeats)
        except (ValueError, RecursionError):
            return Effect.UNKNOWN
        words = []
        for name in self.fields:
            value: Any = answer
            for part in name.split("."):
                value = value.get(part) if isinstance(value, dict) else None
            if not isinstance(value, str) or "/" in value:
                return Effect.UNKNOWN
            words.append(value)
        return self.means.get("/".join(words), Effect.UNKNOWN)


def _no_repeats(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a name occurs twice")
    return found


@dataclass(frozen=True)
class TrustedReceiver:
    """A receiver and its receipt keys, as its operator handed them over."""

    receiver_id: str
    keys: Mapping[str, str]

    def receipt_for(self, sent: ExactByteDispatchResult) -> Mapping[str, Any] | None:
        """The receipt in this answer, if it is signed by this receiver and is about this
        permit and these bytes. Anything else counts as no receipt."""
        value = sent.response_headers.get(SIGNED_RECEIPT_HEADER.lower())
        if value is None or sent.witness is None:
            return None
        try:
            receipt = decode_receipt_header(value)
            key = self.keys.get(receipt["receipt_key_id"])
            signed = key is not None and verify_document_signature(
                receipt, signature_field="signature", public_key=key
            )
        except (AuthorityFormatError, CryptoError, TypeError, ValueError):
            return None
        about = (
            receipt["receiver_id"],
            receipt["execution_authorization_digest"],
            receipt["wire_bytes_digest"],
        )
        expected = (
            self.receiver_id,
            sent.witness["execution_authorization_digest"],
            sent.witness["wire_bytes_digest"],
        )
        return receipt if signed and about == expected else None


def of_dispatch(
    sent: ExactByteDispatchResult,
    *,
    receiver: TrustedReceiver | None = None,
    provider: ProviderStatuses | None = None,
) -> Result:
    """The result of one dispatch, from what came back with it.

    Without ``receiver`` no refusal can be told from an answer of the system behind it.
    Without ``provider`` a 2xx is ``UNCONFIRMED``.
    """
    if sent.outcome in ("NOT_SENT", "CONTROL_FAILURE"):
        return project(delivery=Delivery.NOT_SENT, reason_code=sent.reason_code)
    if sent.outcome != "EXECUTED" or sent.http_status is None:
        return project(delivery=Delivery.UNKNOWN, reason_code=sent.reason_code)
    receipt = None if receiver is None else receiver.receipt_for(sent)
    admission = Admission.UNKNOWN
    if receipt is not None:
        let_in = receipt["outcome"] == OUTCOME_ADMITTED
        admission = Admission.ADMITTED if let_in else Admission.REFUSED
    taken = 200 <= sent.http_status < 300
    result = project(
        delivery=Delivery.DELIVERED,
        status=sent.http_status,
        admission=admission,
        provider=(provider.read(sent.transport_response),)
        if provider is not None and taken
        else (),
        reason_code=None if receipt is None else receipt["reason_code"],
    )
    later = ENDS_LATER_HEADER.lower() in sent.response_headers
    return _not_the_end(result) if later else result


def of_transaction(row: Mapping[str, Any]) -> Result:
    """The result of a claim in the receiver's own ledger (ADR 0030)."""
    state = row["state"]
    result = project(
        delivery=Delivery.DELIVERED,
        status=row["upstream_status"],
        admission=Admission.ADMITTED,
    )
    if row["by_operator"]:
        effect = Effect.CONFIRMED if state == EXECUTED else Effect.FAILED
        return replace(result, effect=effect, effect_from="operator")
    return result if state == NOT_EXECUTED else _not_the_end(result)


def _not_the_end(result: Result) -> Result:
    """The answer says that nothing was done, and the gate does not take its word."""
    if result.effect is not Effect.FAILED or result.effect_from != "answer":
        return result
    return replace(result, effect=Effect.UNKNOWN, effect_from=None)


def of_closure(closure: Mapping[str, Any]) -> Result:
    """The result a signed closure record can carry by itself. It names no receipt, and
    its status is the peer's, so nothing in it confirms or refuses anything."""
    status = closure["response_status"]
    return project(
        delivery=Delivery.DELIVERED, status=None if status is None else int(status)
    )
