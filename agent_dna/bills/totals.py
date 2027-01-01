"""Asking the book what a payment is a part of (ADR 0085, rule 4).

``PV_TOTAL_BOOK_FILE`` says where it is, in the form of ``PV_BILL_BOOK_FILE`` (``book.py``) with
``"spec": "pv-total-book/0.1"``. The server sends ``POST {url}``

    {"spec": "pv-total-question/0.1", "question": "<64 hex digits>",
     "of": "order", "id": "ORD-77"}

and wants, in time and complete,

    {"spec": "pv-total-answer/0.1", "question": "<the same>",
     "total": {"id": "ORD-77", "version": 1, "payable": true,
               "minor_units": 1000000, "currency": "INR", "to": {"payee": ["asha@upi"]},
               "out": [{"part": "RF-3", "minor_units": 200000}]}}

or ``"total": null`` when it has none by that name. The fields are those of a bill, and
``minor_units`` is the most that all parts together may come to.

``out`` has every part that the book knows has gone out, by its own ID, those too that never
came here, such as a refund that somebody typed into a dashboard. A part that is in ``out`` and
was allowed here is one part.

Spelling counts for the book, and not for the count: ``ORD-77`` and ``ord-77`` are one order.
"""

from __future__ import annotations

import json
import secrets
from collections.abc import Mapping
from typing import Any

from agent_dna.ask_service import NO_ANSWER, Asks, Service
from agent_dna.authority_v01 import sha256_digest
from agent_dna.money import Money, MoneyUnreadableError
from agent_dna.observability.logger import get_logger
from agent_dna.operation_registry import TotalRule

from .attempts import Share, TotalExceededError
from .book import (
    Bill,
    BillRefusedError,
    another_receiver,
    entry_of,
    id_at,
    read_bill,
)
from .statements import too_much

TOTALS_ENV = "PV_TOTAL_BOOK_FILE"
TOTAL_BOOK_SPEC = "pv-total-book/0.1"
QUESTION_SPEC = "pv-total-question/0.1"
ANSWER_SPEC = "pv-total-answer/0.1"

TOTAL_UNKNOWN = "TOTAL_UNKNOWN"
TOTAL_DIFFERS = "TOTAL_DIFFERS"
TOTAL_CLOSED = "TOTAL_CLOSED"
TOTAL_EXCEEDED = "TOTAL_EXCEEDED"
TOTAL_PART_OUT = "TOTAL_PART_OUT"
TOTAL_BOOK_SILENT = "TOTAL_BOOK_SILENT"

_log = get_logger("pv.totals")


class TotalRefusedError(BillRefusedError):
    """This payment does not fit into what it is a part of. No person can lift it: if more is
    right, the book has to say so."""


def part_digest(organisation_id: str, of: str, thing_id: str, part: str) -> str:
    """What stands for a part in a permit's ``idempotency_key_digest``."""
    return sha256_digest(
        {
            "spec": "pv-part/0.1",
            "organisation_id": organisation_id,
            "of": of,
            "id": thing_id.casefold(),
            "part": part.casefold(),
        }
    )


def exceeded(
    total: Mapping[str, Any], share: Share, exc: TotalExceededError
) -> BillRefusedError:
    currency = total["currency"]
    if share.by is not None:
        return too_much(
            share.by,
            f"{total['of']} {total['id']}",
            Money(share.most, currency),
            Money(share.minor_units, currency),
            Money(exc.used, currency),
        )
    return TotalRefusedError(
        TOTAL_EXCEEDED,
        f"{total['of']} {total['id']} has {Money(exc.used, currency)} of "
        f"{Money(share.most, currency)} taken, and {Money(share.minor_units, currency)} "
        "more is too much",
    )


class TotalBook(Service):
    def __init__(self, asks: Asks, organisation_id: str) -> None:
        super().__init__(asks)
        self.organisation_id = organisation_id

    def check(
        self,
        parameters: Any,
        rule: TotalRule,
        names: Mapping[str, tuple[str, ...]],
        money: Money,
        bill: Mapping[str, Any] | None,
    ) -> tuple[dict[str, Any], Share]:
        """What this request is a part of, as it is sealed, and the share that it wants."""
        thing_id = _id(parameters, rule.id, rule.of)
        part = bill["id"] if bill else _id(parameters, str(rule.part), "part")
        known, out = self._find(rule.of, thing_id)
        what = f"{rule.of} {thing_id}"
        if unknown := sorted(set(names) - set(known.to)):
            raise TotalRefusedError(
                TOTAL_DIFFERS, f"the book has no {' and no '.join(unknown)} for {what}"
            )
        different = another_receiver(known, parameters, names)
        if known.money.currency != money.currency:
            different.append("currency")
        if different:
            raise TotalRefusedError(
                TOTAL_DIFFERS,
                f"the request has another {' and '.join(different)} than the book has "
                f"for {what}",
            )
        if known.not_payable is not None:
            raise TotalRefusedError(
                TOTAL_CLOSED, f"the book holds {what}: {known.not_payable}"
            )
        if part.casefold() in out:
            raise TotalRefusedError(
                TOTAL_PART_OUT, f"{part} of {what} has gone out already, says the book"
            )
        sealed = {
            "of": rule.of,
            "id": thing_id,
            "part": part,
            "version": known.version,
            "minor_units": known.money.minor,
            "currency": known.money.currency,
            "digest": bill["digest"]
            if bill
            else part_digest(self.organisation_id, rule.of, thing_id, part),
        }
        thing = {
            "spec": "pv-total/0.1",
            "organisation_id": self.organisation_id,
            "of": rule.of,
            "id": thing_id.casefold(),
        }
        return sealed, Share(
            thing=sha256_digest(thing),
            part=part.casefold(),
            minor_units=money.minor,
            most=known.money.minor,
            out=out,
        )

    def _find(self, of: str, thing_id: str) -> tuple[Bill, dict[str, int]]:
        question = secrets.token_hex(32)
        asked = {"spec": QUESTION_SPEC, "question": question, "of": of, "id": thing_id}
        try:
            said = json.loads(self._call("POST", self._asks.url, asked))
            entry = entry_of(said, question, spec=ANSWER_SPEC, name="total")
            if entry is None:
                raise TotalRefusedError(
                    TOTAL_UNKNOWN, f"the book has no {of} {thing_id}"
                )
            out = _out(entry.pop("out"))
            known = read_bill(entry, least=0)
            if known.bill_id != thing_id:
                raise ValueError("it answered for another one")
        except (*NO_ANSWER, KeyError, TypeError, AttributeError) as exc:
            _log.warning(
                "the total book gave no answer: %s: %s", type(exc).__name__, exc
            )
            raise TotalRefusedError(
                TOTAL_BOOK_SILENT,
                f"the book did not say what {of} {thing_id} comes to, so nothing is paid",
            ) from exc
        return known, out


def _id(parameters: Any, path: str, what: str) -> str:
    try:
        value = id_at(parameters, path)
    except MoneyUnreadableError as exc:
        raise TotalRefusedError(TOTAL_UNKNOWN, str(exc)) from exc
    if value is None:
        raise TotalRefusedError(
            TOTAL_UNKNOWN, f"{path!r} is not written like the ID of a {what}"
        )
    return value


def _out(parts: Any) -> dict[str, int]:
    if not isinstance(parts, list):
        raise ValueError("out is a list")
    out: dict[str, int] = {}
    for one in parts:
        part, units = one["part"], one["minor_units"]
        if set(one) != {"part", "minor_units"} or not isinstance(part, str) or not part:
            raise ValueError("a part that cannot be read")
        if type(units) is not int or units < 0:
            raise ValueError("a part without an amount")
        # Twice the same ID: whatever that means, both have gone out.
        out[part.casefold()] = out.get(part.casefold(), 0) + units
    return out
