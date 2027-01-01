"""Asking the bill book what a bill is (ADR 0082, rules 1, 2 and 10).

``PV_BILL_BOOK_FILE`` says where it is:

    {"spec": "pv-bill-book/0.1",
     "asks": {"url": "https://book.internal/v1/firms/acme/bills",
              "token_file": "/run/secrets/bills-token", "ca_file": "/etc/pv/book-ca.pem",
              "timeout_seconds": 2},
     "receivers": {"bank-gate": {"gate-key-1": "<public key, base64>"}}}

``receivers`` may be left out. It has the receipt keys of each receiver, as its operator gave
them, and only their signed word frees a bill whose permit was given (``word.py``).

The server sends ``POST {url}``

    {"spec": "pv-bill-question/0.1", "question": "<64 hex digits>", "bill": "BILL-1042"}

and wants, in time and complete,

    {"spec": "pv-bill-answer/0.1", "question": "<the same>",
     "bill": {"id": "BILL-1042", "version": 1, "payable": true,
              "minor_units": 4500000, "currency": "INR",
              "to": {"bank account": ["50100012345678"], "IFSC": ["HDFC0000001"]}}}

or ``"bill": null`` when it has none by that name.

- ``version`` goes up with every correction, and the ID stays.
- ``to`` has an entry for each kind that an operation names somebody by, in
  ``moves.to_kind`` and in ``names``, with the values in the order of its fields.
- ``"payable": false`` comes with ``why``, such as that it looks like another bill.

Anything else is no answer. The request never says what a bill is, and a refusal does not
say what the book has: an agent that asks for a wrong account does not learn the right one.
"""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_dna.ask_service import (
    NO_ANSWER,
    Asks,
    AsksConfigError,
    Service,
    parse_asks,
)
from agent_dna.authority_v01 import (
    AuthorityFormatError,
    _public_key_bytes,
    sha256_digest,
)
from agent_dna.money import Money, MoneyUnreadableError, field_at
from agent_dna.observability.logger import get_logger

from .word import Receivers

BILLS_ENV = "PV_BILL_BOOK_FILE"
BOOK_SPEC = "pv-bill-book/0.1"
QUESTION_SPEC = "pv-bill-question/0.1"
ANSWER_SPEC = "pv-bill-answer/0.1"
DIGEST_SPEC = "pv-bill/0.1"

BILL_UNKNOWN = "BILL_UNKNOWN"
BILL_DIFFERS = "BILL_DIFFERS"
BILL_NOT_PAYABLE = "BILL_NOT_PAYABLE"
BILL_TAKEN = "BILL_TAKEN"
BILL_CHANGED = "BILL_CHANGED"
BILL_PERMIT_ENDED = "BILL_PERMIT_ENDED"
BILL_BOOK_SILENT = "BILL_BOOK_SILENT"
NO_BILL = "NO_BILL"

ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
CURRENCY = re.compile(r"[A-Z]{3}")
_KEYS = {"id", "version", "payable", "minor_units", "currency", "to"}

_log = get_logger("pv.bills")


class BillConfigError(ValueError):
    """``PV_BILL_BOOK_FILE`` cannot be used. The server does not start."""


class BillRefusedError(Exception):
    """This request is not a bill that can be paid now. No person can lift it."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True)
class Bill:
    bill_id: str
    version: int
    money: Money
    to: Mapping[str, tuple[str, ...]]
    not_payable: str | None  # why, in the words of the book


def bill_digest(organisation_id: str, bill_id: str) -> str:
    """What stands for a bill in a permit's ``idempotency_key_digest``. The version is
    left out: a corrected bill is still the same bill."""
    return sha256_digest(
        {"spec": DIGEST_SPEC, "organisation_id": organisation_id, "bill_id": bill_id}
    )


class BillBook(Service):
    def __init__(self, asks: Asks, organisation_id: str) -> None:
        super().__init__(asks)
        self.organisation_id = organisation_id

    def check(
        self,
        parameters: Any,
        bill_field: str,
        names: Mapping[str, tuple[str, ...]],
        money: Money,
    ) -> dict[str, Any]:
        """The bill that this request pays, as it is sealed; BillRefusedError when it
        pays none, or not exactly."""
        bill = self._find(parameters, bill_field)
        if unknown := sorted(set(names) - set(bill.to)):
            raise BillRefusedError(
                BILL_DIFFERS,
                f"the bill book has no {' and no '.join(unknown)} for {bill.bill_id}",
            )
        different = another_receiver(bill, parameters, names)
        if bill.money.currency != money.currency:
            different.append("currency")
        if bill.money.minor != money.minor:
            different.append("amount")
        if different:
            raise BillRefusedError(
                BILL_DIFFERS,
                f"the request has another {' and '.join(different)} than the bill book "
                f"has for {bill.bill_id}",
            )
        if bill.not_payable is not None:
            raise BillRefusedError(
                BILL_NOT_PAYABLE,
                f"the bill book holds {bill.bill_id}: {bill.not_payable}",
            )
        return {
            "id": bill.bill_id,
            "version": bill.version,
            "digest": bill_digest(self.organisation_id, bill.bill_id),
        }

    def _find(self, parameters: Any, bill_field: str) -> Bill:
        try:
            bill_id = id_at(parameters, bill_field)
        except MoneyUnreadableError as exc:
            raise BillRefusedError(BILL_UNKNOWN, str(exc)) from exc
        if bill_id is None:
            raise BillRefusedError(
                BILL_UNKNOWN, f"{bill_field!r} is not written like the ID of a bill"
            )
        question = secrets.token_hex(32)
        asked = {"spec": QUESTION_SPEC, "question": question, "bill": bill_id}
        try:
            said = json.loads(self._call("POST", self._asks.url, asked))
            entry = entry_of(said, question, spec=ANSWER_SPEC, name="bill")
            bill = None if entry is None else read_bill(entry)
        except (*NO_ANSWER, KeyError, TypeError) as exc:
            why = f"{type(exc).__name__}: {exc}"
            _log.warning("the bill book gave no answer: %s", why)
            raise BillRefusedError(
                BILL_BOOK_SILENT, "the bill book did not answer, so nothing is paid"
            ) from exc
        if bill is None:
            raise BillRefusedError(BILL_UNKNOWN, f"the bill book has no {bill_id}")
        if bill.bill_id != bill_id:
            _log.warning("the bill book answered for another bill")
            raise BillRefusedError(
                BILL_BOOK_SILENT, "the bill book answered for another bill"
            )
        return bill


def _written(parameters: Any, path: str) -> str | None:
    try:
        value = field_at(parameters, path)
    except MoneyUnreadableError:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return value if isinstance(value, str) else None


def id_at(parameters: Any, path: str) -> str | None:
    """The ID in this field, or None when it is not written like one."""
    value = field_at(parameters, path)
    return value if isinstance(value, str) and ID.fullmatch(value) else None


def another_receiver(
    bill: Bill, parameters: Any, names: Mapping[str, tuple[str, ...]]
) -> list[str]:
    """The kinds by which the request names somebody else than the book does. Letter for
    letter: to a payment system, two spellings can be two receivers."""
    return [
        kind
        for kind, fields in names.items()
        if bill.to[kind] != tuple(_written(parameters, f) for f in fields)
    ]


def entry_of(said: Any, question: str, *, spec: str, name: str) -> Any:
    if (
        not isinstance(said, dict)
        or set(said) != {"spec", "question", name}
        or said["spec"] != spec
        or said["question"] != question
    ):
        raise ValueError("not an answer to this question")
    return said[name]


def read_bill(bill: Any, *, least: int = 1) -> Bill:
    payable = bill["payable"]
    if set(bill) != _KEYS | (set() if payable is True else {"why"}):
        raise ValueError("a bill has other fields")
    whole = [(bill["version"], 1), (bill["minor_units"], least)]
    texts = [bill["id"], bill["currency"], *([] if payable is True else [bill["why"]])]
    if (
        type(payable) is not bool
        or any(type(n) is not int or n < low for n, low in whole)
        or not all(isinstance(t, str) and t and t.isprintable() for t in texts)
        or not CURRENCY.fullmatch(bill["currency"])
        or not isinstance(bill["to"], dict)
        or not all(
            isinstance(values, list)
            and values
            and all(isinstance(v, str) and v for v in values)
            for values in bill["to"].values()
        )
    ):
        raise ValueError("a bill that cannot be read")
    return Bill(
        bill["id"],
        bill["version"],
        Money(bill["minor_units"], bill["currency"]),
        {kind: tuple(values) for kind, values in bill["to"].items()},
        None if payable is True else bill["why"][:200],
    )


@dataclass(frozen=True)
class BookFile:
    asks: Asks
    receivers: Receivers


def book_file_from_env(
    env: Mapping[str, str], name: str = BILLS_ENV, spec: str = BOOK_SPEC
) -> BookFile | None:
    path = str(env.get(name, "") or "").strip()
    if not path:
        return None
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BillConfigError(f"{name}: cannot read {path}: {exc}") from exc
    if (
        not isinstance(document, dict)
        or not {"spec", "asks"} <= set(document) <= {"spec", "asks", "receivers"}
        or document["spec"] != spec
    ):
        raise BillConfigError(
            f"{name}: an object with spec {spec!r} and asks, and it may have receivers"
        )
    try:
        asks = parse_asks(document["asks"], f"{name}: asks")
    except AsksConfigError as exc:
        raise BillConfigError(str(exc)) from exc
    return BookFile(asks, _receivers(document.get("receivers", {}), name))


def _receivers(value: Any, name: str) -> Receivers:
    if not isinstance(value, dict) or not all(
        isinstance(keys, dict)
        and keys
        and all(isinstance(key, str) and _is_key(key) for key in keys.values())
        for keys in value.values()
    ):
        raise BillConfigError(
            f"{name}: receivers has for each receiver ID its receipt key IDs, each "
            "with an Ed25519 public key in base64"
        )
    return value


def _is_key(text: str) -> bool:
    try:
        return bool(_public_key_bytes(text))
    except AuthorityFormatError:
        return False


def require_keys_of_their_own(
    keys_of: Receivers, trust_bundle: Mapping[str, Any], *, who: str = "receivers"
) -> None:
    """Whoever signs with one of our keys could be made to say anything by us."""
    ours = {_public_key_bytes(key["public_key"]) for key in trust_bundle["keys"]}
    for name, keys in keys_of.items():
        if ours & {_public_key_bytes(key) for key in keys.values()}:
            raise BillConfigError(
                f"{who}: a key of {name} is in the trust bundle, and each of them signs "
                "with a key of its own"
            )
