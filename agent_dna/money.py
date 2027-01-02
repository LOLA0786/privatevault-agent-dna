"""What a request moves: how much, in which currency, to whom (ADR 0077).

A payment API may call the amount ``amount`` or ``value``, count rupees or
paise, and hold two account numbers. The operator says once, per operation,
which fields count (``moves`` in ``PV_OPERATIONS_FILE``)::

    "moves": {
      "amount": "amount", "unit": "minor",
      "currency": "currency", "currencies": ["INR"],
      "to": ["fund_account.bank_account.account_number"],
      "to_kind": "bank account"
    }

``MovesRule.read`` turns the sealed parameters into one ``Moves``, or raises
``MoneyUnreadableError``: a request whose money cannot be read is refused, not
guessed at. Amounts are whole minor units inside; people read and write them in
the major unit, ``INR 500000``.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Literal

from agent_dna.amount import amount_ceiling

MONEY_UNREADABLE = "MONEY_UNREADABLE"
MONEY_UNDECLARED = "MONEY_UNDECLARED"
MONEY_CURRENCY = "MONEY_CURRENCY"

MAX_MINOR = 9007199254740991  # what every JSON reader holds exactly
_CURRENCY = re.compile(r"[A-Z]{3}")
_DECIMAL = re.compile(r"[0-9]{1,15}(\.[0-9]{1,8})?")
# Letters and digits of one alphabet: a Cyrillic A or a non-breaking hyphen would
# look like the receiver a person approved and count as another one.
_RECEIVER = re.compile(r"[A-Z0-9][A-Z0-9 ._@/:+-]{0,127}")
# ISO 4217: every other currency has two decimal places.
_PLACES = {
    **dict.fromkeys(
        "BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF".split(),
        0,
    ),
    **dict.fromkeys("BHD IQD JOD KWD LYD OMR TND".split(), 3),
    **dict.fromkeys("CLF UYW".split(), 4),
}


class MoneyError(ValueError):
    """A limit or a ``moves`` declaration that cannot be used."""


class MoneyUnreadableError(ValueError):
    """The request does not say, as declared, what it moves."""


class MoneyNotCountedError(ValueError):
    """A limit in one currency cannot judge this request. ``code`` says why."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        super().__init__(f"{code}: {detail}")


def places(currency: str) -> int:
    return _PLACES.get(currency, 2)


@dataclass(frozen=True)
class Money:
    minor: int
    currency: str

    @property
    def major(self) -> Decimal:
        return Decimal(self.minor).scaleb(-places(self.currency))

    def __str__(self) -> str:
        return f"{self.currency} {self.major}"


def _to_minor(value: Decimal, currency: str) -> int | None:
    minor = value.scaleb(places(currency))
    if minor != minor.to_integral_value() or not 0 < minor <= MAX_MINOR:
        return None
    return int(minor)


def parse_money(text: object) -> Money:
    """A limit as the operator writes it: ``"INR 500000"``, in rupees."""
    match = (
        re.fullmatch(r"([A-Z]{3}) ([0-9.]+)", text) if isinstance(text, str) else None
    )
    if match is not None and _DECIMAL.fullmatch(match[2]):
        minor = _to_minor(Decimal(match[2]), match[1])
        if minor is not None:
            return Money(minor, match[1])
    raise MoneyError(
        f"{text!r} is not an amount with its currency, such as 'INR 500000' (rupees)"
    )


@dataclass(frozen=True)
class Moves:
    money: Money
    to: str
    operation_id: str

    def sealed(self) -> dict[str, Any]:
        """For ``evidence.bound.money``, where customer rules can read it."""
        return {
            "minor_units": self.money.minor,
            "currency": self.money.currency,
            "to": self.to,
            "operation": self.operation_id,
        }


def sealed_money(evidence: Any) -> Money | Literal[False] | None:
    """What the server read for this request: False for nothing, None when no
    operation says. ``bound`` is the server's; a caller cannot send it."""
    bound = evidence.get("bound") if isinstance(evidence, Mapping) else None
    money = bound.get("money") if isinstance(bound, Mapping) else None
    if isinstance(money, Mapping):
        return Money(money["minor_units"], money["currency"])
    return False if money is False else None


def field_at(parameters: Any, path: str) -> Any:
    value = parameters
    for part in path.split("."):
        if not isinstance(value, Mapping) or part not in value:
            raise MoneyUnreadableError(f"the request has no {path!r}")
        value = value[part]
    return value


def plain_id(value: Any, path: str) -> str:
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    if isinstance(value, str):
        text = " ".join(unicodedata.normalize("NFKC", value).split()).upper()
        if _RECEIVER.fullmatch(text):
            return text
    raise MoneyUnreadableError(
        f"{path!r} does not name a receiver in plain letters and digits"
    )


@dataclass(frozen=True)
class MovesRule:
    amount: str
    unit: str
    currency: str | None
    currencies: tuple[str, ...]
    to: tuple[str, ...]
    to_kind: str | None = None  # what ``to`` is, so that limits compare like with like

    def read(self, parameters: Any, operation_id: str) -> Moves:
        currency = (
            self.currencies[0]
            if self.currency is None
            else field_at(parameters, self.currency)
        )
        if currency not in self.currencies:
            raise MoneyUnreadableError(
                f"the currency is not one of {', '.join(self.currencies)}"
            )
        raw = field_at(parameters, self.amount)
        minor: int | None = None
        if (isinstance(raw, int) and not isinstance(raw, bool)) or (
            isinstance(raw, str) and _DECIMAL.fullmatch(raw)
        ):
            value = Decimal(raw)
            if self.unit == "minor":
                value = value.scaleb(-places(currency))
            if value <= amount_ceiling():
                minor = _to_minor(value, currency)
        if minor is None:
            # Nothing is refused too: to some APIs, 0 means all of it.
            raise MoneyUnreadableError(
                f"{self.amount!r} is not an amount above zero in whole {currency} "
                f"{'minor' if self.unit == 'minor' else 'major'} units, at most the "
                "ceiling"
            )
        receiver = "|".join(plain_id(field_at(parameters, f), f) for f in self.to)
        # With no field for it, everything the operation pays counts as one receiver.
        return Moves(
            Money(minor, currency),
            receiver or f"operation:{operation_id}",
            operation_id,
        )


def every_field_named(
    schema: Any,
    where: str,
    what: str = "an operation that moves money or names somebody",
) -> None:
    """Every field is named, at every depth, so that a second amount next to the
    real one is refused by the schema and never merely left uncounted."""
    kinds = schema.get("type") if isinstance(schema, Mapping) else None
    kinds = [kinds] if isinstance(kinds, str) else kinds
    if not isinstance(kinds, list) or not kinds:
        raise MoneyError(f"{where}: say its type")
    if "object" in kinds:
        if schema.get("additionalProperties") is not False or schema.get(
            "patternProperties"
        ):
            raise MoneyError(
                f"{where}: {what} lists every field it takes "
                '("additionalProperties": false)'
            )
        for name, child in schema.get("properties", {}).items():
            every_field_named(child, f"{where}.{name}", what)
    if "array" in kinds:
        for child in (schema.get("items"), *schema.get("prefixItems", [])):
            every_field_named(child, f"{where}[]", what)


def has_field(schema: Mapping[str, Any], path: str, where: str) -> None:
    node: Any = schema
    for part in path.split("."):
        node = (node.get("properties") or {}).get(part)
        if node is None:
            raise MoneyError(f"{where}: parameters_schema has no field {path!r}")


def parse_moves(
    value: Any, schema: Mapping[str, Any], where: str
) -> MovesRule | Literal[False]:
    """The ``moves`` of one operation: a rule, or False for one that moves none."""
    if value is False:
        return False
    if (
        not isinstance(value, Mapping)
        or not {"amount", "unit", "currencies"} <= set(value)
        or not set(value)
        <= {"amount", "unit", "currency", "currencies", "to", "to_kind"}
    ):
        raise MoneyError(
            f"{where}: moves is false, or an object with amount, unit, currencies and, "
            "where the request has them, currency, to and to_kind"
        )
    currencies, to = value["currencies"], value.get("to", [])
    currency = value.get("currency")
    fields = [value["amount"], *(to if isinstance(to, list) else [None])]
    if "currency" in value:
        fields.append(currency)
    if not all(isinstance(f, str) and f and all(f.split(".")) for f in fields):
        raise MoneyError(f"{where}: moves names its fields as dotted text")
    kind = value.get("to_kind")
    if "to_kind" in value and not (isinstance(kind, str) and kind.strip() and to):
        raise MoneyError(f"{where}: moves.to_kind says in words what moves.to is")
    if value["unit"] not in ("minor", "major"):
        raise MoneyError(f"{where}: moves.unit is 'minor' (paise) or 'major' (rupees)")
    if (
        not isinstance(currencies, list)
        or not currencies
        or not all(isinstance(c, str) and _CURRENCY.fullmatch(c) for c in currencies)
    ):
        raise MoneyError(f"{where}: moves.currencies lists codes such as 'INR'")
    if currency is None and len(currencies) != 1:
        raise MoneyError(
            f"{where}: with more than one currency, moves.currency names its field"
        )
    every_field_named(schema, f"{where}: parameters_schema")
    for field in fields:
        has_field(schema, field, where)
    return MovesRule(
        value["amount"], value["unit"], currency, tuple(currencies), tuple(to), kind
    )
