"""Mint decoy records and keys, each unique to where it will be planted.

A mint spec describes one store's records in the bank's own column names,
and where the decoy values come from::

    {
      "store": "crm-leads",
      "record": {
        "lead_id":     {"id": "LD-{year}-{alnum:6}"},
        "full_name":   "name",
        "mobile":      "phone",
        "email":       "email",
        "upi_id":      "upi",
        "account_no":  "account",
        "city":        "city",
        "loan_amount": {"amount": [50000, 2500000]},
        "applied_on":  {"date": ["2025-01-01", "2026-11-30"]},
        "status":      {"one_of": ["new", "contacted", "follow-up"]},
        "notes":       {"fixed": ""}
      },
      "sources": {
        "phones":   {"range": ["+91 98990 10000", "+91 98990 10999"]},
        "emails":   {"pool": ["ritika.somvanshi82@gmail.com", "..."]},
        "upi":      {"handle": "okbank"},
        "accounts": {"prefix": "5099", "length": 14}
      }
    }

Contact details must be ones the bank owns: numbers from a range it holds,
mailboxes it created and watches, UPI IDs registered through its own payment
provider. A randomly generated number can belong to a real person. A pool is
used one value at a time, never twice; a ``domain`` or ``handle`` source makes
addresses on that domain, which looks fake if the domain does. Names, cities,
amounts and dates only make the record look real and are never matched.
Government ID formats (PAN, Aadhaar) are not offered: a made-up one can be a
real person's.

Randomness comes from the operating system unless a test passes a seeded
generator: an attacker who could predict the decoys could avoid them.
"""

from __future__ import annotations

import random
import re
import secrets
import string
from collections.abc import Mapping
from datetime import date, timedelta
from typing import Any

from agent_dna.decoys.registry import DecoyRegistry, DecoyRegistryError
from agent_dna.decoys.values import normalize

FIRST_NAMES = (
    "Aarav", "Aditi", "Akash", "Ananya", "Anil", "Arjun", "Bhavna", "Deepak",
    "Divya", "Farhan", "Gaurav", "Geeta", "Harish", "Isha", "Jaspreet", "Kavya",
    "Kiran", "Lakshmi", "Manoj", "Meera", "Mohit", "Nandini", "Neha", "Pooja",
    "Pradeep", "Priya", "Rahul", "Rajesh", "Ritika", "Rohan", "Sakshi", "Sandeep",
    "Shreya", "Siddharth", "Sunita", "Suresh", "Tanvi", "Varun", "Vikram", "Zoya",
)  # fmt: skip
LAST_NAMES = (
    "Agarwal", "Bhatt", "Chatterjee", "Desai", "Dutta", "Fernandes", "Ghosh",
    "Gupta", "Iyer", "Jain", "Joshi", "Kapoor", "Khan", "Kulkarni", "Kumar",
    "Mehta", "Menon", "Mishra", "Nair", "Pandey", "Patel", "Pillai", "Rao",
    "Reddy", "Saxena", "Shah", "Sharma", "Shetty", "Singh", "Sinha", "Somvanshi",
    "Srinivasan", "Thakur", "Tiwari", "Varma", "Verma", "Yadav",
)  # fmt: skip
CITIES = (
    "Ahmedabad", "Bengaluru", "Bhopal", "Chennai", "Coimbatore", "Delhi",
    "Hyderabad", "Indore", "Jaipur", "Kanpur", "Kochi", "Kolkata", "Lucknow",
    "Mumbai", "Nagpur", "Nashik", "Patna", "Pune", "Surat", "Vadodara",
)  # fmt: skip

DECOY_COLUMNS = {"phone", "email", "upi", "account"}
PLAIN_COLUMNS = {"name", "city"}
MAX_ATTEMPTS = 1_000


class MintError(ValueError):
    """The spec is malformed, or a source has no unplanted values left."""


def _pattern(pattern: str, rng: random.Random, today: date) -> str:
    """{digits:N}, {alnum:N}, {upper:N} and {year} in an ID or key pattern."""
    out: list[str] = []
    rest = pattern
    while "{" in rest:
        head, _, tail = rest.partition("{")
        field, closed, rest = tail.partition("}")
        if not closed:
            raise MintError(f"unclosed placeholder in {pattern!r}")
        out.append(head)
        name, _, size = field.partition(":")
        if name == "year":
            out.append(str(today.year))
            continue
        alphabet = {
            "digits": string.digits,
            "alnum": string.ascii_uppercase + string.digits,
            "lower": string.ascii_lowercase + string.digits,
            "upper": string.ascii_uppercase,
        }.get(name)
        if alphabet is None or not size.isdigit() or not 1 <= int(size) <= 64:
            raise MintError(f"unknown placeholder {{{field}}} in {pattern!r}")
        out.append("".join(rng.choice(alphabet) for _ in range(int(size))))
    out.append(rest)
    return "".join(out)


class Minter:
    """Draws decoy values from the spec's sources, never one already planted."""

    def __init__(
        self,
        registry: DecoyRegistry,
        sources: Mapping[str, Any] | None = None,
        *,
        rng: random.Random | None = None,
        today: date | None = None,
    ) -> None:
        self.registry = registry
        self.sources = dict(sources or {})
        self.rng = rng if rng is not None else secrets.SystemRandom()
        self.today = today or date.today()
        self._pools: dict[str, list[str]] = {}

    def _unplanted(self, kind: str, draw: Any) -> str:
        for _ in range(MAX_ATTEMPTS):
            value = draw()
            if value is None:
                break
            if normalize(kind, value) is not None and not self.registry.is_planted(
                kind, value
            ):
                return str(value)
        raise MintError(f"no unplanted {kind} values are left in its source")

    def _pool(self, kind: str, values: Any) -> Any:
        if kind not in self._pools:
            if not isinstance(values, list) or not all(
                isinstance(v, str) and v for v in values
            ):
                raise MintError(f"the {kind} pool must be a list of values")
            remaining = list(values)
            self.rng.shuffle(remaining)
            self._pools[kind] = remaining
        remaining = self._pools[kind]
        return lambda: remaining.pop() if remaining else None

    def _source(self, kind: str) -> Mapping[str, Any]:
        key = {
            "phone": "phones",
            "email": "emails",
            "upi": "upi",
            "account": "accounts",
        }[kind]
        source = self.sources.get(key)
        if not isinstance(source, Mapping):
            raise MintError(f"the spec has no {key} source for {kind} columns")
        return source

    def value(self, kind: str, person: tuple[str, str]) -> str:
        source = self._source(kind)
        if "pool" in source:
            return self._unplanted(kind, self._pool(kind, source["pool"]))
        first, last = person
        rng = self.rng
        if kind == "phone" and "range" in source:
            low, high = (normalize("phone", v) for v in source["range"])
            if low is None or high is None or int(low) > int(high):
                raise MintError("the phone range must be two numbers, low to high")
            return self._unplanted(kind, lambda: str(rng.randint(int(low), int(high))))
        if kind == "email" and "domain" in source:
            domain = str(source["domain"]).lower()
            return self._unplanted(
                kind,
                lambda: f"{first}.{last}{rng.randint(10, 9999)}@{domain}".lower(),
            )
        if kind == "upi" and "handle" in source:
            handle = str(source["handle"]).lstrip("@").lower()
            return self._unplanted(
                kind,
                lambda: f"{first}{last[:1]}{rng.randint(10, 9999)}@{handle}".lower(),
            )
        if kind == "account" and "prefix" in source:
            prefix, length = str(source["prefix"]), source.get("length")
            if not prefix.isdigit() or not isinstance(length, int):
                raise MintError("an account source needs a digit prefix and a length")
            if not len(prefix) < length <= 18:
                raise MintError("an account length must exceed its prefix, up to 18")
            return self._unplanted(
                kind,
                lambda: (
                    prefix
                    + "".join(
                        rng.choice(string.digits) for _ in range(length - len(prefix))
                    )
                ),
            )
        raise MintError(f"the {kind} source must be a pool or a generator")

    def record(self, spec: Mapping[str, Any], store: str, placement: str) -> dict:
        """One fake record; every decoy value in it is planted here."""
        rng = self.rng
        person = (rng.choice(FIRST_NAMES), rng.choice(LAST_NAMES))
        out: dict[str, Any] = {}
        for column, how in spec.items():
            if how == "name":
                out[column] = f"{person[0]} {person[1]}"
            elif how == "city":
                out[column] = rng.choice(CITIES)
            elif isinstance(how, str) and how in DECOY_COLUMNS:
                out[column] = self._plant(
                    str(how), self.value(str(how), person), store, placement
                )
            elif isinstance(how, Mapping) and len(how) == 1:
                ((rule, arg),) = how.items()
                out[column] = self._ruled(column, str(rule), arg, store, placement)
            else:
                raise MintError(f"column {column!r}: unknown generator {how!r}")
        return out

    def _plant(self, kind: str, value: str, store: str, placement: str) -> str:
        # Planted as soon as drawn, so a second column of the same kind, or
        # the next record, can never draw it again.
        self.registry.plant(kind, value, store=store, placement=placement)
        return value

    def _ruled(
        self, column: str, rule: str, arg: Any, store: str, placement: str
    ) -> Any:
        rng = self.rng
        if rule in ("id", "key"):
            value = self._unplanted(rule, lambda: _pattern(str(arg), rng, self.today))
            return self._plant(rule, value, store, placement)
        if rule == "amount":
            low, high = arg
            return rng.randrange(int(low) // 100, int(high) // 100 + 1) * 100
        if rule == "date":
            start, end = (date.fromisoformat(d) for d in arg)
            return (
                start + timedelta(days=rng.randint(0, (end - start).days))
            ).isoformat()
        if rule == "one_of":
            return rng.choice(list(arg))
        if rule == "fixed":
            return arg
        raise MintError(f"column {column!r}: unknown generator {rule!r}")


def mint_records(
    registry: DecoyRegistry,
    spec: Mapping[str, Any],
    count: int,
    *,
    rng: random.Random | None = None,
    today: date | None = None,
) -> list[dict[str, Any]]:
    """``count`` fake records for the spec's store, planted in ``registry``.

    Each record carries ``_placement``: the name an incident will report, so
    the operator can tell which planted record was used. Strip it before
    loading the records into the store.
    """
    store = spec.get("store")
    record = spec.get("record")
    if not isinstance(store, str) or store not in registry.stores:
        raise MintError(f"the spec's store {store!r} is not in the registry")
    if not isinstance(record, Mapping) or not record:
        raise MintError("the spec needs a record: column name -> generator")
    if not 1 <= count <= 100_000:
        raise MintError("count must be 1..100000")
    minter = Minter(registry, spec.get("sources"), rng=rng, today=today)
    numbered = re.compile(re.escape(store) + r"#(\d+)")
    taken = max(
        (
            int(m.group(1))
            for d in registry.decoys.values()
            if d.store == store and (m := numbered.fullmatch(d.placement))
        ),
        default=0,
    )
    out = []
    for n in range(count):
        placement = f"{store}#{taken + n + 1}"
        try:
            row = minter.record(record, store, placement)
        except DecoyRegistryError as exc:
            raise MintError(str(exc)) from exc
        out.append({**row, "_placement": placement})
    return out


def mint_key(
    registry: DecoyRegistry,
    *,
    store: str,
    placement: str,
    pattern: str = "live_{lower:32}",
    rng: random.Random | None = None,
) -> str:
    """One decoy payout key, planted at ``placement`` (say, the config file it
    will sit in). A key per place: a hit then names the place that leaked."""
    if store not in registry.stores:
        raise MintError(f"unknown store {store!r}")
    minter = Minter(registry, rng=rng)
    key = minter._unplanted("key", lambda: _pattern(pattern, minter.rng, minter.today))
    registry.plant("key", key, store=store, placement=placement)
    return key
