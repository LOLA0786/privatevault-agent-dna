"""Mint decoy records and keys, each unique to where it will be planted.

A decoy gives itself away when it differs from the real records around it:
a name from a list the real customers are not drawn from, a phone number
from a block no customer has, an ID shape no real record has, a year in the
ID that does not match the date beside it. So every value here comes from a
source the bank supplies from its own data. A mint spec names one store's
columns, in the bank's own names, and those sources::

    {
      "store": "crm-leads",
      "record": {
        "lead_id":     {"id": {"pool": ["LD-2026-004117", "..."]}},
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
        "names":    {"first": ["..."], "last": ["..."]},
        "cities":   ["..."],
        "phones":   {"pool": ["..."], "owned": true},
        "emails":   {"pool": ["..."], "owned": true},
        "upi":      {"formats": ["{first}{l}{digits:2}", "{mobile}"],
                     "handles": ["okbank"], "owned": true},
        "accounts": {"pool": ["..."], "reserved": true}
      }
    }

Sources:

* ``names`` and ``cities``: sampled from the bank's own customers, so the
  fakes' names are distributed like the real ones. Required for name and
  city columns; there is no built-in list (a public list is a filter).
* ``phones``: a ``pool`` of numbers the bank holds, or ``ranges`` of them
  (``[["+91 90000 10000", "+91 90000 10999"], ...]``). Numbers from one
  block share their first digits and stand out as a cluster: prefer numbers
  bought one at a time, or many ranges with few decoys from each.
* ``emails``: a ``pool`` of mailboxes the bank created and watches on the
  providers its customers use, or ``formats`` on ``domains`` it owns (a
  domain no customer uses gives the decoys away).
* ``upi``: a ``pool`` of UPI IDs registered through the bank's own payment
  provider, or ``formats`` on ``handles``.
* ``accounts``: a ``pool`` (unused numbers from gaps in the real series is
  best), or ``prefixes`` and a ``length``.

Contact details must be ones the bank owns, and each phone, email and UPI
source says so with ``"owned": true``: a made-up number or address can be a
real person's. An account source says ``"reserved": true`` (the series is
never issued) or names an ``exclude_file`` of live account numbers, one per
line, none of which is ever minted. Government ID formats (PAN, Aadhaar)
are not offered: a made-up one can be a real person's.

A payout key's pattern must carry at least 128 bits of randomness (the
default, ``live_{lower:32}``, carries 165): a key that can be guessed could
be tried against the simulator's key file or the registry offline.

Formats (emails and UPI IDs) use ``{first}``, ``{last}``, ``{f}``, ``{l}``
(initials), ``{digits:N}``, ``{year2}`` (two digits, 60 to 05) and
``{mobile}`` (the record's phone number). ID and key patterns use
``{digits:N}``, ``{alnum:N}``, ``{lower:N}``, ``{upper:N}`` and ``{year}``:
the year of the record's first date column, so an ID never disagrees with
its own record. IDs are better drawn from a ``pool`` of gaps in the real
sequence: a random ID beside sequential ones stands out.

Randomness comes from the operating system unless a test passes a seeded
generator: an attacker who could predict the decoys could avoid them.
"""

from __future__ import annotations

import math
import random
import re
import secrets
import string
from collections.abc import Callable, Mapping
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from agent_dna.decoys.registry import DecoyRegistry, DecoyRegistryError
from agent_dna.decoys.values import normalize

DECOY_COLUMNS = {"phone", "email", "upi", "account"}
MAX_ATTEMPTS = 1_000
MIN_KEY_BITS = 128
_ALPHABETS = {
    "digits": string.digits,
    "alnum": string.ascii_uppercase + string.digits,
    "lower": string.ascii_lowercase + string.digits,
    "upper": string.ascii_uppercase,
}
_PLACEHOLDER = re.compile(r"\{([a-z0-9]+)(?::(\d+))?\}")


class MintError(ValueError):
    """The spec is malformed, or a source has no unplanted values left."""


def _pattern(pattern: str, rng: random.Random, year: int) -> str:
    """{digits:N}, {alnum:N}, {lower:N}, {upper:N} and {year} in a pattern."""

    def fill(match: re.Match[str]) -> str:
        name, size = match.group(1), match.group(2)
        if name == "year" and size is None:
            return str(year)
        alphabet = _ALPHABETS.get(name)
        if alphabet is None or size is None or not 1 <= int(size) <= 64:
            raise MintError(f"unknown placeholder {match.group()} in {pattern!r}")
        return "".join(rng.choice(alphabet) for _ in range(int(size)))

    if pattern.count("{") != len(_PLACEHOLDER.findall(pattern)):
        raise MintError(f"malformed placeholder in {pattern!r}")
    return _PLACEHOLDER.sub(fill, pattern)


def pattern_bits(pattern: str) -> float:
    """The randomness a pattern's placeholders carry, in bits."""
    return sum(
        int(match.group(2)) * math.log2(len(_ALPHABETS[match.group(1)]))
        for match in _PLACEHOLDER.finditer(pattern)
        if match.group(1) in _ALPHABETS and match.group(2)
    )


def local_part(fmt: str, rng: random.Random, person: Mapping[str, str]) -> str:
    """An email or UPI local part in one of the bank's own formats."""

    def fill(match: re.Match[str]) -> str:
        name, size = match.group(1), match.group(2)
        if name in ("first", "last", "f", "l", "mobile") and size is None:
            value = person.get(name, "")
            if not value:
                raise MintError(f"{{{name}}} needs the record's {name} column")
            return value
        if name == "year2" and size is None:
            return f"{rng.choice([*range(60, 100), *range(0, 6)]):02d}"
        if name == "digits" and size is not None and 1 <= int(size) <= 12:
            return "".join(rng.choice(string.digits) for _ in range(int(size)))
        raise MintError(f"unknown placeholder {match.group()} in {fmt!r}")

    if fmt.count("{") != len(_PLACEHOLDER.findall(fmt)):
        raise MintError(f"malformed placeholder in {fmt!r}")
    return _PLACEHOLDER.sub(fill, fmt)


def _strings(value: Any, what: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise MintError(f"{what} must be a non-empty list")
    if not all(isinstance(v, str) and v.strip() for v in value):
        raise MintError(f"{what} must hold non-empty strings")
    return [v.strip() for v in value]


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
        self._excluded: dict[str, frozenset[str]] = {}

    # ---- drawing -------------------------------------------------------------

    def _unplanted(self, kind: str, draw: Callable[[], str | None]) -> str:
        excluded = self._excluded.get(kind, frozenset())
        for _ in range(MAX_ATTEMPTS):
            value = draw()
            if value is None:
                break
            form = normalize(kind, value)
            if (
                form is not None
                and form not in excluded
                and not self.registry.is_planted(kind, value)
            ):
                return str(value)
        raise MintError(f"no unplanted {kind} values are left in its source")

    def _pool(self, name: str, values: Any) -> Callable[[], str | None]:
        if name not in self._pools:
            remaining = _strings(values, f"the {name} pool")
            self.rng.shuffle(remaining)
            self._pools[name] = remaining
        remaining = self._pools[name]
        return lambda: remaining.pop() if remaining else None

    def _source(self, kind: str) -> Mapping[str, Any]:
        key = {
            "phone": "phones",
            "email": "emails",
            "upi": "upi",
            "account": "accounts",
        }
        source = self.sources.get(key[kind])
        if not isinstance(source, Mapping):
            raise MintError(f"the spec has no {key[kind]} source for {kind} columns")
        if kind == "account":
            self._accounts_attested(source)
        elif source.get("owned") is not True:
            raise MintError(
                f'the {key[kind]} source must say "owned": true: only {kind}s the '
                "bank holds may be planted; a made-up one can be a real person's"
            )
        return source

    def _accounts_attested(self, source: Mapping[str, Any]) -> None:
        if "account" in self._excluded:
            return
        listed = source.get("exclude_file")
        if listed is None and source.get("reserved") is not True:
            raise MintError(
                'the accounts source must say "reserved": true (the series is '
                "never issued) or name an exclude_file of live account numbers"
            )
        live: set[str] = set()
        if listed is not None:
            try:
                lines = Path(str(listed)).read_text(encoding="utf-8").splitlines()
            except OSError as exc:
                raise MintError(f"cannot read exclude_file: {exc.strerror}") from exc
            for line in lines:
                form = normalize("account", line) if line.strip() else None
                if form is not None:
                    live.add(form)
        self._excluded["account"] = frozenset(live)

    def value(self, kind: str, person: Mapping[str, str]) -> str:
        source = self._source(kind)
        if "pool" in source:
            return self._unplanted(kind, self._pool(kind, source["pool"]))
        if kind == "phone" and ("ranges" in source or "range" in source):
            return self._unplanted(kind, self._phone_draw(source))
        if kind in ("email", "upi") and "formats" in source:
            return self._unplanted(kind, self._formatted_draw(kind, source, person))
        if kind == "account" and "prefixes" in source:
            return self._unplanted(kind, self._account_draw(source))
        raise MintError(f"the {kind} source must be a pool or a generator")

    def _phone_draw(self, source: Mapping[str, Any]) -> Callable[[], str]:
        rng = self.rng
        bounds = []
        for pair in source.get("ranges") or [source.get("range")]:
            if not isinstance(pair, list) or len(pair) != 2:
                raise MintError("each phone range is [low, high]")
            low, high = (normalize("phone", v) for v in pair)
            if low is None or high is None or int(low) > int(high):
                raise MintError("a phone range must be two numbers, low to high")
            bounds.append((int(low), int(high)))
        weights = [high - low + 1 for low, high in bounds]

        def draw() -> str:
            low, high = rng.choices(bounds, weights=weights)[0]
            return str(rng.randint(low, high))

        return draw

    def _formatted_draw(
        self, kind: str, source: Mapping[str, Any], person: Mapping[str, str]
    ) -> Callable[[], str]:
        rng = self.rng
        formats = _strings(source["formats"], f"the {kind} formats")
        where = "domains" if kind == "email" else "handles"
        places = [p.lstrip("@").lower() for p in _strings(source.get(where), where)]
        return lambda: (
            local_part(rng.choice(formats), rng, person).lower()
            + "@"
            + rng.choice(places)
        )

    def _account_draw(self, source: Mapping[str, Any]) -> Callable[[], str]:
        rng = self.rng
        prefixes = _strings(source["prefixes"], "the account prefixes")
        length = source.get("length")
        if not all(p.isdigit() for p in prefixes) or not isinstance(length, int):
            raise MintError("an account source needs digit prefixes and a length")
        if not all(len(p) < length <= 18 for p in prefixes):
            raise MintError("an account length must exceed its prefixes, up to 18")

        def draw() -> str:
            prefix = rng.choice(prefixes)
            return prefix + "".join(
                rng.choice(string.digits) for _ in range(length - len(prefix))
            )

        return draw

    # ---- records ---------------------------------------------------------------

    def _person(self) -> dict[str, str]:
        names = self.sources.get("names")
        if not isinstance(names, Mapping):
            raise MintError(
                "name columns need sources.names: first and last names sampled "
                "from the bank's own customers"
            )
        first = self.rng.choice(_strings(names.get("first"), "names.first"))
        last = self.rng.choice(_strings(names.get("last"), "names.last"))
        return {
            "name": f"{first} {last}",
            "first": first.lower(),
            "last": last.lower(),
            "f": first[:1].lower(),
            "l": last[:1].lower(),
        }

    def _dates(self, spec: Mapping[str, Any]) -> dict[str, str]:
        dated: dict[str, str] = {}
        for column, how in spec.items():
            if isinstance(how, Mapping) and set(how) == {"date"}:
                start, end = (date.fromisoformat(d) for d in how["date"])
                if end < start:
                    raise MintError(f"column {column!r}: the dates run backwards")
                day = start + timedelta(days=self.rng.randint(0, (end - start).days))
                dated[column] = day.isoformat()
        return dated

    def record(self, spec: Mapping[str, Any], store: str, placement: str) -> dict:
        """One fake record; every decoy value in it is planted here."""
        formats = {
            kind
            for kind, key in (("email", "emails"), ("upi", "upi"))
            if "formats" in (self.sources.get(key) or {})
        }
        uses_names = any(
            isinstance(how, str) and (how == "name" or how in formats)
            for how in spec.values()
        )
        person: dict[str, str] = self._person() if uses_names else {}
        # Dates first: {year} in an ID is the year of the record's own date.
        out: dict[str, Any] = self._dates(spec)
        year = int(next(iter(out.values()))[:4]) if out else self.today.year
        # A phone column next: a UPI format may use {mobile}.
        for column, how in spec.items():
            if how == "phone" and "mobile" not in person:
                out[column] = self._plant(
                    "phone", self.value("phone", person), store, placement
                )
                person["mobile"] = re.sub(r"\D", "", out[column])[-10:]
        for column, how in spec.items():
            if column not in out:
                out[column] = self._column(column, how, person, store, placement, year)
        return {column: out[column] for column in spec}

    def _column(
        self,
        column: str,
        how: Any,
        person: Mapping[str, str],
        store: str,
        placement: str,
        year: int,
    ) -> Any:
        if how == "name":
            return person["name"]
        if how == "city":
            return self.rng.choice(
                _strings(self.sources.get("cities"), "sources.cities")
            )
        if isinstance(how, str) and how in DECOY_COLUMNS:
            return self._plant(how, self.value(how, person), store, placement)
        if isinstance(how, Mapping) and len(how) == 1:
            ((rule, arg),) = how.items()
            return self._ruled(column, str(rule), arg, store, placement, year)
        raise MintError(f"column {column!r}: unknown generator {how!r}")

    def _plant(self, kind: str, value: str, store: str, placement: str) -> str:
        # Planted as soon as drawn, so a second column of the same kind, or
        # the next record, can never draw it again.
        self.registry.plant(kind, value, store=store, placement=placement)
        return value

    def _ruled(
        self, column: str, rule: str, arg: Any, store: str, placement: str, year: int
    ) -> Any:
        rng = self.rng
        if rule in ("id", "key"):
            if isinstance(arg, Mapping) and set(arg) == {"pool"}:
                draw = self._pool(f"{column} ids", arg["pool"])
            elif isinstance(arg, str):
                draw = lambda: _pattern(arg, rng, year)  # noqa: E731
            else:
                raise MintError(f"column {column!r}: an id is a pattern or a pool")
            return self._plant(rule, self._unplanted(rule, draw), store, placement)
        if rule == "amount":
            low, high = arg
            return rng.randrange(int(low) // 100, int(high) // 100 + 1) * 100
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
    bits = pattern_bits(pattern)
    if bits < MIN_KEY_BITS:
        raise MintError(
            f"a payout key needs at least {MIN_KEY_BITS} bits of randomness; "
            f"{pattern!r} has {bits:.0f}"
        )
    minter = Minter(registry, rng=rng)
    key = minter._unplanted(
        "key", lambda: _pattern(pattern, minter.rng, minter.today.year)
    )
    registry.plant("key", key, store=store, placement=placement)
    return key
