"""Other companies whose agents come to our gate (ADR 0087).

The company where something happens has the last word. Its gate has a file of its own,
``PV_GUESTS_FILE``: which companies may come, with the keys that sign their permits, until when
that was agreed, and what each may order here. A permit says what the server of another company
has allowed. This file says what we allow, and both have to agree. So when that server is in the
wrong hands, it gets in with nothing that was not agreed before.

    {
      "spec": "pv-guests/0.1",
      "house": "bank.example",
      "guests": {
        "soc-vendor.example": {
          "trust_bundle": "soc-vendor.json",
          "until": "2027-06-30T18:30:00Z",
          "revocations": {"url": "https://pv.soc-vendor.example/v1/revocations",
                          "api_key_file": "soc-vendor.key"},
          "may": [
            {
              "action": "endpoint.isolate",
              "operation": "POST /api/machines/{computer}/isolate",
              "where": {"computer": {"pattern": "[0-9a-f]{40}", "not": ["c4c4..."]}},
              "resource": "machine:{computer}",
              "parameters_schema": {
                "type": "object",
                "properties": {"Comment": {"type": "string"}},
                "additionalProperties": false
              },
              "once": false
            }
          ]
        }
      }
    }

``action`` and ``resource`` are what a person signs for. They come from the same entry as the
address (``agent_dna.operation_path``), and one action has one address, so that a yes for one
thing cannot be sent to another.

``once`` says what may happen only once in this house, whoever asks: ``"release of container
{container}"``, or with a field of the body ``"change of order {body.order_id}"``. Two companies
that name the same thing get in once together. ``false`` means as often as they like, and has to
be said.

``headers``, when it is there, names those of the guest that go on to the system behind the gate.
Others are taken off, except for the plain ones: that system trusts what comes from the gate, and
``X-User: admin`` was never agreed.

The house can have itself in the list, for its own agents. Its own server then is believed no
more than any other. Payments are not for this file: their limits, bills and totals are not
here yet.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator  # type: ignore[import-untyped]
from jsonschema.exceptions import SchemaError  # type: ignore[import-untyped]

from agent_dna.authority_v01 import (
    AuthorityFormatError,
    _parse_timestamp,
    sha256_digest,
    strict_json_loads,
    validate_trust_bundle,
)
from agent_dna.money import MoneyError, every_field_named, has_field
from agent_dna.operation_path import (
    OPERATION,
    OperationPath,
    OperationPathError,
    fill,
    parse_operation_path,
    parts_of,
    without_zeros_in_front,
)
from agent_dna.revocation_list import RevocationListCache

from .transactions import MAX_KEY_LENGTH, TransactionKeyError, extract_transaction_key

GUESTS_ENV = "PV_GUESTS_FILE"
GUESTS_SPEC = "pv-guests/0.1"
SIGNER_USAGE = "execution_authorization_signer"

RECEIVER_ORDER_NOT_AGREED = "RECEIVER_ORDER_NOT_AGREED"
RECEIVER_ORDER_AMBIGUOUS = "RECEIVER_ORDER_AMBIGUOUS"
RECEIVER_GUEST_ENDED = "RECEIVER_GUEST_ENDED"

_ORDER = {"action", "operation", "resource", "parameters_schema", "once"}
_HEADER = re.compile(r"(?!x-pv-|content-)[a-z0-9-]{1,64}")


class GuestsFileError(ValueError):
    """The file of the guests is not clear. The gate does not start."""


class NotAgreedError(Exception):
    """A real permit, for something that this house has not agreed to."""

    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(detail)
        self.reason_code, self.detail = reason_code, detail


def _company(name: Any, where: str) -> str:
    """As in its trust bundle. In the ledger it stands before the ID of a permit, with a slash,
    and in an order after the name of an agent, with an @."""
    if (
        not isinstance(name, str)
        or not 0 < len(name) <= 200
        or not name.isprintable()
        or name != name.strip()
        or set("/@") & set(name)
    ):
        raise GuestsFileError(
            f"{where}: {name!r} is no name of a company, without '/' and '@'"
        )
    return name


def _only(said: Any, needed: set[str], allowed: set[str], where: str) -> dict[str, Any]:
    if not isinstance(said, Mapping):
        raise GuestsFileError(f"{where} is an object")
    missing, unknown = sorted(needed - set(said)), sorted(set(said) - needed - allowed)
    if missing or unknown:
        what = [f"{', '.join(missing)} missing"] if missing else []
        what += [f"{', '.join(unknown)} unknown"] if unknown else []
        raise GuestsFileError(f"{where}: {'; '.join(what)}")
    return dict(said)


def _in_ascii(body: bytes, name: str) -> str:
    """An ID in the body. To some databases an O with an accent is an O."""
    field = name.removeprefix("body.")
    said = unicodedata.normalize("NFKC", extract_transaction_key(body, field))
    if not said.isascii():
        raise TransactionKeyError(f"{field!r} has more than ASCII in it")
    return said


@dataclass(frozen=True)
class Once:
    """What may happen only once in this house."""

    text: str

    def key(self, values: Mapping[str, str], body: bytes) -> str:
        """Written one way, so that ``po  0077`` and ``PO 77`` are the same. Many systems find
        one order under both."""
        found = {
            name: without_zeros_in_front(values.get(name) or _in_ascii(body, name))
            for name in parts_of(self.text)
        }
        key = " ".join(fill(self.text, found).split()).upper()
        if len(key) > MAX_KEY_LENGTH:
            raise TransactionKeyError(
                f"what may happen once has more than {MAX_KEY_LENGTH} characters"
            )
        return key


@dataclass(frozen=True)
class Order:
    """One entry of what a company may order here."""

    company: str
    action: str
    path: OperationPath
    body: Draft202012Validator
    once: Once | None
    headers: frozenset[str]

    def names(self, operation: str, parameters: Any) -> dict[str, Any]:
        """What a permit for this address has to say, and what a person signs for."""
        return {
            "subject_principal": f"agent@{self.company}",
            "action": self.action,
            "resource": self.path.named(operation),
            "parameters": parameters,
        }

    def what_once(self, operation: str, body: bytes) -> str | None:
        if self.once is None:
            return None
        return self.once.key(self.path.read(operation)[0], body)

    def why_not(self, action: Mapping[str, Any], operation: str) -> str | None:
        """The first thing that differs from this entry, or None when it covers the order."""
        differs = self.path.mismatch(operation, action.get("resource"))
        if differs is not None:
            return differs
        if action.get("action") != self.action:
            return f"action {action.get('action')!r} is not {self.action!r}"
        # Otherwise one company could send what people have signed for the agent of another.
        agent = action.get("subject_principal")
        if not str(agent).endswith(f"@{self.company}"):
            return f"subject_principal {agent!r} is no agent@{self.company}"
        wrong = next(self.body.iter_errors(action.get("parameters")), None)
        return None if wrong is None else f"parameters: {wrong.message}"


@dataclass(frozen=True)
class StopList:
    """Where a company says which of its agents and permits are stopped."""

    url: str
    api_key_file: Path
    ca_file: Path | None


@dataclass(frozen=True)
class Guest:
    company: str
    keys: Mapping[str, Mapping[str, Any]]
    bundle_digest: str
    until: datetime | None  # None: our own agents
    may: tuple[Order, ...]
    stop_list: StopList | None
    revocations: RevocationListCache | None


@dataclass(frozen=True)
class Agreed:
    """What else holds for an order that is in the file."""

    once: str | None
    headers: frozenset[str]


@dataclass(frozen=True)
class Guests:
    house: str
    companies: Mapping[str, Guest]
    digest: str

    def summary(self) -> list[str]:
        """What the gate says when it starts. ``pv guests show`` says the same."""
        lines = [
            f"house                {self.house}",
            f"guests file digest   {self.digest}",
        ]
        for guest in self.companies.values():
            end = (
                "no end"
                if guest.until is None
                else f"until {guest.until:%Y-%m-%d %H:%M} UTC"
            )
            stops = "nowhere, so what it has stopped gets in until it expires"
            if guest.stop_list is not None:
                stops = guest.stop_list.url
            lines.append(f"{guest.company:<20} {end}; its stopped agents: {stops}")
            for order in guest.may:
                once = (
                    "as often as it likes"
                    if order.once is None
                    else f"once: {order.once.text}"
                )
                names = ", ".join(sorted(order.headers))
                headers = f"; headers {names}" if names else ""
                lines.append(
                    f"  {order.action}  {order.path.operation}  {once}{headers}"
                )
        return lines

    def agreed(self, permit: Mapping[str, Any], body: bytes, now: datetime) -> Agreed:
        """Raises NotAgreedError, or says what else holds.

        The answer goes to whoever sent the order, and does not say why. ``pv guests try``
        does, for whoever has the file."""
        guest = self.companies[permit["organisation_id"]]
        if guest.until is not None and now >= guest.until:
            raise NotAgreedError(
                RECEIVER_GUEST_ENDED,
                f"what {self.house} had agreed with {guest.company} ended at {guest.until}",
            )
        action, operation = permit["action"], permit["dispatch"]["operation"]
        fits = [one for one in guest.may if one.why_not(action, operation) is None]
        if not fits:
            raise NotAgreedError(
                RECEIVER_ORDER_NOT_AGREED,
                f"{self.house} has not agreed to this order with {guest.company}",
            )
        if len(fits) > 1:
            raise NotAgreedError(
                RECEIVER_ORDER_AMBIGUOUS,
                f"{len(fits)} entries of {self.house} cover this order of {guest.company}, "
                "and it is not clear which one counts",
            )
        return Agreed(fits[0].what_once(operation, body), fits[0].headers)


def _schema(said: Any, where: str) -> Draft202012Validator:
    if not isinstance(said, Mapping) or said.get("type") != "object":
        raise GuestsFileError(f'{where} is a JSON Schema with "type": "object"')
    try:
        Draft202012Validator.check_schema(said)
        # JSON Schema lets in a field that is not named, and nobody sees it.
        every_field_named(said, where, "an order of a guest")
    except SchemaError as exc:
        raise GuestsFileError(f"{where}: {exc.message}") from exc
    except MoneyError as exc:
        raise GuestsFileError(str(exc)) from exc
    return Draft202012Validator(dict(said))


def _once(
    said: Any, varies: list[str], schema: Mapping[str, Any], where: str
) -> Once | None:
    if said is False:
        return None
    if not isinstance(said, str) or not parts_of(said):
        raise GuestsFileError(
            f'{where} says what may happen only once, such as "release of container '
            '{container}", or false'
        )
    for name in parts_of(said):
        if name in varies:
            continue
        kind, _, field = name.partition(".")
        if kind != "body" or not all(field.split(".")):
            raise GuestsFileError(
                f"{where}: {{{name}}} is no part of the address, and a field of the body "
                "is written {body.field}"
            )
        try:
            has_field(schema, field, where)
        except MoneyError as exc:
            raise GuestsFileError(str(exc)) from exc
    return Once(said)


def _headers(said: Any, where: str) -> frozenset[str]:
    if not isinstance(said, list) or not all(
        isinstance(name, str) and _HEADER.fullmatch(name.lower()) for name in said
    ):
        raise GuestsFileError(
            f"{where} lists names of headers, not X-PV-... and Content-...: those are "
            "the gate's own"
        )
    return frozenset(name.lower() for name in said)


def _order(company: str, said: Any, where: str) -> Order:
    entry = _only(said, _ORDER, {"where", "headers"}, where)
    for name in ("action", "operation"):
        if not isinstance(entry[name], str) or not entry[name].strip():
            raise GuestsFileError(f"{where}.{name} is a text")
    if not OPERATION.fullmatch(entry["operation"]):
        raise GuestsFileError(f"{where}.operation is METHOD /path")
    try:
        path = parse_operation_path(
            entry["operation"], entry.get("where", {}), entry["resource"], where
        )
    except OperationPathError as exc:
        raise GuestsFileError(str(exc)) from exc
    schema = entry["parameters_schema"]
    return Order(
        company,
        entry["action"],
        path,
        _schema(schema, f"{where}.parameters_schema"),
        _once(entry["once"], parts_of(entry["operation"]), schema, f"{where}.once"),
        _headers(entry.get("headers", []), f"{where}.headers"),
    )


def _may(company: str, said: Any, where: str) -> tuple[Order, ...]:
    if not isinstance(said, list) or not said:
        raise GuestsFileError(f"{where} lists at least one order")
    orders = tuple(
        _order(company, one, f"{where}[{at}]") for at, one in enumerate(said)
    )
    address: dict[str, tuple[str, str]] = {}
    for order in orders:
        mine = (order.path.operation, order.path.resource)
        if address.setdefault(order.action, mine) != mine:
            raise GuestsFileError(
                f"{where}: {order.action!r} has two addresses. What a person signs for has "
                "one, so give the other one another name"
            )
    return orders


def _read(path: Path, where: str) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise GuestsFileError(f"{where}: cannot read {path}: {exc.strerror}") from exc


def _bundle(
    path: Path, company: str, where: str
) -> tuple[Mapping[str, Mapping[str, Any]], dict[str, Any]]:
    try:
        bundle = strict_json_loads(_read(path, where))
        keys = validate_trust_bundle(bundle)
    except AuthorityFormatError as exc:
        raise GuestsFileError(f"{where}: {exc}") from exc
    if bundle["organisation_id"] != company:
        raise GuestsFileError(
            f"{where}: {path.name} is of {bundle['organisation_id']!r}"
        )
    if not any(SIGNER_USAGE in key["usages"] for key in keys.values()):
        raise GuestsFileError(f"{where}: {path.name} has no {SIGNER_USAGE} key")
    return keys, bundle


def _stop_list(said: Any, folder: Path, where: str) -> StopList:
    entry = _only(said, {"url", "api_key_file"}, {"ca_file"}, where)
    if not all(isinstance(text, str) and text for text in entry.values()):
        raise GuestsFileError(f"{where} has texts only")
    if urlsplit(entry["url"]).scheme not in {"https", "http"}:
        raise GuestsFileError(f"{where}.url is https://...")
    files = [
        folder / entry[name] for name in ("api_key_file", "ca_file") if name in entry
    ]
    for file in files:
        _read(file, where)
    return StopList(entry["url"], files[0], files[1] if len(files) > 1 else None)


def _until(said: Any, company: str, house: str, where: str) -> datetime | None:
    if said is None:
        if company == house:
            return None
        raise GuestsFileError(
            f'{where}: "until" says when the agreement with {company} ends'
        )
    try:
        return _parse_timestamp(said, f"{where}.until")
    except AuthorityFormatError as exc:
        raise GuestsFileError(str(exc)) from exc


def _guest(company: str, said: Any, folder: Path, house: str) -> Guest:
    where = f"guests.{_company(company, 'guests')}"
    entry = _only(said, {"trust_bundle", "may"}, {"until", "revocations"}, where)
    if not isinstance(entry["trust_bundle"], str) or not entry["trust_bundle"]:
        raise GuestsFileError(f"{where}.trust_bundle names a file")
    keys, bundle = _bundle(folder / entry["trust_bundle"], company, where)
    stop_list = (
        _stop_list(entry["revocations"], folder, f"{where}.revocations")
        if "revocations" in entry
        else None
    )
    return Guest(
        company=company,
        keys=keys,
        bundle_digest=sha256_digest(bundle),
        until=_until(entry.get("until"), company, house, where),
        may=_may(company, entry["may"], f"{where}.may"),
        stop_list=stop_list,
        revocations=None if stop_list is None else RevocationListCache(bundle),
    )


def load_guests(path: str | Path) -> Guests:
    """Files that it names are looked for next to it."""
    file = Path(path)
    try:
        document = strict_json_loads(_read(file, file.name))
    except AuthorityFormatError as exc:
        raise GuestsFileError(f"{file.name}: {exc}") from exc
    said = _only(document, {"spec", "house", "guests"}, set(), file.name)
    if said["spec"] != GUESTS_SPEC:
        raise GuestsFileError(f"{file.name}: spec is {GUESTS_SPEC!r}")
    house = _company(said["house"], f"{file.name}: house")
    if not isinstance(said["guests"], Mapping) or not said["guests"]:
        raise GuestsFileError(f"{file.name}: guests has at least one company")
    companies = {
        name: _guest(name, one, file.parent, house)
        for name, one in said["guests"].items()
    }
    whose: dict[str, str] = {}
    for guest in companies.values():
        for key in guest.keys.values():
            other = whose.setdefault(key["public_key"], guest.company)
            if other != guest.company:
                raise GuestsFileError(
                    f"{file.name}: {other} and {guest.company} have the same key, so "
                    "nobody can say whose permit it is"
                )
    # The keys as well, which stand in files of their own.
    keys = {guest.company: guest.bundle_digest for guest in companies.values()}
    return Guests(house, companies, sha256_digest({"file": document, "keys": keys}))
