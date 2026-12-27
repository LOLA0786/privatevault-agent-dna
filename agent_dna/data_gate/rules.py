"""``PV_DATA_FILE``: which fields there are, who may have them, and how much (ADR 0080).

    {"spec": "pv-data/0.1",
     "answer_after_ms": 1000,
     "kinds": {"customer": {
       "operation": "POST /v1/customer",
       "read": "https://crm.internal/customers/{id}",
       "token_file": "/run/secrets/crm-token",
       "id": {"name": "customer_id", "pattern": "C-[0-9]{1,9}"},
       "fields": {
         "name": {"is": "text", "most": 80},
         "address": {"is": "text", "most": 200, "at": "contact.address"},
         "phone": {"is": "digits", "most": 15},
         "date_of_birth": {"is": "date", "ask": "always"},
         "is_adult": {"is": "at_least_years", "years": 18, "of": "date_of_birth",
                      "text_may_follow": true},
         "pan": {"is": "text", "most": 10, "pattern": "[A-Z]{5}[0-9]{4}[A-Z]",
                 "ask": "always"}},
       "same_person_by": ["pan"],
       "never_together": [["date_of_birth", "pan"], ["name", "phone", "pan"]],
       "outside": {"most_fields": 4, "never_together": [["date_of_birth", "phone"]]}}},
     "receivers": {
       "swift-couriers": {"company": "other", "agents": ["swift-1", "swift-2"],
         "presenters": ["sha256:<64 hex>"],
         "may_have": {"customer": {"fields": ["name", "address"], "most_fields": 2,
           "most_people_a_day": 200, "most_people_a_year": 20000}}},
       "support": {"company": "ours", "model": "the provider of its AI model",
         "agents": ["support-agent"], "presenters": ["sha256:<64 hex>"],
         "may_have": {"customer": {"fields": ["name", "is_adult"], "most_fields": 2,
           "most_people_a_day": 500, "most_people_a_year": 50000}}}}}

- ``at``: where the field is in the database's record; its own name if not given.
- ``ask``: ``"always"`` when each request for it needs a person's signature.
- ``text_may_follow``: after reading it, our agent may still write without a person.
- ``same_person_by``: two records with the same value there are one person.
- ``never_together``: two or more fields that one receiver never has of one person.
- ``outside``: the same for everybody outside our company taken together.
- ``model``: who runs the AI model that reads along with our agent, or null for nobody. With
  one, what the agent reads counts as outside too.
- ``was``: earlier names of a receiver. What it had under them still counts.

Read once at start-up. Anything that would leave a field or a receiver without a limit
refuses to start.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agent_dna.authority_v01 import strict_json_loads
from agent_dna.channels import hidden_character
from agent_dna.identity import fold_agent_id

DATA_SPEC = "pv-data/0.1"
TEXT, DIGITS, DATE, YES_NO, YEARS = "text", "digits", "date", "yes_no", "at_least_years"
OURS, OTHER = "ours", "other"

_NAME = re.compile(r"[a-z][a-z0-9_]{0,39}")
_RECEIVER = re.compile(r"[a-z0-9][a-z0-9-]{1,62}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_OPERATION = re.compile(r"POST /[A-Za-z0-9._~/-]*")
_BY_KIND = {
    TEXT: {"most", "pattern"},
    DIGITS: {"most"},
    DATE: set(),
    YES_NO: set(),
    YEARS: {"years", "of"},
}


class DataFileError(ValueError):
    """``PV_DATA_FILE`` cannot be used. The gate does not start."""


def _object(value: Any, where: str, needed: Collection[str], may: Collection[str] = ()):
    if not isinstance(value, dict) or not value:
        raise DataFileError(f"{where} is an object")
    missing, extra = set(needed) - set(value), set(value) - set(needed) - set(may)
    if missing or extra:
        raise DataFileError(
            f"{where}: "
            + "; ".join(
                f"{word} {', '.join(sorted(names))}"
                for word, names in (("missing", missing), ("unknown", extra))
                if names
            )
        )
    return value


def _names(value: Any, where: str, known: Collection[str], least: int = 1) -> list[str]:
    if (
        not isinstance(value, list)
        or len(value) < least
        or not all(isinstance(name, str) and name in known for name in value)
        or len(set(value)) != len(value)
    ):
        raise DataFileError(
            f"{where} lists {least} or more of: {', '.join(sorted(known))}"
        )
    return value


def _whole(value: Any, least: int, most: int, where: str) -> int:
    if type(value) is not int or not least <= value <= most:
        raise DataFileError(f"{where} is a whole number from {least} to {most}")
    return value


def _pattern(value: Any, where: str) -> re.Pattern[str]:
    try:
        return re.compile(value)
    except (TypeError, re.error) as exc:
        raise DataFileError(f"{where} is not a pattern: {exc}") from exc


def _place(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, str) or not all(value.split(".")):
        raise DataFileError(f"{where} is a name such as contact.address")
    return tuple(value.split("."))


@dataclass(frozen=True)
class Field:
    name: str
    kind: str
    at: tuple[str, ...]
    most: int = 0
    pattern: re.Pattern[str] | None = None
    years: int = 0
    of: str = ""
    signed: bool = False
    text_may_follow: bool = False

    def read(self, record: Any, today: date) -> str | bool | None:
        """The value, if there is one and it is what the file says. A number's digits may
        come as a JSON number."""
        value = value_at(record, self.at)
        if self.kind == YES_NO:
            return value if isinstance(value, bool) else None
        if self.kind == DIGITS and type(value) is int:
            value = str(value)
        if not isinstance(value, str) or not value.strip():
            return None
        if self.kind in (DATE, YEARS):
            return self._of_date(value, today)
        if len(value) > self.most:
            return None
        if self.kind == DIGITS:
            return value if value.isascii() and value.isdigit() else None
        if self.pattern is not None and not self.pattern.fullmatch(value):
            return None
        surrogate = any("\ud800" <= ch <= "\udfff" for ch in value)
        return None if surrogate or hidden_character(value) else value

    def _of_date(self, value: str, today: date) -> str | bool | None:
        try:
            born = date.fromisoformat(value) if len(value) == 10 else None
        except ValueError:
            return None
        if born is None:
            return None
        if self.kind == DATE:
            return value
        passed = today.year - born.year - ((today.month, today.day) < _md(born))
        return passed >= self.years


def _md(day: date) -> tuple[int, int]:
    return day.month, day.day


def value_at(record: Any, place: tuple[str, ...]) -> Any:
    for step in place:
        if not isinstance(record, dict):
            return None
        record = record.get(step)
    return record


Together = tuple[frozenset[str], ...]


@dataclass(frozen=True)
class Kind:
    """One kind of person, and where the records are."""

    name: str
    path: str  # of the permit's operation, POST
    read: str
    token_file: Path | None
    ca_file: Path | None
    id_name: str
    id_at: tuple[str, ...]
    id_pattern: re.Pattern[str]
    fields: Mapping[str, Field]
    same_person_by: tuple[str, ...]
    never_together: Together
    most_outside: int
    never_together_outside: Together


@dataclass(frozen=True)
class Share:
    """What one receiver may have about one kind of person."""

    fields: frozenset[str]
    most_fields: int
    most_people_a_day: int
    most_people_a_year: int


@dataclass(frozen=True)
class Receiver:
    """Whoever shares what it knows: a company with all of its agents, or those of our
    agents that talk with each other."""

    name: str
    ours: bool
    model: str | None
    agents: tuple[str, ...]
    presenters: frozenset[str]
    may_have: Mapping[str, Share]
    was: tuple[str, ...] = ()

    @property
    def outside(self) -> bool:
        return not self.ours or self.model is not None


@dataclass(frozen=True)
class DataRules:
    kinds: Mapping[str, Kind]
    receivers: Mapping[str, Receiver]
    answer_after: float
    digest: str

    def receiver_of(self, agent_id: str) -> Receiver | None:
        name = fold_agent_id(agent_id)
        return next((r for r in self.receivers.values() if name in r.agents), None)

    def kind_at(self, path: str) -> Kind | None:
        return next((k for k in self.kinds.values() if k.path == path), None)

    @property
    def text_is_held(self) -> bool:
        """Whether an agent of ours can read something after which its words are held."""
        return any(
            not self.kinds[kind].fields[name].text_may_follow
            for receiver in self.receivers.values()
            if receiver.ours
            for kind, share in receiver.may_have.items()
            for name in share.fields
        )


def _field(name: str, entry: Any, where: str) -> Field:
    if not _NAME.fullmatch(name):
        raise DataFileError(f"{where}: a field is written like_this")
    kind = entry.get("is") if isinstance(entry, dict) else None
    if kind not in _BY_KIND:
        raise DataFileError(f"{where}.is is one of {', '.join(sorted(_BY_KIND))}")
    needed = {"is"} | (_BY_KIND[kind] - {"pattern"})
    may = {"at", "ask", "text_may_follow"} | (_BY_KIND[kind] & {"pattern"})
    _object(entry, where, needed, may - ({"at"} if kind == YEARS else set()))
    if entry.get("ask", "always") != "always":
        raise DataFileError(f'{where}.ask is "always", or left out')
    follow = entry.get("text_may_follow", False)
    if type(follow) is not bool:
        raise DataFileError(f"{where}.text_may_follow is true or false")
    return Field(
        name=name,
        kind=kind,
        at=_place(entry.get("at", name), f"{where}.at"),
        most=_whole(entry["most"], 1, 500, f"{where}.most") if "most" in entry else 0,
        pattern=_pattern(entry["pattern"], f"{where}.pattern")
        if "pattern" in entry
        else None,
        years=_whole(entry["years"], 1, 120, f"{where}.years") if kind == YEARS else 0,
        of=entry["of"] if kind == YEARS else "",
        signed="ask" in entry,
        text_may_follow=follow,
    )


def _fields(value: Any, where: str) -> dict[str, Field]:
    if not isinstance(value, dict) or not value:
        raise DataFileError(f"{where} names at least one field")
    fields = {name: _field(name, e, f"{where}.{name}") for name, e in value.items()}
    for name, one in fields.items():
        if one.kind == YEARS:
            date_field = fields.get(one.of)
            if date_field is None or date_field.kind != DATE:
                raise DataFileError(f"{where}.{name}.of names a date field")
            fields[name] = Field(**{**vars(one), "at": date_field.at})
    return fields


def _together(value: Any, fields: Collection[str], where: str) -> Together:
    if not isinstance(value, list):
        raise DataFileError(f"{where} is a list of lists")
    return tuple(frozenset(_names(one, where, fields, least=2)) for one in value)


def _url(value: Any, where: str) -> str:
    parts = urlsplit(value) if isinstance(value, str) else urlsplit("")
    nearby = parts.hostname in ("127.0.0.1", "::1", "localhost")
    if (
        parts.scheme not in (("https", "http") if nearby else ("https",))
        or not parts.hostname
        or "@" in parts.netloc
        or parts.query
        or parts.fragment
        or parts.path.split("/").count("{id}") != 1
        or value.count("{") != 1
    ):
        raise DataFileError(
            f"{where} is https://host/path/{{id}} (http only to this same computer)"
        )
    return str(value)


def _kind(name: str, entry: Any) -> Kind:
    where = f"kinds.{name}"
    if not _NAME.fullmatch(name):
        raise DataFileError(f"{where}: a kind is written like_this")
    _object(
        entry,
        where,
        {"operation", "read", "id", "fields", "never_together", "outside"},
        {"token_file", "ca_file", "same_person_by"},
    )
    if not isinstance(entry["operation"], str) or not _OPERATION.fullmatch(
        entry["operation"]
    ):
        raise DataFileError(f"{where}.operation is POST /path, as in the permits")
    said = _object(entry["id"], f"{where}.id", {"name", "pattern"}, {"at"})
    id_name = said["name"]
    if not isinstance(id_name, str) or not id_name or id_name == "fields":
        raise DataFileError(f"{where}.id.name is the request's field with the number")
    fields = _fields(entry["fields"], f"{where}.fields")
    outside = _object(
        entry["outside"], f"{where}.outside", {"most_fields"}, {"never_together"}
    )
    same = entry.get("same_person_by")
    links = _names(same, f"{where}.same_person_by", fields) if same is not None else []
    if any(fields[link].kind not in (TEXT, DIGITS) for link in links):
        raise DataFileError(
            f"{where}.same_person_by: a number that only one person has"
        )
    return Kind(
        name=name,
        path=entry["operation"].split(" ", 1)[1],
        read=_url(entry["read"], f"{where}.read"),
        token_file=_file(entry, "token_file", where),
        ca_file=_file(entry, "ca_file", where),
        id_name=id_name,
        id_at=_place(said.get("at", id_name), f"{where}.id.at"),
        id_pattern=_pattern(said["pattern"], f"{where}.id.pattern"),
        fields=fields,
        same_person_by=tuple(links),
        never_together=_together(
            entry["never_together"], fields, f"{where}.never_together"
        ),
        most_outside=_whole(
            outside["most_fields"], 0, len(fields), f"{where}.outside.most_fields"
        ),
        never_together_outside=_together(
            outside.get("never_together", []), fields, f"{where}.outside.never_together"
        ),
    )


def _file(entry: Mapping[str, Any], key: str, where: str) -> Path | None:
    if key not in entry:
        return None
    if not isinstance(entry[key], str) or not Path(entry[key]).is_file():
        raise DataFileError(f"{where}.{key}: {entry[key]!r} is not a file")
    return Path(entry[key])


def _share(entry: Any, kind: Kind, where: str) -> Share:
    limits = ("most_fields", "most_people_a_day", "most_people_a_year")
    _object(entry, where, {"fields", *limits})
    fields = _names(entry["fields"], f"{where}.fields", kind.fields)
    dates = [kind.fields[f].of for f in fields if kind.fields[f].kind == YEARS]
    if len(set(dates)) != len(dates):
        raise DataFileError(
            f"{where}.fields: two at_least_years of one date narrow it down; one is "
            "enough for one receiver"
        )
    a_day = _whole(entry[limits[1]], 1, 1_000_000, f"{where}.{limits[1]}")
    a_year = _whole(entry[limits[2]], 1, 10_000_000, f"{where}.{limits[2]}")
    if a_year < a_day:
        raise DataFileError(f"{where}: {limits[2]} is less than {limits[1]}")
    return Share(
        frozenset(fields),
        _whole(entry[limits[0]], 1, len(fields), f"{where}.{limits[0]}"),
        a_day,
        a_year,
    )


def _receiver(name: str, entry: Any, kinds: Mapping[str, Kind]) -> Receiver:
    where = f"receivers.{name}"
    if not _RECEIVER.fullmatch(name):
        raise DataFileError(f"{where}: a receiver is written like-this")
    company = entry.get("company") if isinstance(entry, dict) else None
    if company not in (OURS, OTHER):
        raise DataFileError(f'{where}.company is "{OURS}" or "{OTHER}"')
    needed = {"company", "agents", "may_have"} | (
        {"model"} if company == OURS else set()
    )
    _object(entry, where, needed, {"presenters", "was"})
    model = entry.get("model")
    if model is not None and (not isinstance(model, str) or not model.strip()):
        raise DataFileError(f"{where}.model is who runs its AI model, or null")
    agents = entry["agents"]
    if (
        not isinstance(agents, list)
        or not agents
        or not all(isinstance(a, str) and fold_agent_id(a) for a in agents)
    ):
        raise DataFileError(f"{where}.agents lists at least one agent")
    presenters = entry.get("presenters", [])
    if not isinstance(presenters, list) or not all(
        isinstance(p, str) and _DIGEST.fullmatch(p) for p in presenters
    ):
        raise DataFileError(f"{where}.presenters lists sha256:<64 hex>")
    was = entry.get("was", [])
    if not isinstance(was, list) or not all(isinstance(w, str) for w in was):
        raise DataFileError(f"{where}.was lists earlier names")
    if not isinstance(entry["may_have"], dict) or not entry["may_have"]:
        raise DataFileError(f"{where}.may_have names at least one kind")
    _names(list(entry["may_have"]), f"{where}.may_have", kinds)
    return Receiver(
        name=name,
        ours=company == OURS,
        model=model,
        agents=tuple(fold_agent_id(a) for a in agents),
        presenters=frozenset(presenters),
        may_have={
            kind: _share(share, kinds[kind], f"{where}.may_have.{kind}")
            for kind, share in entry["may_have"].items()
        },
        was=tuple(was),
    )


def _one_company_each(receivers: Mapping[str, Receiver]) -> None:
    """Nobody is two receivers: each half would have a count of its own."""
    taken: dict[tuple[str, str], str] = {}
    for receiver in receivers.values():
        for what, names in (
            ("agent", receiver.agents),
            ("presenter", receiver.presenters),
            ("earlier name", (receiver.name, *receiver.was)),
        ):
            for name in names:
                other = taken.setdefault((what, name), receiver.name)
                if other != receiver.name or list(names).count(name) > 1:
                    raise DataFileError(
                        f"receivers: the {what} {name} is there twice ({other}, "
                        f"{receiver.name})"
                    )


def parse_data_rules(document: Any) -> DataRules:
    where = "the file"
    _object(document, where, {"spec", "kinds", "receivers"}, {"answer_after_ms"})
    if document["spec"] != DATA_SPEC:
        raise DataFileError(f"spec is {DATA_SPEC!r}")
    if not all(isinstance(document[k], dict) and document[k] for k in _BOTH):
        raise DataFileError("kinds and receivers name at least one each")
    kinds = {name: _kind(name, entry) for name, entry in document["kinds"].items()}
    if len({k.path for k in kinds.values()}) != len(kinds):
        raise DataFileError("two kinds have one operation")
    receivers = {
        name: _receiver(name, entry, kinds)
        for name, entry in document["receivers"].items()
    }
    _one_company_each(receivers)
    after = _whole(
        document.get("answer_after_ms", 1000), 200, 30_000, "answer_after_ms"
    )
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"))
    return DataRules(
        kinds=kinds,
        receivers=receivers,
        answer_after=after / 1000,
        digest="sha256:" + hashlib.sha256(canonical.encode()).hexdigest(),
    )


_BOTH = ("kinds", "receivers")


def load_data_rules(path: str | Path) -> DataRules:
    try:
        document = strict_json_loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise DataFileError(f"cannot read {path}: {exc}") from exc
    return parse_data_rules(document)
