"""``PV_GUARDS_FILE``: which guards there are, and what their word does (ADR 0078).

    {"spec": "pv-guards/0.1", "guards": [{
      "id": "mail-guard", "mode": "observe",
      "covers": ["bank-transfer"], "silent_after_seconds": 900, "most_open": 200,
      "codes": {"ACCOUNT_CAME_BY_MAIL": {
        "about": "bank account", "then": "hold",
        "says": "This account came by mail. It is not in the vendor book."}}}]}

- ``mode``: ``observe`` changes no answer, ``enforce`` does.
- ``covers``: operation_ids of ``PV_OPERATIONS_FILE``, ``"*"`` for every request, or
  ``"text"`` for every request that can carry words of the agent's own (ADR 0080).
- ``about``: ``"agent"``, or a kind of ID that the covered operations name.
- ``then``: ``hold`` for a person, or ``stop``.
- ``says``: what the owner reads. A guard cannot send words of its own.
- ``model`` (optional): true for a guard that asks a model. It may only hold.

A guard that is asked about each request (``asking.py``) has ``asks`` in place of
``silent_after_seconds`` and ``most_open``:

    "asks": {"url": "https://book.internal/v1/firms/acme/payments",
             "token_file": "/run/secrets/book-token", "ca_file": "/etc/pv/book-ca.pem",
             "timeout_seconds": 2}

Read once at start-up. Anything that would leave a guard without effect, or give it more
than a report, refuses to start.
"""

from __future__ import annotations

import hashlib
import json
import re
import ssl
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agent_dna.apikeys import GUARDS_REPORT_SCOPE
from agent_dna.identity import fold_agent_id
from agent_dna.operation_registry import AGENT_KIND, OperationRegistry

from .asking import Asks

GUARDS_ENV = "PV_GUARDS_FILE"
GUARDS_SPEC = "pv-guards/0.1"
EVERY_REQUEST = "*"
TEXT = "text"
GUARD_SILENT = "GUARD_SILENT"
GUARD_FLOODED = "GUARD_FLOODED"
HOLD, STOP = "hold", "stop"

_ID = re.compile(r"[a-z0-9][a-z0-9-]{1,62}")
_CODE = re.compile(r"[A-Z][A-Z0-9_]{2,62}")
_NEEDED = {"id", "mode", "covers", "codes"}
_REPORTING = {"silent_after_seconds", "most_open"}
_CODE_KEYS = {"about", "then", "says"}


class GuardConfigError(ValueError):
    """``PV_GUARDS_FILE`` cannot be used. The server does not start."""


@dataclass(frozen=True)
class Code:
    about: str
    then: str
    says: str
    parts: int  # how many fields an ID of this kind has


@dataclass(frozen=True)
class Guard:
    guard_id: str
    enforcing: bool
    covers: frozenset[str] | None  # None: every request
    codes: Mapping[str, Code]
    silent_after_seconds: int = 0
    most_open: int = 0
    asks: Asks | None = None  # asked about each request, and reports nothing
    only_text: bool = False  # with covers None: requests that can carry text

    def is_for(self, operation_ids: Collection[str], text: bool) -> bool:
        if self.covers is None:
            return text or not self.only_text
        return not self.covers.isdisjoint(operation_ids)


@dataclass(frozen=True)
class GuardConfig:
    guards: Mapping[str, Guard]
    digest: str


def _whole(value: Any, least: int, most: int, where: str) -> int:
    if type(value) is not int or not least <= value <= most:
        raise GuardConfigError(f"{where} is a whole number from {least} to {most}")
    return value


def _covers(
    value: Any, registry: OperationRegistry | None, where: str
) -> frozenset[str] | None:
    if value in (EVERY_REQUEST, TEXT):
        return None
    known = registry.names if registry is not None else {}
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(name, str) and name in known for name in value)
    ):
        raise GuardConfigError(
            f'{where}: covers is "*", "text", or operation_ids of PV_OPERATIONS_FILE: '
            f"{', '.join(known) or 'there are none'}"
        )
    return frozenset(value)


def _parts(
    about: str,
    covers: frozenset[str] | None,
    registry: OperationRegistry | None,
    where: str,
) -> int:
    """How many fields name one ``about``. The covered operations have to agree: an
    account number in one and a number with its IFSC in another would never match."""
    if about == AGENT_KIND:
        return 1
    names = registry.names if registry is not None else {}
    sizes = {
        operation: len(names[operation][about])
        for operation in (names if covers is None else covers)
        if about in names[operation]
    }
    if not sizes:
        raise GuardConfigError(
            f"{where}: about is {about!r}, and no covered operation names one. An "
            'operation says so with "names", or with moves.to_kind'
        )
    if len(set(sizes.values())) > 1:
        raise GuardConfigError(
            f"{where}: the operations {', '.join(sorted(sizes))} name a {about!r} by "
            "different numbers of fields, so one finding could not cover them"
        )
    return next(iter(sizes.values()))


def _code(
    name: Any,
    entry: Any,
    covers: frozenset[str] | None,
    registry: OperationRegistry | None,
    model: bool,
    where: str,
) -> Code:
    where = f"{where}: {name}"
    if not isinstance(name, str) or not _CODE.fullmatch(name):
        raise GuardConfigError(f"{where}: a code is written LIKE_THIS")
    if name in (GUARD_SILENT, GUARD_FLOODED):
        raise GuardConfigError(f"{where}: this code is the server's own")
    if not isinstance(entry, dict) or set(entry) != _CODE_KEYS:
        raise GuardConfigError(f"{where}: a code has about, then and says")
    if entry["then"] not in (HOLD, STOP):
        raise GuardConfigError(f"{where}: then is 'hold' or 'stop'")
    if entry["then"] == STOP and model:
        raise GuardConfigError(
            f"{where}: a guard that asks a model may only hold (invariant 1)"
        )
    says = entry["says"]
    if not isinstance(says, str) or not says.isprintable() or not 1 <= len(says) <= 200:
        raise GuardConfigError(f"{where}: says is one line of 1 to 200 characters")
    if not isinstance(entry["about"], str):
        raise GuardConfigError(f"{where}: about is text")
    return Code(
        entry["about"],
        entry["then"],
        says,
        _parts(entry["about"], covers, registry, where),
    )


def _codes(
    value: Any,
    covers: frozenset[str] | None,
    registry: OperationRegistry | None,
    model: bool,
    where: str,
) -> dict[str, Code]:
    if not isinstance(value, dict) or not value:
        raise GuardConfigError(f"{where}: codes is an object with at least one code")
    codes = {
        name: _code(name, entry, covers, registry, model, where)
        for name, entry in value.items()
    }
    kinds = {code.about for code in codes.values()}
    if AGENT_KIND not in kinds:
        # A payment that no code can be about would look guarded and not be.
        if covers is None:
            raise GuardConfigError(
                f'{where}: covers "*" or "text" needs a code about "agent": other '
                "requests name nobody"
            )
        assert registry is not None
        bare = [o for o in sorted(covers) if kinds.isdisjoint(registry.names[o])]
        if bare:
            raise GuardConfigError(
                f"{where}: {', '.join(bare)} names no {' or '.join(sorted(kinds))}"
            )
    return codes


def _asks(value: Any, where: str) -> Asks:
    where = f"{where}: asks"
    if not isinstance(value, dict) or not {"url", "token_file"} <= set(value) <= {
        "url",
        "token_file",
        "ca_file",
        "timeout_seconds",
    }:
        raise GuardConfigError(
            f"{where} has url and token_file, and may have ca_file and timeout_seconds"
        )
    url = value["url"] if isinstance(value["url"], str) else ""
    parts = urlsplit(url)
    nearby = parts.hostname in ("127.0.0.1", "::1", "localhost")
    if (
        parts.scheme not in (("https", "http") if nearby else ("https",))
        or not parts.hostname
        or parts.query
        or parts.fragment
        or "@" in parts.netloc
    ):
        raise GuardConfigError(
            f"{where}.url is https://host/path (http only to this same computer)"
        )
    timeout = value.get("timeout_seconds", 2)
    if type(timeout) not in (int, float) or not 0.1 <= timeout <= 10:
        raise GuardConfigError(f"{where}.timeout_seconds is from 0.1 to 10")
    try:
        token = Path(value["token_file"]).read_text(encoding="ascii").strip()
        tls = ssl.create_default_context(cafile=value.get("ca_file"))
    except (OSError, TypeError, ValueError) as exc:
        raise GuardConfigError(f"{where}: {type(exc).__name__}: {exc}") from exc
    if len(token) < 32 or not token.isprintable() or " " in token:
        raise GuardConfigError(f"{where}.token_file holds 32 characters or more")
    return Asks(url.rstrip("/"), token, float(timeout), tls)


def _guard(entry: Any, registry: OperationRegistry | None) -> Guard:
    asked = isinstance(entry, dict) and "asks" in entry
    needed = _NEEDED | ({"asks"} if asked else _REPORTING)
    if not isinstance(entry, dict) or not needed <= set(entry) <= needed | {"model"}:
        raise GuardConfigError(
            f"{GUARDS_ENV}: a guard has {', '.join(sorted(_NEEDED))}, then "
            f"{' and '.join(sorted(_REPORTING))} or asks, and may have model"
        )
    guard_id = entry["id"]
    if not isinstance(guard_id, str) or not _ID.fullmatch(guard_id):
        raise GuardConfigError(f"{GUARDS_ENV}: id is written like-this")
    where = f"{GUARDS_ENV}: {guard_id}"
    if entry["mode"] not in ("observe", "enforce"):
        raise GuardConfigError(f"{where}: mode is 'observe' or 'enforce'")
    model = entry.get("model", False)
    if type(model) is not bool:
        raise GuardConfigError(f"{where}: model is true or false")
    covers = _covers(entry["covers"], registry, where)
    if asked and covers is None:
        raise GuardConfigError(f"{where}: a guard that is asked lists what it covers")
    codes = _codes(entry["codes"], covers, registry, model, where)
    enforcing = entry["mode"] == "enforce"
    if asked:
        asks = _asks(entry["asks"], where)
        return Guard(guard_id, enforcing, covers, codes, asks=asks)
    silent = entry["silent_after_seconds"]
    return Guard(
        guard_id,
        enforcing,
        covers,
        codes,
        _whole(silent, 60, 86_400, f"{where}: silent_after_seconds"),
        _whole(entry["most_open"], 1, 100_000, f"{where}: most_open"),
        only_text=entry["covers"] == TEXT,
    )


def parse_guards(document: Any, registry: OperationRegistry | None) -> GuardConfig:
    if (
        not isinstance(document, dict)
        or set(document) != {"spec", "guards"}
        or document["spec"] != GUARDS_SPEC
        or not isinstance(document["guards"], list)
        or not document["guards"]
    ):
        raise GuardConfigError(
            f"{GUARDS_ENV}: an object with spec {GUARDS_SPEC!r} and a list of guards"
        )
    guards = [_guard(entry, registry) for entry in document["guards"]]
    if len({g.guard_id for g in guards}) != len(guards):
        raise GuardConfigError(f"{GUARDS_ENV}: two guards have one id")
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"))
    return GuardConfig(
        {g.guard_id: g for g in guards},
        "sha256:" + hashlib.sha256(canonical.encode()).hexdigest(),
    )


def guards_from_env(
    env: Mapping[str, str], registry: OperationRegistry | None
) -> GuardConfig | None:
    path = str(env.get(GUARDS_ENV, "") or "").strip()
    if not path:
        return None
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GuardConfigError(f"{GUARDS_ENV}: cannot read {path}: {exc}") from exc
    return parse_guards(document, registry)


def require_only_reports(
    config: GuardConfig,
    keys: Mapping[str, Collection[str]],
    others: Mapping[str, Collection[str]],
) -> None:
    """Rule 2: a guard has one kind of key and no other part. One that is asked needs
    none. ``keys`` maps a key's
    folded name to its scopes; ``others`` maps a part ("an agent with a grant") to the
    names that have it."""
    for guard_id, guard in config.guards.items():
        name = fold_agent_id(guard_id)
        scopes = set(keys.get(name, ()))
        if guard.asks is not None:
            if scopes:
                raise GuardConfigError(
                    f"{GUARDS_ENV}: {guard_id} is asked and needs no API key; it has "
                    f"{', '.join(sorted(scopes))}"
                )
        elif scopes != {GUARDS_REPORT_SCOPE}:
            raise GuardConfigError(
                f"{GUARDS_ENV}: {guard_id} needs an API key of this name with the scope "
                f"{GUARDS_REPORT_SCOPE} and no other; it has "
                f"{', '.join(sorted(scopes)) or 'none'}"
            )
        for part, names in others.items():
            if name in {fold_agent_id(n) for n in names}:
                raise GuardConfigError(f"{GUARDS_ENV}: {guard_id} is also {part}")
