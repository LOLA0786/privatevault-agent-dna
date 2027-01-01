"""What each role has said about an order or a bill (ADR 0085, rules 1 to 3).

An operation lists the roles whose word it needs: ``"statements": ["stores"]``. Each of them
signs one sentence about one thing, with the most that may be paid for it in all:

    {"spec": "pv-statement/0.1", "organisation_id": "acme",
     "role": "stores", "agent_id": "stores-agent",
     "of": "order", "id": "PO-77", "version": 1,
     "minor_units": 3600000, "currency": "INR", "to": "",
     "says": "80 of 100 pieces came",
     "issued_at": "2027-01-01T10:00:00Z", "ends_at": "2027-03-02T10:00:00Z",
     "key_id": "stores-key-1", "signature": "ed25519:..."}

``POST /v1/statements`` keeps it. Anybody may bring it; what counts is who signed it. The newest
one of a role is its word, so zero takes back what the role said before. The server looks it up
by itself: an agent that wants to pay cannot leave one out.

``of``, ``id`` and ``version`` are those of the total that the payment is a part of, or else of
its bill. The book says them, and a corrected order needs a new statement. ``to`` is who may
get the money, as in ``moves.to`` of the operation (several fields with ``|`` between them), or
empty when the role does not say. Another company that knows the account should say it.

``PV_STATEMENTS_FILE`` has the roles, and for each its agents with their public keys:

    {"spec": "pv-roles/0.1",
     "roles": {"stores": {"stores-agent": {"stores-key-1": "<public key, base64>"}}}}

An agent has one role, and a key has one agent. A statement is checked against this file each
time that it is used: a key that is taken out takes its statements with it.

A role may be another company. The permit names the statements that it was made for in
``obligations_digest``, and a gate with the same two files checks them again itself
(``receiver/statements.py``).
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from nacl.exceptions import CryptoError

from agent_dna.authority_v01 import (
    AuthorityFormatError,
    _parse_timestamp,
    _public_key_bytes,
    sha256_digest,
    sign_document,
    verify_document_signature,
)
from agent_dna.identity import fold_agent_id
from agent_dna.money import MAX_MINOR, Money, MoneyUnreadableError, Moves, plain_id
from agent_dna.operation_registry import KIND
from agent_dna.pg_compat import PgCompatConnection

from .book import CURRENCY, ID, BillConfigError, BillRefusedError

STATEMENTS_ENV = "PV_STATEMENTS_FILE"
ROLES_SPEC = "pv-roles/0.1"
STATEMENT_SPEC = "pv-statement/0.1"

STATEMENT_MISSING = "STATEMENT_MISSING"
STATEMENT_ENDED = "STATEMENT_ENDED"
STATEMENT_DIFFERS = "STATEMENT_DIFFERS"
STATEMENT_BY_PAYER = "STATEMENT_BY_PAYER"
STATEMENT_BY_STOPPED = "STATEMENT_BY_STOPPED"
STATEMENT_EXCEEDED = "STATEMENT_EXCEEDED"
STATEMENT_CHANGED = "STATEMENT_CHANGED"
STATEMENT_BEFORE_RESTORE = "STATEMENT_BEFORE_RESTORE"

LONGEST = timedelta(days=366)
AHEAD = timedelta(seconds=60)  # how far the clock of a signer may be ahead of ours
MOST_WORDS = 200
_FIELDS = {
    "spec",
    "organisation_id",
    "role",
    "agent_id",
    "of",
    "id",
    "version",
    "minor_units",
    "currency",
    "to",
    "says",
    "issued_at",
    "ends_at",
    "key_id",
    "signature",
}

# role -> agent -> key ID -> public key
Roles = Mapping[str, Mapping[str, Mapping[str, str]]]


class StatementRefusedError(BillRefusedError):
    """A role has not said what this payment needs. No person can lift it: the role says it,
    with its key."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(code, detail)
        self.code, self.detail = code, detail


def too_much(
    role: str, what: str, most: Money, asked: Money, used: Money | None
) -> Any:
    taken = f"{used} is taken, and " if used is not None and used.minor else ""
    return StatementRefusedError(
        STATEMENT_EXCEEDED,
        f"{role} says up to {most} for {what}, {taken}{asked}"
        f"{' more' if taken else ''} is too much",
    )


class StatementError(ValueError):
    """This is no statement that this server keeps."""


@dataclass(frozen=True)
class Statement:
    role: str
    agent_id: str
    of: str
    thing_id: str
    version: int
    money: Money
    to: str
    says: str
    issued_at: datetime
    ends_at: datetime
    key_id: str
    organisation_id: str
    document: Mapping[str, Any]

    @property
    def digest(self) -> str:
        return sha256_digest(self.document)

    def sealed(self) -> dict[str, Any]:
        """For the decision and for whoever approves it."""
        shown = (
            "role",
            "agent_id",
            "minor_units",
            "currency",
            "to",
            "says",
            "issued_at",
        )
        return {**{name: self.document[name] for name in shown}, "digest": self.digest}


def _receiver(text: str) -> str:
    """Written as ``moves`` writes the receiver of a payment; empty for anybody."""
    try:
        return "|".join(plain_id(one, "to") for one in text.split("|")) if text else ""
    except MoneyUnreadableError as exc:
        raise StatementError(str(exc)) from exc


def read_statement(document: Any) -> Statement:
    """Its form only. Who signed it is another question."""
    if not isinstance(document, Mapping) or set(document) != _FIELDS:
        raise StatementError("a statement has other fields")
    texts = {name: document[name] for name in _FIELDS - {"version", "minor_units"}}
    if not all(isinstance(text, str) and text.isprintable() for text in texts.values()):
        raise StatementError("its texts are printable, on one line")
    version, minor = document["version"], document["minor_units"]
    if type(version) is not int or version < 1:
        raise StatementError("version is a whole number from 1")
    if type(minor) is not int or not 0 <= minor <= MAX_MINOR:
        raise StatementError("minor_units is a whole number, and not below zero")
    for name, form in (
        ("role", KIND),
        ("of", KIND),
        ("id", ID),
        ("currency", CURRENCY),
    ):
        if not form.fullmatch(texts[name]):
            raise StatementError(f"{name} cannot be read")
    if texts["spec"] != STATEMENT_SPEC or len(texts["says"]) > MOST_WORDS:
        raise StatementError(
            f"spec is {STATEMENT_SPEC}, and says has at most {MOST_WORDS} letters"
        )
    try:
        issued_at = _parse_timestamp(document["issued_at"], "issued_at")
        ends_at = _parse_timestamp(document["ends_at"], "ends_at")
    except AuthorityFormatError as exc:
        raise StatementError(str(exc)) from exc
    if not timedelta(0) < ends_at - issued_at <= LONGEST:
        raise StatementError(
            f"it ends after it was made, and within {LONGEST.days} days"
        )
    return Statement(
        role=texts["role"],
        agent_id=texts["agent_id"],
        of=texts["of"],
        thing_id=texts["id"],
        version=version,
        money=Money(minor, texts["currency"]),
        to=_receiver(texts["to"]),
        says=texts["says"],
        issued_at=issued_at,
        ends_at=ends_at,
        key_id=texts["key_id"],
        organisation_id=texts["organisation_id"],
        document=dict(document),
    )


def make_statement(  # noqa: PLR0913 - the fields of a statement
    key: Any,
    *,
    organisation_id: str,
    role: str,
    agent_id: str,
    key_id: str,
    of: str,
    thing_id: str,
    version: int,
    money: Money,
    to: str = "",
    says: str = "",
    lasts: timedelta = timedelta(days=30),
    now: datetime | None = None,
) -> dict[str, Any]:
    """Sign one. ``key`` is a signing key or any ``Ed25519Signer``."""
    issued_at = (now or datetime.now(UTC)).replace(microsecond=0)
    document = {
        "spec": STATEMENT_SPEC,
        "organisation_id": organisation_id,
        "role": role,
        "agent_id": agent_id,
        "of": of,
        "id": thing_id,
        "version": version,
        "minor_units": money.minor,
        "currency": money.currency,
        "to": to,
        "says": says,
        "issued_at": written(issued_at),
        "ends_at": written(issued_at + lasts),
        "key_id": key_id,
    }
    signed = sign_document(document, key, signature_field="signature")
    read_statement(signed)
    return signed


def written(moment: datetime) -> str:
    """To the second, so that the order of the texts is the order of the times."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def least_of(said: Iterable[Statement], asked: Moves, what: str) -> Statement:
    """The one with the smallest number. StatementRefusedError when one of them is about
    another currency, or names somebody else than the payment goes to."""
    said = list(said)
    for one in said:
        if one.money.currency != asked.money.currency:
            raise StatementRefusedError(
                STATEMENT_DIFFERS,
                f"{one.role} spoke of {one.money.currency} for {what}",
            )
        if one.to and one.to != asked.to:
            raise StatementRefusedError(
                STATEMENT_DIFFERS,
                f"{one.role} has signed for {what} to another receiver than this one",
            )
    return min(said, key=lambda one: one.money.minor)


def obligations_digest(said: Iterable[Mapping[str, Any]]) -> str:
    """How a permit names the statements that it was made for; ``said`` is as sealed."""
    return sha256_digest(
        {
            "spec": "pv-permit-statements/0.1",
            "statements": {one["role"]: one["digest"] for one in said},
        }
    )


_SCHEMA = """
CREATE TABLE IF NOT EXISTS statements (
    digest       TEXT PRIMARY KEY,
    thing_digest TEXT NOT NULL,
    role         TEXT NOT NULL,
    issued_at    TEXT NOT NULL,
    minor_units  BIGINT NOT NULL,
    document     TEXT NOT NULL,
    brought_at   REAL NOT NULL,
    brought_by   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS statements_by_thing ON statements (thing_digest, role, issued_at);
"""
# Of two that were made in one second, the smaller one.
NEWEST_FIRST = "ORDER BY issued_at DESC, minor_units, digest"


class Kept(Protocol):
    """Where statements are kept: here, or in the ledger of a gate."""

    def keep(self, one: Statement, thing: str, *, brought_by: str) -> None: ...

    def newest(self, thing: str, role: str) -> dict[str, Any] | None: ...

    def close(self) -> None: ...


class StatementStore:
    """Every statement that was brought, next to the decision store. None is changed."""

    def __init__(self, path: str | Path | PgCompatConnection) -> None:
        self._pg = path if isinstance(path, PgCompatConnection) else None
        self._path = None if self._pg is not None else str(path)
        self._local = threading.local()
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    @property
    def _conn(self) -> Any:  # sqlite3.Connection or PgCompatConnection
        if self._pg is not None:
            return self._pg
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(str(self._path), timeout=30)
            conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn = conn
        return conn

    def close(self) -> None:
        if self._pg is not None:  # the pool belongs to the decision store
            self._pg.rollback()
            return
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    def keep(self, one: Statement, thing: str, *, brought_by: str) -> None:
        conn = self._conn
        try:
            conn.execute(
                "INSERT INTO statements (digest, thing_digest, role, issued_at, "
                "minor_units, document, brought_at, brought_by) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (digest) DO NOTHING",
                (
                    one.digest,
                    thing,
                    one.role,
                    written(one.issued_at),
                    one.money.minor,
                    json.dumps(one.document, sort_keys=True),
                    time.time(),
                    brought_by,
                ),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    def newest(self, thing: str, role: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            f"SELECT document FROM statements WHERE thing_digest = ? AND role = ? "
            f"{NEWEST_FIRST} LIMIT 1",
            (thing, role),
        ).fetchone()
        return None if row is None else dict(json.loads(row[0]))

    def every(self) -> list[tuple[dict[str, Any], str]]:
        """Each statement and who brought it, oldest first."""
        rows = self._conn.execute(
            "SELECT document, brought_by FROM statements "
            "ORDER BY issued_at, brought_at, digest"
        ).fetchall()
        return [(json.loads(document), str(by)) for document, by in rows]


class Statements:
    def __init__(
        self,
        store: Kept,
        roles: Roles,
        organisation_id: str,
        stopped: Callable[[], set[str]] = set,
        forgotten: Callable[[datetime], str | None] = lambda _issued_at: None,
    ) -> None:
        self._store, self._roles = store, roles
        self._organisation_id = organisation_id
        self._stopped = stopped  # the agents that are stopped now, folded
        # ADR 0086: why one that was signed then does not count any more, or None.
        self._forgotten = forgotten

    def close(self) -> None:
        self._store.close()

    def bring(
        self, document: Any, *, brought_by: str, now: datetime | None = None
    ) -> dict[str, Any]:
        """Keep a statement that one of the roles has signed; StatementError otherwise."""
        one = read_statement(document)
        now = now or datetime.now(UTC)
        if (why := self._not_signed(one)) is not None:
            raise StatementError(why)
        if one.issued_at > now + AHEAD:
            raise StatementError("it was made in the future; is the clock right?")
        if one.ends_at <= now:
            raise StatementError("it has ended")
        if (why := self._forgotten(one.issued_at)) is not None:
            raise StatementError(why)
        thing = self._thing(one.of, one.thing_id)
        self._store.keep(one, thing, brought_by=brought_by)
        newest = self._store.newest(thing, one.role)
        return {"statement": one.digest, "newest": newest == one.document}

    def require(
        self,
        roles: tuple[str, ...],
        of: str,
        thing: Mapping[str, Any],
        payer: str,
        now: datetime | None = None,
    ) -> list[Statement]:
        """What each of these roles says about this thing now. ``thing`` has the ``id`` and
        the ``version`` that the book gave. A gate has no book, and no version."""
        stopped, now = self._stopped(), now or datetime.now(UTC)
        return [
            self._word(role, of, thing, fold_agent_id(payer), stopped, now)
            for role in roles
        ]

    def _word(
        self,
        role: str,
        of: str,
        thing: Mapping[str, Any],
        payer: str,
        stopped: set[str],
        now: datetime,
    ) -> Statement:
        what = f"{of} {thing['id']}"
        kept = self._store.newest(self._thing(of, thing["id"]), role)
        if kept is None:
            raise StatementRefusedError(
                STATEMENT_MISSING, f"{role} has said nothing about {what} yet"
            )
        one = read_statement(kept)
        if (why := self._not_signed(one)) is not None:
            raise StatementRefusedError(
                STATEMENT_MISSING,
                f"what {role} said about {what} does not count: {why}",
            )
        # The row says where to find it, and the signed text what it is.
        if (one.role, one.of, one.thing_id) != (role, of, thing["id"]):
            raise StatementRefusedError(
                STATEMENT_DIFFERS,
                f"{one.role} spoke of {one.of} {one.thing_id}, and not of {what}",
            )
        if (why := self._forgotten(one.issued_at)) is not None:
            raise StatementRefusedError(
                STATEMENT_BEFORE_RESTORE, f"what {role} said about {what}: {why}"
            )
        who = fold_agent_id(one.agent_id)
        if who in stopped:
            raise StatementRefusedError(
                STATEMENT_BY_STOPPED,
                f"{one.agent_id} spoke for {role} about {what}, and is stopped",
            )
        if who == payer:
            raise StatementRefusedError(
                STATEMENT_BY_PAYER,
                f"{one.agent_id} spoke for {role} about {what}, and cannot pay for it too",
            )
        if one.ends_at <= now:
            raise StatementRefusedError(
                STATEMENT_ENDED,
                f"what {role} said about {what} ended at {one.document['ends_at']}",
            )
        if one.version != thing.get("version", one.version):
            raise StatementRefusedError(
                STATEMENT_DIFFERS,
                f"{role} spoke of version {one.version} of {what}, and it is version "
                f"{thing['version']} now",
            )
        return one

    def _not_signed(self, one: Statement) -> str | None:
        """Why this is not signed by an agent of its role, or None."""
        if one.organisation_id != self._organisation_id:
            return "it is for another organisation"
        key = self._roles.get(one.role, {}).get(one.agent_id, {}).get(one.key_id)
        if key is None:
            return f"{one.agent_id} has no key {one.key_id} for {one.role}"
        try:
            verify_document_signature(
                one.document, signature_field="signature", public_key=key
            )
        except (AuthorityFormatError, CryptoError):
            return "the signature is not that of this key"
        return None

    def _thing(self, of: str, thing_id: str) -> str:
        return thing_digest(self._organisation_id, of, thing_id)


def thing_digest(organisation_id: str, of: str, thing_id: str) -> str:
    return sha256_digest(
        {
            "spec": "pv-stated/0.1",
            "organisation_id": organisation_id,
            "of": of,
            "id": thing_id.casefold(),
        }
    )


def roles_from_env(env: Mapping[str, str]) -> Roles | None:
    path = str(env.get(STATEMENTS_ENV, "") or "").strip()
    if not path:
        return None
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BillConfigError(f"{STATEMENTS_ENV}: cannot read {path}: {exc}") from exc
    if (
        not isinstance(document, dict)
        or set(document) != {"spec", "roles"}
        or document["spec"] != ROLES_SPEC
        or not _all_named(document["roles"])
    ):
        raise BillConfigError(
            f"{STATEMENTS_ENV}: an object with spec {ROLES_SPEC!r}, and for each role its "
            "agents, each with the IDs and the public keys (base64) that it signs with"
        )
    _require_one_role(document["roles"])
    return dict(document["roles"])


def _all_named(roles: Any) -> bool:
    return (
        isinstance(roles, dict)
        and bool(roles)
        and all(
            KIND.fullmatch(role)
            and isinstance(agents, dict)
            and agents
            and all(
                agent == agent.strip()
                and agent
                and agent.isprintable()
                and isinstance(keys, dict)
                and keys
                and all(isinstance(key, str) for key in keys.values())
                for agent, keys in agents.items()
            )
            for role, agents in roles.items()
        )
    )


def _require_one_role(roles: Roles) -> None:
    """Rule 1. Two names for one agent, or one key for two, would be two voices of one."""
    whose: dict[str, str] = {}
    signs: dict[bytes, str] = {}
    for role, agents in roles.items():
        for agent, keys in agents.items():
            if (other := whose.setdefault(fold_agent_id(agent), role)) != role:
                raise BillConfigError(
                    f"{STATEMENTS_ENV}: {agent} is in {other} and in {role}, and an agent "
                    "has one role"
                )
            for key_id, key in keys.items():
                try:
                    raw = _public_key_bytes(key)
                except AuthorityFormatError as exc:
                    raise BillConfigError(
                        f"{STATEMENTS_ENV}: {agent}, key {key_id}: {exc}"
                    ) from exc
                if (other := signs.setdefault(raw, agent)) != agent:
                    raise BillConfigError(
                        f"{STATEMENTS_ENV}: {other} and {agent} sign with the same key"
                    )
