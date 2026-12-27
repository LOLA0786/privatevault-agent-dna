"""Limits on money that hold across payment systems (ADR 0077, rule 5).

    PV_MONEY_LIMITS='[{"id": "vendor-day", "max_per_day": "INR 500000",
        "per": "receiver", "utc_offset_minutes": 330}]'

Each limit counts what the server allowed in one calendar day, over every
operation that moves money or over those that ``operations`` lists, whichever
agent asked:

- ``per``: ``receiver`` counts each receiver by itself, ``agent`` each agent,
  ``all`` everything together.
- An ALLOW that would pass the limit is a BLOCK, unless a person approved that
  payment. It counts either way.
- Money in a currency for which no covering limit is set is a BLOCK: a limit in
  rupees says nothing about dollars.

Operations name a receiver by different IDs: one by bank account, another by the
vendor's number. One count over both would miss that they are the same, so a
limit per receiver takes several operations only when their ``moves`` names one
``to_kind``. The server does not start otherwise.

The counts are rows of the table in ``decide_limits.py``: claimed atomically,
shared by every server on the database, given back when the decide is not sealed
as an ALLOW.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from agent_dna.decide_limits import DecideLimits, Row
from agent_dna.money import (
    MONEY_CURRENCY,
    MONEY_UNDECLARED,
    Money,
    MoneyError,
    parse_money,
    sealed_money,
)
from agent_dna.operation_registry import OperationRegistry

MONEY_LIMITS_ENV = "PV_MONEY_LIMITS"
MONEY_LIMIT = "MONEY_LIMIT"

_REQUIRED = {"id", "max_per_day", "per"}
_OPTIONAL = {"operations", "utc_offset_minutes"}


class MoneyLimitError(ValueError):
    """``PV_MONEY_LIMITS`` cannot be used. The server does not start."""


@dataclass(frozen=True)
class MoneyLimit:
    limit_id: str
    maximum: Money
    per: str
    operations: frozenset[str]
    utc_offset_minutes: int = 0


@dataclass(frozen=True)
class LimitUse:
    """What one ALLOW took from a limit, until the decide is sealed."""

    ledger: DecideLimits
    row: Row
    amount: int

    def release(self) -> None:
        self.ledger.give_back(self.row, self.amount)


class MoneyLimits:
    def __init__(self, limits: list[MoneyLimit], ledger: DecideLimits) -> None:
        self.limits = limits
        self._ledger = ledger

    def claim(
        self,
        evidence: Mapping[str, Any],
        agent_id: str,
        *,
        approved: bool,
        now: datetime,
    ) -> list[LimitUse] | str:
        """Count this ALLOW against every limit that covers it, or say why not.
        All or nothing: a refusal leaves no count behind."""
        money = sealed_money(evidence)
        if money is False:
            return []
        if money is None:
            return (
                f"{MONEY_UNDECLARED}: {MONEY_LIMITS_ENV} is set, and no declared "
                "operation says what this request moves"
            )
        read = evidence["bound"]["money"]
        covering = [x for x in self.limits if read["operation"] in x.operations]
        counting = [x for x in covering if x.maximum.currency == money.currency]
        if covering and not counting:
            return f"{MONEY_CURRENCY}: no limit is set in {money.currency}"
        subjects = {"receiver": read["to"], "agent": agent_id, "all": ""}
        used: list[LimitUse] = []
        for limit in counting:
            row = _row(limit, subjects[limit.per], now)
            most = None if approved else limit.maximum.minor
            try:
                before = self._ledger.take(row, money.minor, max_amount=most)
            except Exception:
                _give_back(used)
                raise
            if before is not None:
                _give_back(used)
                who = _shown(limit.per, subjects[limit.per])
                return (
                    f"{MONEY_LIMIT}: {limit.limit_id}: {who} has "
                    f"{Money(before.amount, money.currency)} of {limit.maximum} on "
                    f"{row.day}; {money} more needs a human approval"
                )
            used.append(LimitUse(self._ledger, row, money.minor))
        return used

    def manifest(self) -> dict[str, Any]:
        return {
            "status": "attached",
            "limits": {
                x.limit_id: {
                    "max_per_day": str(x.maximum),
                    "per": x.per,
                    "operations": sorted(x.operations),
                    "day_utc_offset_minutes": x.utc_offset_minutes,
                }
                for x in self.limits
            },
        }


def _give_back(used: list[LimitUse]) -> None:
    for use in used:
        use.release()


def _row(limit: MoneyLimit, subject: str, now: datetime) -> Row:
    material = json.dumps([limit.per, limit.maximum.currency, subject])
    digest = "sha256:" + hashlib.sha256(material.encode()).hexdigest()
    local = now.astimezone(UTC) + timedelta(minutes=limit.utc_offset_minutes)
    # The other rows of the table are named by an operation, "POST /v1/refunds".
    return Row(f"money:{limit.limit_id}", digest, local.strftime("%Y-%m-%d"))


def _shown(per: str, subject: str) -> str:
    """The reason is sealed and widely read: an account number shows its end."""
    if per == "receiver":
        parts = [p if len(p) <= 6 else f"...{p[-4:]}" for p in subject.split("|")]
        return f"receiver {'|'.join(parts)}"
    return f"agent {subject}" if per == "agent" else "everything together"


def money_limits_from_env(
    env: Mapping[str, str], registry: OperationRegistry | None
) -> list[MoneyLimit]:
    raw = str(env.get(MONEY_LIMITS_ENV, "") or "").strip()
    if not raw:
        return []
    try:
        entries = json.loads(raw)
    except ValueError as exc:
        raise MoneyLimitError(f"{MONEY_LIMITS_ENV} is not JSON: {exc}") from None
    if not isinstance(entries, list) or not entries:
        raise MoneyLimitError(f"{MONEY_LIMITS_ENV} is a list of limits")
    if registry is None or not registry.moving:
        raise MoneyLimitError(
            f"{MONEY_LIMITS_ENV} is set, and no operation in PV_OPERATIONS_FILE says "
            "that it moves money"
        )
    limits = [_limit(entry, registry) for entry in entries]
    if len({limit.limit_id for limit in limits}) != len(limits):
        raise MoneyLimitError(f"{MONEY_LIMITS_ENV}: two limits have one id")
    return limits


def _limit(entry: Any, registry: OperationRegistry) -> MoneyLimit:
    if not isinstance(entry, dict) or not (
        _REQUIRED <= set(entry) <= _REQUIRED | _OPTIONAL
    ):
        raise MoneyLimitError(
            f"{MONEY_LIMITS_ENV}: a limit has {', '.join(sorted(_REQUIRED))} and may "
            f"have {', '.join(sorted(_OPTIONAL))}"
        )
    limit_id = entry["id"]
    if not isinstance(limit_id, str) or not limit_id.strip():
        raise MoneyLimitError(f"{MONEY_LIMITS_ENV}: id is text")
    where = f"{MONEY_LIMITS_ENV}: {limit_id}"
    try:
        maximum = parse_money(entry["max_per_day"])
    except MoneyError as exc:
        raise MoneyLimitError(f"{where}: {exc}") from None
    if entry["per"] not in ("receiver", "agent", "all"):
        raise MoneyLimitError(f"{where}: per is 'receiver', 'agent' or 'all'")
    offset = entry.get("utc_offset_minutes", 0)
    if type(offset) is not int or not -720 <= offset <= 840:
        raise MoneyLimitError(f"{where}: utc_offset_minutes is -720 to 840")
    listed = entry.get("operations", list(registry.moving))
    if (
        not isinstance(listed, list)
        or not listed
        or not all(name in registry.moving for name in listed)
    ):
        raise MoneyLimitError(
            f"{where}: operations lists operation_ids that move money: "
            f"{', '.join(registry.moving)}"
        )
    operations = frozenset(listed)
    if entry["per"] == "receiver" and len(operations) > 1:
        _one_kind_of_receiver(where, registry, operations)
    return MoneyLimit(limit_id, maximum, entry["per"], operations, offset)


def _one_kind_of_receiver(
    where: str, registry: OperationRegistry, operations: frozenset[str]
) -> None:
    kinds = {name: registry.to_kind(name) for name in sorted(operations)}
    if None in kinds.values() or len(set(kinds.values())) > 1:
        said = ", ".join(
            f"{name}: {kind or 'not said'}" for name, kind in kinds.items()
        )
        raise MoneyLimitError(
            f"{where}: one receiver counts once only where every operation names it by "
            f"the same kind of ID. Say it in moves as to_kind, such as 'bank account' "
            f"({said})"
        )
