"""What another company has signed, checked again by the gate that pays (ADR 0085, rule 5).

Our decision server looks for the word of each role before it signs a permit. A gate that has
the same two files, ``PV_OPERATIONS_FILE`` and ``PV_STATEMENTS_FILE``, does not have to believe
it. It keeps the statements in its own ledger, and lets a payment in only when

- one of the operations in the file covers it;
- each role of its operation has signed for this loan, order or claim, with a key pinned here;
- these are the statements that the permit was made for (``obligations_digest``), so nobody has
  said anything new since;
- none of them names somebody else than the payment goes to;
- with this payment, no more is let in for that thing than the smallest of their numbers.

``POST /.well-known/privatevault/statement`` brings one, in the form of ``POST /v1/statements``.
The answer has a receipt that the gate has signed (``bills/word.py`` checks it for a partner).

A role takes its yes back with zero. Statements and payments are written one after the other
in one ledger. So of two that come at the same moment either the payment is refused, or the
role is told that it was too late.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from agent_dna.authority_v01 import AuthorityFormatError, strict_json_loads
from agent_dna.bills.book import id_at
from agent_dna.bills.statements import (
    NEWEST_FIRST,
    STATEMENT_CHANGED,
    STATEMENT_DIFFERS,
    Roles,
    Statement,
    StatementError,
    StatementRefusedError,
    Statements,
    least_of,
    obligations_digest,
    thing_digest,
    too_much,
    written,
)
from agent_dna.money import Money, MoneyUnreadableError
from agent_dna.operation_registry import (
    OPERATION_AMBIGUOUS,
    OPERATION_NOT_DECLARED,
    OperationRegistry,
    OperationRule,
)

from .receipts import (
    RECEIVER_STATEMENT_KEPT,
    RECEIVER_STATEMENT_LATE,
    RECEIVER_STATEMENT_OLD,
    RECEIVER_STATEMENT_REFUSED,
)
from .transactions import BILL, NOT_EXECUTED

Forgotten = Callable[[datetime], str | None]


@dataclass(frozen=True)
class Brought:
    """What the gate says to whoever brought a statement."""

    word: str
    detail: str
    statement: str | None = None
    let_in: tuple[Money, ...] = ()


class _InLedger:
    """The statements that a ledger has, inside one of its transactions."""

    def __init__(self, conn: Any, sequence: int) -> None:
        self._conn, self._sequence = conn, sequence

    def keep(self, one: Statement, thing: str, *, brought_by: str) -> None:
        self._conn.execute(
            "INSERT INTO receiver_statements (digest, thing_digest, role, issued_at, "
            "minor_units, document, receipt_sequence) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (digest) DO NOTHING",
            (
                one.digest,
                thing,
                one.role,
                written(one.issued_at),
                one.money.minor,
                json.dumps(one.document, sort_keys=True),
                self._sequence,
            ),
        )

    def newest(self, thing: str, role: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT document FROM receiver_statements WHERE thing_digest = ? "
            f"AND role = ? {NEWEST_FIRST} LIMIT 1",
            (thing, role),
        ).fetchone()
        return None if row is None else dict(json.loads(row[0]))

    def close(self) -> None:
        return


def _about(rule: OperationRule) -> tuple[str | None, str]:
    """The kind of thing that a payment is for, and the field with its ID."""
    if rule.total is not None:
        return rule.total.of, rule.total.id
    return ("bill", rule.bill) if rule.bill else (None, "")


class GateStatements:
    """The operations of one receiver that wait for a role, and those that take from the same
    things without waiting, such as an advance: they count too."""

    def __init__(
        self,
        registry: OperationRegistry,
        roles: Roles,
        *,
        receiver_id: str,
        organisation_id: str,
    ) -> None:
        self._rules = [
            r for r in registry.rules if r.credential_audience == receiver_id
        ]
        self.waiting = {r.operation: r.statements for r in self._rules if r.statements}
        if not self.waiting:
            raise ValueError(f"no operation of {receiver_id} waits for a role")
        kinds = {_about(rule)[0] for rule in self._rules if rule.statements}
        # Each of these has to claim its bill or part, so that one that failed is given back.
        self.counted = frozenset(
            r.operation for r in self._rules if _about(r)[0] in kinds
        )
        self._roles, self._organisation_id = roles, organisation_id

    def bring(
        self,
        conn: Any,
        sequence: int,
        body: bytes,
        *,
        now: datetime,
        forgotten: Forgotten,
    ) -> Brought:
        """Keep the statement in this body, inside the ledger's transaction."""
        kept = Statements(
            _InLedger(conn, sequence),
            self._roles,
            self._organisation_id,
            forgotten=forgotten,
        )
        try:
            said = strict_json_loads(body)
            if not isinstance(said, dict) or set(said) != {"statement"}:
                raise StatementError('the body is {"statement": {...}}')
            answer = kept.bring(said["statement"], brought_by="gate", now=now)
        except (AuthorityFormatError, StatementError, UnicodeDecodeError) as exc:
            return Brought(RECEIVER_STATEMENT_REFUSED, str(exc))
        one = said["statement"]
        what = f"{one['of']} {one['id']}"
        if not answer["newest"]:
            return Brought(
                RECEIVER_STATEMENT_OLD,
                f"{one['role']} has signed a newer one about {what}, and that one counts",
                answer["statement"],
            )
        thing = thing_digest(self._organisation_id, one["of"], one["id"])
        let_in = self._let_in(conn, thing)
        if not let_in:
            word, says = RECEIVER_STATEMENT_KEPT, "nothing has been paid"
        else:
            so_far = " and ".join(str(money) for money in let_in)
            word, says = RECEIVER_STATEMENT_LATE, f"{so_far} had been let in before"
        return Brought(
            word, f"it counts for {what}; {says}", answer["statement"], let_in
        )

    def check(
        self,
        conn: Any,
        sequence: int,
        permit: Mapping[str, Any],
        *,
        now: datetime,
        stopped: Callable[[], set[str]],
        forgotten: Forgotten,
    ) -> dict[str, str]:
        """Why a role has not signed for this payment: one reason_code with its words.
        Nothing when all have, and then it counts from here on if the ledger lets it in."""
        try:
            self._check(conn, sequence, permit, now, stopped, forgotten)
        except StatementRefusedError as exc:
            return {f"RECEIVER_{exc.code}": exc.detail}
        return {}

    def _check(
        self,
        conn: Any,
        sequence: int,
        permit: Mapping[str, Any],
        now: datetime,
        stopped: Callable[[], set[str]],
        forgotten: Forgotten,
    ) -> None:
        rule = self._rule_of(permit)
        of, path = _about(rule)
        if not rule.moves or of is None:
            return
        try:
            moves = rule.moves.read(permit["action"]["parameters"], rule.operation_id)
            thing_id = id_at(permit["action"]["parameters"], path)
        except MoneyUnreadableError as exc:
            raise StatementRefusedError(STATEMENT_DIFFERS, str(exc)) from exc
        if thing_id is None:
            raise StatementRefusedError(
                STATEMENT_DIFFERS, f"{path!r} is not written like the ID of a {of}"
            )
        asked, what = moves.money, f"{of} {thing_id}"
        thing = thing_digest(self._organisation_id, of, thing_id)
        if rule.statements:
            said = Statements(
                _InLedger(conn, sequence),
                self._roles,
                self._organisation_id,
                stopped=stopped,
                forgotten=forgotten,
            ).require(
                rule.statements,
                of,
                {"id": thing_id},
                str(permit["action"]["subject_key_id"]),
                now,
            )
            if permit["obligations_digest"] != obligations_digest(
                one.sealed() for one in said
            ):
                raise StatementRefusedError(
                    STATEMENT_CHANGED,
                    f"the permit was not made for what is signed about {what} now; "
                    "decide again",
                )
            self._require_fits(
                least_of(said, moves, what), asked, self._let_in(conn, thing), what
            )
        conn.execute(
            "INSERT INTO receiver_stated_payments (organisation_id, "
            "execution_authorization_id, thing_digest, minor_units, currency) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT (organisation_id, "
            "execution_authorization_id) DO NOTHING",
            (
                permit["organisation_id"],
                permit["execution_authorization_id"],
                thing,
                asked.minor,
                asked.currency,
            ),
        )

    def _rule_of(self, permit: Mapping[str, Any]) -> OperationRule:
        mine = [
            rule
            for rule in self._rules
            if rule.mismatch(permit["action"], permit["dispatch"]) is None
        ]
        if not mine:
            raise StatementRefusedError(
                OPERATION_NOT_DECLARED,
                "no operation in PV_OPERATIONS_FILE of this gate covers the request",
            )
        if len(mine) > 1 and any(rule.moves for rule in mine):
            raise StatementRefusedError(
                OPERATION_AMBIGUOUS,
                f"{', '.join(r.operation_id for r in mine)} all cover the request",
            )
        return mine[0]

    @staticmethod
    def _require_fits(
        least: Statement, asked: Money, let_in: tuple[Money, ...], what: str
    ) -> None:
        if {money.currency for money in let_in} - {asked.currency}:
            raise StatementRefusedError(
                STATEMENT_DIFFERS,
                f"{' and '.join(str(money) for money in let_in)} was let in for {what}, "
                f"and this is in {asked.currency}",
            )
        used = let_in[0] if let_in else None
        if asked.minor + (used.minor if used else 0) > least.money.minor:
            raise too_much(least.role, what, least.money, asked, used)

    def _let_in(self, conn: Any, thing: str) -> tuple[Money, ...]:
        """What went in for this thing and is not known to have failed."""
        rows = conn.execute(
            "SELECT p.currency, SUM(p.minor_units) FROM receiver_stated_payments p "
            "JOIN receiver_transactions t ON t.organisation_id = p.organisation_id "
            "AND t.execution_authorization_id = p.execution_authorization_id "
            "AND t.operation = ? WHERE p.thing_digest = ? AND t.state <> ? "
            "GROUP BY p.currency ORDER BY p.currency",
            (BILL, thing, NOT_EXECUTED),
        ).fetchall()
        return tuple(Money(int(units), str(currency)) for currency, units in rows)
