"""What the server does with a bill, and with a part of a total: at the decision, and before
the permit (ADR 0082, 0085).

With both comes what each role has said about it (``statements.py``): its number is the most
that may be paid, when it is less than the book's.

Both are a **claim** here: the sealed ``bill`` of a decision, or its ``total`` when it has no
bill. Each has the ``digest`` that the permit has to name, and gets one attempt.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Literal

from agent_dna.money import MoneyUnreadableError, MovesRule
from agent_dna.operation_registry import OperationMatch, OperationRegistry
from agent_dna.results import Admission, Delivery, Effect, Result

from .attempts import Attempt, BillAttempts, Share, TotalExceededError
from .book import (
    BILL_CHANGED,
    BILL_DIFFERS,
    BILL_PERMIT_ENDED,
    BILL_TAKEN,
    BILLS_ENV,
    BillBook,
    BillConfigError,
    BillRefusedError,
    BookFile,
    book_file_from_env,
)
from .statements import (
    STATEMENT_CHANGED,
    STATEMENT_DIFFERS,
    STATEMENTS_ENV,
    Roles,
    Statement,
    StatementRefusedError,
    Statements,
    roles_from_env,
    too_much,
)
from .totals import (
    TOTAL_BOOK_SPEC,
    TOTALS_ENV,
    TotalBook,
    exceeded,
)
from .word import Receivers, WordRefusedError, check_word

# What a permit that pays no bill has in ``idempotency_key_digest``.
NO_BILL_DIGEST = "sha256:" + "0" * 64
# The server gave a permit, and sees nothing of what follows.
_AFTER_A_PERMIT = Result(Delivery.UNKNOWN, Admission.UNKNOWN, Effect.UNKNOWN)


def _clock(moment: float) -> str:
    return datetime.fromtimestamp(moment, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _shown(first: Attempt) -> dict[str, Any]:
    """The attempt that has a bill, for whoever asks for the same one."""
    if first.permit_id is None or first.permit_at is None:
        return {
            "decision_id": first.decision_id,
            "permit_until": _clock(first.held_until),
        }
    return {
        "decision_id": first.decision_id,
        "permit_id": first.permit_id,
        "permit_at": _clock(first.permit_at),
        "result": _AFTER_A_PERMIT.to_dict(),
    }


def claim_of(sealed: Mapping[str, Any]) -> dict[str, Any] | None:
    """What a decision has taken, by what was sealed about it."""
    return sealed.get("bill") or sealed.get("total") or None


def _called(claim: Mapping[str, Any]) -> str:
    """How people call it, also in ``pv bills list``."""
    if "part" not in claim:
        return str(claim["id"])
    return f"{claim['part']} of {claim['of']} {claim['id']}"


def _taken(claim: Mapping[str, Any], first: Attempt | None) -> BillRefusedError:
    called = _called(claim)
    if first is None:
        return BillRefusedError(BILL_TAKEN, f"{called} is not held; decide again")
    by = f"decision {first.decision_id or '(being sealed)'}"
    shown = _shown(first)
    if "permit_at" not in shown:
        says = f"{by} has {called} until {shown['permit_until']}"
    else:
        says = (
            f"{by} has a permit for {called} since {shown['permit_at']}. "
            f"{_AFTER_A_PERMIT.says}"
        )
    return BillRefusedError(BILL_TAKEN, says)


@dataclass(frozen=True)
class Taken:
    """The bill of an ALLOW; given back unless it is sealed (``grants.Releasable``)."""

    attempts: BillAttempts
    digest: str
    holder: str

    def sealed(self, decision_id: str) -> None:
        self.attempts.name(self.digest, holder=self.holder, decision_id=decision_id)

    def release(self) -> None:
        self.attempts.release(self.digest, holder=self.holder)


class BillGate:
    def __init__(
        self,
        book: BillBook | None,
        attempts: BillAttempts,
        receivers: Receivers,
        totals: TotalBook | None = None,
        statements: Statements | None = None,
    ) -> None:
        self._book, self._attempts, self._receivers = book, attempts, receivers
        self._totals = totals
        self.statements = statements

    def close(self) -> None:
        self._attempts.close()
        if self.statements is not None:
            self.statements.close()

    def check(
        self, match: OperationMatch, parameters: Any
    ) -> dict[str, Any] | Literal[False] | None:
        """The bill that a request pays: False when its operation has none, None when
        nobody said. BillRefusedError when the book has it otherwise, or not at all."""
        if not match.bill:
            return False if match.bill is False else None
        moves = match.moves
        # The operations file sees to the first, and the start of the server to the second.
        if not isinstance(moves, MovesRule) or self._book is None:
            raise TypeError("a bill without money, or without a book")
        money = moves.read(parameters, str(match.operation_id)).money
        return self._book.check(parameters, match.bill, match.names, money)

    def check_total(
        self, match: OperationMatch, parameters: Any, bill: Mapping[str, Any] | None
    ) -> tuple[dict[str, Any], Share] | None:
        """What a request is a part of, as it is sealed, and its share. None when its
        operation is a part of nothing."""
        if match.total is None:
            return None
        moves = match.moves
        if not isinstance(moves, MovesRule) or self._totals is None:
            raise TypeError("a total without money, or without a book")
        money = moves.read(parameters, str(match.operation_id)).money
        return self._totals.check(parameters, match.total, match.names, money, bill)

    def check_statements(
        self,
        match: OperationMatch,
        parameters: Any,
        payer: str,
        bill: Mapping[str, Any] | None,
        look: tuple[dict[str, Any], Share] | None,
    ) -> tuple[list[dict[str, Any]], tuple[dict[str, Any], Share] | None]:
        """What the roles of this operation have said, as it is sealed, and ``look`` with the
        smallest of their numbers, when that is less than the total."""
        if not match.statements:
            return [], look
        about = look[0] if look is not None else bill
        if self.statements is None or about is None:
            raise TypeError("statements without roles, or about nothing")
        if not isinstance(moves := match.moves, MovesRule):
            raise TypeError("statements about no money")
        money = moves.read(parameters, str(match.operation_id)).money
        of = about["of"] if look is not None else "bill"
        said = self.statements.require(match.statements, of, about, payer)
        what = f"{of} {about['id']}"
        for one in said:
            if one.money.currency != money.currency:
                raise StatementRefusedError(
                    STATEMENT_DIFFERS,
                    f"{one.role} spoke of {one.money.currency} for {what}",
                )
        least: Statement = min(said, key=lambda one: one.money.minor)
        if look is None:
            if money.minor > least.money.minor:
                raise too_much(least.role, what, least.money, money, None)
        elif least.money.minor < look[1].most:
            look = (
                look[0],
                replace(look[1], most=least.money.minor, by=least.role),
            )
        return [one.sealed() for one in said], look

    def require_free(
        self,
        claim: Mapping[str, Any],
        total: Mapping[str, Any] | None = None,
        share: Share | None = None,
    ) -> None:
        """Before a person is asked for a payment that cannot be made any more."""
        now = time.time()
        first = self._attempts.live(claim["digest"], now=now)
        if first is not None:
            raise _taken(claim, first)
        self._require_fits(claim, total, share, now)

    def _require_fits(
        self,
        claim: Mapping[str, Any],
        total: Mapping[str, Any] | None,
        share: Share | None,
        now: float,
    ) -> None:
        if total is None or share is None:
            return
        try:
            self._attempts.require_fits(claim["digest"], share, now=now)
        except TotalExceededError as exc:
            raise exceeded(total, share, exc) from exc

    def take(
        self,
        claim: Mapping[str, Any],
        *,
        holder: str,
        seconds: float,
        total: Mapping[str, Any] | None = None,
        share: Share | None = None,
    ) -> Taken:
        """For an ALLOW, for as long as a permit can follow from it."""
        digest, now = claim["digest"], time.time()
        try:
            got = self._attempts.take(
                digest,
                _called(claim),
                holder=holder,
                now=now,
                hold_seconds=seconds,
                share=share,
            )
        except TotalExceededError as exc:
            if total is None or share is None:
                raise
            raise exceeded(total, share, exc) from exc
        if not got:
            raise _taken(claim, self._attempts.live(digest, now=now))
        return Taken(self._attempts, digest, holder)

    def first_attempt(self, claim: Mapping[str, Any]) -> dict[str, Any] | None:
        first = self._attempts.live(claim["digest"], now=time.time())
        return None if first is None else _shown(first)

    def before_permit(
        self,
        match: OperationMatch,
        sealed: Mapping[str, Any],
        *,
        decision_id: str,
        action: Mapping[str, Any],
        dispatch: Mapping[str, Any],
        payer: str,
    ) -> Mapping[str, Any] | None:
        """Rules 4 and 8: the book is asked again, and the permit names this bill and no
        other. An operation without a bill names none. ``sealed`` is what the decision has
        about its ``bill``, its ``total`` and its ``statements``."""
        claim = claim_of(sealed)
        wanted = claim["digest"] if claim else NO_BILL_DIGEST
        if dispatch.get("idempotency_key_digest") != wanted:
            named = (
                f"the digest of {_called(claim)}" if claim else "zeros: it pays no bill"
            )
            raise BillRefusedError(
                BILL_DIFFERS, f"dispatch.idempotency_key_digest has to be {named}"
            )
        parameters = action.get("parameters")
        try:
            bill = self.check(match, parameters) or None
            look = self.check_total(match, parameters, bill)
            said, look = self.check_statements(match, parameters, payer, bill, look)
        except MoneyUnreadableError as exc:
            raise BillRefusedError(BILL_CHANGED, str(exc)) from exc
        if bill != sealed.get("bill") or (look is None) is (
            sealed.get("total") is not None
        ):
            raise BillRefusedError(
                BILL_CHANGED, "the bill is not as it was at the decision; decide again"
            )
        if said != (sealed.get("statements") or []):
            raise StatementRefusedError(
                STATEMENT_CHANGED, "a role has said something new since; decide again"
            )
        if claim is not None:
            moment = time.time()
            first = self._attempts.live(claim["digest"], now=moment)
            if first is None or first.decision_id != decision_id:
                raise _taken(claim, first)
            if look is not None:
                # The total may have changed, and more may have gone out elsewhere.
                self._require_fits(claim, *look, moment)
        return claim

    def permit_given(
        self,
        bill: Mapping[str, Any],
        *,
        decision_id: str,
        permit_id: str,
        permit_ends: str,
    ) -> None:
        digest = bill["digest"]
        if self._attempts.permit_given(
            digest,
            decision_id=decision_id,
            permit_id=permit_id,
            permit_ends=datetime.fromisoformat(permit_ends).timestamp(),
            clock=time.time,
        ):
            return
        first = self._attempts.live(digest, now=time.time())
        if first is not None and first.decision_id != decision_id:
            raise _taken(bill, first)
        raise BillRefusedError(
            BILL_PERMIT_ENDED,
            f"the permit for {_called(bill)} took too long and has ended; decide again",
        )

    def free(self, receipt: Any, *, brought_by: str) -> dict[str, Any]:
        return free_by_word(
            self._attempts, self._receivers, receipt, brought_by=brought_by
        )


def free_by_word(
    attempts: BillAttempts, receivers: Receivers, receipt: Any, *, brought_by: str
) -> dict[str, Any]:
    """Free a bill with its receiver's signed word. WordRefusedError when it is no such
    word, or the bill is not that permit's."""
    permit_id = (
        receipt.get("execution_authorization_id") if isinstance(receipt, dict) else None
    )
    permit = attempts.permit(permit_id) if isinstance(permit_id, str) else None
    if permit is None:
        raise WordRefusedError("it names no permit of this server")
    word = check_word(receipt, permit, receivers)
    freed = attempts.free(
        permit["dispatch"]["idempotency_key_digest"],
        permit_id=str(permit_id),
        word=word,
        receipt=receipt,
        brought_by=brought_by,
        now=time.time(),
    )
    if freed is None:
        raise WordRefusedError("that permit has no bill")
    bill_id, just_now = freed
    return {"bill": bill_id, "word": word, "freed": "now" if just_now else "before"}


def the_books(
    env: Mapping[str, str], registry: OperationRegistry | None
) -> tuple[BookFile | None, BookFile | None]:
    """The files of the bill book and of the total book, when operations name a bill or a
    total. One without the other would leave one of them without effect, so the server does
    not start."""
    bills, totals = (
        book_file_from_env(env),
        book_file_from_env(env, TOTALS_ENV, TOTAL_BOOK_SPEC),
    )
    billed = registry.billed if registry is not None else []
    totalled = registry.totalled if registry is not None else []
    for name, book, named, field, a_bill in (
        (BILLS_ENV, bills, billed, "bill", "a bill"),
        (TOTALS_ENV, totals, totalled, "total", "a total"),
    ):
        if named and book is None:
            raise BillConfigError(
                f"{name} is unset, and these operations name {a_bill}: {', '.join(named)}"
            )
        if book is not None and not named:
            raise BillConfigError(
                f'{name} is set, and no operation says which field has its "{field}"'
            )
    return bills, totals


def the_roles(
    env: Mapping[str, str], registry: OperationRegistry | None
) -> Roles | None:
    """The file of the roles, when operations wait for one. As with the books, one without
    the other does not start."""
    roles = roles_from_env(env)
    stated = registry.stated if registry is not None else {}
    if roles is None and stated:
        raise BillConfigError(
            f"{STATEMENTS_ENV} is unset, and these operations wait for a role: "
            + ", ".join(stated)
        )
    if roles is not None and not stated:
        raise BillConfigError(
            f'{STATEMENTS_ENV} is set, and no operation has "statements"'
        )
    wanted = {role for some in stated.values() for role in some}
    if missing := sorted(wanted - set(roles or {})):
        raise BillConfigError(
            f"{STATEMENTS_ENV}: nobody is in the role {' or '.join(missing)}"
        )
    return roles


def receivers_of(*books: BookFile | None) -> dict[str, dict[str, str]]:
    """The receipt keys in all of these files together."""
    known: dict[str, dict[str, str]] = {}
    for book in books:
        for receiver, keys in (book.receivers if book is not None else {}).items():
            before = known.setdefault(receiver, {})
            for key_id, key in keys.items():
                if before.setdefault(key_id, key) != key:
                    raise BillConfigError(
                        f"receivers: {receiver} has two keys by the name {key_id}"
                    )
    return known
