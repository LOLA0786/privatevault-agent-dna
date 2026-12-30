"""What the server does with a bill: at the decision, and before the permit (ADR 0082)."""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from agent_dna.money import MoneyUnreadableError, MovesRule
from agent_dna.operation_registry import OperationMatch, OperationRegistry
from agent_dna.results import Admission, Delivery, Effect, Result

from .attempts import Attempt, BillAttempts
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


def _taken(bill: Mapping[str, Any], first: Attempt | None) -> BillRefusedError:
    if first is None:
        return BillRefusedError(BILL_TAKEN, f"{bill['id']} is not held; decide again")
    by = f"decision {first.decision_id or '(being sealed)'}"
    shown = _shown(first)
    if "permit_at" not in shown:
        says = f"{by} has {bill['id']} until {shown['permit_until']}"
    else:
        says = (
            f"{by} has a permit for {bill['id']} since {shown['permit_at']}. "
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
        self, book: BillBook, attempts: BillAttempts, receivers: Receivers
    ) -> None:
        self._book, self._attempts, self._receivers = book, attempts, receivers

    def close(self) -> None:
        self._attempts.close()

    def check(
        self, match: OperationMatch, parameters: Any
    ) -> dict[str, Any] | Literal[False] | None:
        """The bill that a request pays: False when its operation has none, None when
        nobody said. BillRefusedError when the book has it otherwise, or not at all."""
        if not match.bill:
            return False if match.bill is False else None
        moves = match.moves
        if not isinstance(moves, MovesRule):  # the operations file sees to this
            raise TypeError("a bill without money")
        money = moves.read(parameters, str(match.operation_id)).money
        return self._book.check(parameters, match.bill, match.names, money)

    def require_free(self, bill: Mapping[str, Any]) -> None:
        """Before a person is asked for a payment that cannot be made any more."""
        first = self._attempts.live(bill["digest"], now=time.time())
        if first is not None:
            raise _taken(bill, first)

    def take(self, bill: Mapping[str, Any], *, holder: str, seconds: float) -> Taken:
        """For an ALLOW, for as long as a permit can follow from it."""
        digest, now = bill["digest"], time.time()
        if not self._attempts.take(
            digest, bill["id"], holder=holder, now=now, hold_seconds=seconds
        ):
            raise _taken(bill, self._attempts.live(digest, now=now))
        return Taken(self._attempts, digest, holder)

    def first_attempt(self, bill: Mapping[str, Any]) -> dict[str, Any] | None:
        first = self._attempts.live(bill["digest"], now=time.time())
        return None if first is None else _shown(first)

    def before_permit(
        self,
        match: OperationMatch,
        sealed: Mapping[str, Any] | None,
        *,
        decision_id: str,
        action: Mapping[str, Any],
        dispatch: Mapping[str, Any],
    ) -> Mapping[str, Any] | None:
        """Rules 4 and 8: the book is asked again, and the permit names this bill and no
        other. An operation without a bill names none."""
        wanted = sealed["digest"] if sealed else NO_BILL_DIGEST
        if dispatch.get("idempotency_key_digest") != wanted:
            named = (
                f"the digest of {sealed['id']}" if sealed else "zeros: it pays no bill"
            )
            raise BillRefusedError(
                BILL_DIFFERS, f"dispatch.idempotency_key_digest has to be {named}"
            )
        try:
            now = self.check(match, action.get("parameters"))
        except MoneyUnreadableError as exc:
            raise BillRefusedError(BILL_CHANGED, str(exc)) from exc
        if (now or None) != sealed:
            raise BillRefusedError(
                BILL_CHANGED, "the bill is not as it was at the decision; decide again"
            )
        if sealed is not None:
            first = self._attempts.live(sealed["digest"], now=time.time())
            if first is None or first.decision_id != decision_id:
                raise _taken(sealed, first)
        return sealed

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
            f"the permit for {bill['id']} took too long and has ended; decide again",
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


def the_book(
    env: Mapping[str, str], registry: OperationRegistry | None
) -> BookFile | None:
    """The book's file when operations name a bill. One without the other would leave
    one of them without effect, so the server does not start."""
    billed = registry.billed if registry is not None else []
    book = book_file_from_env(env)
    if billed and book is None:
        raise BillConfigError(
            f"{BILLS_ENV} is unset, and these operations name a bill: {', '.join(billed)}"
        )
    if book is not None and not billed:
        raise BillConfigError(
            f'{BILLS_ENV} is set, and no operation says which field has its "bill"'
        )
    return book
