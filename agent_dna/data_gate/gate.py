"""Hand out the named fields of one person, or nothing (ADR 0080).

``ReceiverGate`` has checked the permit and burned it. This looks up who asks, reads the
record, drops everything that was not named, counts, and only then answers. The caller
gets a yes with the fields, or a no without a reason. The reason is in the log.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Protocol

from agent_dna.authority_v01 import sha256_digest
from agent_dna.execution_v01 import bound_presenter_digest
from agent_dna.observability.logger import get_logger
from agent_dna.receiver.gate import ReceiverDecision, ReceiverGate

from .calls import TextHold
from .codes import (
    ANOTHER_RECORD,
    FIELD_EMPTY,
    FIELD_NOT_ALLOWED,
    MALFORMED,
    NOT_AN_OPERATION,
    NOT_SIGNED,
    OTHER_PRESENTER,
    TEXT_NOT_HELD,
    TOO_LATE,
    UNKNOWN_AGENT,
)
from .ledger import DataLedger, Event
from .people import People
from .rules import DataFileError, DataRules, Kind, Receiver, value_at
from .tally import GIVEN, KEPT, OPENED, REFUSED, Tally

_NO_APPROVAL = "sha256:" + "0" * 64
# Of the time to the answer: until then the record, and the count.
_FOR_THE_RECORD, _LAST_COUNT = 0.5, 0.7

_log = get_logger("pv.data")


class ReadsRecords(Protocol):
    def read(
        self, kind: Kind, person_id: str, seconds: float
    ) -> dict[str, Any] | str: ...


@dataclass(frozen=True)
class _Asked:
    """One admitted request, as far as it could be read."""

    event: Event  # what the log says about it, whatever comes
    receiver: Receiver | None = None
    kind: Kind | None = None
    person_id: str = ""
    why: str | None = None

    def refused(self, why: str) -> Event:
        return replace(self.event, kind=REFUSED, why=why)


class _RefusedError(Exception):
    def __init__(self, why: str) -> None:
        super().__init__(why)
        self.why = why


def reference(receipt: Mapping[str, Any] | None) -> str | None:
    """What the caller is told besides yes or no. The owner finds the reason with it, and
    it says nothing itself: it is the digest of a receipt that only the gate can sign."""
    return sha256_digest(receipt)[7:23] if receipt is not None else None


class DataGate:
    def __init__(
        self,
        gate: ReceiverGate,
        rules: DataRules,
        ledger: DataLedger,
        people: People,
        records: ReadsRecords,
        holds: TextHold | None = None,
    ) -> None:
        self.gate, self.rules, self.ledger = gate, rules, ledger
        self._people, self._records, self._holds = people, records, holds
        if rules.text_is_held and holds is None:
            raise DataFileError(
                "an agent of ours can read personal data here and then write to anybody: "
                "the gate needs PrivateVault to hold its words (PV_DATA_GUARD_URL), or "
                "each field that our agents may have needs text_may_follow"
            )
        if gate.require_presenter:
            bare = sorted(r.name for r in rules.receivers.values() if not r.presenters)
            if bare:
                raise DataFileError(
                    f"receivers without presenters: {', '.join(bare)}. A permit names "
                    "the certificate that may show it, and the file has to say whose it is"
                )
        self._open()

    def _open(self) -> None:
        """Refuse to start where the count would begin anew, and log a changed file."""
        self.ledger.catch_up()
        opened, tally = self.ledger.opened, self.ledger.tally
        key = self._people.fingerprint
        if opened is not None and opened["person_key"] != key:
            raise DataFileError(
                "this is another person key than the log's. Everybody would be somebody "
                "new, and every count would start again"
            )
        for agent, had_as in tally.agents.items():
            now = self.rules.receiver_of(agent)
            if now is not None and now.name != had_as:
                raise DataFileError(
                    f"{agent} has had data as {had_as}, and is in {now.name} now. Give "
                    f'{now.name} "was": ["{had_as}"], so that it counts on'
                )
        for about, fields in tally.fields.items():
            kind = self.rules.kinds.get(about)
            gone = fields - set(kind.fields) if kind is not None else fields
            if gone:
                raise DataFileError(
                    f"{about}: {', '.join(sorted(gone))} went out before and the file "
                    "does not know it any more. Leave it there under the same name, and "
                    "take it out of may_have"
                )
        if opened is None or opened["rules"] != self.rules.digest:
            event = Event(kind=OPENED, rules=self.rules.digest, person_key=key)
            self.ledger.add(lambda _tally, _now: event, now=time.time())

    # ---- a request ---------------------------------------------------------------

    def hand_out(
        self, decision: ReceiverDecision, path: str, *, begin: float
    ) -> dict[str, str | bool] | None:
        """The fields, or None. ``begin`` is when the request came, by the monotonic
        clock. Raises when the log cannot be written: the caller then says no."""
        permit = decision.authorization
        if not decision.admitted or permit is None:
            return None
        asked = self._read(permit, path, reference(decision.receipt))
        try:
            if asked.why is not None:
                raise _RefusedError(asked.why)
            values, same_as = self._values(asked, begin)
        except _RefusedError as refused:
            event = asked.refused(refused.why)
            self.ledger.add(lambda _tally, _now: event, now=time.time())
            return None
        if not self._count(asked, same_as, begin):
            return None
        return values if self._words_are_held(asked, begin) else None

    def _left(self, begin: float, part: float) -> float:
        """Seconds until this part of the time to the answer is over."""
        return begin + self.rules.answer_after * part - time.monotonic()

    def _read(self, permit: Mapping[str, Any], path: str, ref: str | None) -> _Asked:
        """Who asks, about whom, and for what. Of what the caller wrote, only names that
        the file knows reach the log: a date of birth can be sent as a field's name."""
        action = permit["action"]
        approval = permit.get("approval_artifact_digest")
        approval = None if approval == _NO_APPROVAL else approval
        event = Event(
            kind=GIVEN,
            ref=ref,
            agent=action["subject_key_id"],
            permit=permit["execution_authorization_id"],
            approval=approval,
        )

        def asked(why: str | None, **more: Any) -> _Asked:
            return _Asked(event, why=why, **more)

        receiver = self.rules.receiver_of(action["subject_key_id"])
        if receiver is None:
            return asked(UNKNOWN_AGENT)
        event = replace(
            event,
            receiver=receiver.name,
            outside=receiver.outside,
            model=receiver.model,
        )
        presenter = bound_presenter_digest(permit)
        if receiver.presenters and presenter not in receiver.presenters:
            return asked(OTHER_PRESENTER)
        kind = self.rules.kind_at(path)
        if kind is None or kind.name not in receiver.may_have:
            return asked(NOT_AN_OPERATION)
        event = replace(event, about=kind.name)
        said = action["parameters"]
        person_id, fields = said.get(kind.id_name), said.get("fields")
        if (
            set(said) != {kind.id_name, "fields"}
            or not isinstance(person_id, str)
            or not kind.id_pattern.fullmatch(person_id)
            or not person_id.strip(".")
            or not isinstance(fields, list)
            or not fields
            or not all(isinstance(name, str) for name in fields)
            or len(set(fields)) != len(fields)
        ):
            return asked(MALFORMED)
        event = replace(
            event,
            person=self._people.person(kind.name, person_id),
            fields=tuple(sorted(set(fields) & set(kind.fields))),
        )
        if not set(fields) <= receiver.may_have[kind.name].fields:
            return asked(FIELD_NOT_ALLOWED)
        needs_a_person = not receiver.ours or any(
            kind.fields[name].signed for name in fields
        )
        if needs_a_person and approval is None:
            return asked(NOT_SIGNED)
        return asked(None, receiver=receiver, kind=kind, person_id=person_id)

    def _values(
        self, asked: _Asked, begin: float
    ) -> tuple[dict[str, str | bool], tuple[str, ...]]:
        """The named fields of the record, and by which other numbers this person may be
        known already."""
        kind = asked.kind
        assert kind is not None
        seconds = self._left(begin, _FOR_THE_RECORD)
        if seconds <= 0:
            raise _RefusedError(TOO_LATE)
        record = self._records.read(kind, asked.person_id, seconds)
        if isinstance(record, str):
            raise _RefusedError(record)
        found = value_at(record, kind.id_at)
        found = str(found) if type(found) is int else found
        if found != asked.person_id:  # "c-7" can find C-7: one person, two counts
            raise _RefusedError(ANOTHER_RECORD)
        today = datetime.now(UTC).date()
        values: dict[str, str | bool] = {}
        for name in asked.event.fields:
            value = kind.fields[name].read(record, today)
            if value is None:
                raise _RefusedError(FIELD_EMPTY)
            values[name] = value
        same_as = []
        for name in kind.same_person_by:
            value = kind.fields[name].read(record, today)
            number = self._people.same_as(name, value) if value else None  # type: ignore[arg-type]
            if number is not None:
                same_as.append(number)
        return values, tuple(same_as)

    def _count(self, asked: _Asked, same_as: tuple[str, ...], begin: float) -> bool:
        """Into the log, and with that into the count. Before the answer: one that gets
        lost on the way counts as given."""
        receiver, kind, event = asked.receiver, asked.kind, asked.event
        assert receiver is not None and kind is not None and event.person is not None
        event = replace(event, same_as=same_as)
        person = event.person

        def make(tally: Tally, now: int) -> Event:
            why = tally.why_not(
                receiver,
                kind,
                event.fields,
                person=str(person),
                same_as=same_as,
                now=now,
            )
            if why is None and self._left(begin, _LAST_COUNT) <= 0:
                why = TOO_LATE
            return event if why is None else _Asked(event).refused(why)

        return bool(self.ledger.add(make, now=time.time())["kind"] == GIVEN)

    def _words_are_held(self, asked: _Asked, begin: float) -> bool:
        """Before our agent learns something, its words are held for a person."""
        receiver, kind = asked.receiver, asked.kind
        assert receiver is not None and kind is not None
        if not receiver.ours or all(
            kind.fields[name].text_may_follow for name in asked.event.fields
        ):
            return True
        assert self._holds is not None
        seconds = max(self._left(begin, 1), 0.01)
        problem = self._holds.problem(receiver.agents, seconds)
        if problem is None:
            return True
        _log.warning("nothing handed out: %s", problem)
        event = replace(asked.event, kind=KEPT, why=TEXT_NOT_HELD)
        self.ledger.add(lambda _tally, _now: event, now=time.time())
        return False


def tally_for(rules: DataRules) -> Tally:
    """A count that knows the receivers by the names they have now."""
    return Tally({old: r.name for r in rules.receivers.values() for old in r.was})
