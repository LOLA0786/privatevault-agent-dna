"""What each receiver knows about each person, added up from the log (ADR 0080).

Counts go up. Nothing here takes one back and no time ends one: who has learnt a date of
birth knows it.
"""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .codes import (
    ASKED_ABOUT,
    NEVER_TOGETHER,
    NEVER_TOGETHER_OUTSIDE,
    PEOPLE_THIS_YEAR,
    PEOPLE_TODAY,
    TOO_MANY_FIELDS,
    TOO_MUCH_OUTSIDE,
)
from .rules import Kind, Receiver, Share

GIVEN, REFUSED, KEPT, SAME, OPENED = "given", "refused", "kept", "same", "opened"

A_DAY, A_YEAR = 86_400, 365 * 86_400


@dataclass(frozen=True)
class Had:
    """One field that one receiver has of a person."""

    receiver: str
    field: str
    outside: bool


class _Lately:
    """How many different people one receiver asked about in the last while. It rolls: at
    midnight nothing starts again."""

    def __init__(self, seconds: int) -> None:
        self.seconds = seconds
        self._asked: deque[tuple[int, str]] = deque()
        self._times: Counter[str] = Counter()

    def add(self, at: int, person: str) -> None:
        self._asked.append((at, person))
        self._times[person] += 1

    def full(self, now: int, person: str, most: int) -> bool:
        while self._asked and self._asked[0][0] <= now - self.seconds:
            _, gone = self._asked.popleft()
            self._times[gone] -= 1
            if not self._times[gone]:
                del self._times[gone]
        return person not in self._times and len(self._times) >= most


class Tally:
    def __init__(self, was: Mapping[str, str] | None = None) -> None:
        """``was`` maps a receiver's earlier name to the one it has now."""
        self._was = dict(was or {})
        self._joined: dict[str, str] = {}  # a number, and the one that stands for it
        self._had: dict[str, frozenset[Had]] = {}
        self._sets: dict[frozenset[Had], frozenset[Had]] = {}  # each kept once
        self._asked: dict[tuple[str, str], tuple[_Lately, _Lately]] = {}
        self.agents: dict[str, str] = {}
        self.fields: dict[str, set[str]] = {}

    # ---- the log ---------------------------------------------------------------

    def take_in(self, event: Mapping[str, Any], at: int) -> None:
        if event["kind"] == SAME:
            self._join(event["people"])
        if event["kind"] not in (GIVEN, REFUSED) or event["person"] is None:
            return
        receiver, about = self._now(event["receiver"]), event["about"]
        person = self._join([event["person"], *event["same_as"]])
        if event["kind"] == GIVEN or event["why"] in ASKED_ABOUT:
            for lately in self._lately(receiver, about):
                lately.add(at, event["person"])
        if event["kind"] == GIVEN:
            got = {Had(receiver, f, event["outside"]) for f in event["fields"]}
            self._keep(person, self._had.get(person, frozenset()) | got)
            self.agents[event["agent"]] = receiver
            self.fields.setdefault(about, set()).update(event["fields"])

    def _now(self, receiver: str) -> str:
        return self._was.get(receiver, receiver)

    def _lately(self, receiver: str, about: str) -> tuple[_Lately, _Lately]:
        found = self._asked.get((receiver, about))
        if found is None:
            found = self._asked[receiver, about] = (_Lately(A_DAY), _Lately(A_YEAR))
        return found

    def _keep(self, person: str, had: frozenset[Had]) -> None:
        self._had[person] = self._sets.setdefault(had, had)

    def _one(self, number: str) -> str:
        one = number
        while one in self._joined:
            one = self._joined[one]
        while number != one:  # so that the way there stays short
            self._joined[number], number = one, self._joined[number]
        return one

    def _join(self, numbers: Collection[str]) -> str:
        """These are one person, and so is everybody they were joined with before."""
        first, *others = dict.fromkeys(self._one(n) for n in numbers)
        for other in others:
            self._joined[other] = first
            if other in self._had:
                both = self._had.pop(other) | self._had.get(first, frozenset())
                self._keep(first, both)
        return first

    # ---- a request ---------------------------------------------------------------

    def why_not(
        self,
        receiver: Receiver,
        kind: Kind,
        fields: Iterable[str],
        *,
        person: str,
        same_as: Collection[str],
        now: int,
    ) -> str | None:
        """The limit that this request would break, or None. A field that a receiver has
        already breaks none."""
        share: Share = receiver.may_have[kind.name]
        asked, had = set(fields), self.about([person, *same_as])
        own = {h.field for h in had if h.receiver == receiver.name}
        if not asked <= own:
            own |= asked
            if len(own) > share.most_fields:
                return TOO_MANY_FIELDS
            if any(group <= own for group in kind.never_together):
                return NEVER_TOGETHER
        out = {h.field for h in had if h.outside}
        if receiver.outside and not asked <= out:
            out |= asked
            if len(out) > kind.most_outside:
                return TOO_MUCH_OUTSIDE
            if any(group <= out for group in kind.never_together_outside):
                return NEVER_TOGETHER_OUTSIDE
        today, this_year = self._lately(receiver.name, kind.name)
        if today.full(now, person, share.most_people_a_day):
            return PEOPLE_TODAY
        if this_year.full(now, person, share.most_people_a_year):
            return PEOPLE_THIS_YEAR
        return None

    def about(self, numbers: Collection[str]) -> set[Had]:
        """What everybody has of the person with these numbers."""
        found: set[Had] = set()
        for one in {self._one(n) for n in numbers}:
            found |= self._had.get(one, frozenset())
        return found

    def is_one_of(self, number: str, numbers: Collection[str]) -> bool:
        return self._one(number) in {self._one(n) for n in numbers}
