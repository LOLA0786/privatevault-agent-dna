"""Which findings meet a request, and what they do to it (ADR 0078).

``GuardGate.look`` asks the ledger, never the caller. Its answer can turn an ALLOW into
a hold or a block and nothing else: nothing in it says that a request is safe.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from agent_dna.authority_v01 import sha256_digest
from agent_dna.grants import note_commit
from agent_dna.identity import fold_agent_id
from agent_dna.money import plain_id
from agent_dna.operation_registry import AGENT_KIND, OperationMatch

from . import GUARDS_CLEAR
from .asking import QUESTION_SPEC, Asker, Counted
from .config import (
    EVERY_REQUEST,
    GUARD_FLOODED,
    GUARD_SILENT,
    HOLD,
    STOP,
    TEXT,
    Guard,
    GuardConfig,
    GuardConfigError,
)
from .ledger import GuardLedger, Reported, Subject, stamp

FINDINGS_SPEC = "pv-guard-findings/0.1"


@dataclass(frozen=True)
class Met:
    """One finding that a request met. ``shown`` is what a person reads and signs."""

    finding_id: str
    guard: str
    code: str
    then: str
    says: str
    since: str | None

    def shown(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "guard": self.guard,
            "code": self.code,
            "says": self.says,
            "since": self.since,
        }


def findings_digest(shown: Sequence[Mapping[str, Any]]) -> str:
    """What an approval names in ``decision_input_digest``. A phone can work it out
    from the list it shows, so nobody on the way can change a sentence."""
    return sha256_digest({"spec": FINDINGS_SPEC, "findings": [dict(s) for s in shown]})


def clearing(
    guard_id: str,
    findings: Sequence[Mapping[str, Any]],
    *,
    because: str,
    reader: str,
    organisation: str,
) -> dict[str, Any]:
    """The action a person signs to end findings, from the ones that ``GET
    /v1/guards/findings`` lists. The sentences are in it: a number alone would let
    whoever asks the person show them another one."""
    return {
        "subject_principal": f"{reader}@{organisation}",
        "subject_key_id": reader,
        "action": GUARDS_CLEAR,
        "resource": f"guard:{guard_id}",
        "parameters": {
            "because": because,
            **{
                f["finding_id"]: f"{f['about']}: {f['says'] or f['code']}"
                for f in findings
            },
        },
    }


def subject_of(kind: str, parts: Sequence[str]) -> Subject:
    """A number is compared as a number: leading zeros, blanks and hyphens in it make
    no other account. Matching too much only holds more; matching too little pays."""
    if kind == AGENT_KIND:
        return Subject(kind, fold_agent_id(parts[0]))
    plain = []
    for part in parts:
        digits = re.sub(r"[ ./-]", "", part)
        plain.append((digits.lstrip("0") or "0") if digits.isdecimal() else part)
    return Subject(kind, "|".join(plain))


def in_words(findings: Sequence[Met]) -> str:
    return "; ".join(f"{m.guard}: {m.code}: {m.says}" for m in findings)


@dataclass(frozen=True)
class Look:
    config_digest: str
    guards: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    stops: tuple[Met, ...] = ()
    holds: tuple[Met, ...] = ()
    observed: tuple[Met, ...] = ()  # by guards that only look: no effect

    @property
    def digest(self) -> str | None:
        """What an approval of this request has to name; None when it need not."""
        return findings_digest([m.shown() for m in self.holds]) if self.holds else None

    def uncovered(self, approved: Collection[str]) -> list[Met]:
        """What stands against a permit: every stop, and every hold that the sealed
        approval was not signed for."""
        return [*self.stops, *(m for m in self.holds if m.finding_id not in approved)]

    def sealed(self) -> dict[str, Any]:
        """For the decision record."""
        return {
            "file": self.config_digest,
            "guards": dict(self.guards),
            "findings": [m.shown() for m in (*self.stops, *self.holds)],
            "observed": [{**m.shown(), "then": m.then} for m in self.observed],
        }


@dataclass(frozen=True)
class Request:
    """What guards are looked up by, read by the server from the sealed request."""

    agent_id: str
    operation_ids: tuple[str, ...] = ()
    names: Mapping[str, str] = field(default_factory=dict)
    money: Mapping[str, Any] | None = None
    text: bool = True  # it can carry words of the agent's own; so does the unknown


def request_of(agent_id: str, match: OperationMatch | None, parameters: Any) -> Request:
    """MoneyUnreadableError when the request does not name what it should."""
    if match is None:
        return Request(agent_id)
    money = None
    if match.moves:
        sealed = match.moves.read(parameters, str(match.operation_id)).sealed()
        money = {key: sealed[key] for key in ("minor_units", "currency")}
    names = match.named(parameters)
    return Request(agent_id, match.operation_ids, names, money, match.text)


def sealed_questions(posture: Mapping[str, Any] | None) -> dict[str, str]:
    """What the guards were asked for this record, to ask the same again."""
    guards = ((posture or {}).get("guards") or {}).get("guards") or {}
    return {name: g["question"] for name, g in guards.items() if "question" in g}


def approved_findings(posture: Mapping[str, Any] | None) -> set[str]:
    """The findings that a record sealed under an approval says were approved."""
    sealed = (posture or {}).get("guards")
    listed = sealed.get("findings", []) if isinstance(sealed, Mapping) else []
    return {str(m.get("finding_id")) for m in listed}


class GuardGate:
    def __init__(self, config: GuardConfig, ledger: GuardLedger) -> None:
        self.config = config
        self.ledger = ledger
        self._askers = {
            g.guard_id: Asker(g.guard_id, g.asks, g.codes)
            for g in config.guards.values()
            if g.asks is not None
        }
        for guard_id, name, kind, parts in ledger.shapes():
            guard = config.guards.get(guard_id)
            code = guard.codes.get(name) if guard is not None else None
            if code is not None and (code.about, code.parts) != (kind, parts):
                raise GuardConfigError(
                    f"{guard_id}: {name} has open findings about {kind!r} in {parts} "
                    "field(s), which the files no longer say; they would match nothing. "
                    "Clear them first, or give the code another name"
                )

    # ---- a guard's report ------------------------------------------------------

    def read_report(self, guard: Guard, findings: Sequence[Any]) -> list[Reported]:
        """ValueError for a code that is not this guard's, or an ID of another shape."""
        read = []
        for at, finding in enumerate(findings):
            code = guard.codes.get(finding.code)
            if code is None:
                raise ValueError(f"findings[{at}]: {guard.guard_id} has no such code")
            if len(finding.about) != code.parts:
                raise ValueError(
                    f"findings[{at}]: a {code.about} is {code.parts} value(s), in the "
                    "order the operations name them"
                )
            values = list(finding.about)
            if code.about != AGENT_KIND:
                values = [plain_id(v, f"findings[{at}].about") for v in values]
            subject = subject_of(code.about, values)
            read.append(Reported(finding.code, subject, finding.source_digest))
        return read

    # ---- a request --------------------------------------------------------------

    def look(
        self,
        request: Request,
        *,
        now: float,
        count: bool = False,
        questions: Mapping[str, str] | None = None,
        ask: bool = True,
    ) -> Look | None:
        """The findings of every guard that covers this request; None when none does.

        ``count`` is for a decide: findings count the requests that met them, and a
        guard that is asked counts the payment. ``questions`` are those of the decide,
        for a second look; without ``ask``, only reports are looked up."""
        covering = {
            g.guard_id: g
            for g in self.config.guards.values()
            if g.is_for(request.operation_ids, request.text)
        }
        if not covering:
            return None
        shown: dict[str, Mapping[str, Any]] = {}
        met = self._reported(request, covering, shown, now, count)
        if ask:
            met += self._asked(request, covering, shown, now, count, questions or {})
        met.sort(key=lambda m: (m.guard, m.code, m.finding_id))
        enforced = [m for m in met if covering[m.guard].enforcing]
        return Look(
            self.config.digest,
            shown,
            tuple(m for m in enforced if m.then == STOP),
            tuple(m for m in enforced if m.then == HOLD),
            tuple(m for m in met if not covering[m.guard].enforcing),
        )

    def _reported(
        self,
        request: Request,
        covering: Mapping[str, Guard],
        shown: dict[str, Mapping[str, Any]],
        now: float,
        count: bool,
    ) -> list[Met]:
        subjects = [subject_of(k, v.split("|")) for k, v in request.names.items()]
        subjects.append(subject_of(AGENT_KIND, [request.agent_id]))
        met = []
        for found in self.ledger.about(subjects):
            guard = covering.get(found.guard_id)
            if guard is not None and found.code in guard.codes:
                since = stamp(found.first_seen)
                met.append(_met(guard, found.code, found.finding_id, since))
        if count and met:
            self.ledger.count_request([m.finding_id for m in met])
        for guard in covering.values():
            if guard.asks is not None:
                continue
            state = self.ledger.state_of(guard.guard_id)
            last = None if state.last_report is None else stamp(state.last_report)
            shown[guard.guard_id] = {"mode": _mode(guard), "last_report": last}
            # A report from the future is a clock that jumped, not a sign of life.
            if (
                state.last_report is None
                or abs(now - state.last_report) > guard.silent_after_seconds
            ):
                met.append(_silent(guard, _STOPPED_REPORTING, last))
            if state.open_findings > guard.most_open:
                met.append(_flooded(guard))
        return met

    def _asked(
        self,
        request: Request,
        covering: Mapping[str, Guard],
        shown: dict[str, Mapping[str, Any]],
        now: float,
        count: bool,
        questions: Mapping[str, str],
    ) -> list[Met]:
        met = []
        for guard_id, asker in self._askers.items():
            if guard_id not in covering:
                continue
            guard = covering[guard_id]
            question = questions.get(guard_id) or secrets.token_hex(32)
            codes = asker.ask(
                {
                    "spec": QUESTION_SPEC,
                    "question": question,
                    "count": count,
                    "operations": list(request.operation_ids),
                    "about": {k: v.split("|") for k, v in request.names.items()},
                    "money": request.money,
                }
            )
            if codes is not None and count:
                note_commit(Counted(asker, question))
            shown[guard_id] = {"mode": _mode(guard), "question": question}
            if codes is None:
                met.append(_silent(guard, _NO_ANSWER, None))
            else:
                met += [_met(guard, c, f"{guard_id}:{c}", None) for c in codes]
        if count and met:
            self.ledger.count_answers([(m.guard, m.code) for m in met], now)
        return met

    # ---- for people ------------------------------------------------------------

    def describe(self) -> dict[str, Any]:
        """For ``GET /v1/runtime``, which agents can read: no subject and no count."""
        return {
            "status": "attached",
            "file": self.config.digest,
            "guards": {g.guard_id: described(g) for g in self.config.guards.values()},
        }

    def open_among(
        self, guard_id: str, finding_ids: Collection[str]
    ) -> list[dict[str, Any]]:
        """For ``clearing``."""
        found = self.ledger.open_among(guard_id, finding_ids)
        return [{**f, "says": self._says(guard_id, f["code"])} for f in found]

    def _says(self, guard_id: str, name: str) -> str | None:
        """None for a code that is no longer in the file: it has no effect either."""
        guard = self.config.guards.get(guard_id)
        code = guard.codes.get(name) if guard is not None else None
        return code.says if code else None

    def overview(self, *, limit: int) -> dict[str, Any]:
        """For the people who clear findings."""
        guards: dict[str, dict[str, Any]] = {}
        for guard in self.config.guards.values():
            if guard.asks is not None:
                answers = self.ledger.answers(guard.guard_id)
                guards[guard.guard_id] = {"mode": _mode(guard), "answers": answers}
                continue
            state = self.ledger.state_of(guard.guard_id)
            guards[guard.guard_id] = {
                "mode": _mode(guard),
                "last_report": (
                    None if state.last_report is None else stamp(state.last_report)
                ),
                "flooded": state.open_findings > guard.most_open,
                **self.ledger.tally(guard.guard_id),
            }
        listed = self.ledger.listed(limit=limit)
        for finding in listed:
            found_by = self.config.guards.get(finding["guard"])
            code = found_by.codes.get(finding["code"]) if found_by else None
            finding["then"] = code.then if code else None
            finding["says"] = self._says(finding["guard"], finding["code"])
        return {"guards": guards, "findings": listed, "head": self.ledger.head()}


_STOPPED_REPORTING = "This guard has stopped reporting. It may have missed something."
_NO_ANSWER = "This guard did not answer. Nobody has checked this request."


def _mode(guard: Guard) -> str:
    return "enforce" if guard.enforcing else "observe"


def described(guard: Guard) -> dict[str, Any]:
    """What a guard's word does here, without a subject and without a count."""
    everything = TEXT if guard.only_text else EVERY_REQUEST
    return {
        "mode": _mode(guard),
        "covers": everything if guard.covers is None else sorted(guard.covers),
        **(
            {"asked": True}
            if guard.asks is not None
            else {"silent_after_seconds": guard.silent_after_seconds}
        ),
        "codes": {
            name: {"about": c.about, "then": c.then}
            for name, c in sorted(guard.codes.items())
        },
    }


def _met(guard: Guard, code: str, finding_id: str, since: str | None) -> Met:
    entry = guard.codes[code]
    return Met(finding_id, guard.guard_id, code, entry.then, entry.says, since)


def _silent(guard: Guard, says: str, last: str | None) -> Met:
    name = f"{guard.guard_id}:silent"
    return Met(name, guard.guard_id, GUARD_SILENT, HOLD, says, last)


def _flooded(guard: Guard) -> Met:
    return Met(
        f"{guard.guard_id}:flooded",
        guard.guard_id,
        GUARD_FLOODED,
        HOLD,
        "This guard has more open findings than it may have. One may be hidden there.",
        None,
    )
