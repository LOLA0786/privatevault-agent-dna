"""Which findings meet a request, and what they do to it (ADR 0078).

``GuardGate.look`` asks the ledger, never the caller. Its answer can turn an ALLOW into
a hold or a block and nothing else: nothing in it says that a request is safe.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from agent_dna.authority_v01 import sha256_digest
from agent_dna.identity import fold_agent_id
from agent_dna.money import plain_id
from agent_dna.operation_registry import AGENT_KIND

from .config import (
    GUARD_FLOODED,
    GUARD_SILENT,
    HOLD,
    STOP,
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


def approved_findings(posture: Mapping[str, Any] | None) -> set[str]:
    """The findings that a record sealed under an approval says were approved."""
    sealed = (posture or {}).get("guards")
    listed = sealed.get("findings", []) if isinstance(sealed, Mapping) else []
    return {str(m.get("finding_id")) for m in listed}


class GuardGate:
    def __init__(self, config: GuardConfig, ledger: GuardLedger) -> None:
        self.config = config
        self.ledger = ledger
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
        agent_id: str,
        operation_ids: Collection[str],
        names: Mapping[str, str],
        *,
        now: float,
        count: bool = False,
    ) -> Look | None:
        """The findings of every guard that covers this request; None when none does."""
        covering = {
            g.guard_id: g
            for g in self.config.guards.values()
            if g.covers_any(operation_ids)
        }
        if not covering:
            return None
        subjects = [subject_of(kind, value.split("|")) for kind, value in names.items()]
        subjects.append(subject_of(AGENT_KIND, [agent_id]))
        met: list[tuple[Guard, Met]] = []
        for found in self.ledger.about(subjects):
            guard = covering.get(found.guard_id)
            code = guard.codes.get(found.code) if guard is not None else None
            if guard is None or code is None:
                continue
            since = stamp(found.first_seen)
            met.append(
                (
                    guard,
                    Met(
                        found.finding_id,
                        guard.guard_id,
                        found.code,
                        code.then,
                        code.says,
                        since,
                    ),
                )
            )
        if count and met:
            self.ledger.count_request([m.finding_id for _, m in met])
        shown = {}
        for guard in covering.values():
            state = self.ledger.state_of(guard.guard_id)
            last = None if state.last_report is None else stamp(state.last_report)
            shown[guard.guard_id] = {
                "mode": "enforce" if guard.enforcing else "observe",
                "last_report": last,
            }
            # A report from the future is a clock that jumped, not a sign of life.
            if (
                state.last_report is None
                or abs(now - state.last_report) > guard.silent_after_seconds
            ):
                met.append((guard, _silent(guard, last)))
            if state.open_findings > guard.most_open:
                met.append((guard, _flooded(guard)))
        order = sorted(met, key=lambda x: (x[1].guard, x[1].code, x[1].finding_id))
        enforced = [m for guard, m in order if guard.enforcing]
        return Look(
            self.config.digest,
            shown,
            tuple(m for m in enforced if m.then == STOP),
            tuple(m for m in enforced if m.then == HOLD),
            tuple(m for guard, m in order if not guard.enforcing),
        )

    # ---- for people ------------------------------------------------------------

    def describe(self) -> dict[str, Any]:
        """For ``GET /v1/runtime``, which agents can read: no subject and no count."""
        return {
            "status": "attached",
            "file": self.config.digest,
            "guards": {
                g.guard_id: {
                    "mode": "enforce" if g.enforcing else "observe",
                    "covers": sorted(g.covers) if g.covers is not None else "*",
                    "silent_after_seconds": g.silent_after_seconds,
                    "codes": {
                        name: {"about": c.about, "then": c.then}
                        for name, c in sorted(g.codes.items())
                    },
                }
                for g in self.config.guards.values()
            },
        }

    def overview(self, *, limit: int) -> dict[str, Any]:
        """For the people who clear findings."""
        guards = {}
        for guard in self.config.guards.values():
            state = self.ledger.state_of(guard.guard_id)
            guards[guard.guard_id] = {
                "mode": "enforce" if guard.enforcing else "observe",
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
            # Without a guard or code in the file, a finding has no effect.
            finding["then"] = code.then if code else None
            finding["says"] = code.says if code else None
        return {"guards": guards, "findings": listed, "head": self.ledger.head()}


def _silent(guard: Guard, last: str | None) -> Met:
    return Met(
        f"{guard.guard_id}:silent",
        guard.guard_id,
        GUARD_SILENT,
        HOLD,
        "This guard has stopped reporting. It may have missed something.",
        last,
    )


def _flooded(guard: Guard) -> Met:
    return Met(
        f"{guard.guard_id}:flooded",
        guard.guard_id,
        GUARD_FLOODED,
        HOLD,
        "This guard has more open findings than it may have. One may be hidden there.",
        None,
    )
