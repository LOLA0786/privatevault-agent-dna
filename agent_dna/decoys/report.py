"""An incident report draft, built only from an incident's signed events.

It is a draft for a person to review, not a filed report and not a finding:
it lists what the signed events show (when the first event was recorded,
which planted values were used and where each was planted, which agents and
credentials, the destination accounts of attempted payouts, what PrivateVault
did and which path each event came from) and when a report would be due if
the bank decides the incident is reportable: CERT-In's directions of 28
April 2022 ask for six hours from noticing it. Whether anything here is
fraud, who holds a destination account and whether to report are for the
bank to decide. PrivateVault never files it.

The draft's shape is ``pv-decoy-report/0.2`` (``spec`` beside its fields and
text). 0.2 renamed four fields of the unversioned first draft (0.1):
``suggested_types`` is ``observations``, ``stores_that_leaked`` is
``planted_in``, ``attempted_payees`` is ``destination_accounts`` and
``blocked_decisions`` is ``refused_actions``.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

REPORT_SPEC = "pv-decoy-report/0.2"
REPORT_WINDOW = timedelta(hours=6)
IST = timezone(timedelta(hours=5, minutes=30), "IST")
STATUS = "draft for review: not filed, not a finding"


def _when(stamp: str) -> datetime:
    """An event time, to the microsecond or (older events) the second."""
    form = "%Y-%m-%dT%H:%M:%S.%fZ" if "." in stamp else "%Y-%m-%dT%H:%M:%SZ"
    return datetime.strptime(stamp, form).replace(tzinfo=UTC)


def _both(moment: datetime) -> str:
    return (
        f"{moment.astimezone(IST):%d %b %Y %H:%M:%S} IST "
        f"({moment.astimezone(UTC):%Y-%m-%d %H:%M:%S} UTC)"
    )


def _utc(moment: datetime) -> str:
    """Date and time in UTC, to the millisecond."""
    utc = moment.astimezone(UTC)
    return f"{utc:%Y-%m-%d %H:%M:%S}.{utc.microsecond // 1000:03d} UTC"


def _stamp(moment: datetime) -> str:
    """Date and time to the millisecond, in UTC and then IST: a timeline can
    run over several days, and a time alone would read as one day."""
    ist = moment.astimezone(IST)
    return f"{_utc(moment)} ({ist:%d %b %Y %H:%M:%S}.{ist.microsecond // 1000:03d} IST)"


def _text(value: Any, limit: int = 120) -> str:
    """One line of something an agent or a reporter sent, defused for a
    plain-text report."""
    flat = " ".join(str(value).split())
    flat = flat.replace("`", "'")
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


def _amount(value: Any) -> str:
    try:
        return f"Rs {float(value):,.2f}"
    except (TypeError, ValueError):
        return _text(value, 20)


def _event_of(event: Mapping[str, Any]) -> str:
    detail = event.get("detail")
    return str(detail.get("event", "")) if isinstance(detail, Mapping) else ""


def _observations(events: Sequence[Mapping[str, Any]]) -> list[str]:
    """What the events show, each with the path it came from; a person
    decides what, if anything, to classify it as."""
    seen = []
    if any(e["kind"] == "decide" for e in events):
        seen.append(
            "an action an agent asked PrivateVault to decide (POST /v1/decide) "
            "carried a planted value: the action was refused before it ran and "
            "the agent suspended"
        )
    if any(
        e["kind"] == "sighting" and h.get("kind") != "key"
        for e in events
        for h in e.get("hits", [])
    ):
        seen.append(
            "planted records were seen in use outside PrivateVault, reported by "
            "the bank's own systems: PrivateVault blocked nothing there"
        )
    if any(
        e["kind"] == "sighting" and h.get("kind") == "key"
        for e in events
        for h in e.get("hits", [])
    ):
        seen.append(
            "a planted payout key was used directly against the payout simulator, "
            "outside PrivateVault: not blocked, and no money moved, because the "
            "simulator holds none"
        )
    return seen


def _describe(event: Mapping[str, Any]) -> str:
    kind = event["kind"]
    if kind == "decide":
        return (
            f"{event.get('agent_id', '?')}: {event.get('capability', '?')} carrying "
            "a planted value, refused before it ran; agent suspended"
        )
    if kind == "sealed":
        return f"the refusal sealed as record {str(event.get('record_hash', ''))[:16]}"
    if kind == "sighting":
        what = _event_of(event)
        text = f"seen at {_text(event.get('where', '?'), 40)}" + (
            f": {_text(what, 40)}" if what else ""
        )
        seen = _moment(event.get("observed_at"))
        if seen is not None:
            text += f" (the reporter saw it at {_utc(seen)}, by its own clock)"
        return text
    return _text(kind, 40)


def _moment(stamp: Any) -> datetime | None:
    """An optional time in an event, or None when absent or unreadable."""
    if not isinstance(stamp, str):
        return None
    try:
        return _when(stamp)
    except ValueError:
        return None


def _timeline(events: Sequence[Mapping[str, Any]]) -> list[str]:
    """One line per event, in the order PrivateVault recorded them, with the
    suspension written by a decide on a line of its own just before it."""
    lines = []
    for event in events:
        written = _moment(event.get("suspension_written_at"))
        if event["kind"] == "decide" and written is not None:
            lines.append(
                f"  {_stamp(written)}  {event.get('agent_id', '?')}: suspension "
                "written; its next decide is refused"
            )
        lines.append(f"  {_stamp(_when(event['occurred_at']))}  {_describe(event)}")
    return lines


def incident_report(  # noqa: C901 - one section per kind of fact
    incident_id: str,
    events: Sequence[Mapping[str, Any]],
    *,
    organisation: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """The draft as plain text and as fields. ``events`` are the incident's."""
    if not events:
        raise ValueError(f"incident {incident_id} has no events")
    ordered = sorted(events, key=lambda e: e["seq"])
    detected = _when(ordered[0]["occurred_at"])
    last = _when(ordered[-1]["occurred_at"])
    due = detected + REPORT_WINDOW
    moment = datetime.fromtimestamp(time.time() if now is None else now, UTC)

    stores: dict[str, set[str]] = {}
    agents: set[str] = set()
    credentials: set[str] = set()
    clients: set[str] = set()
    destinations: list[str] = []
    refused: list[str] = []
    suspended: set[str] = set()
    lockouts: list[str] = []
    for event in ordered:
        for hit in event.get("hits", []):
            stores.setdefault(hit["store"], set()).add(
                f"{hit['placement']} ({hit['kind']})"
            )
        if event.get("agent_id"):
            agents.add(str(event["agent_id"]))
        if event.get("credential"):
            credentials.add(str(event["credential"])[:16])
        if event.get("record_hash"):
            refused.append(str(event["record_hash"]))
        if "agent suspended" in event.get("actions", []) and event.get("agent_id"):
            suspended.add(str(event["agent_id"]))
        detail = event.get("detail") or {}
        client = detail.get("client") if isinstance(detail, Mapping) else None
        if isinstance(client, Mapping):
            clients.add(
                _text(f"{client.get('ip', '?')} {client.get('user_agent', '')}".strip())
            )
        payee = detail.get("beneficiary") if isinstance(detail, Mapping) else None
        if isinstance(payee, Mapping):
            destinations.append(
                _text(
                    ", ".join(
                        f"{k} {payee[k]}"
                        for k in ("name", "account_number", "ifsc", "vpa")
                        if payee.get(k)
                    )
                    + (
                        f"; amount {_amount(detail.get('amount'))}"
                        if detail.get("amount")
                        else ""
                    )
                )
            )
        for lock in event.get("lockouts", []):
            lockouts.append(_text(f"{lock}: awaiting a person"))

    observations = _observations(ordered)
    planted_at = {k: sorted(v) for k, v in sorted(stores.items())}
    fields: dict[str, Any] = {
        "incident_id": incident_id,
        "status": STATUS,
        "organisation": organisation or "(fill in)",
        "contact": "(fill in: name, role, phone, email)",
        "detected_at": _both(detected),
        "report_due_by": _both(due),
        "overdue": moment > due,
        "last_activity": _both(last),
        "observations": observations,
        "planted_in": planted_at,
        "agents": sorted(agents),
        "credentials": sorted(credentials),
        "clients": sorted(clients),
        "destination_accounts": destinations,
        "refused_actions": refused,
        "suspended_agents": sorted(suspended),
        "lockouts_awaiting_a_person": lockouts,
        "evidence": [e["event_hash"] for e in ordered],
    }
    lines = [
        f"DRAFT for review: incident {incident_id}",
        "Not filed, and not a finding of fraud or of who is responsible. It lists",
        "what the signed events below show. A person decides whether this is a",
        "reportable incident; if it is, they check it against the CERT-In form in",
        "force and file it within six hours of detection, and check the bank's",
        "other reporting duties (RBI's included).",
        "",
        f"Organisation:           {fields['organisation']}",
        f"Contact:                {fields['contact']}",
        f"Detected (first event): {fields['detected_at']}",
        f"If reportable, due by:  {fields['report_due_by']}"
        + ("  (PAST)" if fields["overdue"] else ""),
        f"Last activity:          {fields['last_activity']}",
        "",
        "What the events show (a person decides how to classify it):",
        *[f"  - {o}" for o in observations],
        "",
        "Where each planted value used was planted (each is unique to one place):",
        *[f"  - {store}: {', '.join(places)}" for store, places in planted_at.items()],
    ]
    if agents:
        lines += [
            "",
            "Agents whose actions carried planted values:",
            *[f"  - {a}" for a in sorted(agents)],
        ]
    if credentials:
        lines += [
            "",
            "Credentials they used (fingerprints):",
            *[f"  - {c}" for c in sorted(credentials)],
        ]
    if clients:
        lines += ["", "Seen from:", *[f"  - {c}" for c in sorted(clients)]]
    if destinations:
        lines += [
            "",
            "Destination accounts of attempted payouts (holders not verified; no",
            "money moved):",
            *[f"  - {d}" for d in destinations],
        ]
    lines += ["", "What PrivateVault did:"]
    lines += [f"  - refused an action before it ran: record {h[:16]}" for h in refused]
    lines += [f"  - suspended agent {a}" for a in sorted(suspended)]
    if lockouts:
        lines += ["  - listed bank logins to lock (waiting for a person):"]
        lines += [f"      {item}" for item in lockouts]
    if not (refused or suspended or lockouts):
        lines += ["  - recorded the events below; nothing else"]
    lines += [
        "",
        "Timeline, in the order PrivateVault recorded it (UTC, then IST):",
        *_timeline(ordered),
        "",
        "Evidence: these signed events, verifiable with the runtime's public key:",
        *[f"  {e['event_hash']}" for e in ordered],
    ]
    return {"spec": REPORT_SPEC, "fields": fields, "text": "\n".join(lines) + "\n"}
