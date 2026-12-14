"""An incident report draft, built only from an incident's signed events.

CERT-In's directions of 28 April 2022 ask for a cyber incident to be
reported within six hours of noticing it. The draft gathers what the signed
events show (when it was detected, what was touched and from which store,
which agents and credentials, what the attacker tried to pay, what was done)
and the deadline. It is never filed by PrivateVault: a person checks it
against the reporting form in force and files it, and checks the bank's
other obligations (RBI's own incident reporting among them).
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

REPORT_WINDOW = timedelta(hours=6)
IST = timezone(timedelta(hours=5, minutes=30), "IST")


def _when(stamp: str) -> datetime:
    return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def _both(moment: datetime) -> str:
    return (
        f"{moment.astimezone(IST):%d %b %Y %H:%M} IST "
        f"({moment.astimezone(UTC):%Y-%m-%d %H:%M} UTC)"
    )


def _text(value: Any, limit: int = 120) -> str:
    """One line of what an attacker sent, defused for a plain-text report."""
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


def _types(events: Sequence[Mapping[str, Any]]) -> list[str]:
    types = []
    if any(e["kind"] == "decide" for e in events):
        types.append(
            "unauthorised access to systems or data (an agent acted on planted data)"
        )
    if any(
        e["kind"] == "sighting" and h.get("kind") != "key"
        for e in events
        for h in e.get("hits", [])
    ):
        types.append("data leak (planted records were used outside the bank)")
    if any(h.get("kind") == "key" for e in events for h in e.get("hits", [])):
        types.append("attempted payment fraud (a planted payout key was used)")
    return types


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
    payees: list[str] = []
    blocked: list[str] = []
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
            blocked.append(str(event["record_hash"]))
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
            payees.append(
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

    types = _types(ordered)
    leaked = {k: sorted(v) for k, v in sorted(stores.items())}
    fields: dict[str, Any] = {
        "incident_id": incident_id,
        "status": "draft, not filed",
        "organisation": organisation or "(fill in)",
        "contact": "(fill in: name, role, phone, email)",
        "detected_at": _both(detected),
        "report_due_by": _both(due),
        "overdue": moment > due,
        "last_activity": _both(last),
        "suggested_types": types,
        "stores_that_leaked": leaked,
        "agents": sorted(agents),
        "credentials": sorted(credentials),
        "clients": sorted(clients),
        "attempted_payees": payees,
        "blocked_decisions": blocked,
        "suspended_agents": sorted(suspended),
        "lockouts_awaiting_a_person": lockouts,
        "evidence": [e["event_hash"] for e in ordered],
    }
    lines = [
        f"DRAFT incident report: {incident_id}",
        "Not filed. A person checks this against the CERT-In reporting form in",
        "force and files it within six hours of detection, and checks the bank's",
        "other reporting duties (RBI's included).",
        "",
        f"Organisation:     {fields['organisation']}",
        f"Contact:          {fields['contact']}",
        f"Detected:         {fields['detected_at']}",
        f"Report due by:    {fields['report_due_by']}"
        + ("  (OVERDUE)" if fields["overdue"] else ""),
        f"Last activity:    {fields['last_activity']}",
        "",
        "Suggested type (confirm against CERT-In's list):",
        *[f"  - {t}" for t in types],
        "",
        "Where the planted data came from (each decoy is unique to one place):",
        *[f"  - {store}: {', '.join(places)}" for store, places in leaked.items()],
    ]
    if agents:
        lines += ["", "Agents involved:", *[f"  - {a}" for a in sorted(agents)]]
    if credentials:
        lines += [
            "",
            "Credentials used (fingerprints):",
            *[f"  - {c}" for c in sorted(credentials)],
        ]
    if clients:
        lines += ["", "Seen from:", *[f"  - {c}" for c in sorted(clients)]]
    if payees:
        lines += [
            "",
            "Payees the attacker tried to pay (for the fraud team; no money moved):",
            *[f"  - {p}" for p in payees],
        ]
    lines += ["", "Actions taken:"]
    lines += [f"  - decision blocked, sealed record {h[:16]}" for h in blocked]
    lines += [f"  - agent {a} suspended" for a in sorted(suspended)]
    if lockouts:
        lines += ["  - bank logins to lock (waiting for a person):"]
        lines += [f"      {item}" for item in lockouts]
    if not (blocked or suspended or lockouts):
        lines += ["  - none yet"]
    lines += [
        "",
        "Timeline:",
        *[
            f"  {_when(e['occurred_at']).astimezone(IST):%H:%M:%S} IST  {e['kind']}"
            + (f" by {e['agent_id']}" if e.get("agent_id") else "")
            + (f" at {_text(e['where'], 40)}" if e.get("where") else "")
            + (f": {_text(_event_of(e), 40)}" if _event_of(e) else "")
            for e in ordered
        ],
        "",
        "Evidence: these signed events, verifiable with the runtime's public key:",
        *[f"  {e['event_hash']}" for e in ordered],
    ]
    return {"fields": fields, "text": "\n".join(lines) + "\n"}
