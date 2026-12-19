"""Coverage: did every message between agents go through PrivateVault? (ADR 0065)

Two signed records meet here. PrivateVault's channel chain holds every
write and read it decided (``/v1/channels/events``). Each receiver's ledger
holds a receipt, signed with the receiver's own key, for everything it was
handed (``agent_dna.message_permits``). The report matches them:

* delivered: the receivers admitted it;
* decided: the admitted request matches an allowed decision in the chain,
  for the same channel, writer and bytes;
* went around: admitted, but the chain holds no such decision. It should
  be zero; anything else names the receipt to look at;
* refused at the door: handed to a receiver without a valid permit, by
  reason: the attempts to go around that the receivers stopped.

Both chains are verified first: hashes, order and signatures, against
PrivateVault keys and receiver keys the caller pins. The report cannot see
a message to an agent that runs no receiver, or one a receiver's operator
deleted together with the receiver's whole ledger; it says which receivers
it covers.

    pv channels receipts --db /var/lib/payments/messages.db > payments.json
    pv channels coverage --url https://pv.internal --api-key "$PV_AUDIT_KEY" \\
        --trusted-key "$PV_PUBLIC_KEY" --receipts payments.json \\
        --receiver-key payments=<hex> --html coverage.html
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from collections import Counter
from collections.abc import Collection, Iterable, Mapping
from pathlib import Path
from typing import Any

import httpx2

from .channels import bare_record_hash, verify_events
from .message_permits import (
    ADMITTED,
    READ,
    export_receipts,
    verify_message_receipts,
)
from .messages import url_is_trustworthy
from .signer_python import verify_trusted_envelope

COVERAGE_SPEC = "pv-channel-coverage/0.1"


def _bare(record_hash: Any) -> str | None:
    if not isinstance(record_hash, str):
        return None
    try:
        return bare_record_hash(record_hash)
    except ValueError:
        return None


def _chain_problems(
    events: list[dict[str, Any]], trusted_keys: Collection[str]
) -> list[str]:
    problems = [f"channel chain: {p}" for p in verify_events(events)]
    for item in events:
        envelope = item.get("envelope")
        digest = item.get("event_hash")
        seq = (item.get("event") or {}).get("seq")
        if not isinstance(envelope, dict) or not isinstance(digest, str):
            problems.append(f"channel chain: event {seq} is not signed")
            continue
        try:
            trusted = verify_trusted_envelope(
                envelope, digest, trusted_keys=trusted_keys
            )
        except (TypeError, ValueError, KeyError):
            trusted = False
        if not trusted:
            problems.append(
                f"channel chain: event {seq} is not signed by a PrivateVault key "
                "you pinned"
            )
    return problems


def _decisions(
    events: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    writes: dict[str, dict[str, Any]] = {}
    reads: dict[str, dict[str, Any]] = {}
    for item in events:
        event = item.get("event") or {}
        key = _bare(event.get("record_hash"))
        if key is None:
            continue
        if event.get("kind") == "write":
            writes[key] = event
        elif event.get("kind") == "channel_read":
            reads[key] = event
    return writes, reads


def _mismatch(receipt: dict[str, Any], event: dict[str, Any] | None) -> str | None:
    """Why an admitted receipt is not accounted for by the chain, or None."""
    if event is None:
        return "no decision with this record hash in the channel chain"
    if event.get("decision") != "allow":
        return f"the chain holds a {event.get('decision')} for it, not an allow"
    if event.get("channel") != receipt.get("channel"):
        return "the chain decided it for another channel"
    agent = (
        event.get("reader")
        if receipt.get("operation") == READ
        else (event.get("writer"))
    )
    if agent != receipt.get("writer"):
        return "the chain decided it for another agent"
    if event.get("arguments_digest") != receipt.get("message_digest"):
        return "the chain decided other bytes"
    return None


def coverage(
    events: list[dict[str, Any]],
    exports: Iterable[dict[str, Any]],
    *,
    trusted_keys: Collection[str],
    receiver_keys: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """The coverage report for these channel events and receiver exports."""
    pins = dict(receiver_keys or {})
    problems = _chain_problems(events, trusted_keys)
    writes, reads = _decisions(events)
    delivered = decided = 0
    around: list[dict[str, Any]] = []
    refused: Counter[str] = Counter()
    receivers: list[dict[str, Any]] = []
    admitted: set[str] = set()
    for export in exports:
        name = str(export.get("receiver"))
        key = pins.get(name) or str(export.get("public_key"))
        items = export.get("receipts") or []
        problems += [
            f"receiver {name}: {p}"
            for p in verify_message_receipts(items, public_key=key)
        ]
        receivers.append(
            {"receiver": name, "receipts": len(items), "key_pinned": name in pins}
        )
        for item in items:
            receipt = item.get("receipt") or {}
            if receipt.get("outcome") != ADMITTED:
                refused[str(receipt.get("code"))] += 1
                continue
            delivered += 1
            record = _bare(receipt.get("record_hash")) or ""
            admitted.add(record)
            chain = reads if receipt.get("operation") == READ else writes
            why = _mismatch(receipt, chain.get(record))
            if why is None:
                decided += 1
            else:
                around.append(
                    {
                        "receiver": name,
                        "seq": receipt.get("seq"),
                        "record_hash": receipt.get("record_hash"),
                        "channel": receipt.get("channel"),
                        "why": why,
                    }
                )
    names = {r["receiver"] for r in receivers}
    undelivered = sum(
        1
        for record, event in writes.items()
        if event.get("decision") == "allow"
        and names & set(event.get("readers") or [])
        and record not in admitted
    )
    return {
        "spec": COVERAGE_SPEC,
        "delivered": delivered,
        "decided": decided,
        "went_around": len(around),
        "refused_at_the_door": dict(sorted(refused.items())),
        "allowed_not_yet_delivered": undelivered,
        "receivers": receivers,
        "channel_events": len(events),
        "went_around_details": around,
        "problems": problems,
        "verified": not problems,
    }


def headline(report: dict[str, Any]) -> str:
    refused = sum(report["refused_at_the_door"].values())
    line = (
        f"{report['delivered']} delivered, {report['decided']} decided, "
        f"{report['went_around']} went around; {refused} refused at the door"
    )
    if not report["verified"]:
        line += f"; NOT VERIFIED: {len(report['problems'])} problem(s)"
    return line


def render_html(report: dict[str, Any]) -> str:
    def esc(value: Any) -> str:
        return html.escape(str(value))

    refused = (
        "".join(
            f"<tr><td>{esc(code)}</td><td>{count}</td></tr>"
            for code, count in report["refused_at_the_door"].items()
        )
        or '<tr><td colspan="2">none</td></tr>'
    )
    around = (
        "".join(
            f"<tr><td>{esc(a['receiver'])}</td><td>{esc(a['seq'])}</td>"
            f"<td>{esc(a['channel'])}</td><td><code>{esc(a['record_hash'])}</code></td>"
            f"<td>{esc(a['why'])}</td></tr>"
            for a in report["went_around_details"]
        )
        or '<tr><td colspan="5">none</td></tr>'
    )
    receivers = "".join(
        f"<tr><td>{esc(r['receiver'])}</td><td>{r['receipts']}</td>"
        f"<td>{'pinned' if r['key_pinned'] else 'from the export, not pinned'}</td></tr>"
        for r in report["receivers"]
    )
    problems = "".join(f"<li>{esc(p)}</li>" for p in report["problems"])
    verdict = (
        "Both chains verified."
        if report["verified"]
        else f"<strong>Not verified:</strong><ul>{problems}</ul>"
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Channel coverage</title>
<style>
body{{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:56rem;padding:0 1rem;color:#1b1f23}}
h1{{font-size:1.4rem}} table{{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}}
td,th{{border-bottom:1px solid #d8dde3;padding:.35rem .5rem;text-align:left;vertical-align:top}}
.big{{font-size:1.25rem;font-weight:600}} code{{font-size:.8rem;word-break:break-all}}
</style></head><body>
<h1>Did every message go through PrivateVault?</h1>
<p class="big">{esc(headline(report))}</p>
<p>{verdict}</p>
<p>{report["channel_events"]} channel events; {report["allowed_not_yet_delivered"]}
allowed writes to these receivers have no receipt yet (in flight, never sent,
or receipts not exported).</p>
<h2>Went around</h2>
<table><tr><th>Receiver</th><th>Receipt</th><th>Channel</th><th>Record</th><th>Why</th></tr>{around}</table>
<h2>Refused at the door</h2>
<table><tr><th>Reason</th><th>Count</th></tr>{refused}</table>
<h2>Receivers covered</h2>
<table><tr><th>Receiver</th><th>Receipts</th><th>Key</th></tr>{receivers}</table>
<p>Messages to an agent that runs no receiver are not covered here.</p>
</body></html>
"""


# ---- pv channels -----------------------------------------------------------


def fetch_events(
    url: str, api_key: str, *, client: httpx2.Client | None = None
) -> list[dict[str, Any]]:
    """Every channel event, oldest first, from a running PrivateVault."""
    if client is None and not url_is_trustworthy(url):
        raise ValueError(f"{url} is plain http to another machine; use https")
    events: list[dict[str, Any]] = []
    after = 0
    own = client is None
    http = client or httpx2.Client(timeout=30, trust_env=False)
    try:
        while True:
            response = http.get(
                f"{url.rstrip('/')}/v1/channels/events",
                params={"after": after, "limit": 1000},
                headers={"X-API-Key": api_key},
            )
            response.raise_for_status()
            page = response.json()["events"]
            events += page
            if len(page) < 1000:
                return events
            after = int(page[-1]["event"]["seq"])
    finally:
        if own:
            http.close()


def _pins(values: list[str]) -> dict[str, str]:
    pins: dict[str, str] = {}
    for value in values:
        name, sep, key = value.partition("=")
        if not sep or not name or not key:
            raise ValueError(f"--receiver-key {value!r}: give RECEIVER=HEX")
        pins[name] = key.strip().lower()
    return pins


def cmd_receipts(args: argparse.Namespace) -> int:
    try:
        exported = export_receipts(args.db)
    except ValueError as exc:
        print(f"pv channels receipts: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(exported, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


def cmd_coverage(args: argparse.Namespace) -> int:
    try:
        if args.events:
            loaded = json.loads(Path(args.events).read_text(encoding="utf-8"))
            events = loaded["events"] if isinstance(loaded, dict) else loaded
        elif args.url and args.api_key:
            events = fetch_events(args.url, args.api_key)
        else:
            raise ValueError("give --events FILE, or --url and --api-key")
        exports = [
            json.loads(Path(f).read_text(encoding="utf-8")) for f in args.receipts
        ]
        report = coverage(
            events,
            exports,
            trusted_keys=[k.lower() for k in args.trusted_key],
            receiver_keys=_pins(args.receiver_key),
        )
    except (OSError, ValueError, KeyError, httpx2.HTTPError) as exc:
        print(f"pv channels coverage: {exc}", file=sys.stderr)
        return 2
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2) + "\n", "utf-8")
    if args.html:
        Path(args.html).write_text(render_html(report), encoding="utf-8")
    print(headline(report))
    for problem in report["problems"]:
        print(f"  problem: {problem}")
    for item in report["went_around_details"]:
        print(f"  went around: {item['receiver']} receipt {item['seq']}: {item['why']}")
    return 0 if report["verified"] and report["went_around"] == 0 else 1


def add_parser(sub: argparse._SubParsersAction) -> None:
    channels = sub.add_parser(
        "channels", help="messages between agents: receipts and coverage (ADR 0065)"
    )
    csub = channels.add_subparsers(dest="action", required=True)
    receipts = csub.add_parser(
        "receipts", help="export a receiver's signed receipts (read-only)"
    )
    receipts.add_argument("--db", required=True, help="the receiver's ledger file")
    receipts.add_argument("--out", help="write here instead of stdout")
    receipts.set_defaults(func=cmd_receipts)
    report = csub.add_parser(
        "coverage",
        help="match receivers' receipts to PrivateVault's channel decisions",
    )
    report.add_argument("--events", help="channel events exported earlier (JSON)")
    report.add_argument("--url", help="or fetch them from this PrivateVault")
    report.add_argument("--api-key", help="an audit or full key for --url")
    report.add_argument(
        "--receipts",
        action="append",
        default=[],
        required=True,
        help="a receiver's export from pv channels receipts (repeat per receiver)",
    )
    report.add_argument(
        "--trusted-key",
        action="append",
        default=[],
        required=True,
        help="hex public key PrivateVault signs channel events with",
    )
    report.add_argument(
        "--receiver-key",
        action="append",
        default=[],
        metavar="RECEIVER=HEX",
        help="pin a receiver's receipt key (otherwise the export's own is used)",
    )
    report.add_argument("--json", help="write the full report here")
    report.add_argument("--html", help="write a one-page report here")
    report.set_defaults(func=cmd_coverage)
