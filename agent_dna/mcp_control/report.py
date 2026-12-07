"""A per-project evidence report of MCP launches (ADR 0059).

``pv mcp report`` gathers what a client's security reviewer asks for into
one folder they can keep:

    report.html            the page: the approved catalog, every launch
                           allowed or refused and why, how it was checked
    report.json            the same, for tools
    evidence/
      allowlist.json       the signed list, as the machine used it
      trust.json           the issuer keys it was checked against
      decision-key.pub     the key that signs this machine's ledgers
      <server>.records.jsonl, <server>.envelopes.jsonl
                           each server's whole ledger, signed and chained

The ledgers go out whole: a record's hash chain runs through the tool-call
decisions too, and a verifier needs every link. Records carry capability
names, decisions, reasons and digests, never arguments, tool payloads,
prompts or credentials (arguments are kept as a digest only).

When the standalone verifier is at hand (tools/verify_records.py) the report
runs it over every ledger and shows its verdict; the reviewer re-runs the
same command on their own copy.
"""

from __future__ import annotations

import html
import json
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .allowlist import check, load_json, parse_trust, utc_now
from .launch import LAUNCH_PREFIX

LEDGER_DIR = "mcp"
DECISION_KEY = "decision-key.pub"
HYBRID = "Ed25519+ML-DSA-65"


@dataclass(frozen=True)
class Launch:
    at: str
    server: str
    decision: str
    code: str
    message: str
    found_digest: str | None
    approved_digest: str | None
    allowlist: str | None
    device: str | None
    record_hash: str


@dataclass(frozen=True)
class LedgerCheck:
    server: str
    records: int
    launches: int
    verdict: str  # the verifier's VERDICT line, or why it was not run
    passed: bool | None


def _when(timestamp: Any) -> str:
    try:
        moment = datetime.fromtimestamp(float(timestamp), UTC)
    except (TypeError, ValueError, OverflowError):
        return "?"
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def _evidence(record: dict[str, Any]) -> dict[str, str]:
    items = record.get("evidence") or []
    return {
        item["name"]: item["summary"]
        for item in items
        if isinstance(item, dict) and isinstance(item.get("summary"), str)
    }


def launches_in(records: list[dict[str, Any]], server: str) -> list[Launch]:
    out = []
    for record in records:
        capability = record.get("capability")
        if not isinstance(capability, str) or not capability.startswith(LAUNCH_PREFIX):
            continue
        facts = _evidence(record)
        code, _, message = str(record.get("reason", "")).partition(": ")
        out.append(
            Launch(
                at=_when(record.get("timestamp")),
                server=capability[len(LAUNCH_PREFIX) :] or server,
                decision=str(record.get("decision")),
                code=code,
                message=message,
                found_digest=facts.get("found_digest"),
                approved_digest=facts.get("approved_digest"),
                allowlist=record.get("policy_id"),
                device=facts.get("device"),
                record_hash=str(record.get("record_hash")),
            )
        )
    return out


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _verify(
    verifier: Path | None, records: Path, envelopes: Path, key: str | None
) -> tuple[str, bool | None]:
    if verifier is None or not verifier.is_file():
        return "not run here: tools/verify_records.py was not found", None
    if not key:
        return f"not run here: no {DECISION_KEY} to check signatures against", None
    command = [sys.executable, "-I", str(verifier), str(records)]
    command += ["--envelopes", str(envelopes), "--trusted-key", key]
    done = subprocess.run(
        command, capture_output=True, text=True, check=False, timeout=600
    )
    verdict = next(
        (line.strip() for line in done.stdout.splitlines() if "VERDICT" in line),
        (done.stderr.strip().splitlines() or ["no verdict"])[-1],
    )
    return verdict, done.returncode == 0


def _algorithm(doc: Any) -> str | None:
    signature = doc.get("signature") if isinstance(doc, dict) else None
    return signature.get("algorithm") if isinstance(signature, dict) else None


def build_report(
    allowlist_path: Path,
    trust_path: Path,
    home: Path,
    out: Path,
    *,
    verifier: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Write the report folder and return what report.json holds."""
    from agent_dna.sqlite_store import SQLiteDecisionStore

    moment = now or utc_now()
    doc = load_json(allowlist_path)
    trust_doc = load_json(trust_path)
    result = check(doc, parse_trust(trust_doc), now=moment)
    evidence = out / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(allowlist_path, evidence / "allowlist.json")
    shutil.copyfile(trust_path, evidence / "trust.json")
    key_file = home / DECISION_KEY
    key = key_file.read_text().strip() if key_file.is_file() else None
    if key:
        shutil.copyfile(key_file, evidence / DECISION_KEY)

    launches: list[Launch] = []
    ledgers: list[LedgerCheck] = []
    for db in sorted((home / LEDGER_DIR).glob("*.db")):
        server = db.stem
        store = SQLiteDecisionStore(db)
        try:
            records_file = store.export_jsonl(evidence / f"{server}.records.jsonl")
            envelopes_file = store.export_envelopes_jsonl(
                evidence / f"{server}.envelopes.jsonl"
            )
        finally:
            store.close()
        records = _read_jsonl(records_file)
        if not records:
            records_file.unlink()
            envelopes_file.unlink()
            continue
        found = launches_in(records, server)
        launches.extend(found)
        verdict, passed = _verify(verifier, records_file, envelopes_file, key)
        ledgers.append(LedgerCheck(server, len(records), len(found), verdict, passed))
    launches.sort(key=lambda launch: launch.at)

    summary = {
        "generated_at": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "allowlist": {
            "allowlist_id": doc.get("allowlist_id") if isinstance(doc, dict) else None,
            "revision": doc.get("revision") if isinstance(doc, dict) else None,
            "issuer": doc.get("issuer") if isinstance(doc, dict) else None,
            "issued_at": doc.get("issued_at") if isinstance(doc, dict) else None,
            "expires_at": doc.get("expires_at") if isinstance(doc, dict) else None,
            "content_hash": result.content_hash,
            "signature": _algorithm(doc),
            "check": result.code,
            "problem": result.problem,
        },
        "servers": doc.get("servers", []) if isinstance(doc, dict) else [],
        "launches": [asdict(launch) for launch in launches],
        "ledgers": [asdict(ledger) for ledger in ledgers],
        "decision_key": key,
    }
    (out / "report.json").write_text(json.dumps(summary, indent=2) + "\n")
    (out / "report.html").write_text(render_html(summary))
    return summary


# ---- the page -----------------------------------------------------------------

_CSS = """
:root { --ink:#17202c; --muted:#5a6573; --rule:#d8dde4; --wash:#f4f6f8;
  --allow:#1d6b45; --refuse:#a8261b; --accent:#28466e; }
* { box-sizing:border-box; }
body { margin:0; color:var(--ink); background:#fff;
  font:15px/1.55 "Charter","Iowan Old Style","Georgia",serif; }
main { max-width:1040px; margin:0 auto; padding:48px 32px 64px; }
h1 { font-size:30px; line-height:1.2; margin:0 0 6px; font-weight:600; }
h2 { font-size:19px; margin:40px 0 10px; font-weight:600;
  border-bottom:1px solid var(--rule); padding-bottom:6px; }
p.lede { color:var(--muted); margin:0 0 24px; max-width:70ch; }
.facts { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:1px;
  background:var(--rule); border:1px solid var(--rule); margin:24px 0 8px; }
.fact { background:#fff; padding:14px 16px; }
.fact b { display:block; font-size:26px; font-weight:600; }
.fact span { color:var(--muted); font-size:13px;
  font-family:system-ui,-apple-system,"Segoe UI",sans-serif; }
table { width:100%; border-collapse:collapse;
  font:13px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif; }
th { text-align:left; color:var(--muted); font-weight:600; padding:8px 10px;
  border-bottom:1px solid var(--rule); }
td { padding:8px 10px; border-bottom:1px solid var(--rule); vertical-align:top; }
tr:last-child td { border-bottom:0; }
code { font:12px/1.4 ui-monospace,"SFMono-Regular",Menlo,Consolas,monospace;
  word-break:break-all; }
.status { font-weight:600; white-space:nowrap; }
.nowrap { white-space:nowrap; }
.allow { color:var(--allow); } .refuse { color:var(--refuse); }
.note { background:var(--wash); padding:14px 16px; margin:12px 0;
  font:13px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }
pre { background:var(--wash); padding:12px 14px; overflow-x:auto; margin:8px 0; }
ul.limits { padding-left:20px; color:var(--muted); max-width:80ch; }
footer { margin-top:48px; color:var(--muted); font-size:13px; }
@media print { main { padding:0; } h2 { break-after:avoid; } tr { break-inside:avoid; } }
@media (max-width:700px) { .facts { grid-template-columns:1fr; } main { padding:24px 16px; } }
"""


_DIGEST = re.compile(r"sha256:([0-9a-f]{12})[0-9a-f]{52}")


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def _short(text: Any) -> str:
    """Escaped, with each full digest cut to 12 hex (the evidence keeps them)."""
    return _DIGEST.sub(lambda m: f"sha256:{m.group(1)}&hellip;", _e(text))


def _status(good: bool, yes: str = "Allowed", no: str = "Refused") -> str:
    if good:
        return f'<span class="status allow">&#10003; {yes}</span>'
    return f'<span class="status refuse">&#10007; {no}</span>'


def _plural(number: int, one: str, many: str) -> str:
    return one if number == 1 else many


def _found(launch: dict[str, Any]) -> str:
    found = launch["found_digest"]
    if not found:
        return "not checked"
    same = found == launch["approved_digest"]
    verdict = "matches" if same else "differs from"
    return f'<code class="nowrap">{_short(found)}</code><br>{verdict} approval'


def render_html(summary: dict[str, Any]) -> str:
    listing = summary["allowlist"]
    launches = summary["launches"]
    allowed = sum(1 for launch in launches if launch["decision"] == "allow")
    refused = len(launches) - allowed
    list_ok = listing["check"] == "MCP_ALLOWLIST_OK"
    list_state = (
        f"{_status(True, 'Valid')}: signed {_e(listing['signature'])} by "
        f"{_e(listing['issuer'])}, in force until {_e(listing['expires_at'])}"
        if list_ok
        else f"{_status(False, no='Not valid')}: {_e(listing['check'])}: "
        f"{_e(listing['problem'])}"
    )
    catalog = (
        "".join(
            f"<tr><td><b>{_e(s['name'])}</b></td><td>{_e(s['version'])}</td>"
            f"<td><code>{_e(s['digest'])}</code><br>{_e(s['entries'])} "
            f"{'entry' if s['entries'] == 1 else 'entries'} in "
            f"<code>{_e(s['artifact'])}</code></td>"
            f"<td><code>{_e(' '.join(s['command']))}</code></td>"
            f"<td>{_e(s['approved_by'])}<br>{_e(s['approved_at'])}</td></tr>"
            for s in summary["servers"]
        )
        or '<tr><td colspan="5">No servers are approved.</td></tr>'
    )
    rows = (
        "".join(
            f'<tr><td class="nowrap">{_e(launch["at"])}</td>'
            f"<td><b>{_e(launch['server'])}</b></td>"
            f"<td>{_status(launch['decision'] == 'allow')}</td>"
            f"<td><code>{_e(launch['code'])}</code><br>{_short(launch['message'])}</td>"
            f"<td>{_found(launch)}</td><td>{_e(launch['device'])}</td>"
            f'<td><code class="nowrap">{_e(launch["record_hash"][:12])}</code></td></tr>'
            for launch in launches
        )
        or '<tr><td colspan="7">No launch has been recorded.</td></tr>'
    )
    checks = (
        "".join(
            f"<tr><td><b>{_e(ledger['server'])}</b></td><td>{_e(ledger['records'])}</td>"
            f"<td>{_e(ledger['launches'])}</td><td>{_e(ledger['verdict'])}</td></tr>"
            for ledger in summary["ledgers"]
        )
        or '<tr><td colspan="4">No ledger was found.</td></tr>'
    )
    first = summary["ledgers"][0]["server"] if summary["ledgers"] else "notes"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MCP launch evidence: {_e(listing["allowlist_id"])}</title>
<style>{_CSS}</style></head>
<body><main>
<h1>MCP launch evidence: {_e(listing["allowlist_id"])}</h1>
<p class="lede">Which MCP servers this project may run, by their exact files, and
every time one was started or refused on this machine. Generated
{_e(summary["generated_at"])}. Allowlist revision {_e(listing["revision"])},
content hash <code>{_e(listing["content_hash"])}</code>.</p>
<div class="facts">
<div class="fact"><b>{len(summary["servers"])}</b><span>{_plural(len(summary["servers"]), "server", "servers")} approved</span></div>
<div class="fact"><b>{allowed}</b><span>{_plural(allowed, "launch", "launches")} allowed</span></div>
<div class="fact"><b>{refused}</b><span>{_plural(refused, "launch", "launches")} refused</span></div>
</div>
<div class="note">Allowlist: {list_state}</div>

<h2>Approved servers</h2>
<table><thead><tr><th>Server</th><th>Version</th><th>Exact files (fingerprint)</th>
<th>Approved command</th><th>Approved by</th></tr></thead>
<tbody>{catalog}</tbody></table>

<h2>Launch decisions</h2>
<table><thead><tr><th>When (UTC)</th><th>Server</th><th>Decision</th><th>Reason</th>
<th>Files found</th><th>Machine</th><th>Record</th></tr></thead>
<tbody>{rows}</tbody></table>

<h2>How this was checked</h2>
<p>Each launch decision is a signed record in its server's ledger, chained to
every decision before it. When this report was made, the standalone verifier
gave:</p>
<table><thead><tr><th>Ledger</th><th>Records</th><th>Launches</th><th>Verifier</th>
</tr></thead><tbody>{checks}</tbody></table>
<p>To check it yourself, from the <code>evidence</code> folder, with
<code>tools/verify_records.py</code> from PrivateVault (it needs PyNaCl and
cryptography):</p>
<pre><code>python3 verify_records.py {_e(first)}.records.jsonl \\
    --envelopes {_e(first)}.envelopes.jsonl --trusted-key "$(cat {DECISION_KEY})"</code></pre>
<p>and the allowlist's signature and expiry with
<code>pv mcp check --allowlist allowlist.json --trust trust.json</code>.</p>

<h2>What this does not show</h2>
<ul class="limits">
<li>Launches that did not go through <code>pv wrap --allowlist</code>: the
report covers the managed launch path on this machine, not every way a program
can start.</li>
<li>That an approved server is safe: approval fixes which files run, not what
they do.</li>
<li>Remote MCP servers: approving a URL does not fix the code behind it.</li>
<li>Files the approved command reads from outside its folder, and the
interpreter's own code beyond its recorded fingerprint.</li>
</ul>
<footer>PrivateVault MCP Control. Records hold capability names, decisions,
reasons and digests; no code, prompts, tool payloads or credentials.</footer>
</main></body></html>
"""
