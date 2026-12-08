"""A per-project evidence report of MCP launches (ADR 0059).

``pv mcp report`` gathers what a client's security reviewer asks for into
one folder they can keep:

    report.html            the page: the approved catalog, every launch
                           allowed or refused and why, how it was checked
    report.json            the same, for tools
    launches.csv           one row per launch: its full record hash and
                           decision id, and the file and line of its record
    verify.html            the report check (ADR 0062): opened in a browser
                           with this folder dropped on it, it runs the checks
                           below again, with nothing to install
    evidence/
      allowlist.json       the signed list, as the machine used it
      trust.json           the issuer keys it was checked against
      decision-key.pub     the key that signs this machine's ledgers
      other-allowlists/    lists given with --other-allowlist, as given
      <server>.records.jsonl, <server>.envelopes.jsonl
                           each server's whole ledger, signed and chained

The ledgers go out whole: a record's hash chain runs through the tool-call
decisions too, and a verifier needs every link. Records carry capability
names, decisions, reasons and digests, never arguments, tool payloads,
prompts or credentials (arguments are kept as a digest only).

Every launch names the allowlist it was checked against by content hash, so
a launch refused under an expired or edited copy cannot pass for a refusal
by the list at the top of the page; a copy given with --other-allowlist is
named and shipped. ``--show-as REAL=SHOWN`` puts a display name in place of
a path or machine name on the page only: report.json, launches.csv and the
evidence keep what the machine recorded, since that is what the signatures
cover.

When the standalone verifier is at hand (tools/verify_records.py) the report
runs it over every ledger and shows its verdict; the reviewer re-runs the
same command on their own copy, or opens verify.html, which runs the same
checks in the browser and matches launches.csv and report.json to the
signed records.
"""

from __future__ import annotations

import csv
import html
import json
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .allowlist import AllowlistError, check, load_json, parse_trust, utc_now
from .launch import LAUNCH_PREFIX
from .verify_page import PAGE, write_page

LEDGER_DIR = "mcp"
DECISION_KEY = "decision-key.pub"
HYBRID = "Ed25519+ML-DSA-65"
EVIDENCE = "evidence"
OTHER_LISTS = "other-allowlists"
LAUNCHES_CSV = "launches.csv"
TOOL_PREFIX = "mcp."  # a tool call's capability is mcp.<server>.<tool>

# launch.launch_record writes the "allowlist" evidence item as
# "<id> revision <n> sha256:<content hash> by <issuer>, expires <time>".
_LIST_FACT = re.compile(
    r"(?P<id>\S+) revision (?P<revision>\S+) sha256:(?P<hash>[0-9a-f]{64}) "
    r"by (?P<issuer>.*), expires (?P<expires>\S+)"
)


@dataclass(frozen=True)
class Launch:
    at: str
    server: str
    decision: str
    code: str
    message: str
    found_digest: str | None
    approved_digest: str | None
    allowlist: str | None  # policy_id: mcp-allowlist:<id>@<revision>
    device: str | None
    record_hash: str
    decision_id: str | None = None
    ledger_file: str = ""  # in the report folder: evidence/<server>.records.jsonl
    ledger_line: int = 0  # this record's line in ledger_file, counted from 1
    allowlist_hash: str | None = None  # content hash of the list it was checked against
    allowlist_revision: str | None = None
    allowlist_expires: str | None = None
    allowlist_file: str | None = None  # that list in the report folder, if it ships
    same_allowlist: bool = False  # it is the list this report is about
    timestamp: float | None = None  # the record's own time; `at` shows it to the second


@dataclass(frozen=True)
class LedgerCheck:
    server: str
    records: int
    launches: int
    verdict: str  # the verifier's VERDICT line, or why it was not run
    passed: bool | None
    tool_decisions: int = 0  # the gate's decisions on tool calls after launch
    executions: int = 0  # records of how allowed tool calls ended
    other: int = 0
    tools: tuple[str, ...] = ()
    records_file: str = ""  # in the report folder


def _seconds(timestamp: Any) -> float | None:
    try:
        seconds = float(timestamp)
        datetime.fromtimestamp(seconds, UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        return None
    return seconds


def _when(timestamp: Any) -> str:
    seconds = _seconds(timestamp)
    if seconds is None:
        return "?"
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%d %H:%M:%S")


def in_time_order(launches: Sequence[Launch]) -> list[Launch]:
    """Launches by their records' own time, which is finer than the second the
    page shows: two servers' launches in one second must not swap. A ledger's
    own order breaks a tie; a record with no readable time goes last."""
    return sorted(
        launches,
        key=lambda launch: (
            launch.timestamp is None,
            launch.timestamp or 0.0,
            launch.ledger_file,
            launch.ledger_line,
        ),
    )


def _evidence(record: dict[str, Any]) -> dict[str, str]:
    items = record.get("evidence") or []
    return {
        item["name"]: item["summary"]
        for item in items
        if isinstance(item, dict) and isinstance(item.get("summary"), str)
    }


def record_kind(record: dict[str, Any]) -> str:
    """launch, tool (the gate's decision on a tool call), execution or other."""
    if record.get("kind") == "execution":
        return "execution"
    capability = record.get("capability")
    if record.get("kind", "decision") != "decision" or not isinstance(capability, str):
        return "other"
    if capability.startswith(LAUNCH_PREFIX):
        return "launch"
    return "tool" if capability.startswith(TOOL_PREFIX) else "other"


def _tool(record: dict[str, Any]) -> str:
    parts = str(record.get("capability")).split(".", 2)
    return parts[2] if len(parts) == 3 else parts[-1]


def launches_in(
    records: Sequence[tuple[int, dict[str, Any]]], server: str, ledger_file: str = ""
) -> list[Launch]:
    """The launch decisions among a ledger's (line, record) pairs."""
    out = []
    for line, record in records:
        if record_kind(record) != "launch":
            continue
        capability = record["capability"]
        facts = _evidence(record)
        listed = _LIST_FACT.fullmatch(facts.get("allowlist", ""))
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
                decision_id=record.get("decision_id"),
                ledger_file=ledger_file,
                ledger_line=line,
                allowlist_hash=listed["hash"] if listed else None,
                allowlist_revision=listed["revision"] if listed else None,
                allowlist_expires=listed["expires"] if listed else None,
                timestamp=_seconds(record.get("timestamp")),
            )
        )
    return out


def _read_ledger(path: Path) -> list[tuple[int, dict[str, Any]]]:
    """Each record with its line in the file, counted from 1 as sed counts."""
    return [
        (number, json.loads(line))
        for number, line in enumerate(path.read_text().split("\n"), start=1)
        if line.strip()
    ]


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


# ---- display names --------------------------------------------------------------


def _pair(real: str, shown: str) -> tuple[str, str]:
    """A usable (REAL, SHOWN), trailing slashes dropped; ValueError if not."""
    usable = [part.rstrip("/") if part.strip("/") else "" for part in (real, shown)]
    if not all(usable):
        raise ValueError(
            f"{real}={shown}: give REAL=SHOWN, such as /home/me/work=/opt/acme "
            "(neither can be empty or /)"
        )
    return usable[0], usable[1]


def display_name(text: str) -> tuple[str, str]:
    """REAL=SHOWN, as --show-as takes it; ValueError when unusable."""
    real, sep, shown = text.rpartition("=")
    if not sep:
        raise ValueError(f"{text}: give REAL=SHOWN, such as /home/me/work=/opt/acme")
    return _pair(real, shown)


class DisplayNames:
    """--show-as: REAL shown as SHOWN, on the page only.

    A REAL that is a path (it starts with /) is replaced wherever it appears
    as a whole path or the start of one, so a folder covers the files in it;
    any other REAL, such as a machine name, only where a value is exactly it.
    """

    def __init__(self, pairs: Sequence[tuple[str, str]] = ()) -> None:
        self.pairs = [_pair(real, shown) for real, shown in pairs]
        self._names = {real: shown for real, shown in self.pairs if real[0] != "/"}
        self._paths = {real: shown for real, shown in self.pairs if real[0] == "/"}
        longest = sorted(self._paths, key=len, reverse=True)
        self._pattern = (
            re.compile(
                r"(?<![\w.\-/])("
                + "|".join(re.escape(real) for real in longest)
                + r")(?![\w\-]|\.\w)"
            )
            if longest
            else None
        )
        self._used: set[str] = set()

    @property
    def used(self) -> list[str]:
        """The display names that stood in for something, in the order given."""
        shown = [shown for _, shown in self.pairs if shown in self._used]
        return list(dict.fromkeys(shown))

    def _swap(self, match: re.Match[str]) -> str:
        shown = self._paths[match.group(1)]
        self._used.add(shown)
        return shown

    def text(self, value: str) -> str:
        if value in self._names:
            self._used.add(self._names[value])
            return self._names[value]
        return self._pattern.sub(self._swap, value) if self._pattern else value

    def apply(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list | tuple):
            return [self.apply(item) for item in value]
        if isinstance(value, dict):
            return {key: self.apply(item) for key, item in value.items()}
        return value


# ---- the folder -----------------------------------------------------------------

CSV_COLUMNS = (
    ("when_utc", "at"),
    ("server", "server"),
    ("decision", "decision"),
    ("code", "code"),
    ("ledger_file", "ledger_file"),
    ("ledger_line", "ledger_line"),
    ("record_hash", "record_hash"),
    ("decision_id", "decision_id"),
    ("allowlist_hash", "allowlist_hash"),
    ("allowlist_file", "allowlist_file"),
    ("approved_digest", "approved_digest"),
    ("found_digest", "found_digest"),
    ("device", "device"),
)


def _cell(value: Any) -> str:
    """A spreadsheet cell that cannot start a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def write_launches_csv(path: Path, launches: Sequence[Launch]) -> Path:
    with path.open("w", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow([column for column, _ in CSV_COLUMNS])
        for launch in launches:
            row = asdict(launch)
            writer.writerow([_cell(row[field]) for _, field in CSV_COLUMNS])
    return path


def build_report(
    allowlist_path: Path,
    trust_path: Path,
    home: Path,
    out: Path,
    *,
    verifier: Path | None = None,
    now: datetime | None = None,
    other_allowlists: Sequence[Path] = (),
    show_as: Sequence[tuple[str, str]] = (),
) -> dict[str, Any]:
    """Write the report folder and return what report.json holds."""
    from agent_dna.sqlite_store import SQLiteDecisionStore

    moment = now or utc_now()
    names = DisplayNames(show_as)
    doc = load_json(allowlist_path)
    trust = parse_trust(load_json(trust_path))
    result = check(doc, trust, now=moment)
    others = [(Path(path), load_json(path)) for path in other_allowlists]
    seen = [path.name for path, _ in others]
    clash = next((name for name in seen if seen.count(name) > 1), None)
    if clash:
        raise AllowlistError(f"two --other-allowlist files are named {clash}")

    evidence = out / EVIDENCE
    evidence.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(allowlist_path, evidence / "allowlist.json")
    shutil.copyfile(trust_path, evidence / "trust.json")
    key_file = home / DECISION_KEY
    key = key_file.read_text().strip() if key_file.is_file() else None
    if key:
        shutil.copyfile(key_file, evidence / DECISION_KEY)
    known: dict[str, str] = {}  # content hash -> the list's file in the report
    if result.content_hash:
        known[result.content_hash] = f"{EVIDENCE}/allowlist.json"
    other_checks: list[dict[str, Any]] = []
    for path, other in others:
        shipped = f"{EVIDENCE}/{OTHER_LISTS}/{path.name}"
        (out / shipped).parent.mkdir(exist_ok=True)
        shutil.copyfile(path, out / shipped)
        checked = check(other, trust, now=moment)
        if checked.content_hash:
            known.setdefault(checked.content_hash, shipped)
        other_checks.append(
            {
                "file": shipped,
                "content_hash": checked.content_hash,
                "check": checked.code,
                "problem": checked.problem,
            }
        )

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
        records = _read_ledger(records_file)
        if not records:
            records_file.unlink()
            envelopes_file.unlink()
            continue
        shipped = f"{EVIDENCE}/{records_file.name}"
        found = launches_in(records, server, shipped)
        launches.extend(found)
        kinds = [record_kind(record) for _, record in records]
        tools = sorted(
            {_tool(record) for _, record in records if record_kind(record) == "tool"}
        )
        verdict, passed = _verify(verifier, records_file, envelopes_file, key)
        ledgers.append(
            LedgerCheck(
                server=server,
                records=len(records),
                launches=len(found),
                verdict=verdict,
                passed=passed,
                tool_decisions=kinds.count("tool"),
                executions=kinds.count("execution"),
                other=kinds.count("other"),
                tools=tuple(tools),
                records_file=shipped,
            )
        )
    launches = in_time_order(
        [
            replace(
                launch,
                allowlist_file=known.get(launch.allowlist_hash or ""),
                same_allowlist=bool(launch.allowlist_hash)
                and launch.allowlist_hash == result.content_hash,
            )
            for launch in launches
        ]
    )
    for entry in other_checks:
        entry["launches"] = sum(
            1 for launch in launches if launch.allowlist_file == entry["file"]
        )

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
        "other_allowlists": other_checks,
        "ledgers": [
            asdict(ledger) | {"tools": list(ledger.tools)} for ledger in ledgers
        ],
        "decision_key": key,
        "shown_as": [{"real": real, "shown": shown} for real, shown in names.pairs],
    }
    (out / "report.json").write_text(json.dumps(summary, indent=2) + "\n")
    write_launches_csv(out / LAUNCHES_CSV, launches)
    page = names.apply({k: v for k, v in summary.items() if k != "shown_as"})
    page["display_names"] = names.used
    (out / "report.html").write_text(render_html(page))
    write_page(out / PAGE)
    return summary


# ---- the page -----------------------------------------------------------------

_CSS = """
:root { --ink:#17202c; --muted:#5a6573; --rule:#d8dde4; --wash:#f4f6f8;
  --allow:#1d6b45; --refuse:#a8261b; --accent:#28466e; }
* { box-sizing:border-box; }
body { margin:0; color:var(--ink); background:#fff;
  font:15px/1.55 "Charter","Iowan Old Style","Georgia",serif; }
main { max-width:1120px; margin:0 auto; padding:48px 32px 64px; }
main > p { max-width:82ch; }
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
  overflow-wrap:anywhere; }
.status { font-weight:600; white-space:nowrap; }
.nowrap { white-space:nowrap; }
.allow { color:var(--allow); } .refuse { color:var(--refuse); }
.other { font-weight:600; color:var(--accent); white-space:nowrap; }
.muted { color:var(--muted); }
.note { background:var(--wash); padding:14px 16px; margin:12px 0;
  font:13px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }
p.caption { color:var(--muted); margin:8px 0 0; max-width:80ch;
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


def _and(items: Sequence[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _found(launch: dict[str, Any]) -> str:
    found = launch["found_digest"]
    if not found:
        return "not checked"
    same = found == launch["approved_digest"]
    verdict = "matches" if same else "differs from"
    return f'<code class="nowrap">{_short(found)}</code><br>{verdict} approval'


def _list_used(launch: dict[str, Any]) -> str:
    """Which allowlist this launch was checked against."""
    digest = launch.get("allowlist_hash")
    if not digest:
        unreadable = launch["code"] == "MCP_ALLOWLIST_INVALID"
        return (
            '<span class="muted">none it could read</span>'
            if unreadable
            else "not recorded"
        )
    if launch.get("same_allowlist"):
        return "this list"
    shipped = launch.get("allowlist_file")
    where = (
        f'<code class="nowrap">{_e(Path(shipped).name)}</code>'
        if shipped
        else '<span class="muted">not given to this report</span>'
    )
    expires = str(launch.get("allowlist_expires") or "?")[:10]
    return (
        f'<span class="other">a different list</span><br>{where}<br>'
        f'<code class="nowrap">{_short("sha256:" + digest)}</code><br>'
        f'<span class="nowrap">rev {_e(launch.get("allowlist_revision"))}, '
        f"expires {_e(expires)}</span>"
    )


def _record(launch: dict[str, Any]) -> str:
    """The record's hash, cut short, and its line in the server's ledger."""
    full = launch["record_hash"]
    line = launch.get("ledger_line")
    place = f'<br><span class="nowrap">line {_e(line)}</span>' if line else ""
    return f'<code class="nowrap" title="{_e(full)}">{_e(full[:12])}</code>{place}'


def _contents(ledger: dict[str, Any]) -> str:
    """What a ledger's records are, as the verifier counts them."""
    tools = list(ledger.get("tools") or [])
    named = ", ".join(tools[:3]) + (
        f" and {len(tools) - 3} more" if len(tools) > 3 else ""
    )
    parts = [
        (ledger["launches"], "launch decision", "launch decisions", ""),
        (
            ledger.get("tool_decisions", 0),
            "tool-call decision",
            "tool-call decisions",
            f" ({_e(named)})" if named else "",
        ),
        (ledger.get("executions", 0), "execution record", "execution records", ""),
        (ledger.get("other", 0), "other record", "other records", ""),
    ]
    shown = [
        f"{n} {_plural(n, one, many)}{extra}" for n, one, many, extra in parts if n
    ]
    return "<br>".join(shown) or "none"


def render_html(summary: dict[str, Any]) -> str:
    listing = summary["allowlist"]
    launches = summary["launches"]
    others = summary.get("other_allowlists") or []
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
    content_hash = listing["content_hash"]
    lede_hash = (
        f", content hash <code>sha256:{_e(content_hash)}</code>" if content_hash else ""
    )
    shown = summary.get("display_names") or []
    names_note = (
        '<div class="note">On this page, '
        + _and([f"<code>{_e(name)}</code>" for name in shown])
        + _plural(
            len(shown),
            " is a display name in place of a real path or name",
            " are display names in place of real paths or names",
        )
        + ", chosen when this report was made. report.json, launches.csv and the "
        "evidence folder keep the real values, which are what the signatures "
        "cover.</div>"
        if shown
        else ""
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
    different = sum(
        1
        for launch in launches
        if launch.get("allowlist_hash") and not launch.get("same_allowlist")
    )
    different_note = (
        f'<div class="note">{different} of these {_plural(len(launches), "launch", "launches")} '
        f"{_plural(different, 'was', 'were')} checked against a different allowlist "
        "from the one above. "
        + _plural(different, "Its row names", "Their rows name")
        + " that list by its content hash"
        + (
            ", and by file when this report was given a copy (see Other allowlists)."
            if others
            else "."
        )
        + "</div>"
        if different
        else ""
    )
    rows = (
        "".join(
            f'<tr><td class="nowrap">{_e(launch["at"])}<br>'
            f'<span class="muted">{_e(launch["device"])}</span></td>'
            f'<td class="nowrap"><b>{_e(launch["server"])}</b></td>'
            f"<td>{_status(launch['decision'] == 'allow')}</td>"
            f'<td><code class="nowrap">{_e(launch["code"])}</code><br>'
            f"{_short(launch['message'])}</td>"
            f"<td>{_list_used(launch)}</td><td>{_found(launch)}</td>"
            f"<td>{_record(launch)}</td></tr>"
            for launch in launches
        )
        or '<tr><td colspan="7">No launch has been recorded.</td></tr>'
    )
    other_section = (
        "<h2>Other allowlists</h2>\n<p>The lists that launches above were checked "
        "against, as given to this report, each checked again now against the same "
        "trust file. Copies are in <code>evidence/"
        f"{OTHER_LISTS}</code>.</p>\n"
        "<table><thead><tr><th>File</th><th>Content hash</th><th>Launches</th>"
        "<th>Checked now</th></tr></thead><tbody>"
        + "".join(
            f"<tr><td><code>{_e(Path(o['file']).name)}</code></td>"
            + (
                f'<td><code class="nowrap">{_short("sha256:" + o["content_hash"])}</code></td>'
                if o["content_hash"]
                else '<td class="muted">none: not a well-formed list</td>'
            )
            + f"<td>{_e(o['launches'])}</td>"
            f"<td>{_status(o['check'] == 'MCP_ALLOWLIST_OK', 'Valid', 'Not valid')}<br>"
            f"<code>{_e(o['check'])}</code> {_e(o['problem'])}</td></tr>"
            for o in others
        )
        + "</tbody></table>\n"
        if others
        else ""
    )
    checks = (
        "".join(
            f"<tr><td><b>{_e(ledger['server'])}</b></td><td>{_e(ledger['records'])}</td>"
            f"<td>{_contents(ledger)}</td><td>{_e(ledger['verdict'])}</td></tr>"
            for ledger in summary["ledgers"]
        )
        or '<tr><td colspan="4">No ledger was found.</td></tr>'
    )
    beyond = any(
        ledger.get("tool_decisions") or ledger.get("executions")
        for ledger in summary["ledgers"]
    )
    beyond_note = (
        "<p>Besides its launches, a server's ledger holds the gate's decision on "
        "each tool call made through it after it started, and execution records of "
        "how allowed calls ended. The verifier counts launch and tool-call decisions "
        "together as <i>decisions</i>, and execution records as <i>executions</i>. "
        "They ship with the launches because the decisions form one hash chain and "
        "each execution record points to the decision it carried out.</p>\n"
        if beyond
        else ""
    )
    first = summary["ledgers"][0]["server"] if summary["ledgers"] else "notes"
    sample = next((launch for launch in launches if launch.get("ledger_line")), None)
    find_one = (
        f"<p>From the report folder, <code>{LAUNCHES_CSV}</code> has every launch "
        "with its full record hash and decision ID, and the file and line of its "
        "record. For the first launch above:</p>\n"
        f"<pre><code>sed -n {_e(sample['ledger_line'])}p {_e(sample['ledger_file'])}</code></pre>\n"
        f"<p>prints the record whose <code>record_hash</code> is "
        f"<code>{_e(sample['record_hash'])}</code>.</p>\n"
        if sample
        else ""
    )
    other_check = (
        f"<p>Check the other lists the same way, for example <code>pv mcp check "
        f"--allowlist {OTHER_LISTS}/{_e(Path(others[0]['file']).name)} --trust "
        "trust.json</code>.</p>\n"
        if others
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MCP launch evidence: {_e(listing["allowlist_id"])}</title>
<style>{_CSS}</style></head>
<body><main>
<h1>MCP launch evidence: {_e(listing["allowlist_id"])}</h1>
<p class="lede">Which MCP servers this project may run, by their exact files, and
every time one was started or refused on this machine. Generated
{_e(summary["generated_at"])}. Allowlist revision {_e(listing["revision"])}{lede_hash}.</p>
<div class="facts">
<div class="fact"><b>{len(summary["servers"])}</b><span>{_plural(len(summary["servers"]), "server", "servers")} approved</span></div>
<div class="fact"><b>{allowed}</b><span>{_plural(allowed, "launch", "launches")} allowed</span></div>
<div class="fact"><b>{refused}</b><span>{_plural(refused, "launch", "launches")} refused</span></div>
</div>
<div class="note">Allowlist: {list_state}</div>
{names_note}
<h2>Approved servers</h2>
<table><thead><tr><th>Server</th><th>Version</th><th>Exact files (fingerprint)</th>
<th>Approved command</th><th>Approved by</th></tr></thead>
<tbody>{catalog}</tbody></table>

<h2>Launch decisions</h2>
{different_note}
<table><thead><tr><th>When (UTC), machine</th><th>Server</th><th>Decision</th>
<th>Reason</th><th>Allowlist checked</th><th>Files found</th><th>Record</th></tr></thead>
<tbody>{rows}</tbody></table>
<p class="caption">Record: the first 12 characters of the record's hash, and its line
in <code>evidence/&lt;server&gt;.records.jsonl</code>. <code>{LAUNCHES_CSV}</code> has
the full hashes and decision IDs.</p>

{other_section}
<h2>How this was checked</h2>
<p>Each launch decision is a signed record in its server's ledger, chained to
every decision before it. When this report was made, the standalone verifier
gave:</p>
<table><thead><tr><th>Ledger</th><th>Records</th><th>What they are</th><th>Verifier</th>
</tr></thead><tbody>{checks}</tbody></table>
{beyond_note}<p>To check it yourself with nothing to install, open <code>{PAGE}</code> in a
browser and drop this folder on it. It runs the same checks, shows the verifier's
output line for line, and matches <code>{LAUNCHES_CSV}</code> and <code>report.json</code>
to the signed records. It is the same file in every report: compare it with
<code>docs/mcp-control/verify.html</code> in the PrivateVault repository, or keep your
own copy and drop any report folder on it.</p>
<p>Or, from the <code>evidence</code> folder, with <code>tools/verify_records.py</code> from
PrivateVault (it needs PyNaCl and cryptography):</p>
<pre><code>python3 verify_records.py {_e(first)}.records.jsonl \\
    --envelopes {_e(first)}.envelopes.jsonl --trusted-key "$(cat {DECISION_KEY})"</code></pre>
<p>and the allowlist's signature and expiry with
<code>pv mcp check --allowlist allowlist.json --trust trust.json</code>.</p>
{other_check}{find_one}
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
