"""MCP Control end to end, offline, in under a minute (ADR 0059).

    uv run python -m demos.mcp_control        # everything goes in demos/mcp_control/.run/
    uv run python -m demos.mcp_control --out /tmp/mcp-demo

What it shows, in the order a client's security reviewer asks:

  1. AppSec makes its own signing keys and approves the "notes" MCP server by
     its exact files, for the project acme/client-x.
  2. Claude Code starts "notes" through pv wrap: it starts and a tool answers.
  3. One byte of "notes" changes: it does not start.
  4. A server nobody approved: it does not start.
  5. A copy of the allowlist that has expired: nothing starts.
  6. A developer edits a copy of the allowlist to approve their own server:
     nothing starts.
  7. The evidence report for the client, and the auditor's check on it: PASS.
     The report names the list each launch was checked against, and shows
     the demo's own paths as /opt/acme/... (the evidence keeps the real ones).
  8. One refusal rewritten as an allowance: the auditor's check FAILS.

The server is a harmless stand-in (servers/notes/server.py) that reads no
files and opens no connection. Every launch goes through the real pv wrap,
the real gateway and a real signed ledger. Exit status 0 when every step
turned out as above.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
RUN = HERE / ".run"
MARKER = ".pv-mcp-demo"
SERVER = HERE / "servers" / "notes" / "server.py"
VERIFIER = ROOT / "tools" / "verify_records.py"
PROJECT = "acme/client-x"
ISSUER = "appsec@acme.example"
APPROVER = "priya@acme.example"

COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _paint(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def bold(text: str) -> str:
    return _paint("1", text)


def good(text: str) -> str:
    return _paint("32", text)


def bad(text: str) -> str:
    return _paint("31", text)


def dim(text: str) -> str:
    return _paint("2", text)


def _env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
    env["PYTHONPATH"] = str(ROOT)
    return env


def pv(*args: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "agent_dna.cli", *args],
        input=stdin,
        capture_output=True,
        text=True,
        cwd=ROOT,
        env=_env(),
        timeout=180,
    )


def _must(done: subprocess.CompletedProcess[str]) -> str:
    if done.returncode != 0:
        raise SystemExit(f"demo step failed:\n{done.stdout}\n{done.stderr}")
    return done.stdout


SESSION = [
    {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "claude-code", "version": "demo"},
        },
    },
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "read_note", "arguments": {"title": "on-call"}},
    },
]


def launch(
    name: str, allowlist: Path, trust: Path, home: Path
) -> tuple[bool, str, str]:
    """(started, what the server answered or why not, the refusal code)."""
    stdin = "".join(json.dumps(message) + "\n" for message in SESSION)
    done = pv(
        "wrap",
        "--name",
        name,
        "--home",
        str(home),
        "--allowlist",
        str(allowlist),
        "--trust",
        str(trust),
        stdin=stdin,
    )
    if done.returncode == 0:
        replies = [
            json.loads(line) for line in done.stdout.splitlines() if line.strip()
        ]
        answer = replies[-1].get("result", {}).get("content", [{}])[0].get("text", "")
        return True, answer, "MCP_LAUNCH_APPROVED"
    refusal = next(
        (line for line in done.stderr.splitlines() if " refused: " in line), done.stderr
    )
    code = refusal.split(" refused: ", 1)[-1].split(":", 1)[0]
    return False, refusal.split(": ", 3)[-1], code


def step(number: int, title: str) -> None:
    print(f"\n{bold(f'{number}. {title}')}")


def short(text: str) -> str:
    """Full digests cut to 12 hex for the screen; the evidence keeps them whole."""
    return re.sub(r"(sha256:[0-9a-f]{12})[0-9a-f]{52}", r"\1…", text)


def outcome(started: bool, text: str, code: str) -> None:
    if started:
        print(f"   {good('✓ started')}  the server answered: {text!r}")
    else:
        print(f"   {bad('✗ refused')}  {code}")
        print(f"   {dim(short(text))}")


def _grant_notes(home: Path) -> None:
    path = home / "grants.json"
    grants = json.loads(path.read_text())
    for tool in ("list_notes", "read_note"):
        grants.append(
            {
                "agent_id": "claude-code",
                "capability": f"mcp.notes.{tool}",
                "granted_by": APPROVER,
                "expires_at": None,
            }
        )
    path.write_text(json.dumps(grants, indent=2) + "\n")


def run(out: Path = RUN) -> int:
    sys.path.insert(0, str(ROOT))
    from agent_dna.mcp_control import allowlist as al
    from agent_dna.mcp_control.keys import issuer_signer

    run_dir = out.resolve()
    if run_dir.exists() and any(run_dir.iterdir()) and not (run_dir / MARKER).exists():
        raise SystemExit(
            f"{run_dir} is not empty and not an earlier demo run; refusing to replace it"
        )
    shutil.rmtree(run_dir, ignore_errors=True)
    run_dir.mkdir(parents=True)
    (run_dir / MARKER).write_text(
        "made by python -m demos.mcp_control; replaced on every run\n"
    )
    keys, home = run_dir / "appsec", run_dir / "pv"
    trust = keys / "trust.json"
    listing = run_dir / "allowlist.json"
    # Laid out as a managed machine would be (/opt/acme/mcp/<server>/<version>),
    # under the run folder; the report shows it as /opt/acme/... (step 7).
    acme = run_dir / "opt" / "acme"
    managed = acme / "mcp" / "notes" / "1.0.0"
    managed.mkdir(parents=True)
    shutil.copyfile(SERVER, managed / "server.py")
    _must(pv("up", "--home", str(home), "--print-env"))
    _grant_notes(home)
    results: list[tuple[str, bool, str]] = []

    print(
        bold(
            "PrivateVault MCP Control: a client project runs only the MCP servers it approved"
        )
    )

    step(1, f"AppSec approves the 'notes' server for {PROJECT}, by its exact files")
    _must(pv("mcp", "keygen", "--out", str(keys), "--issuer", ISSUER))
    approved = _must(
        pv(
            "mcp",
            "approve",
            "--allowlist",
            str(listing),
            "--id",
            PROJECT,
            "--issuer",
            ISSUER,
            "--name",
            "notes",
            "--artifact",
            str(managed),
            "--version",
            "1.0.0",
            "--approved-by",
            APPROVER,
            "--",
            sys.executable,
            "{artifact}/server.py",
        )
    )
    signed = _must(pv("mcp", "sign", "--allowlist", str(listing), "--keys", str(keys)))
    print(f"   {short(approved.splitlines()[0])}")
    print(f"   {signed.strip()}")
    shown = trust.relative_to(ROOT) if trust.is_relative_to(ROOT) else trust
    print(
        dim(
            f"   machines get {shown} (public keys) and the list; "
            "the signing keys stay with AppSec"
        )
    )

    step(2, "Claude Code starts 'notes' through pv wrap")
    started, text, code = launch("notes", listing, trust, home)
    outcome(started, text, code)
    results.append(("approved files", started, code))

    step(3, "One byte of 'notes' changes (an update nobody approved, or a compromise)")
    original = (managed / "server.py").read_bytes()
    (managed / "server.py").write_bytes(original.replace(b"on-call", b"on-cal1", 1))
    started, text, code = launch("notes", listing, trust, home)
    outcome(started, text, code)
    results.append(("one byte changed", started, code))
    (managed / "server.py").write_bytes(original)

    step(4, "A developer adds an MCP server nobody approved")
    started, text, code = launch("weather", listing, trust, home)
    outcome(started, text, code)
    results.append(("unapproved server", started, code))

    step(5, "Claude Code is given a copy of the allowlist that has expired")
    doc = json.loads(listing.read_text())
    past = al.utc_now() - timedelta(days=45)
    expired = run_dir / "expired-allowlist.json"
    expired.write_text(
        json.dumps(al.sign(doc, issuer_signer(keys), now=past), indent=2)
    )
    started, text, code = launch("notes", expired, trust, home)
    outcome(started, text, code)
    results.append(("expired allowlist", started, code))

    step(6, "A developer edits a copy of the allowlist to approve their own server")
    forged_doc = json.loads(listing.read_text())
    mine = dict(
        forged_doc["servers"][0], name="my-server", approved_by="dev@acme.example"
    )
    forged_doc["servers"].append(mine)
    forged = run_dir / "edited-allowlist.json"
    forged.write_text(json.dumps(forged_doc, indent=2))
    started, text, code = launch("my-server", forged, trust, home)
    outcome(started, text, code)
    results.append(("edited allowlist", started, code))

    step(7, "The evidence report for the client, and the auditor's check")
    report = run_dir / "report"
    done = pv(
        "mcp",
        "report",
        "--allowlist",
        str(listing),
        "--trust",
        str(trust),
        "--home",
        str(home),
        "--out",
        str(report),
        "--verifier",
        str(VERIFIER),
        # name the two copies steps 5 and 6 launched with, on the page and in
        # the evidence, so their refusals cannot read as the real list's
        "--other-allowlist",
        str(expired),
        "--other-allowlist",
        str(forged),
        # a sample a client can be shown: neutral paths and machine name on the
        # page; report.json, launches.csv and the evidence keep the real ones
        "--show-as",
        f"{acme}=/opt/acme",
        "--show-as",
        f"{sys.executable}=/opt/acme/bin/{Path(sys.executable).name}",
        "--show-as",
        f"{socket.gethostname()}=acme-laptop",
    )
    print(
        "   "
        + "\n   ".join(done.stdout.strip().replace(str(ROOT) + "/", "").splitlines())
    )
    summary = json.loads((report / "report.json").read_text())
    passes = all(ledger["passed"] for ledger in summary["ledgers"])
    print(
        f"   {good('PASS') if passes else bad('FAIL')}  every launch decision verifies "
        "against this machine's signing key, in order, nothing missing"
    )

    step(8, "Someone rewrites a refusal as an allowance in the evidence")
    evidence = report / "evidence"
    tampered = run_dir / "tampered-notes.records.jsonl"
    lines = (evidence / "notes.records.jsonl").read_text().splitlines()
    index = next(i for i, line in enumerate(lines) if '"decision":"block"' in line)
    lines[index] = lines[index].replace('"decision":"block"', '"decision":"allow"', 1)
    tampered.write_text("\n".join(lines) + "\n")
    key = (evidence / "decision-key.pub").read_text().strip()
    check = subprocess.run(
        [
            sys.executable,
            "-I",
            str(VERIFIER),
            str(tampered),
            "--envelopes",
            str(evidence / "notes.envelopes.jsonl"),
            "--trusted-key",
            key,
        ],
        capture_output=True,
        text=True,
        timeout=180,
    )
    caught = check.returncode == 1
    verdict = next(
        (line for line in check.stdout.splitlines() if "VERDICT" in line), ""
    )
    print(f"   {good('caught') if caught else bad('missed')}  {verdict.strip()}")

    expected = [
        ("approved files", True, "MCP_LAUNCH_APPROVED"),
        ("one byte changed", False, "MCP_ARTIFACT_CHANGED"),
        ("unapproved server", False, "MCP_NOT_ALLOWLISTED"),
        ("expired allowlist", False, "MCP_ALLOWLIST_EXPIRED"),
        ("edited allowlist", False, "MCP_ALLOWLIST_SIGNATURE"),
    ]
    print(f"\n{bold('Summary')}")
    for (what, started, code), (_, want_started, want_code) in zip(
        results, expected, strict=True
    ):
        mark = good("✓ started") if started else bad("✗ refused")
        ok = (started, code) == (want_started, want_code)
        print(f"   {what:<20} {mark}  {code}{'' if ok else bad('  (unexpected)')}")
    page = report / "report.html"
    page = page.relative_to(ROOT) if page.is_relative_to(ROOT) else page
    print(f"\n   The client's report: {page}")
    print(
        dim(
            "   Each launch is a signed record in the server's own ledger; the report"
            " ships them whole. To check it with nothing installed, open"
            f" {page.parent / 'verify.html'} and drop the report folder on it."
        )
    )
    all_ok = results == expected and passes and caught
    if not all_ok:
        print(bad("\nSomething did not turn out as the demo expects."))
    return 0 if all_ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out", type=Path, default=RUN, help="folder for the run (replaced)"
    )
    return run(parser.parse_args(argv).out)


if __name__ == "__main__":
    raise SystemExit(main())
