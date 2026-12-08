"""``pv mcp``: approve MCP servers by their exact files, and show the evidence.

    pv mcp keygen  --out appsec/ --issuer appsec@acme.example
    pv mcp approve --allowlist list.json --id acme/client-x --issuer appsec@acme.example \\
                   --name notes --artifact /opt/pv-mcp/notes/1.0.0 --version 1.0.0 \\
                   --approved-by priya@acme.example -- /usr/bin/python3 {artifact}/server.py
    pv mcp sign    --allowlist list.json --keys appsec/ --days 30
    pv mcp check   --allowlist list.json --trust appsec/trust.json
    pv mcp report  --allowlist list.json --trust appsec/trust.json --out evidence-report/
                   [--other-allowlist old-list.json] [--show-as /real/path=/shown/path]

``approve`` and ``revoke`` leave the list unsigned (next revision) until
``sign``; a machine runs nothing from an unsigned list. ``check`` verifies
the signature and expiry and, on this machine, every approved server's
files. Exit codes as for every pv command: 0 passed, 1 failed, 2 usage.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

from .allowlist import (
    AllowlistError,
    approve,
    check,
    load_json,
    new_allowlist,
    parse_trust,
    revoke,
    sign,
)
from .artifact import ArtifactError, fingerprint

EXIT_OK, EXIT_FAIL, EXIT_USAGE = 0, 1, 2


def _count(number: int, word: str, plural: str | None = None) -> str:
    return f"{number} {word if number == 1 else plural or word + 's'}"


def _show_as(text: str) -> tuple[str, str]:
    from .report import display_name

    try:
        return display_name(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _write_json(path: Path, doc: dict) -> None:
    """Replace ``path`` atomically, readable as before (lists are public)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(doc, handle, indent=2)
            handle.write("\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def cmd_keygen(args: argparse.Namespace) -> int:
    from .keys import TRUST_FILE, create_issuer

    trust = create_issuer(args.out, args.issuer)
    issuer = trust["issuers"][0]
    print(f"issuer keys for {args.issuer} in {args.out} (owner-only)")
    print(f"  Ed25519 public key  {issuer['public_key']}")
    print(f"  ML-DSA-65 key id    {issuer['pq_key_id']}")
    print(f"copy {Path(args.out) / TRUST_FILE} to each machine; keep the rest here")
    return EXIT_OK


def cmd_approve(args: argparse.Namespace) -> int:
    command = list(args.command)
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        raise AllowlistError("give the server's command after --, using {artifact}")
    if args.allowlist.exists():
        doc = load_json(args.allowlist)
    elif args.id and args.issuer:
        doc = new_allowlist(args.id, args.issuer)
    else:
        raise AllowlistError(f"{args.allowlist} does not exist: give --id and --issuer")
    doc = approve(
        doc,
        name=args.name,
        artifact=args.artifact,
        version=args.version,
        command=command,
        approved_by=args.approved_by,
    )
    _write_json(args.allowlist, doc)
    entry = next(s for s in doc["servers"] if s["name"] == args.name)
    entries = _count(entry["entries"], "entry", "entries")
    print(f"approved {args.name} {args.version}: {entry['digest']} ({entries})")
    print(f"{args.allowlist}: revision {doc['revision']}, unsigned until: pv mcp sign")
    return EXIT_OK


def cmd_revoke(args: argparse.Namespace) -> int:
    doc = revoke(load_json(args.allowlist), args.name)
    _write_json(args.allowlist, doc)
    print(
        f"revoked {args.name}; revision {doc['revision']}, unsigned until: pv mcp sign"
    )
    return EXIT_OK


def cmd_sign(args: argparse.Namespace) -> int:
    from .keys import issuer_signer

    if not 0 < args.days <= 366:
        raise AllowlistError("--days must be between 1 and 366")
    doc = sign(
        load_json(args.allowlist),
        issuer_signer(args.keys),
        valid_for=timedelta(days=args.days),
    )
    _write_json(args.allowlist, doc)
    print(
        f"signed {doc['allowlist_id']} revision {doc['revision']} "
        f"({doc['signature']['algorithm']}), in force until {doc['expires_at']}"
    )
    return EXIT_OK


def cmd_check(args: argparse.Namespace) -> int:
    doc = load_json(args.allowlist)
    result = check(doc, parse_trust(load_json(args.trust)))
    if not result.ok:
        print(f"FAIL  allowlist: {result.code}: {result.problem}")
        return EXIT_FAIL
    print(
        f"OK    allowlist {doc['allowlist_id']} revision {doc['revision']}, signed "
        f"{doc['signature']['algorithm']} by {doc['issuer']}, until {doc['expires_at']}"
    )
    failed = 0
    for entry in doc["servers"]:
        try:
            found = fingerprint(entry["artifact"]).digest
        except ArtifactError as exc:
            found = f"unreadable: {exc}"
        if found == entry["digest"]:
            print(
                f"OK    {entry['name']} {entry['version']}: files match {entry['digest']}"
            )
        else:
            failed += 1
            print(
                f"FAIL  {entry['name']} {entry['version']}: approved {entry['digest']}, "
                f"found {found}"
            )
    return EXIT_FAIL if failed else EXIT_OK


def cmd_report(args: argparse.Namespace) -> int:
    from agent_dna.quickstart.verify import find_verifier

    from .report import LAUNCHES_CSV, build_report
    from .verify_page import PAGE

    home = args.home.expanduser().resolve()
    summary = build_report(
        args.allowlist,
        args.trust,
        home,
        args.out,
        verifier=find_verifier(args.verifier),
        other_allowlists=args.other_allowlist,
        show_as=args.show_as,
    )
    launches = summary["launches"]
    allowed = sum(1 for launch in launches if launch["decision"] == "allow")
    print(
        f"{args.out / 'report.html'}: {_count(len(summary['servers']), 'server')} "
        f"approved; {_count(allowed, 'launch', 'launches')} allowed, "
        f"{len(launches) - allowed} refused"
    )
    for ledger in summary["ledgers"]:
        kinds = [
            _count(ledger["launches"], "launch", "launches"),
            _count(ledger["tool_decisions"], "tool-call decision"),
            _count(ledger["executions"], "execution"),
            _count(ledger["other"], "other record"),
        ]
        counted = ", ".join(kind for kind in kinds if not kind.startswith("0 "))
        records = _count(ledger["records"], "record")
        print(f"  {ledger['server']}: {records} ({counted}); {ledger['verdict']}")
    print(
        f"{args.out / LAUNCHES_CSV}: each launch's full record hash, "
        "and the file and line of its record"
    )
    print(
        f"{args.out / PAGE}: open it in a browser and drop this folder on it "
        "to check the report there, with nothing to install"
    )
    failed = [ledger for ledger in summary["ledgers"] if ledger["passed"] is False]
    return EXIT_FAIL if failed else EXIT_OK


def _run(handler):
    def run(args: argparse.Namespace) -> int:
        try:
            return handler(args)
        except (AllowlistError, ArtifactError) as exc:
            print(f"pv mcp: {exc}", file=sys.stderr)
            return EXIT_USAGE

    return run


def add_parser(sub: argparse._SubParsersAction) -> None:
    mcp = sub.add_parser(
        "mcp",
        help="approve MCP servers by their exact files; show the launch evidence",
        description="Approve MCP servers by their exact files (ADR 0059).",
    )
    actions = mcp.add_subparsers(dest="mcp_action", required=True)

    keygen = actions.add_parser(
        "keygen", help="new allowlist issuer keys and trust.json"
    )
    keygen.add_argument("--out", type=Path, required=True, help="folder for the keys")
    keygen.add_argument(
        "--issuer", required=True, help="who signs, e.g. appsec@acme.example"
    )
    keygen.set_defaults(func=_run(cmd_keygen))

    add = actions.add_parser("approve", help="approve a server at the files it has now")
    add.add_argument("--allowlist", type=Path, required=True)
    add.add_argument("--id", help="allowlist id, for a new list (e.g. acme/client-x)")
    add.add_argument("--issuer", help="who will sign it, for a new list")
    add.add_argument("--name", required=True, help="the pv wrap --name")
    add.add_argument(
        "--artifact", type=Path, required=True, help="its install folder or file"
    )
    add.add_argument("--version", required=True)
    add.add_argument("--approved-by", required=True)
    add.add_argument(
        "command", nargs=argparse.REMAINDER, help="-- program {artifact}/..."
    )
    add.set_defaults(func=_run(cmd_approve))

    rm = actions.add_parser("revoke", help="take a server off the list")
    rm.add_argument("--allowlist", type=Path, required=True)
    rm.add_argument("--name", required=True)
    rm.set_defaults(func=_run(cmd_revoke))

    signing = actions.add_parser(
        "sign", help="date and sign the list with the issuer keys"
    )
    signing.add_argument("--allowlist", type=Path, required=True)
    signing.add_argument("--keys", type=Path, required=True, help="the keygen folder")
    signing.add_argument("--days", type=int, default=30, help="valid for (default 30)")
    signing.set_defaults(func=_run(cmd_sign))

    verify = actions.add_parser(
        "check", help="verify a list, and the files on this machine"
    )
    verify.add_argument("--allowlist", type=Path, required=True)
    verify.add_argument("--trust", type=Path, required=True)
    verify.set_defaults(func=_run(cmd_check))

    report = actions.add_parser("report", help="the per-project evidence report")
    report.add_argument("--allowlist", type=Path, required=True)
    report.add_argument("--trust", type=Path, required=True)
    report.add_argument("--out", type=Path, required=True, help="report folder")
    report.add_argument(
        "--home",
        type=Path,
        default=Path.home() / ".privatevault",
        help="pv state folder",
    )
    report.add_argument("--verifier", help="path to tools/verify_records.py")
    report.add_argument(
        "--other-allowlist",
        type=Path,
        action="append",
        default=[],
        metavar="FILE",
        help="another list launches may have been checked against (an earlier "
        "revision, a copy); it is named on the page and shipped; may be repeated",
    )
    report.add_argument(
        "--show-as",
        type=_show_as,
        action="append",
        default=[],
        metavar="REAL=SHOWN",
        help="on the page only, show a path or machine name as another, e.g. "
        "/Users/me/work=/opt/acme; report.json, launches.csv and the evidence "
        "keep the real values; may be repeated",
    )
    report.set_defaults(func=_run(cmd_report))
