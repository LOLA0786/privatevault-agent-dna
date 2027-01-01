"""``pv statements``: what a role says about an order or a bill (ADR 0085, ``docs/STATEMENTS.md``).

    pv statements key --role stores --agent stores-agent --key-file stores.key
    pv statements say --key-file stores.key --organisation acme --role stores \\
        --agent stores-agent --of order --id PO-77 --version 1 \\
        --amount "INR 36000" --says "80 of 100 pieces came" > said.json
    pv statements list --db pv.db

``key`` and ``say`` are for whoever speaks for the role, and need nothing of the server.
``say`` writes the body of ``POST /v1/statements``. ``list`` is for the operator, who has the
server's database.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

from agent_dna.authority_v01 import encode_public_key
from agent_dna.bills.statements import (
    StatementError,
    StatementStore,
    make_statement,
    read_statement,
)
from agent_dna.money import Money, MoneyError, parse_money
from agent_dna.pg_compat import connect_url, is_database_url
from agent_dna.quickstart import QuickstartError
from agent_dna.quickstart.approvals import _new_seed, _read_seed

FIRST_KEY = "key-1"


def cmd_key(args: argparse.Namespace) -> int:
    path = Path(args.key_file)
    _new_seed(path)
    entry = {
        args.role: {args.agent: {args.key_id: encode_public_key(_read_seed(path))}}
    }
    print(
        f"wrote {path}, for {args.agent} only. Put this under roles:", file=sys.stderr
    )
    print(json.dumps(entry, indent=1))
    return 0


def _amount(text: str) -> Money:
    """``INR 36000``, and also ``INR 0``, which takes back what was said before."""
    if nothing := re.fullmatch(r"([A-Z]{3}) 0", text):
        return Money(0, nothing[1])
    return parse_money(text)


def cmd_say(args: argparse.Namespace) -> int:
    signed = make_statement(
        _read_seed(Path(args.key_file)),
        organisation_id=args.organisation,
        role=args.role,
        agent_id=args.agent,
        key_id=args.key_id,
        of=args.of,
        thing_id=args.id,
        version=args.version,
        money=_amount(args.amount),
        says=args.says,
        lasts=timedelta(days=args.days),
    )
    print(json.dumps({"statement": signed}))
    return 0


def _kept(db: str) -> list[tuple[dict[str, Any], str]]:
    if not is_database_url(db):
        if not Path(db).is_file():
            raise FileNotFoundError(f"no database at {db}")
        return StatementStore(db).every()
    shared = connect_url(db, "bills")
    try:
        return StatementStore(shared).every()
    finally:
        shared.close()


def cmd_list(args: argparse.Namespace) -> int:
    kept = _kept(args.db)
    for document, brought_by in kept:
        one = read_statement(document)
        print(
            f"{document['issued_at']}  {one.role} ({one.agent_id}): {one.of} {one.thing_id} "
            f"version {one.version}, up to {one.money} until {document['ends_at']}"
            f"{': ' if one.says else ''}{one.says}  [brought by {brought_by}]"
        )
    if not kept:
        print("no role has said anything yet")
    return 0


def _run(command: Callable[[argparse.Namespace], int]) -> Any:
    def run(args: argparse.Namespace) -> int:
        try:
            return command(args)
        except (
            OSError,
            sqlite3.Error,
            StatementError,
            MoneyError,
            QuickstartError,
        ) as exc:
            print(exc, file=sys.stderr)
            return 2

    return run


def add_parser(sub: argparse._SubParsersAction) -> None:
    statements = sub.add_parser(
        "statements", help="what a role says about an order or a bill"
    )
    ssub = statements.add_subparsers(dest="action", required=True)
    key = ssub.add_parser("key", help="make a key for an agent of a role")
    key.set_defaults(func=_run(cmd_key))
    say = ssub.add_parser(
        "say", help="sign how much may be paid, for POST /v1/statements"
    )
    say.set_defaults(func=_run(cmd_say))
    for parser in (key, say):
        parser.add_argument("--role", required=True, help="such as stores")
        parser.add_argument("--agent", required=True, help="who speaks for the role")
        parser.add_argument("--key-file", required=True, help="with the private key")
        parser.add_argument("--key-id", default=FIRST_KEY)
    say.add_argument("--organisation", required=True, help="as in PV_TRUST_BUNDLE")
    say.add_argument(
        "--of", required=True, help="order, trip, bill: as in the operation"
    )
    say.add_argument("--id", required=True, help="its ID in the books")
    say.add_argument(
        "--version", type=int, required=True, help="its version in the books"
    )
    say.add_argument(
        "--amount",
        required=True,
        help='the most that may be paid for it in all: "INR 36000". "INR 0" takes back '
        "what was said before",
    )
    say.add_argument("--says", default="", help="one line for the person who approves")
    say.add_argument("--days", type=int, default=30, help="how long it counts")
    listing = ssub.add_parser("list", help="everything that was said, oldest first")
    listing.set_defaults(func=_run(cmd_list))
    listing.add_argument(
        "--db", required=True, help="SQLite database path or postgresql:// URL"
    )
