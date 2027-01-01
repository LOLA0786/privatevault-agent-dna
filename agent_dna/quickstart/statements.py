"""``pv statements``: what a role says about an order or a bill (ADR 0085, ``docs/STATEMENTS.md``).

    pv statements key --role stores --agent stores-agent --key-file stores.key
    pv statements say --key-file stores.key --organisation acme --role stores \\
        --agent stores-agent --of order --id PO-77 --version 1 \\
        --amount "INR 36000" --says "80 of 100 pieces came" > said.json
    pv statements bring --file said.json --gate https://pay.bank.example:8443 \\
        --receiver pay.bank.example --receiver-key "gate-key-1=<public key, base64>"
    pv statements list --db pv.db

``key`` and ``say`` are for whoever speaks for the role, and need nothing of the server.
``say`` writes the body of ``POST /v1/statements``. ``bring`` takes it to the gate that pays
and checks the gate's signature on the answer: it is how another company takes a yes back.
``list`` is for the operator, who has the server's database.
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
import sqlite3
import ssl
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
from agent_dna.bills.word import WordRefusedError, bring_statement
from agent_dna.money import Money, MoneyError, parse_money
from agent_dna.pg_compat import connect_url, is_database_url
from agent_dna.quickstart import QuickstartError
from agent_dna.quickstart.approvals import _new_seed, _read_seed
from agent_dna.receiver.receipts import RECEIVER_STATEMENT_KEPT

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
        to=args.to,
        says=args.says,
        lasts=timedelta(days=args.days),
    )
    print(json.dumps({"statement": signed}))
    return 0


def cmd_bring(args: argparse.Namespace) -> int:
    """0 when it counts and nothing had been paid, 1 when it came too late or is old."""
    said = json.loads(Path(args.file).read_text(encoding="utf-8"))
    if not isinstance(said, dict) or not isinstance(said.get("statement"), dict):
        raise StatementError(f"{args.file} is not what pv statements say writes")
    key_id, _, key = args.receiver_key.partition("=")
    tls = ssl.create_default_context(cafile=args.ca)
    if args.cert:
        tls.load_cert_chain(args.cert, args.key)
    answer = bring_statement(
        args.gate,
        said["statement"],
        receiver_id=args.receiver,
        keys={key_id: key},
        tls=tls,
    )
    print(f"{answer['reason_code']}: {answer['detail']}")
    if args.receipt:
        Path(args.receipt).write_text(json.dumps(answer["receipt"], sort_keys=True))
    return 0 if answer["reason_code"] == RECEIVER_STATEMENT_KEPT else 1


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
            f"version {one.version}, up to {one.money}{' to ' if one.to else ''}{one.to} "
            f"until {document['ends_at']}"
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
            WordRefusedError,
            http.client.HTTPException,
            ValueError,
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
    say.add_argument(
        "--to",
        default="",
        help="who may get it, such as the account number; anybody when it is left out",
    )
    say.add_argument("--says", default="", help="one line for the person who approves")
    say.add_argument("--days", type=int, default=30, help="how long it counts")
    bring = ssub.add_parser(
        "bring", help="take a statement to the gate that pays, and check its answer"
    )
    bring.set_defaults(func=_run(cmd_bring))
    bring.add_argument("--file", required=True, help="what say has written")
    bring.add_argument("--gate", required=True, help="https://host[:port] of the gate")
    bring.add_argument("--receiver", required=True, help="the gate's ID")
    bring.add_argument(
        "--receiver-key",
        required=True,
        help="ID=BASE64 of the key that the gate signs receipts with. Get it from that "
        "company, and not from the gate",
    )
    bring.add_argument("--receipt", help="keep the gate's signed answer in this file")
    bring.add_argument("--ca", help="the CA that signed the gate's certificate")
    bring.add_argument("--cert", help="a client certificate, when the gate wants one")
    bring.add_argument("--key", help="and its key")
    listing = ssub.add_parser("list", help="everything that was said, oldest first")
    listing.set_defaults(func=_run(cmd_list))
    listing.add_argument(
        "--db", required=True, help="SQLite database path or postgresql:// URL"
    )
