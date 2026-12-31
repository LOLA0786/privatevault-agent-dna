"""``pv bills``: the bills that a permit has, and asking their receiver about it (ADR 0082).
The parts of a total (ADR 0085) are here too, such as ``RF-1 of order ORD-77``.

For the operator of the decision server, who has its database. An agent's key opens nothing
here.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import sqlite3
import ssl
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from agent_dna.pg_compat import connect_url, is_database_url

from .attempts import BillAttempts
from .book import BILLS_ENV, BOOK_SPEC, BillConfigError, BookFile, book_file_from_env
from .gate import free_by_word
from .totals import TOTAL_BOOK_SPEC, TOTALS_ENV
from .word import WordRefusedError, ask_receiver


@contextmanager
def _attempts(db: str) -> Iterator[BillAttempts]:
    if is_database_url(db):
        shared = connect_url(db, "bills")
        try:
            yield BillAttempts(shared)
        finally:
            shared.close()
        return
    if not Path(db).is_file():
        raise FileNotFoundError(f"no database at {db}")
    yield BillAttempts(db)


def cmd_list(args: argparse.Namespace) -> int:
    with _attempts(args.db) as attempts:
        permits = attempts.permits()
    for bill_id, permit in permits:
        row = {
            "bill": bill_id,
            "permit": permit["execution_authorization_id"],
            "receiver": permit["dispatch"]["credential_audience"],
            "permit_ends": permit["expires_at"],
        }
        print(json.dumps(row, sort_keys=True))
    return 0


def _book_file(path: str) -> BookFile | None:
    """That of the bills or that of the totals: either has the receivers' keys."""
    try:
        said = json.loads(Path(path).read_text(encoding="utf-8")) if path else {}
    except ValueError as exc:
        raise BillConfigError(f"cannot read {path}: {exc}") from exc
    totals = isinstance(said, dict) and said.get("spec") == TOTAL_BOOK_SPEC
    spec = TOTAL_BOOK_SPEC if totals else BOOK_SPEC
    return book_file_from_env({"file": path}, "file", spec)


def cmd_ask(args: argparse.Namespace) -> int:
    """0 when each bill of this receiver is free or known to be done, 1 when one is open."""
    book = _book_file(args.book_file)
    if book is None or args.receiver not in book.receivers:
        print(f"{args.book_file} has no keys of {args.receiver}", file=sys.stderr)
        return 2
    tls = ssl.create_default_context(cafile=args.ca)
    if args.cert:
        tls.load_cert_chain(args.cert, args.key)
    asked = still_open = 0
    with _attempts(args.db) as attempts:
        for bill_id, permit in attempts.permits():
            if permit["dispatch"]["credential_audience"] != args.receiver or (
                args.bill and bill_id != args.bill
            ):
                continue
            said, is_open = _one(attempts, book.receivers, permit, args.url, tls)
            asked, still_open = asked + 1, still_open + is_open
            print(f"{bill_id}: {said}", flush=True)
    if not asked:
        print(f"no permit of {args.receiver} has {args.bill or 'a bill'}")
    return 1 if still_open else 0


def _one(
    attempts: BillAttempts, receivers: Any, permit: Any, url: str, tls: ssl.SSLContext
) -> tuple[str, bool]:
    try:
        answer = ask_receiver(url, permit, tls=tls)
        if answer.get("receipt") is None:
            state = answer.get("state") or answer.get("reason_code") or "nothing"
            if state == "EXECUTED":
                return "taken. The receiver says that it was done", False
            return f"taken. The receiver says {state}", True
        freed = free_by_word(
            attempts, receivers, answer["receipt"], brought_by="pv bills ask"
        )
    except WordRefusedError as exc:
        return f"taken. Its receiver's word does not count: {exc}", True
    except (OSError, ValueError, RecursionError, http.client.HTTPException) as exc:
        return f"taken. No answer: {type(exc).__name__}: {exc}", True
    return f"free ({freed['word']})", False


def _run(command: Any) -> Any:
    def run(args: argparse.Namespace) -> int:
        try:
            code: int = command(args)
        except (OSError, sqlite3.Error, BillConfigError) as exc:
            print(exc, file=sys.stderr)
            return 2
        return code

    return run


def add_parser(sub: argparse._SubParsersAction) -> None:
    bills = sub.add_parser("bills", help="bills that a permit has taken (operator)")
    bsub = bills.add_subparsers(dest="action", required=True)
    listing = bsub.add_parser("list", help="each bill with a permit, oldest first")
    listing.set_defaults(func=_run(cmd_list))
    ask = bsub.add_parser(
        "ask",
        help="ask the receiver about each permit, and free the bills that were not paid",
    )
    ask.set_defaults(func=_run(cmd_ask))
    for parser in (listing, ask):
        parser.add_argument(
            "--db", required=True, help="SQLite database path or postgresql:// URL"
        )
    ask.add_argument(
        "--receiver", required=True, help="its ID, as in the bill book file"
    )
    ask.add_argument("--url", required=True, help="https://host[:port] of its gate")
    ask.add_argument("--bill", help="this one only")
    ask.add_argument(
        "--book-file",
        default=os.environ.get(BILLS_ENV, "") or os.environ.get(TOTALS_ENV, ""),
        help=f"with the receiver's keys (default: {BILLS_ENV}, or {TOTALS_ENV})",
    )
    ask.add_argument("--ca", help="the CA that signed the gate's certificate")
    ask.add_argument("--cert", help="a client certificate, when the gate wants one")
    ask.add_argument("--key", help="and its key")
