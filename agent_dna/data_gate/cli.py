"""``pv data``: who has what about one person, and why something was refused.

It runs where the data gate runs, on its log. Nothing here goes over the network.
"""

from __future__ import annotations

import argparse
import base64
import sqlite3
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from nacl.signing import SigningKey

from .codes import IN_WORDS
from .ledger import DataLedger, DataLogError, Event
from .people import PersonKeyError, load_people, make_key
from .rules import DataFileError, DataRules, load_data_rules
from .tally import GIVEN, KEPT, OPENED, REFUSED, SAME, Tally

_WRONG = (DataFileError, DataLogError, PersonKeyError, OSError, ValueError)


def _said(command: Callable[[argparse.Namespace], int]) -> Any:
    def run(args: argparse.Namespace) -> int:
        try:
            return command(args)
        except (*_WRONG, sqlite3.Error) as exc:
            print(f"pv data {args.action}: {exc}", file=sys.stderr)
            return 2

    return run


def _ledger(args: argparse.Namespace, **more: Any) -> DataLedger:
    if "://" not in args.ledger and not Path(args.ledger).is_file():
        raise ValueError(f"there is no log at {args.ledger}")
    return DataLedger(args.ledger, public_key=args.public_key, **more)


@_said
def cmd_key(args: argparse.Namespace) -> int:
    make_key(Path(args.file))
    print(
        f"{args.file} is the key that people's numbers in the log are made with.\n"
        "Keep a copy in a safe place, and never change it: with another key every count "
        "would start again, and the gate does not start then."
    )
    return 0


@_said
def cmd_check(args: argparse.Namespace) -> int:
    rules: DataRules = load_data_rules(args.file)
    for receiver in rules.receivers.values():
        who = "our own agents" if receiver.ours else "another company"
        print(f"{receiver.name} ({who}: {', '.join(receiver.agents)})")
        if receiver.model is not None:
            print(f"  What they read, {receiver.model} sees too. It counts as outside.")
        for name, share in receiver.may_have.items():
            kind = rules.kinds[name]
            print(
                f"  of a {name}: {', '.join(sorted(share.fields))}\n"
                f"    at most {share.most_fields} of one {name}, "
                f"{share.most_people_a_day} a day, {share.most_people_a_year} a year"
            )
            signed = sorted(f for f in share.fields if kind.fields[f].signed)
            if not receiver.ours:
                print("    a person signs for each request")
            elif signed:
                print(f"    a person signs for {', '.join(signed)}")
            held = [f for f in share.fields if not kind.fields[f].text_may_follow]
            if receiver.ours and held:
                print(
                    f"    after {', '.join(sorted(held))} its words are held for a person"
                )
    for kind in rules.kinds.values():
        for group in kind.never_together:
            print(
                f"One receiver never has {' and '.join(sorted(group))} of one person."
            )
        print(
            f"All outside together: at most {kind.most_outside} fields of one {kind.name}."
        )
        for group in kind.never_together_outside:
            print(
                f"Outside there is never {' and '.join(sorted(group))} of one person."
            )
    print(
        f"Every answer leaves after {rules.answer_after:g} seconds. The file is good."
    )
    return 0


@_said
def cmd_who(args: argparse.Namespace) -> int:
    ledger = _ledger(args)
    person = load_people(Path(args.person_key)).person(args.kind, args.id)
    events = ledger.events()
    kept = {e["ref"] for e in events if e["kind"] == KEPT}
    for e in events:
        if e["kind"] != GIVEN or not ledger.tally.is_one_of(e["person"], [person]):
            continue
        notes = [
            f"signed for: approval {e['approval'][7:23]}" if e["approval"] else "",
            f"read along by {e['model']}" if e["model"] else "",
            "under another number" if e["person"] != person else "",
            "not handed out" if e["ref"] in kept else "",
        ]
        print(
            f"{e['occurred_at']}  {e['receiver']} ({e['agent']}): "
            + "; ".join([", ".join(e["fields"]), *filter(None, notes)])
        )
    had = ledger.tally.about([person])
    for receiver in sorted({h.receiver for h in had}):
        fields = sorted(h.field for h in had if h.receiver == receiver)
        print(f"{receiver} has: {', '.join(fields)}")
    outside = sorted({h.field for h in had if h.outside})
    print(f"Outside our company, all together: {', '.join(outside) or 'nothing'}")
    print(f"The log is good: {len(events)} signed events.")
    return 0


@_said
def cmd_log(args: argparse.Namespace) -> int:
    ledger = _ledger(args)
    events = ledger.events()
    for e in events:
        if args.ref in (None, e["ref"]):
            print(_line(e))
    head = ledger.head()
    print(f"The log is good: {len(events)} signed events, head {head['event_digest']}")
    return 0


def _line(e: dict[str, Any]) -> str:
    start = f"{e['occurred_at']}  {e['kind']}"
    if e["kind"] == OPENED:
        return f"{start}: the file {e['rules'][7:23]}"
    if e["kind"] == SAME:
        return f"{start}: two numbers are one person, says {e['by']}"
    person = f" about {e['about']} {e['person'][:8]}" if e["person"] else ""
    why = f": {e['why']}, {IN_WORDS.get(e['why'], '')}" if e["why"] else ""
    after = " (counted, and not handed out)" if e["kind"] == KEPT else ""
    asked = ", ".join(e["fields"]) or (
        "nothing it knows" if e["kind"] == REFUSED else ""
    )
    who = f"{e['receiver'] or 'no receiver'} ({e['agent']})"
    return f"{start} {e['ref']}  {who}{person}: {asked}{why}{after}"


@_said
def cmd_same(args: argparse.Namespace) -> int:
    people = load_people(Path(args.person_key))
    seed = base64.b64decode(Path(args.receipt_key).read_text("ascii").strip())
    ledger = _ledger(args, signing_key=SigningKey(seed))
    numbers = tuple(people.person(args.kind, one) for one in (args.id, args.other))

    def make(_tally: Tally, _now: int) -> Event:
        return Event(kind=SAME, about=args.kind, people=numbers, by=args.by)

    ledger.add(make, now=time.time())
    print("From now on they count as one person. This cannot be taken back.")
    return 0


def add_parser(sub: argparse._SubParsersAction) -> None:
    data = sub.add_parser(
        "data", help="personal data: who has what about whom (ADR 0080)"
    )
    dsub = data.add_subparsers(dest="action", required=True)

    def command(
        name: str, run: Any, said: str, *, log: bool
    ) -> argparse.ArgumentParser:
        parser: argparse.ArgumentParser = dsub.add_parser(name, help=said)
        parser.set_defaults(func=run)
        if log:
            parser.add_argument("--ledger", required=True, help="PV_LEDGER_PATH")
            parser.add_argument(
                "--public-key", required=True, help="the gate's receipt public key"
            )
        return parser

    key = command("key", cmd_key, "make the key for people's numbers, once", log=False)
    key.add_argument("file")
    check = command("check", cmd_check, "what PV_DATA_FILE says, in words", log=False)
    check.add_argument("file")
    who = command("who", cmd_who, "who has got what about one person", log=True)
    log = command("log", cmd_log, "all that went out or was refused", log=True)
    log.add_argument("--ref", help="the number in an answer")
    same = command("same", cmd_same, "two numbers are one person", log=True)
    for parser in (who, same):
        parser.add_argument("kind", help="as in the file, such as customer")
        parser.add_argument("id")
        parser.add_argument("--person-key", required=True, help="the key's file")
    same.add_argument("other", help="the other number")
    same.add_argument("--receipt-key", required=True, help="PV_RECEIPT_KEY_FILE")
    same.add_argument("--by", required=True, help="who says so")
