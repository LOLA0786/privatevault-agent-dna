"""``pv guests``: other companies whose agents come to our gate (ADR 0087, ``docs/GUESTS.md``).

    pv guests show guests.json
    pv guests try guests.json --company forwarder-a.example \\
        --operation "POST /api/containers/MSKU4711001/release" --body order.json
    pv guests try guests.json --permit permit.json

``show`` reads the file as the gate does. The gate prints the same lines when it starts, so two
people can compare the digest. ``try`` says for each entry whether it covers an order, and what
differs when it does not. The gate tells a guest only that there is none. ``--permit`` takes
what the guest's agent sent. Its signature is not looked at here: only the gate does that.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agent_dna.authority_v01 import AuthorityFormatError, strict_json_loads
from agent_dna.execution_v01 import validate_execution_authorization
from agent_dna.receiver.guests import GuestsFileError, load_guests
from agent_dna.receiver.permit_header import decode_permit_header
from agent_dna.receiver.transactions import TransactionKeyError
from agent_dna.wire_serialization_v01 import serialize_parameters_wire


def _permit(path: str) -> dict[str, Any]:
    """The permit, or the header that carried it."""
    text = Path(path).read_text(encoding="utf-8").strip()
    said = strict_json_loads(text) if text[:1] == "{" else decode_permit_header(text)
    return dict(validate_execution_authorization(said))


def cmd_show(args: argparse.Namespace) -> int:
    print("\n".join(load_guests(args.file).summary()))
    return 0


def cmd_try(args: argparse.Namespace) -> int:
    guests = load_guests(args.file)
    said: dict[str, Any] | None = None
    company, operation, body = args.company, args.operation, {}
    if args.permit:
        permit = _permit(args.permit)
        company, said = permit["organisation_id"], permit["action"]
        operation, body = (
            permit["dispatch"]["operation"],
            permit["action"]["parameters"],
        )
    elif not company or not operation:
        raise GuestsFileError("try needs --permit, or --company and --operation")
    elif args.body:
        body = strict_json_loads(Path(args.body).read_bytes())
    guest = guests.companies.get(company)
    if guest is None:
        raise GuestsFileError(f"{company} is not in {args.file}")
    wire = serialize_parameters_wire(body, serialization="pv-json-parameters/0.1")
    yes = 0
    for entry in guest.may:
        differs = entry.why_not(said or entry.names(operation, body), operation)
        if differs is not None:
            print(f"{entry.action}: no, {differs}")
            continue
        yes += 1
        once = entry.what_once(operation, wire)
        print(
            f"{entry.action}: yes, {f'once: {once}' if once else 'as often as it likes'}"
        )
    if guest.until is not None and datetime.now(UTC) >= guest.until:
        print(
            f"but what was agreed with {company} ended at {guest.until:%Y-%m-%d %H:%M} UTC"
        )
        return 1
    if yes > 1:
        print("but it is not clear which entry counts, and the gate refuses that")
    return 0 if yes == 1 else 1


def _run(command: Callable[[argparse.Namespace], int]) -> Callable[[Any], int]:
    def run(args: argparse.Namespace) -> int:
        try:
            return command(args)
        except (GuestsFileError, AuthorityFormatError, TransactionKeyError) as exc:
            print(exc, file=sys.stderr)
        except (OSError, UnicodeDecodeError) as exc:
            print(f"cannot read it: {exc}", file=sys.stderr)
        return 2

    return run


def add_parser(sub: argparse._SubParsersAction) -> None:
    guests = sub.add_parser(
        "guests", help="other companies whose agents come to our gate"
    )
    gsub = guests.add_subparsers(dest="action", required=True)
    show = gsub.add_parser("show", help="read the file as the gate does")
    show.set_defaults(func=_run(cmd_show))
    trying = gsub.add_parser("try", help="whether an order is in the file, or why not")
    trying.set_defaults(func=_run(cmd_try))
    for parser in (show, trying):
        parser.add_argument("file", help="what PV_GUESTS_FILE names")
    trying.add_argument("--permit", help="a file with what the guest's agent sent")
    trying.add_argument("--company", help="as it stands in the file")
    trying.add_argument("--operation", help='"POST /path", as the guest would send it')
    trying.add_argument("--body", help="a JSON file with the body; empty when left out")
