"""Offline event replay and signed tree verification using out-of-band policy pins."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Literal

from agent_dna.authority_v01 import strict_json_loads, verify_document_signature
from agent_dna.merkle import leaf_hash, root
from agent_dna.witness import LogPolicy, checked_head

from .decide import Operation, decide, initial
from .protocol import Doc, Document, Hash, Policy, Positive, digest, public_bytes


class Event(Document):
    spec: Literal["pv-enterprise-event/1"]
    domain: Hash
    number: Positive
    previous: Hash
    at: Positive
    operation: Operation
    request: Doc
    result: Doc
    state_hash: Hash
    signature: str


def log_policy(policy: Policy) -> LogPolicy:
    return LogPolicy(
        policy.receiver, frozenset({public_bytes(policy.log_key).hex()}), frozenset()
    )


def verify_event(policy: Policy, row: Doc, number: int) -> Event:
    event = Event.model_validate(row)
    if event.number != number or event.domain != digest(policy):
        raise ValueError("event position or policy mismatch")
    verify_document_signature(
        row, signature_field="signature", public_key=policy.log_key
    )
    return event


def replay(policy: Policy, rows: list[Doc]) -> tuple[Doc, list[str]]:
    state = initial()
    hashes: list[str] = []
    last = 0
    for number, row in enumerate(rows, 1):
        event = verify_event(policy, row, number)
        if (
            event.previous != (hashes[-1] if hashes else digest(policy))
            or event.at < last
        ):
            raise ValueError("history mismatch")
        result = decide(policy, state, event.operation, event.request, event.at)
        if digest(result) != digest(event.result) or digest(state) != event.state_hash:
            raise ValueError("decision or budget mismatch")
        last = event.at
        hashes.append(digest(row))
    return state, hashes


def decode_checkpoint(raw: str) -> Doc:
    # Existing pv-checkpoint/2 uses a fractional timestamp. Keep it outside
    # the float-free permit codec and demand an exact JSON re-encoding.
    cp = json.loads(raw)
    if (
        not isinstance(cp, dict)
        or json.dumps(cp, sort_keys=True, allow_nan=False) != raw
    ):
        raise ValueError("noncanonical checkpoint encoding")
    return cp


def verify_export(
    policy: Policy, pack: Doc, *, expected_head: str | None = None
) -> Doc:
    if (
        set(pack) != {"spec", "events", "checkpoint_json"}
        or pack["spec"] != "pv-enterprise-export/1"
    ):
        raise ValueError("wrong export format")
    cp = decode_checkpoint(pack["checkpoint_json"])
    _, count, tree = checked_head(cp, {policy.receiver: log_policy(policy)})
    if expected_head is not None and cp["checkpoint_hash"] != expected_head:
        raise ValueError("wrong external checkpoint")
    if not isinstance(pack["events"], list) or count != len(pack["events"]):
        raise ValueError("wrong event count")
    state, hashes = replay(policy, pack["events"])
    if tree != root([leaf_hash(h) for h in hashes]):
        raise ValueError("checkpoint root mismatch")
    return {
        "verified": True,
        "events": count,
        "checkpoint": cp["checkpoint_hash"],
        "accounts": state["accounts"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    parser.add_argument("export", type=Path)
    parser.add_argument("--head")
    args = parser.parse_args()
    try:
        policy = Policy.model_validate(strict_json_loads(args.policy.read_bytes()))
        pack = strict_json_loads(args.export.read_bytes())
        print(
            json.dumps(
                verify_export(policy, pack, expected_head=args.head), sort_keys=True
            )
        )
        return 0
    except Exception as exc:
        print("REFUSED", type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
