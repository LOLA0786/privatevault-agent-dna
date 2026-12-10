"""The TypeScript SDK and Python agree on permits and receipts (ADR 0065).

sdk/typescript/test/vectors.json holds real PrivateVault permits and
Python's canonical JSON (written by sdk/typescript/test/make_vectors.py);
the TypeScript tests accept the same permits and write the same JSON.
sdk/typescript/test/ts-receipts.json is a receipt chain the TypeScript
receiver wrote, fixed in its tests.

Claims -> tests:
  - The vectors are what Python accepts and writes
    -> test_the_vectors_are_what_python_accepts
  - Receipts the TypeScript receiver signs verify in Python, and account
    for the message they admitted -> test_typescript_receipts_verify_in_python
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from agent_dna.message_permits import (
    MessageReceiver,
    message_digest,
    verify_message_receipts,
)
from agent_dna.signer_python import generate_keypair

SDK = Path(__file__).resolve().parents[1] / "sdk" / "typescript" / "test"
VECTORS = json.loads((SDK / "vectors.json").read_text(encoding="utf-8"))


def test_the_vectors_are_what_python_accepts():
    for case in VECTORS["canonical"]:
        written = json.dumps(
            json.loads(case["json"]), sort_keys=True, separators=(",", ":")
        )
        assert written == case["python"], case["json"]
    receiver = MessageReceiver(
        receiver_id="payments",
        accept_channels={"payments-desk"},
        trusted_keys=[VECTORS["public_key"]],
        receipt_key=generate_keypair()["signing_key"],
    )
    for text in VECTORS["messages"]:
        receiver.accept_message(json.loads(text), now=VECTORS["now"])
    exported = VECTORS["python_receipts"]
    assert (
        verify_message_receipts(exported["receipts"], public_key=exported["public_key"])
        == []
    )


def test_typescript_receipts_verify_in_python():
    exported = json.loads((SDK / "ts-receipts.json").read_text(encoding="utf-8"))
    items, key = exported["receipts"], exported["public_key"]
    assert verify_message_receipts(items, public_key=key) == []
    outcomes = [(r["receipt"]["outcome"], r["receipt"]["code"]) for r in items]
    assert outcomes == [
        ("ADMITTED", None),
        ("REFUSED", "message_replayed"),
        ("REFUSED", "message_no_permit"),
    ]
    first = json.loads(VECTORS["messages"][0])
    assert (
        items[0]["receipt"]["record_hash"] == first["permit"]["record"]["record_hash"]
    )
    assert items[0]["receipt"]["message_digest"] == message_digest(
        first["channel"], first["body"]
    )
    assert items[2]["receipt"]["message_digest"] == message_digest(
        "payments-desk", {"text": "around"}
    )
    edited = copy.deepcopy(items)
    edited[1]["receipt"]["code"] = None
    assert verify_message_receipts(edited, public_key=key)
