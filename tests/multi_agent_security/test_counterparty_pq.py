"""A counterparty ledger checks the post-quantum half too (ADR 0052).

With pinned ML-DSA key ids every new checkpoint must be hybrid and co-signed
by one of them. Without pins the ledger learns the key from the first bound
checkpoint it holds -- the trusted Ed25519 key vouches for the ML-DSA key it
names (ADR 0051) -- and never accepts less afterwards. These are the attacks
on that rule: strip, downgrade after learning, swap in a forger's key, teach
a key through a parallel signature, and lose the learned key on restart.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from pathlib import Path

import pytest

from agent_dna.checkpoint import build_checkpoint
from agent_dna.multi_agent_security.counterparty import (
    CheckpointRejected,
    CounterpartyLedger,
)
from agent_dna.pq_signing import hybrid_envelope
from agent_dna.signer_python import ReceiptSigner, generate_keypair


def _lines(count: int) -> list[str]:
    return [
        json.dumps(
            {
                "kind": "decision",
                "agent_id": "seller-agent",
                "record_hash": hashlib.sha256(f"record {i}".encode()).hexdigest(),
            }
        )
        for i in range(count)
    ]


class Seller:
    def __init__(self) -> None:
        self.keys = generate_keypair()
        self.pq_seed = secrets.token_bytes(32).hex()
        self.hybrid = ReceiptSigner(
            seed_hex=self.keys["signing_key"], pq_seed_hex=self.pq_seed
        )
        self.classic = ReceiptSigner(seed_hex=self.keys["signing_key"], pq_seed_hex="")
        self.pq_key_id = str(self.hybrid.pq_key_id)

    def bound(self, count: int) -> dict:
        return build_checkpoint(_lines(count), signer=self.hybrid)

    def ed25519_only(self, count: int) -> dict:
        return build_checkpoint(_lines(count), signer=self.classic)

    def parallel(self, count: int) -> dict:
        checkpoint = build_checkpoint(_lines(count), signer=None)
        classical = self.hybrid.sign_hash(checkpoint["checkpoint_hash"]).to_dict()
        checkpoint["signature"] = hybrid_envelope(classical, self.hybrid.pq_signer)
        return checkpoint

    def forged_with_own_ml_dsa(self, count: int) -> dict:
        # A forger holding the Ed25519 key (what Shor's algorithm yields)
        # binds an ML-DSA key of its own.
        forger = ReceiptSigner(
            seed_hex=self.keys["signing_key"], pq_seed_hex=secrets.token_bytes(32).hex()
        )
        return build_checkpoint(_lines(count), signer=forger)


@pytest.fixture
def seller() -> Seller:
    return Seller()


def _ledger(tmp_path: Path, seller: Seller, pins=()) -> CounterpartyLedger:
    return CounterpartyLedger(
        tmp_path / "seller.jsonl", [seller.keys["public_key"]], pins
    )


def _stripped(checkpoint: dict) -> dict:
    out = json.loads(json.dumps(checkpoint))
    signature = out["signature"]
    out["signature"] = {
        **{
            k: signature[k]
            for k in ("envelope_id", "signed_hash", "signature", "public_key", "key_id")
        },
        "algorithm": "Ed25519",
    }
    return out


def test_a_pinned_ledger_refuses_an_ed25519_only_checkpoint(tmp_path, seller):
    ledger = _ledger(tmp_path, seller, [seller.pq_key_id])
    with pytest.raises(CheckpointRejected, match="Ed25519 only"):
        ledger.accept(seller.ed25519_only(3))
    ledger.accept(seller.bound(3))
    assert ledger.pq_pins() == {seller.pq_key_id}


def test_a_pinned_ledger_refuses_a_stripped_parallel_checkpoint(tmp_path, seller):
    # The parallel form is the one a stripped copy still verifies for
    # Ed25519; the pin is what refuses it.
    ledger = _ledger(tmp_path, seller, [seller.pq_key_id])
    with pytest.raises(CheckpointRejected, match="Ed25519 only"):
        ledger.accept(_stripped(seller.parallel(3)))


def test_an_unpinned_ledger_learns_the_key_and_refuses_a_downgrade(tmp_path, seller):
    ledger = _ledger(tmp_path, seller)
    ledger.accept(seller.ed25519_only(2))  # nothing to learn yet
    assert ledger.pq_pins() == frozenset()
    ledger.accept(seller.bound(4))
    assert ledger.pq_pins() == {seller.pq_key_id}
    with pytest.raises(CheckpointRejected, match="Ed25519 only"):
        ledger.accept(seller.ed25519_only(6))
    ledger.accept(seller.bound(6))


def test_a_learned_key_is_not_replaced_by_a_forgers(tmp_path, seller):
    ledger = _ledger(tmp_path, seller)
    ledger.accept(seller.bound(3))
    with pytest.raises(CheckpointRejected, match="untrusted ML-DSA key"):
        ledger.accept(seller.forged_with_own_ml_dsa(5))


def test_a_parallel_checkpoint_teaches_no_key(tmp_path, seller):
    # Nothing the Ed25519 key signed in a parallel envelope names the ML-DSA
    # key, so it cannot be learned from one.
    ledger = _ledger(tmp_path, seller)
    ledger.accept(seller.parallel(3))
    assert ledger.pq_pins() == frozenset()
    ledger.accept(seller.ed25519_only(5))


def test_a_new_ml_dsa_key_is_refused_until_it_is_pinned(tmp_path, seller):
    ledger = _ledger(tmp_path, seller)
    ledger.accept(seller.bound(3))
    rotated = Seller()
    rotated.keys = seller.keys
    rotated.hybrid = ReceiptSigner(
        seed_hex=seller.keys["signing_key"], pq_seed_hex=secrets.token_bytes(32).hex()
    )
    with pytest.raises(CheckpointRejected, match="untrusted ML-DSA key"):
        ledger.accept(rotated.bound(5))
    repinned = _ledger(tmp_path, seller, [str(rotated.hybrid.pq_key_id)])
    repinned.accept(rotated.bound(5))


def test_the_learned_key_survives_a_restart(tmp_path, seller):
    _ledger(tmp_path, seller).accept(seller.bound(3))
    reopened = _ledger(tmp_path, seller)
    assert reopened.pq_pins() == {seller.pq_key_id}
    with pytest.raises(CheckpointRejected, match="Ed25519 only"):
        reopened.accept(seller.ed25519_only(5))


def test_a_stripped_copy_of_a_held_checkpoint_returns_the_held_one(tmp_path, seller):
    ledger = _ledger(tmp_path, seller, [seller.pq_key_id])
    held = ledger.accept(seller.parallel(3))
    again = ledger.accept(_stripped(held))
    assert again["signature"]["algorithm"] == "Ed25519+ML-DSA-65"
    assert again == held


def test_malformed_pins_are_refused(tmp_path, seller):
    with pytest.raises(ValueError, match="64 hex"):
        _ledger(tmp_path, seller, ["not-a-key-id"])
