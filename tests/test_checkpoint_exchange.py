"""Checkpoint exchange (ADR 0072): what is kept, what is refused, and what
counts as proof that a log showed two histories."""

from __future__ import annotations

import copy
import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from agent_dna.checkpoint import build_checkpoint, consistency_proof_for
from agent_dna.checkpoint_exchange import (
    CheckpointExchangeStore,
    CheckpointRefused,
    dispute_problem,
)
from agent_dna.pg_compat import connect_url
from agent_dna.signer_python import ReceiptSigner, generate_keypair
from agent_dna.witness import LogPolicy
from tests.pg_support import requires_pg

KEYS = generate_keypair()
SIGNER = ReceiptSigner(seed_hex=KEYS["signing_key"])
ORIGIN = "org-buyer"
POLICIES = {ORIGIN: LogPolicy(ORIGIN, frozenset({KEYS["public_key"]}), frozenset())}
AT = "2026-12-22T10:00:00Z"


def _history(n: int, fork_at: int | None = None) -> list[str]:
    """Record hashes; a fork differs from ``fork_at`` on."""
    return [
        f"{i:064x}" if fork_at is None or i < fork_at else f"{i + 10_000:064x}"
        for i in range(n)
    ]


def _checkpoint(hashes: list[str], signer=SIGNER, origin: str = ORIGIN) -> dict:
    lines = [json.dumps({"record_hash": h, "agent_id": "a"}) for h in hashes]
    return build_checkpoint(lines, signer=signer, version=2, origin=origin)


def _proof(hashes: list[str], first: int) -> list[str]:
    return consistency_proof_for(hashes, first, len(hashes))["proof"]


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=requires_pg)])
def store(request, tmp_path):
    if request.param == "sqlite":
        yield CheckpointExchangeStore(tmp_path / "peers.db", POLICIES)
        return
    conn = connect_url(request.getfixturevalue("dsn"), "checkpoint_exchange")
    yield CheckpointExchangeStore(conn, POLICIES)
    conn.close()


def _receive(store, checkpoint, proof=(), by="org-bank"):
    return store.receive(checkpoint, proof, submitted_by=by, received_at=AT)


def test_a_growing_log_is_kept(store):
    assert _receive(store, _checkpoint(_history(5))).reason == "accepted"
    grown = _checkpoint(_history(9))
    assert _receive(store, grown, _proof(_history(9), 5)).accepted
    assert _receive(store, grown).reason == "already_held"
    # An older checkpoint that is a prefix of the one held is kept too.
    older = _receive(store, _checkpoint(_history(7)), _proof(_history(9), 7))
    assert older.accepted
    assert store.heads() == [
        {
            "origin": ORIGIN,
            "tree_size": 9,
            "root_hash": grown["root_hash"],
            "disputed": False,
        }
    ]


def test_an_unsigned_altered_or_foreign_checkpoint_is_refused(store):
    good = _checkpoint(_history(5))
    altered = good | {"record_count": 6}
    stranger = ReceiptSigner(seed_hex=generate_keypair()["signing_key"])
    for bad in (
        _checkpoint(_history(5), signer=None),
        altered,
        _checkpoint(_history(5), signer=stranger),
        _checkpoint(_history(5), origin="org-nobody-pinned"),
        {"origin": ORIGIN, "tree_size": 5, "root_hash": good["root_hash"]},
        "not a checkpoint",
        None,
    ):
        with pytest.raises(CheckpointRefused):
            _receive(store, bad)
    assert store.heads()[0]["tree_size"] == 0


def test_a_forged_checkpoint_cannot_open_a_dispute(store):
    """The first version of this store took any string as a signature, so
    anyone could frame a peer. Fails on that version."""
    _receive(store, _checkpoint(_history(5)))
    stranger = ReceiptSigner(seed_hex=generate_keypair()["signing_key"])
    with pytest.raises(CheckpointRefused, match="untrusted key"):
        _receive(store, _checkpoint(_history(5, fork_at=3), signer=stranger))
    assert store.list_disputes() == []


def test_growth_needs_a_valid_proof(store):
    _receive(store, _checkpoint(_history(5)))
    grown = _checkpoint(_history(9))
    good = _proof(_history(9), 5)
    for proof in ([], good[:-1], ["00" * 32] * len(good), ["zz"], ["00"]):
        with pytest.raises(CheckpointRefused):
            _receive(store, grown, proof)
    with pytest.raises(CheckpointRefused) as refused:
        _receive(store, grown)
    assert refused.value.held_size == 5
    # A rewritten history has no proof from the old tree to the new one.
    fork = _history(9, fork_at=3)
    with pytest.raises(CheckpointRefused, match="no valid consistency proof"):
        _receive(store, _checkpoint(fork), _proof(fork, 5))
    assert store.heads()[0]["tree_size"] == 5


def test_a_split_view_opens_one_dispute_with_portable_evidence(store):
    shown_here = _checkpoint(_history(5))
    shown_elsewhere = _checkpoint(_history(5, fork_at=3))
    _receive(store, shown_here)
    found = _receive(store, shown_elsewhere, by="org-seller")
    assert found.equivocation and not found.accepted
    assert _receive(store, shown_elsewhere).dispute_id == found.dispute_id
    (dispute,) = store.list_disputes("OPEN")
    assert dispute["dispute_id"] == found.dispute_id

    # The evidence stands alone: a third party needs only the public key.
    evidence = json.loads(json.dumps(dispute["checkpoints"]))
    assert dispute_problem(evidence, POLICIES) is None
    assert dispute_problem([evidence[0], evidence[0]], POLICIES) is not None
    edited = copy.deepcopy(evidence)
    edited[1]["root_hash"] = "00" * 32
    assert "altered" in dispute_problem(edited, POLICIES)
    assert dispute_problem(evidence[:1], POLICIES) is not None

    # Until it is resolved, nothing more is kept from this log.
    with pytest.raises(CheckpointRefused, match="unresolved dispute"):
        _receive(store, _checkpoint(_history(9)), _proof(_history(9), 5))
    assert store.heads()[0] | {"root_hash": None} == {
        "origin": ORIGIN,
        "tree_size": 0,
        "root_hash": None,
        "disputed": True,
    }


def test_a_dispute_only_moves_forward_and_says_why(store):
    _receive(store, _checkpoint(_history(5)))
    dispute_id = _receive(store, _checkpoint(_history(5, fork_at=3))).dispute_id

    def move(state, note="checked with the peer", **over):
        fields = dict(dispute_id=dispute_id, updated_by="ops", updated_at=AT)
        store.update_dispute_state(state=state, note=note, **(fields | over))

    for refused in (
        lambda: move("OPEN"),
        lambda: move("CLOSED"),
        lambda: move("ACKNOWLEDGED", note=" "),
        lambda: move("ACKNOWLEDGED", updated_by=""),
    ):
        with pytest.raises(ValueError):
            refused()
    with pytest.raises(KeyError):
        move("RESOLVED", dispute_id="disp-unknown")
    move("ACKNOWLEDGED")
    move("RESOLVED", note="peer restored from a backup")
    with pytest.raises(ValueError, match="cannot go from RESOLVED"):
        move("ACKNOWLEDGED")
    (dispute,) = store.list_disputes()
    assert dispute["state"] == "RESOLVED"
    assert dispute["note"] == "peer restored from a backup"
    assert len(dispute["checkpoints"]) == 2  # resolving deletes no evidence
    # The log can be followed again, from a new first sight.
    assert _receive(store, _checkpoint(_history(9))).accepted


def test_two_views_arriving_together_are_always_caught(store):
    views = [_checkpoint(_history(5)), _checkpoint(_history(5, fork_at=3))]
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda c: _receive(store, c), views))
    assert sorted(o.equivocation for o in outcomes) == [False, True]
    assert len(store.list_disputes()) == 1
