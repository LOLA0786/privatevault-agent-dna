"""RFC 9162 Merkle trees over the audit log (ADR 0054).

Every inclusion and consistency proof for trees of up to 33 leaves verifies;
every proof with one hash changed, a wrong index, a wrong root or a missing
step does not. The independent verifier carries its own copy of the root and
inclusion checks, so the two must never disagree.
"""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

import pytest

from agent_dna import merkle

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "vr", ROOT / "tools" / "verify_records.py"
)
assert _spec and _spec.loader
vr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vr)


def _hashes(n: int) -> list[str]:
    return [hashlib.sha256(f"record {i}".encode()).hexdigest() for i in range(n)]


def _leaves(n: int) -> list[bytes]:
    return [merkle.leaf_hash(h) for h in _hashes(n)]


def _flip(value: bytes) -> bytes:
    return hashlib.sha256(value).digest()


def test_hashing_is_rfc_9162():
    record = "ab" * 32
    assert (
        merkle.leaf_hash(record)
        == hashlib.sha256(b"\x00" + bytes.fromhex(record)).digest()
    )
    left, right = b"\x01" * 32, b"\x02" * 32
    assert (
        merkle.node_hash(left, right) == hashlib.sha256(b"\x01" + left + right).digest()
    )
    assert merkle.root([]) == hashlib.sha256(b"").digest()
    leaves = _leaves(3)
    assert merkle.root(leaves) == merkle.node_hash(
        merkle.node_hash(leaves[0], leaves[1]), leaves[2]
    )


@pytest.mark.parametrize("n", range(1, 34))
def test_every_inclusion_proof_verifies_and_every_forgery_fails(n):
    leaves = _leaves(n)
    top = merkle.root(leaves)
    for index in range(n):
        proof = merkle.inclusion_proof(leaves, index)
        assert merkle.verify_inclusion(leaves[index], index, n, proof, top)
        for j in range(len(proof)):
            forged = list(proof)
            forged[j] = _flip(forged[j])
            assert not merkle.verify_inclusion(leaves[index], index, n, forged, top)
        if n > 1:
            assert not merkle.verify_inclusion(
                leaves[index], (index + 1) % n, n, proof, top
            )
        assert not merkle.verify_inclusion(leaves[index], index, n, proof, _flip(top))
        assert not merkle.verify_inclusion(_flip(leaves[index]), index, n, proof, top)
        assert not merkle.verify_inclusion(leaves[index], index, n, proof + [top], top)


@pytest.mark.parametrize("n", range(1, 34))
def test_every_consistency_proof_verifies_and_every_forgery_fails(n):
    leaves = _leaves(n)
    top = merkle.root(leaves)
    for first in range(n + 1):
        proof = merkle.consistency_proof(leaves, first)
        old = merkle.root(leaves[:first])
        assert merkle.verify_consistency(first, n, old, top, proof)
        for j in range(len(proof)):
            forged = list(proof)
            forged[j] = _flip(forged[j])
            assert not merkle.verify_consistency(first, n, old, top, forged)
        if 0 < first < n:
            rewritten = [_flip(leaves[0])] + leaves[1:]
            assert not merkle.verify_consistency(
                first, n, merkle.root(rewritten[:first]), top, proof
            )
            assert not merkle.verify_consistency(first, n, old, top, proof[:-1])
            assert not merkle.verify_consistency(first, n, old, _flip(top), proof)


def test_a_shorter_tree_is_never_consistent_with_a_longer_one_backwards():
    leaves = _leaves(9)
    proof = merkle.consistency_proof(leaves, 4)
    assert not merkle.verify_consistency(
        9, 4, merkle.root(leaves), merkle.root(leaves[:4]), proof
    )
    with pytest.raises(ValueError):
        merkle.consistency_proof(leaves, 10)
    with pytest.raises(ValueError):
        merkle.inclusion_proof(leaves, 9)


@pytest.mark.parametrize("n", [1, 2, 3, 7, 8, 9, 31, 64, 100])
def test_the_independent_verifier_computes_the_same_root_and_proofs(n):
    hashes = _hashes(n)
    leaves = [vr._merkle_leaf(h) for h in hashes]
    assert leaves == _leaves(n)
    assert vr._merkle_root(leaves) == merkle.root(leaves)
    for index in range(0, n, max(1, n // 7)):
        proof = merkle.inclusion_proof(leaves, index)
        assert vr._merkle_verify_inclusion(
            leaves[index], index, n, proof, merkle.root(leaves)
        )
        assert not vr._merkle_verify_inclusion(
            leaves[index], index, n, proof, _flip(merkle.root(leaves))
        )
