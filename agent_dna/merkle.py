"""
A Merkle tree over the audit log (RFC 9162, section 2.1).

A hash chain (``agent_dna.checkpoint``'s ``log_head``) proves an export is
complete only to someone who re-reads every record. A Merkle tree over the
same record hashes, in the same order, gives two short proofs instead:

    inclusion    record i is in the log of size n          log2(n) hashes
    consistency  the log of size n extends the one of size m  log2(n) hashes

so a witness can check that a new checkpoint only appends to the one it
holds without the export, and anyone can be shown one decision without the
rest of the log.

Hashing is RFC 9162's, with each leaf the 32 raw bytes of a record_hash:

    leaf  = sha256(0x00 || record_hash)
    node  = sha256(0x01 || left || right)
    empty = sha256("")

Standard library only, so the independent verifiers can carry a copy.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

EMPTY_ROOT = hashlib.sha256(b"").digest()


def leaf_hash(record_hash: str) -> bytes:
    """The leaf for one record: sha256(0x00 || the record_hash's 32 bytes)."""
    raw = bytes.fromhex(record_hash)
    if len(raw) != 32:
        raise ValueError("a record_hash is 32 bytes (64 hex)")
    return hashlib.sha256(b"\x00" + raw).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """The largest power of two smaller than n (n > 1)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def root(leaves: Sequence[bytes]) -> bytes:
    """MTH(D[n]) over leaf hashes."""
    if not leaves:
        return EMPTY_ROOT
    level = list(leaves)
    return _root(level, 0, len(level))


def _root(leaves: Sequence[bytes], start: int, end: int) -> bytes:
    n = end - start
    if n == 1:
        return leaves[start]
    k = _split(n)
    return node_hash(_root(leaves, start, start + k), _root(leaves, start + k, end))


def inclusion_proof(leaves: Sequence[bytes], index: int) -> list[bytes]:
    """PATH(index, D[n]): the audit path for leaf ``index``."""
    if not 0 <= index < len(leaves):
        raise ValueError(f"leaf {index} is not in a tree of {len(leaves)}")
    return _path(leaves, index, 0, len(leaves))


def _path(leaves: Sequence[bytes], m: int, start: int, end: int) -> list[bytes]:
    n = end - start
    if n == 1:
        return []
    k = _split(n)
    if m < k:
        return _path(leaves, m, start, start + k) + [_root(leaves, start + k, end)]
    return _path(leaves, m - k, start + k, end) + [_root(leaves, start, start + k)]


def consistency_proof(leaves: Sequence[bytes], first: int) -> list[bytes]:
    """PROOF(first, D[n]): proves the tree of ``first`` leaves is a prefix of
    the tree of all ``leaves``. Empty when first is 0 or n."""
    second = len(leaves)
    if not 0 <= first <= second:
        raise ValueError(f"cannot prove {first} leaves consistent with {second}")
    if first in (0, second):
        return []
    return _subproof(leaves, first, 0, second, True)


def _subproof(
    leaves: Sequence[bytes], m: int, start: int, end: int, complete: bool
) -> list[bytes]:
    n = end - start
    if m == n:
        return [] if complete else [_root(leaves, start, end)]
    k = _split(n)
    if m <= k:
        return _subproof(leaves, m, start, start + k, complete) + [
            _root(leaves, start + k, end)
        ]
    return _subproof(leaves, m - k, start + k, end, False) + [
        _root(leaves, start, start + k)
    ]


def verify_inclusion(
    leaf: bytes, index: int, size: int, proof: Sequence[bytes], expected_root: bytes
) -> bool:
    """RFC 9162 2.1.3.2: does ``proof`` place ``leaf`` at ``index`` in the
    tree of ``size`` leaves whose root is ``expected_root``?"""
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == expected_root


def verify_consistency(  # noqa: C901 - RFC 9162 2.1.4.2, step for step
    first: int,
    second: int,
    first_root: bytes,
    second_root: bytes,
    proof: Sequence[bytes],
) -> bool:
    """RFC 9162 2.1.4.2: does ``proof`` show the tree of ``first`` leaves
    (``first_root``) is a prefix of the tree of ``second`` (``second_root``)?"""
    if not 0 <= first <= second:
        return False
    if first == second:
        return not proof and first_root == second_root
    if first == 0:
        return not proof and first_root == EMPTY_ROOT
    path = list(proof)
    if not path:
        return False
    if first & (first - 1) == 0:  # an exact power of two
        path.insert(0, first_root)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == first_root and sr == second_root and sn == 0
