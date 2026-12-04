"""The audit log's Merkle tree, kept as records arrive (ADR 0056).

A checkpoint used to export the whole log and hash every record again, so
its cost grew with the log: 29 ms at 3,000 records, 374 ms at 23,000, and
decisions stalled while it ran. That made a checkpoint every second, which
is what keeps every decision under an ML-DSA signature within a second,
impossible on a real log. This module keeps the tree instead.

Sequencing. Every record a store inserts is queued in the same transaction,
by a database trigger (``log_pending``). One sequencer at a time, under the
store's lock, takes the queue in ``seq`` order, gives each record the next
leaf index, and stores the leaf, every subtree root the leaf completes and
the running state. A queue, not ``ORDER BY seq``, because PostgreSQL hands
out sequence numbers at insert and transactions commit in any order: a
checkpoint taken while seq 100 is still uncommitted and 101 is visible
would cover 101, and a later one would put 100 before it. That is a
rewrite to every witness. With the queue, a record that commits late just
takes the next leaf. On SQLite, where one writer commits at a time, leaf
order is ``seq`` order. Exports list sequenced records in leaf order, then
the rest by ``seq``, so the first ``record_count`` records of any export are
the tree a checkpoint covers.

The tree is RFC 9162's, the same as ``agent_dna.merkle`` builds from a list:

    state     the complete subtrees on its right edge, largest first
              (at most log2(n) hashes), plus the checkpoint's counts
    stored    each leaf (``log_leaves``) and the root of every complete
              subtree (``log_nodes``), written once, never changed

Cost: one leaf hash and on average one node hash per record; a root is at
most log2(n) hashes; a proof reads at most about 2 log2(n) stored hashes.
None of it grows with the log, which ``tests/test_log_tree.py`` checks by
counting hashes and reads, not by timing.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from . import merkle
from .checkpoint import Tally, assemble_checkpoint

# Records sequenced per transaction: bounds a transaction after a backlog
# (an upgrade queues the whole log once) without a round trip per record.
SEQUENCE_BATCH = 5000

Node = tuple[int, int]  # (level, index): the subtree over leaves
# [index * 2**level, (index + 1) * 2**level)


def _split(n: int) -> int:
    """The largest power of two smaller than n (n > 1)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


@dataclass
class LogState:
    """The tree's right edge and the checkpoint's counts, after ``size``
    records."""

    tally: Tally = field(default_factory=Tally)
    frontier: list[tuple[int, bytes]] = field(default_factory=list)

    @property
    def size(self) -> int:
        return self.tally.record_count

    def append(
        self, record_hash: str, kind: str | None, agent_id: Any
    ) -> list[tuple[int, int, bytes]]:
        """Add the next record. Returns the subtree roots it completes,
        level 1 and up, as (level, index, hash)."""
        index = self.size
        node = merkle.leaf_hash(record_hash)
        height = 0
        completed: list[tuple[int, int, bytes]] = []
        while self.frontier and self.frontier[-1][0] == height:
            _, left = self.frontier.pop()
            node = merkle.node_hash(left, node)
            height += 1
            completed.append((height, index >> height, node))
        self.frontier.append((height, node))
        self.tally.add(record_hash, kind, agent_id)
        return completed

    def root(self) -> bytes:
        """MTH of the whole log, from the right edge alone."""
        if not self.frontier:
            return merkle.EMPTY_ROOT
        acc = self.frontier[-1][1]
        for _, left in reversed(self.frontier[:-1]):
            acc = merkle.node_hash(left, acc)
        return acc

    def to_json(self) -> str:
        return json.dumps(
            {
                "tally": self.tally.to_dict(),
                "frontier": [[h, n.hex()] for h, n in self.frontier],
            },
            sort_keys=True,
            separators=(",", ":"),
        )

    @classmethod
    def from_json(cls, text: str | None) -> LogState:
        if not text:
            return cls()
        data = json.loads(text)
        state = cls(
            tally=Tally.from_dict(data["tally"]),
            frontier=[(int(h), bytes.fromhex(n)) for h, n in data["frontier"]],
        )
        expected = [i for i in range(state.size.bit_length()) if state.size >> i & 1]
        if sorted(h for h, _ in state.frontier) != expected:
            raise ValueError(
                f"log state is corrupt: its right edge does not fit {state.size} records"
            )
        return state


# ---- sequencing ---------------------------------------------------------------


def sequence(store: Any) -> LogState:
    """Give every queued record its leaf, in ``seq`` order; return the state.

    The queue is read and the new leaves and subtree roots computed with no
    lock held; the store's lock is taken only to check that no other
    sequencer moved meanwhile and to write. On SQLite that lock is the one
    every decision's insert waits on, so it is held for the writes alone.
    Two sequencers (threads, or instances sharing PostgreSQL) never give out
    a leaf twice: the one that finds the state moved computes again.
    """
    while True:
        snapshot = store.log_state()
        pending = store.log_pending_rows(SEQUENCE_BATCH)
        state = LogState.from_json(snapshot)
        if not pending:
            return state
        start = state.size
        leaves: list[tuple[int, int, str]] = []
        nodes: list[tuple[int, int, bytes]] = []
        for seq, record_hash, kind, agent_id in pending:
            leaves.append((state.size, seq, record_hash))
            nodes.extend(state.append(record_hash, kind, agent_id))
        with store.log_batch() as batch:
            if batch.state() != snapshot:
                continue  # another sequencer wrote first: compute again
            batch.write(start, leaves, nodes, state.to_json())
        if len(pending) < SEQUENCE_BATCH:
            return state


def current(store: Any) -> LogState:
    """The state as last sequenced, without sequencing (no write lock)."""
    return LogState.from_json(store.log_state())


def checkpoint(
    store: Any,
    *,
    signer: Any = None,
    version: int = 1,
    origin: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Sequence what has arrived and check point the whole log: the same
    checkpoint ``build_checkpoint`` makes from an export, without one."""
    state = sequence(store)
    return assemble_checkpoint(
        state.tally,
        root_hash=state.root() if version == 2 else None,
        signer=signer,
        now=now,
        version=version,
        origin=origin,
    )


# ---- proofs from stored subtree roots -----------------------------------------


def _parts(start: int, end: int) -> set[Node]:
    """The complete subtrees RFC 9162 combines into MTH(D[start:end])."""
    n = end - start
    if n & (n - 1) == 0 and start % n == 0:
        level = n.bit_length() - 1
        return {(level, start >> level)}
    k = _split(n)
    return _parts(start, start + k) | _parts(start + k, end)


def _range_root(start: int, end: int, known: dict[Node, bytes]) -> bytes:
    n = end - start
    if n & (n - 1) == 0 and start % n == 0:
        level = n.bit_length() - 1
        return known[(level, start >> level)]
    k = _split(n)
    return merkle.node_hash(
        _range_root(start, start + k, known), _range_root(start + k, end, known)
    )


def _path_ranges(m: int, start: int, end: int) -> list[tuple[int, int]]:
    """``merkle._path``'s subtrees: the audit path of leaf ``start + m``."""
    n = end - start
    if n == 1:
        return []
    k = _split(n)
    if m < k:
        return _path_ranges(m, start, start + k) + [(start + k, end)]
    return _path_ranges(m - k, start + k, end) + [(start, start + k)]


def _subproof_ranges(
    m: int, start: int, end: int, complete: bool
) -> list[tuple[int, int]]:
    """``merkle._subproof``'s subtrees: the consistency proof of m leaves."""
    n = end - start
    if m == n:
        return [] if complete else [(start, end)]
    k = _split(n)
    if m <= k:
        return _subproof_ranges(m, start, start + k, complete) + [(start + k, end)]
    return _subproof_ranges(m - k, start + k, end, False) + [(start, start + k)]


def range_roots(store: Any, ranges: Iterable[tuple[int, int]]) -> list[bytes]:
    """MTH of each range, from stored hashes: one read for the leaves, one
    for the subtree roots, whatever the log's size."""
    wanted = list(ranges)
    parts: set[Node] = set()
    for start, end in wanted:
        if not 0 <= start < end:
            raise ValueError(f"empty or negative range {start}..{end}")
        parts |= _parts(start, end)
    known: dict[Node, bytes] = {}
    leaves = sorted(index for level, index in parts if level == 0)
    for index, record_hash in store.log_leaf_hashes(leaves).items():
        known[(0, index)] = merkle.leaf_hash(record_hash)
    known.update(store.log_nodes(sorted(p for p in parts if p[0] > 0)))
    missing = parts - known.keys()
    if missing:
        raise RuntimeError(
            f"the log's tree is missing {len(missing)} stored hash(es), "
            f"e.g. level {min(missing)[0]} index {min(missing)[1]}: refusing to "
            "prove anything from it"
        )
    return [_range_root(start, end, known) for start, end in wanted]


def _sequenced_up_to(store: Any, size: int) -> LogState:
    state = current(store)
    return state if size <= state.size else sequence(store)


def inclusion(store: Any, record_hash: str, tree_size: int) -> dict[str, Any]:
    """RFC 9162 inclusion proof of ``record_hash`` in the first
    ``tree_size`` records; the answer ``checkpoint.inclusion_proof_for``
    gives from a full list. Raises ValueError when it is not among them."""
    state = _sequenced_up_to(store, tree_size)
    if not 0 < tree_size <= state.size:
        raise ValueError(f"the log holds {state.size} records, not {tree_size}")
    index = store.log_leaf_index(record_hash)
    if index is None or index >= tree_size:
        raise ValueError(f"record {record_hash} is not in the first {tree_size}")
    path = _path_ranges(index, 0, tree_size)
    *proof, root = range_roots(store, [*path, (0, tree_size)])
    return {
        "record_hash": record_hash,
        "leaf_index": index,
        "tree_size": tree_size,
        "proof": [p.hex() for p in proof],
        "root_hash": root.hex(),
    }


def consistency(store: Any, first: int, second: int) -> dict[str, Any]:
    """RFC 9162 proof that the first ``first`` records are a prefix of the
    first ``second``; the answer ``checkpoint.consistency_proof_for`` gives."""
    state = _sequenced_up_to(store, second)
    if not 0 <= first <= second <= state.size:
        raise ValueError(
            f"need 0 <= first <= second <= {state.size}, got {first}, {second}"
        )
    ranges: list[tuple[int, int]] = []
    if 0 < first < second:
        ranges = _subproof_ranges(first, 0, second, True)
    tails = [(0, size) for size in (first, second) if size > 0]
    roots = range_roots(store, [*ranges, *tails])
    proof = roots[: len(ranges)]
    sized = dict(zip([size for _, size in tails], roots[len(ranges) :], strict=True))
    return {
        "first": first,
        "second": second,
        "proof": [p.hex() for p in proof],
        "first_root": sized.get(first, merkle.EMPTY_ROOT).hex(),
        "second_root": sized.get(second, merkle.EMPTY_ROOT).hex(),
    }


def needed_hashes(ranges: Sequence[tuple[int, int]]) -> int:
    """How many stored hashes ``range_roots`` reads for these ranges."""
    parts: set[Node] = set()
    for start, end in ranges:
        parts |= _parts(start, end)
    return len(parts)
