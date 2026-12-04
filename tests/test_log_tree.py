"""The audit log's Merkle tree, kept as records arrive (ADR 0056).

Claims -> tests:
  - The kept tree is RFC 9162's: its root, every stored subtree root and
    every inclusion and consistency proof equal what agent_dna.merkle
    computes from the full list
    -> test_state_root_matches_merkle_root, test_stored_subtrees_are_merkle_subtrees,
       test_proofs_match_the_full_list_ones
  - A checkpoint from the kept tree is the checkpoint build_checkpoint makes
    from the export, on SQLite and PostgreSQL; proofs served from the store
    equal the list-based ones; the tree survives reopening the store
    -> test_store_checkpoint_matches_the_export[*], test_store_proofs_match[*],
       test_tree_survives_reopening[*]
  - Records written before the tree existed are queued once, in seq order,
    so the tree equals the one earlier checkpoints committed to
    -> test_an_existing_log_is_queued_in_seq_order
  - A record that commits after a later-numbered one takes the next leaf:
    every earlier checkpoint stays a prefix (witnesses see an append, the
    verifier passes), where ordering by seq shows a rewrite
    -> test_a_late_commit_is_appended_not_inserted
  - Two sequencers at once never give out a leaf twice
    -> test_concurrent_sequencers_agree[*]
  - A store opening while the first batch is uncommitted queues nothing
    a second time (on PostgreSQL it did, outside the sequencer's lock)
    -> test_a_store_opening_mid_batch_queues_nothing_again[*]
  - The cost of sequencing, of a checkpoint's root and of a proof does not
    grow with the log: counted in hashes and stored reads, not timed
    -> test_work_does_not_grow_with_the_log, test_sqlite_statements_do_not_grow_with_the_log
  - A missing stored hash or a corrupt state is refused, never guessed
    -> test_a_missing_node_refuses_to_prove, test_a_corrupt_state_is_refused
  - Kept checkpoints: only a larger one is added, only the newest are kept
    -> test_kept_checkpoints_only_grow[*]
"""

from __future__ import annotations

import hashlib
import itertools
import json
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

from agent_dna import log_tree, merkle
from agent_dna.advisory import AdvisorySignal, Severity
from agent_dna.checkpoint import (
    build_checkpoint,
    consistency_proof_for,
    inclusion_proof_for,
    store_record_hashes,
)
from agent_dna.decision import DecisionEngine
from agent_dna.decision_recorder import DecisionRecorder
from agent_dna.grants import GrantRegistry
from agent_dna.signer import ReceiptSigner, generate_keypair
from agent_dna.sqlite_store import SQLiteDecisionStore
from agent_dna.trace import AgentAction
from tests.pg_support import requires_pg

ROOT = Path(__file__).resolve().parents[1]
COUNTED = (
    "record_count",
    "decision_count",
    "execution_count",
    "log_head",
    "agents",
    "origin",
    "root_hash",
)


def _h(i: int) -> str:
    return hashlib.sha256(str(i).encode()).hexdigest()


# ---- an in-memory store: what the SQL tables do -------------------------------


class MemoryLog:
    """log_tree's store interface over dicts, counting what is read."""

    def __init__(self) -> None:
        self.rows: list[tuple[int, str, str, str]] = []
        self.queue: list[int] = []
        self.leaves: dict[int, str] = {}
        self.index_of: dict[str, int] = {}
        self.nodes: dict[tuple[int, int], bytes] = {}
        self.saved: str | None = None
        self.reads = 0

    def add(self, record_hash: str, kind: str = "decision", agent: str = "a") -> None:
        seq = len(self.rows) + 1
        self.rows.append((seq, record_hash, kind, agent))
        self.queue.append(seq)

    @contextmanager
    def log_batch(self):
        yield self

    def state(self):
        return self.saved

    def log_pending_rows(self, limit):
        return [self.rows[seq - 1] for seq in sorted(self.queue)[:limit]]

    def write(self, start, leaves, nodes, state):
        assert all(index >= start for index, _, _ in leaves)
        seqs = [seq for _, seq, _ in leaves]
        for index, _seq, record_hash in leaves:
            assert index not in self.leaves
            self.leaves[index] = record_hash
            self.index_of.setdefault(record_hash, index)
        for level, index, node in nodes:
            assert (level, index) not in self.nodes
            self.nodes[(level, index)] = node
        done = set(seqs)
        self.queue = [s for s in self.queue if s not in done]
        self.saved = state

    def log_state(self):
        return self.saved

    def log_leaf_index(self, record_hash):
        return self.index_of.get(record_hash)

    def log_leaf_hashes(self, indices):
        self.reads += len(indices)
        return {i: self.leaves[i] for i in indices if i in self.leaves}

    def log_nodes(self, keys):
        self.reads += len(keys)
        return {k: self.nodes[k] for k in keys if k in self.nodes}


def _memory_log(n: int) -> MemoryLog:
    log = MemoryLog()
    for i in range(n):
        log.add(_h(i), "execution" if i % 5 == 4 else "decision", f"agent-{i % 3}")
    log_tree.sequence(log)
    return log


# ---- the tree itself --------------------------------------------------------------


def test_state_root_matches_merkle_root():
    state = log_tree.LogState()
    leaves = []
    assert state.root() == merkle.root([])
    for i in range(300):
        state.append(_h(i), "decision", "a")
        leaves.append(merkle.leaf_hash(_h(i)))
        assert state.root() == merkle.root(leaves), i + 1


def test_stored_subtrees_are_merkle_subtrees():
    log = _memory_log(200)
    leaves = [merkle.leaf_hash(_h(i)) for i in range(200)]
    expected = 0
    for level in range(1, 8):
        size = 1 << level
        for index in range(200 // size):
            node = merkle._root(leaves, index * size, (index + 1) * size)
            assert log.nodes[(level, index)] == node, (level, index)
            expected += 1
    assert len(log.nodes) == expected  # every complete subtree, nothing else


def test_proofs_match_the_full_list_ones():
    log = _memory_log(70)
    hashes = [_h(i) for i in range(70)]
    for size in range(1, 71):
        for index in range(size):
            assert log_tree.inclusion(log, hashes[index], size) == inclusion_proof_for(
                hashes, hashes[index], size
            ), (size, index)
        for first in range(size + 1):
            assert log_tree.consistency(log, first, size) == consistency_proof_for(
                hashes, first, size
            ), (first, size)


def test_proofs_verify_with_the_rfc_checks():
    log = _memory_log(1000)
    for index, size in [(0, 1), (999, 1000), (511, 512), (512, 513), (123, 777)]:
        proof = log_tree.inclusion(log, _h(index), size)
        assert merkle.verify_inclusion(
            merkle.leaf_hash(_h(index)),
            index,
            size,
            [bytes.fromhex(p) for p in proof["proof"]],
            bytes.fromhex(proof["root_hash"]),
        )
    for first, second in [(1, 1000), (512, 1000), (777, 999), (1000, 1000)]:
        proof = log_tree.consistency(log, first, second)
        assert merkle.verify_consistency(
            first,
            second,
            bytes.fromhex(proof["first_root"]),
            bytes.fromhex(proof["second_root"]),
            [bytes.fromhex(p) for p in proof["proof"]],
        )


def test_proof_errors_match_the_list_ones():
    log = _memory_log(10)
    with pytest.raises(ValueError, match="the log holds 10 records, not 11"):
        log_tree.inclusion(log, _h(0), 11)
    with pytest.raises(ValueError, match="is not in the first 3"):
        log_tree.inclusion(log, _h(5), 3)
    with pytest.raises(ValueError, match="need 0 <= first <= second <= 10, got 4, 11"):
        log_tree.consistency(log, 4, 11)
    empty = log_tree.consistency(_memory_log(0), 0, 0)
    assert empty["first_root"] == empty["second_root"] == merkle.EMPTY_ROOT.hex()


def test_a_missing_node_refuses_to_prove():
    log = _memory_log(64)
    del log.nodes[(5, 1)]
    with pytest.raises(RuntimeError, match="missing 1 stored hash"):
        log_tree.inclusion(log, _h(3), 64)


def test_a_corrupt_state_is_refused():
    state = log_tree.LogState()
    for i in range(6):
        state.append(_h(i), "decision", "a")
    text = json.loads(state.to_json())
    text["frontier"] = text["frontier"][:1]  # 6 records need subtrees of 4 and 2
    with pytest.raises(ValueError, match="does not fit 6 records"):
        log_tree.LogState.from_json(json.dumps(text))


# ---- cost: counted, so it cannot be flaky ------------------------------------------


@pytest.fixture
def hash_counter(monkeypatch):
    counts = {"leaf": 0, "node": 0}
    leaf, node = merkle.leaf_hash, merkle.node_hash

    def counting_leaf(record_hash):
        counts["leaf"] += 1
        return leaf(record_hash)

    def counting_node(left, right):
        counts["node"] += 1
        return node(left, right)

    monkeypatch.setattr(merkle, "leaf_hash", counting_leaf)
    monkeypatch.setattr(merkle, "node_hash", counting_node)
    return counts


def test_work_does_not_grow_with_the_log(hash_counter):
    k = 1000
    measured = {}
    for n in (1_000, 200_000):
        log = _memory_log(n)
        for i in range(n, n + k):
            log.add(_h(i))
        hash_counter.update(leaf=0, node=0)
        state = log_tree.sequence(log)
        sequencing = dict(hash_counter)
        hash_counter.update(leaf=0, node=0)
        state.root()
        root = hash_counter["node"]
        log.reads = 0
        log_tree.inclusion(log, _h(n // 3), n + k)
        log_tree.consistency(log, n // 2, n + k)
        measured[n] = (sequencing, root, log.reads)
        assert sequencing["leaf"] == k  # one leaf hash per new record
        assert sequencing["node"] <= k + 18  # merges: about one per record
        assert root <= 18  # a root is at most log2(n) hashes
        assert log.reads <= 4 * 18  # two proofs, about 2 log2(n) reads each
    # 200 times the log, the same work within log2 terms
    small, large = measured[1_000], measured[200_000]
    assert large[0]["node"] - small[0]["node"] <= 18
    assert large[2] <= small[2] + 4 * 8


def test_sqlite_statements_do_not_grow_with_the_log(tmp_path):
    def statements_to_sequence(n: int, k: int) -> int:
        store = SQLiteDecisionStore(tmp_path / f"cost-{n}.db")
        _bulk_rows(store, n)
        log_tree.sequence(store)
        _bulk_rows(store, k, start=n)
        seen = []
        store._conn.set_trace_callback(seen.append)
        log_tree.sequence(store)
        store._conn.set_trace_callback(None)
        return len(seen)

    small, large = statements_to_sequence(200, 50), statements_to_sequence(20_000, 50)
    assert small <= 3 * 50 + 10  # a leaf, about one node and one dequeue per record
    assert abs(large - small) <= 17  # merges differ only by log2 terms


def _bulk_rows(store: SQLiteDecisionStore, n: int, start: int = 0) -> None:
    """Rows the tree reads (seq, record_hash, kind, agent); bodies are not
    records, which sequencing never looks at."""
    store._conn.executemany(
        "INSERT INTO records (kind, record_id, agent_id, record_hash, body) "
        "VALUES ('decision', ?, 'bulk', ?, '{}')",
        [(f"bulk-{i}", _h(i)) for i in range(start, start + n)],
    )
    store._conn.commit()


# ---- the stores ---------------------------------------------------------------------


class _Scorer:
    def score(self, action, prev=None):
        return AdvisorySignal(
            agent_id=action.agent_id,
            capability=action.capability,
            drift_score=0.0,
            severity=Severity.INFO,
            reasons=[],
        )


class Ledger:
    """Genuine signed decisions and executions in a store."""

    def __init__(self, store):
        self.store = store
        self.signer = ReceiptSigner(seed_hex=generate_keypair()["signing_key"])
        self.recorder = DecisionRecorder(store=store, signer=self.signer)
        registry = GrantRegistry()
        for agent in ("a1", "a2", "a3"):
            registry.grant(agent_id=agent, capability="ledger.read", granted_by="ops")
        self.engine = DecisionEngine(scorer=_Scorer(), authorizer=registry)
        self._tick = itertools.count(1)
        self._start = time.time()

    def steps(self, n: int) -> None:
        for i in range(n):
            action = AgentAction(
                agent_id=("a1", "a2", "a3")[i % 3],
                capability="ledger.read",
                timestamp=self._start + next(self._tick),
            )
            record = self.recorder.record(action, self.engine.decide(action))
            if i % 2:
                self.recorder.report_outcome(record.decision_id, "ok", "done")


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=requires_pg)])
def make_store(request, tmp_path):
    if request.param == "sqlite":
        path = tmp_path / "log.db"
        yield lambda: SQLiteDecisionStore(path)
        return
    dsn = request.getfixturevalue("dsn")
    from agent_dna.pg_store import PostgresDecisionStore

    opened = []

    def make():
        store = PostgresDecisionStore(dsn)
        opened.append(store)
        return store

    yield make
    for store in opened:
        store.close()


def test_store_checkpoint_matches_the_export(make_store, tmp_path):
    store = make_store()
    Ledger(store).steps(40)
    assert store.log_pending_count() == 60  # every record queued by the trigger
    incremental = log_tree.checkpoint(store, version=2)
    assert store.log_pending_count() == 0
    export = store.export_jsonl(tmp_path / "records.jsonl")
    with open(export) as lines:
        whole = build_checkpoint(lines, version=2)
    for field in COUNTED:
        assert incremental[field] == whole[field], field
    v1 = log_tree.checkpoint(store, version=1)
    assert v1["spec"] == "pv-checkpoint/1" and "root_hash" not in v1
    assert v1["log_head"] == whole["log_head"]


def test_store_proofs_match(make_store):
    store = make_store()
    Ledger(store).steps(30)
    log_tree.sequence(store)
    hashes = store_record_hashes(store)
    for size in (1, 7, 16, 33, len(hashes)):
        for index in {0, size // 2, size - 1}:
            assert log_tree.inclusion(
                store, hashes[index], size
            ) == inclusion_proof_for(hashes, hashes[index], size)
        for first in {0, 1, size // 2, size}:
            assert log_tree.consistency(store, first, size) == consistency_proof_for(
                hashes, first, size
            )


def test_proofs_sequence_what_they_need(make_store):
    """A proof for a size the tree has not reached yet sequences first."""
    store = make_store()
    Ledger(store).steps(6)
    hashes = [json.loads(line)["record_hash"] for line in store._rows()]
    assert log_tree.current(store).size == 0
    assert log_tree.inclusion(store, hashes[3], 9)["leaf_index"] == 3
    assert store.log_pending_count() == 0


def test_tree_survives_reopening(make_store):
    store = make_store()
    ledger = Ledger(store)
    ledger.steps(10)
    first = log_tree.checkpoint(store, version=2)
    reopened = make_store()
    assert log_tree.current(reopened).root().hex() == first["root_hash"]
    ledger.steps(5)
    second = log_tree.checkpoint(reopened, version=2)
    proof = log_tree.consistency(
        reopened, first["record_count"], second["record_count"]
    )
    assert proof["first_root"] == first["root_hash"]
    assert proof["second_root"] == second["root_hash"]


def test_an_existing_log_is_queued_in_seq_order(tmp_path):
    """A database written before ADR 0056: no log tables, no trigger."""
    path = tmp_path / "old.db"
    store = SQLiteDecisionStore(path)
    ledger = Ledger(store)
    ledger.steps(12)
    conn = store._conn
    conn.executescript(
        "DROP TRIGGER log_queue_record; DROP TABLE log_pending; DROP TABLE log_leaves;"
        "DROP TABLE log_nodes; DROP TABLE log_state; DROP TABLE log_checkpoints;"
    )
    ledger.steps(5)  # as an old binary writes: nothing queues them
    rows = conn.execute("SELECT body FROM records ORDER BY seq").fetchall()
    before = build_checkpoint((r[0] for r in rows), version=2)
    upgraded = SQLiteDecisionStore(path)
    assert upgraded.log_pending_count() == before["record_count"]
    after = log_tree.checkpoint(upgraded, version=2)
    for field in COUNTED:
        assert after[field] == before[field], field
    SQLiteDecisionStore(path)  # opening again queues nothing twice
    assert upgraded.log_pending_count() == 0


@requires_pg
def test_a_late_commit_is_appended_not_inserted(dsn, tmp_path):
    """seq 100 still uncommitted while 101 commits: a checkpoint then covers
    101. Ordering by seq would later put 100 before it, a rewrite."""
    import psycopg

    from agent_dna import pg_store

    store = pg_store.PostgresDecisionStore(dsn)
    source = SQLiteDecisionStore(tmp_path / "source.db")
    Ledger(source).steps(6)
    records = [  # decisions of three agents: independent chains
        d
        for d in (json.loads(line) for line in source._rows())
        if d["kind"] == "decision"
    ]
    for d in records[:4]:
        _pg_insert(dsn, d, commit=True)
    log_tree.sequence(store)

    slow = psycopg.connect(dsn)
    _pg_insert(dsn, records[4], conn=slow)  # takes the lower seq, waits
    _pg_insert(dsn, records[5], commit=True)  # higher seq, commits first
    early = log_tree.checkpoint(store, version=2)
    assert early["record_count"] == 5
    seq_order_then = [
        json.loads(r[0])
        for r in store._fetchall("SELECT body FROM records ORDER BY seq")
    ]
    slow.commit()
    slow.close()
    late = log_tree.checkpoint(store, version=2)
    assert late["record_count"] == 6

    proof = log_tree.consistency(store, 5, 6)
    assert merkle.verify_consistency(
        5,
        6,
        bytes.fromhex(early["root_hash"]),
        bytes.fromhex(late["root_hash"]),
        [bytes.fromhex(p) for p in proof["proof"]],
    )
    export = Path(store.export_jsonl(tmp_path / "records.jsonl"))
    exported = [
        json.loads(line)["record_hash"] for line in export.read_text().splitlines()
    ]
    assert exported[4:] == [records[5]["record_hash"], records[4]["record_hash"]]
    checkpoint = tmp_path / "early.json"
    checkpoint.write_text(json.dumps(early))
    verdict = subprocess.run(
        [
            sys.executable,
            "tools/verify_records.py",
            str(export),
            "--checkpoint",
            str(checkpoint),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert "VERDICT: PASS" in verdict.stdout, verdict.stdout

    # What ordering by seq would have committed to: not a prefix any more.
    seq_now = [
        json.loads(r[0])
        for r in store._fetchall("SELECT body FROM records ORDER BY seq")
    ]
    then = build_checkpoint((json.dumps(r) for r in seq_order_then), version=2)
    now = build_checkpoint((json.dumps(r) for r in seq_now[:5]), version=2)
    assert then["record_count"] == 5 and then["log_head"] != now["log_head"]


def _pg_insert(dsn, d, *, commit=False, conn=None):
    import psycopg

    from agent_dna import pg_store

    body = pg_store._canonical(d)
    params = pg_store.PostgresDecisionStore._record_params(d, body)
    own = conn is None
    conn = conn or psycopg.connect(dsn)
    conn.execute(pg_store._INSERT_RECORD, params)
    if commit:
        conn.commit()
    if own:
        conn.close()


def test_concurrent_sequencers_agree(make_store):
    store = make_store()
    Ledger(store).steps(60)
    errors = []

    def run():
        try:
            log_tree.sequence(make_store())
        except Exception as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=run) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    state = log_tree.current(store)
    assert state.size == 90 and store.log_pending_count() == 0
    hashes = store_record_hashes(store)
    assert state.root() == merkle.root([merkle.leaf_hash(h) for h in hashes])


def test_a_store_opening_mid_batch_queues_nothing_again(make_store):
    """A store opening while the first batch is written but not committed.
    On PostgreSQL its re-queue of the existing log ran outside the
    sequencer's lock: it waited on the batch's delete, then put every record
    back in the queue, where nothing takes it off. Found on a Mac, where
    test_concurrent_sequencers_agree hit it; here the timing is forced."""
    store = make_store()
    Ledger(store).steps(60)
    opener = threading.Thread(target=make_store)
    real_batch = store.log_batch

    @contextmanager
    def batch_held_open():
        with real_batch() as batch:
            yield batch
            if opener.ident is None:  # leaves written, queue emptied, open
                opener.start()
                _until_another_session_waits(store)

    store.log_batch = batch_held_open
    log_tree.sequence(store)
    opener.join()
    assert log_tree.current(store).size == 90
    assert store.log_pending_count() == 0


def _until_another_session_waits(store, timeout=10.0):
    """PostgreSQL: until a session waits on a lock (the opener, on the open
    batch). SQLite: a moment; the opener's one write waits on the batch's
    write lock, then sees its leaves."""
    if not hasattr(store, "_fetchone"):
        time.sleep(0.3)
        return
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        (waiting,) = store._fetchone(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND wait_event_type = 'Lock'"
        )
        if waiting:
            return
        time.sleep(0.005)
    raise AssertionError("the second store never waited on the open batch")


def test_kept_checkpoints_only_grow(make_store):
    store = make_store()
    ledger = Ledger(store)
    assert store.log_latest_checkpoint() is None
    sizes = []
    for _ in range(5):
        ledger.steps(2)
        cp = log_tree.checkpoint(store, version=2)
        assert store.log_store_checkpoint(cp, keep=3)
        assert not store.log_store_checkpoint(cp, keep=3)  # not as large again
        sizes.append(cp["record_count"])
    assert store.log_latest_checkpoint()["record_count"] == sizes[-1]
    kept = (
        store._fetchall("SELECT record_count FROM log_checkpoints")
        if hasattr(store, "_fetchall")
        else store._conn.execute("SELECT record_count FROM log_checkpoints").fetchall()
    )
    assert sorted(r[0] for r in kept) == sizes[-3:]
