# 0056: An incremental, sequenced Merkle log, and a checkpoint every second

Status:     proposed (2026-12-04). Accept on review.
Date:       2026-12-04
Pinned by:  tests/test_log_tree.py::test_work_does_not_grow_with_the_log;
            tests/test_log_tree.py::test_store_checkpoint_matches_the_export;
            tests/test_log_tree.py::test_a_late_commit_is_appended_not_inserted;
            tests/test_log_tree.py::test_an_existing_log_is_queued_in_seq_order;
            tests/test_log_tree.py::test_a_store_opening_mid_batch_queues_nothing_again;
            tests/test_checkpointer.py::test_the_api_checkpoints_every_decision;
            tests/test_checkpointer.py::test_publisher_latest_publishes_each_checkpoint_once;
            CI job `latency` (tools/latency_guard.py, 100,000 records)

## What forced the decision

ML-DSA protects a decision only once a hybrid-signed checkpoint covering it
is held by someone else (ADRs 0050 to 0054). Until then its Ed25519
signature is all there is. That window was the publisher's interval, 300
seconds in its example, and it could not be shortened: every checkpoint
exported the whole log and hashed every record again. Measured through the
real app: 29 ms per checkpoint at 3,000 records, 374 ms at 23,000, with
decisions stalling up to 308 ms while one ran; 1.2 to 1.4 s at 100,000.
At a million records a one-second cadence was impossible.

Signing every decision with ML-DSA instead was measured too: +1.4 ms at the
median, +4 ms at p99, five times the storage (an 11 KB envelope a record),
and with keys in a KMS a network round trip on every decision. Rejected.

Shortening the window exposed a second problem. On PostgreSQL, sequence
numbers are handed out at insert and transactions commit in any order. A
checkpoint taken while seq 100 is uncommitted and 101 is visible covers 101;
the next one, ordering by seq, puts 100 before it. To a witness that is a
rewrite, and `verify_records.py` reports the first checkpoint's records as
altered. A five-minute cadence made it rare; a one-second cadence under
load would make it routine.

## The decision

**Keep the tree, don't rebuild it** (`agent_dna/log_tree.py`). Every record
insert is queued in its own transaction by a database trigger
(`log_pending`). A sequencer takes the queue in seq order, gives each record
the next leaf index, and stores the leaf (`log_leaves`), the root of every
subtree the leaf completes (`log_nodes`), and the running state: the tree's
right edge (at most log2(n) hashes) and the checkpoint's counts
(`log_state`). It is the same RFC 9162 tree `agent_dna/merkle.py` builds
from a list, checked root for root and proof for proof. The arithmetic
both paths share (`checkpoint.Tally`, `checkpoint.assemble_checkpoint`)
means a checkpoint from the kept tree equals the one `build_checkpoint`
makes from the export.

**Leaf order is the sequencer's.** A record that commits late takes the
next leaf; nothing is inserted before a covered record. Exports list
sequenced records in leaf order, then the rest by seq, so the first
`record_count` records of any export are the tree a checkpoint covers. On
SQLite, where one writer commits at a time, that is seq order, and exports
are byte-identical to before. A log written before this change is queued
once, in seq order, at first start: the tree over it is exactly the one
earlier checkpoints committed to. On PostgreSQL that queueing takes the
sequencer's lock: a store opening while the first batch was uncommitted
otherwise queued its records again, after the batch's delete, where
nothing takes them off. The checkpointer reads the queue's length, so
those entries would have woken it on every poll for good.

**Hold the database lock for the writes alone.** The sequencer reads the
queue and computes leaves and subtree roots with no lock held, then takes
the store's lock (`BEGIN IMMEDIATE` on SQLite, an advisory lock on
PostgreSQL) to check no other sequencer moved and write. On SQLite that is
the lock every decision's insert waits on, so it matters: an index on the
random record hash in `log_leaves` made each round's commit dirty a page
per leaf and hold it ~11 ms; without it the round's write takes ~1.4 ms.
Records are found by hash through `records(record_hash)`, which PostgreSQL
already indexed and SQLite now does. Measured on the request path, that
index and the trigger cost nothing distinguishable from noise.

**Checkpoint every second** (`agent_dna/checkpointer.py`).
`PV_CHECKPOINT_EVERY=1` runs a round every second, or as soon as
`PV_CHECKPOINT_EVERY_RECORDS` (default 1000) records wait: sequence, and if
the tree grew, sign a version 2 checkpoint (hybrid with
`PV_RECEIPT_PQ_SIGNING_KEY`) and keep it. `GET /v1/audit/checkpoint/latest`
serves the newest, signed once; `agent_dna.publisher --latest --every 1`
takes each to the witnesses and create-only sinks once. A failing round is
logged, counted in `GET /v1/runtime` and retried: checkpoints are evidence,
not authorization. A malformed value refuses to start. Several instances
can each run it: the lock keeps one tree, a round finding a checkpoint
younger than 0.9 of the interval skips signing unless the record trigger
fired, and the store keeps only a checkpoint larger than the largest held.
Off by default; the banner says so.

**Guard the latency** (`tools/latency_guard.py`, CI job `latency`). On a
100,000-record SQLite log kept in RAM (`/dev/shm`; amended 2026-12-09, see
below), with hybrid keys, POST /v1/decide is timed in
alternating blocks with the checkpointer stopped and running, in one
process. Over budget fails the job: p99 above 1.2 times plus 1 ms, p50
above 1.1 times plus 0.3 ms, a round over 250 ms, or a decision not
covered within the interval plus a second. `tests/test_log_tree.py`
counts hashes, SQL statements and stored reads, so the property that
nothing grows with the log is checked without timing. `tools/prove.py`
records a 20,000-record run in the proof-of-run, ungated.

## What this costs us

Measured here (a shared cloud VM, so read the differences): on 103,300
records, decisions without checkpoints p50 1.95 to 2.17 ms, p99 6.67 to
7.49 ms; with a checkpoint every second p50 1.98 to 2.03 ms, p99 6.82 to
7.27 ms, across three runs. A round: median ~8.5 ms of wall time under
that load, of which ~3.5 ms sequencing (0.9 ms Python), ~1.5 ms signing
(the GIL is released while signing), ~0.5 ms keeping the checkpoint. The
same checkpoint the old way: 1,218 to 1,382 ms. With checkpoints off,
master and this branch decide at p50 2.03 and 2.01 ms, p99 4.47 and
4.52 ms. Storage: two narrow rows a record (a leaf, about one subtree
root), on top of the record and its envelope. Upgrading a large log costs
one queueing pass and one sequencing pass (100,000 records: 0.67 s) the
first time a checkpoint or round runs, and SQLite builds
`idx_record_hash` at first start.

## What this does not do

- A scheduled checkpoint protects nothing until someone other than the
  operator holds it. The window is the interval only with the publisher
  running `--latest --every 1` to witnesses or create-only storage.
- Each checkpoint still lists every agent's chain head, as version 1 and 2
  always have; at one a second with thousands of agents, that is the cost
  to watch (the publisher publishes each checkpoint once, and a round with
  no new records signs nothing).
- The latency guard runs on SQLite, where the sequencer shares the write
  lock with decisions. On PostgreSQL the sequencer's advisory lock does not
  block inserts; the PostgreSQL suite checks correctness, not latency.
- Rounds run in the API process, beside requests. They release the GIL
  while signing and while SQLite writes; the guard measures what remains.
- The guard keeps its log in RAM, so the disk syncs a round adds are not
  measured; on a slow disk they can still lengthen the slowest decisions.
  It was moved there on 2026-12-09, when one CI runner's decisions reached
  a p99 of 32 ms with no checkpoints at all and 60 ms with them: on a
  shared runner the time a commit's sync takes varies far more than any
  code change does. `tools/latency_guard.py --on-disk` measures with the
  log on disk.
- The spec's export order rule is unchanged: a verifier hashes an export's
  first `record_count` records in file order. What changed is how the log
  chooses that order.

## What would make us revisit

A deployment whose rounds the guard cannot keep within budget (then run the
rounds in their own process, which the store's lock already allows); a need
for the agents map to leave the checkpoint (a version 3 format and a spec
change); or a log so large that `log_nodes` storage matters, where only
some levels need storing.
