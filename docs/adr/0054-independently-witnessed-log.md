# 0054: An independently witnessed log, with proofs for one decision

Status:     proposed (2026-12-03). Accept on review.
Date:       2026-12-03
Pinned by:  tests/test_witnessed_log.py::test_a_published_checkpoint_is_witnessed_and_verifies;
            tests/test_witnessed_log.py::test_the_next_checkpoint_is_witnessed_through_a_consistency_proof;
            tests/test_witnessed_log.py::test_a_witness_refuses_rewritten_history;
            tests/test_witnessed_log.py::test_a_bundle_short_of_witnesses_or_with_an_edited_cosignature_fails;
            tests/test_witnessed_log.py::test_one_decision_is_proven_without_the_log;
            tests/test_merkle.py::test_every_consistency_proof_verifies_and_every_forgery_fails

## What forced the decision

A checkpoint protects the records before it only if someone other than the
operator holds it, and only if the holder checks it. Until now that was the
operator's job: fetch `GET /v1/audit/checkpoint` on a schedule and keep it
somewhere safe. Every record after the newest checkpoint held elsewhere had
its Ed25519 envelope alone, the history a future forger could rewrite, and
the size of that window was whatever the operator happened to do.

Two further limits came from the hash chain. Checking that a new checkpoint
extends an old one meant re-reading every record in between, which no
outside party will do for every customer. And showing an auditor one
decision meant handing over the whole export.

## The decision

Certificate Transparency's pattern, applied to the audit log.

**Merkle checkpoints.** `pv-checkpoint/2` adds `origin` (the log's name,
`PV_LOG_ORIGIN`) and `root_hash`, the RFC 9162 Merkle root of the record
hashes in export order: leaf `sha256(0x00 || record_hash)`, node
`sha256(0x01 || left || right)`. It keeps `log_head` and every version 1
field, so every completeness check still applies. Its hash is tagged
`pv-checkpoint/2:`. `GET /v1/audit/checkpoint?version=2` serves it; version 1
stays the default. Two proofs come with it:

- `GET /v1/audit/proof/inclusion?record_hash=&tree_size=`: record `i` is in
  the tree of size `n`, in log2(n) hashes;
- `GET /v1/audit/proof/consistency?first=&second=`: the tree of size `m` is
  a prefix of the tree of size `n`, in log2(n) hashes.

**Witnesses** (`agent_dna.witness`, `python -m agent_dna.witness serve`).
Run by someone other than the operator: the customer, an auditor, a
counterparty. A witness pins each log's Ed25519 key and, optionally, its
ML-DSA key id, and holds the newest tree it has seen. It countersigns a new
checkpoint only if the pinned keys signed it (both halves of a bound
signature when the ML-DSA key is pinned), it does not go backwards, at an
equal size it has the same root, and otherwise a consistency proof shows the
held tree is a prefix of the new one. The countersignature
(`pv-witness-cosignature/1`) names the witness, origin, size, root and
checkpoint hash, and is signed by the witness's own keys, hybrid when it has
an ML-DSA key. A witness never sees the records.

**Publisher** (`agent_dna.publisher`, `python -m agent_dna.publisher`). On a
schedule it fetches a version 2 checkpoint, refuses one not signed by the
pinned log keys, asks each witness to countersign (fetching the consistency
proof from the size that witness last saw), checks each countersignature,
and writes `{"checkpoint", "cosignatures"}` once to every sink: a directory
of create-only files, or an S3 bucket with Object Lock (a retention date and
a conditional write that refuses an existing key). It writes the bundle even
when too few witnesses answered, because a checkpoint held elsewhere
shrinks the window on its own, and reports the shortfall as a failure.

**Verifiers.** `verify_records.py --checkpoint` takes a bundle, checks the
Merkle root against the export, and with `--witness-key name=<Ed25519>[:<ML-DSA
key id>]` and `--min-witnesses K` requires K pinned witnesses to have
countersigned exactly that checkpoint. `verify_inclusion.py` checks one
record against a witnessed checkpoint and its inclusion proof, with no
export at all. Both are standard library plus PyNaCl and `cryptography`.

What a record gets: its Ed25519 envelope at once, and, from the next
witnessed checkpoint on, a hybrid-signed Merkle root countersigned by
parties the operator does not control. The window is the publishing
interval (a second with ADR 0056's scheduled checkpoints).

## What this costs us

One more service to run per witness, and a publisher. Proofs were computed
from the store's export on each request, O(n) in the log size; ADR 0056
replaced that with a tree kept as records arrive.

## What this does not do

- A witness is as independent as whoever runs it. A witness PrivateVault
  runs is independent of the customer's operator, not of PrivateVault.
- First sight is trusted: a witness accepts whatever tree it sees first for
  a log. Start witnesses when the log starts, or seed them from a checkpoint
  held elsewhere.
- Witnesses do not gossip. Two witnesses shown different histories each
  stay consistent with what they saw; a verifier that requires both of their
  countersignatures on one checkpoint is what catches the split.
- Records after the newest witnessed checkpoint are still Ed25519 alone.
- The S3 sink is tested against botocore's Stubber, which checks each call
  against the S3 API model; it has not been run against a live bucket.
  Object Lock must be enabled on the bucket, which the sink does not check.
- The formats are ours. They follow Certificate Transparency and C2SP's
  checkpoint and witness work in structure; we do not claim byte
  compatibility with them.
