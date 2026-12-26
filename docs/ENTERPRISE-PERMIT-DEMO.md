# Cross-company permit receiver

**Demo only. Customer sandbox validation is pending.** The example starts a
loopback listener, generates separate test keys in one process, and uses a
synthetic payment and signed test receipts. No bank is connected. The normal
API server never mounts this listener.

## Run and audit

From a checkout with Python 3.12 and uv, choose a new output directory.

```bash
uv run --frozen --extra dev python -m examples.cross_org_http_demo --out ./enterprise-evidence
```

The command fails on an unexpected HTTP outcome or an invalid audit replay.
Expect valid admission and a committed receipt for 30,000 INR minor units,
then three refusals for a second 25,000 against a 50,000 cap, a changed payee
and a revoked agent. The eight signed events include three revocation updates.
The local disposable database goes away at exit. The exported files contain
public keys and the action data. Treat real exports as sensitive.

On a disconnected machine with the same package and its dependencies already
installed, run the following using a separately trusted policy. For the sample
only, the operator provides that policy beside the export.

```bash
python -m agent_dna.enterprise.audit enterprise-evidence/policy.json enterprise-evidence/audit.json
```

For an actual handoff, use `--head HEX` with the exact checkpoint hash of this
export obtained separately. A self-supplied trust file can be replaced along
with an export. A valid earlier prefix is indistinguishable from the latest
history without an independent anchor. Repeated exports can have different
checkpoint IDs, even at the same size. The offline verifier checks signatures,
the log origin, the event hash chain, the tree root, the exact count and every
state transition against historical receiver times. It shares the decision
code with the receiver. It is independent of the running service and database,
but is not a second implementation.

## Signing and enforcing the agreement

The operator provisions one `Policy` from `agent_dna/enterprise/protocol.py`.
Its canonical digest pins the account, currency, receiver, root, allowed
operations, destinations, integer minor-unit cap, maximum depth, expiry,
ordered set of required organisations, audit key and identity registry.
Names are case-sensitive. Use globally scoped stable subjects. A principal
may rotate keys within its organisation and role. Each signing key is unique.
Use active and rotating keys with overlapping validity ranges. Their windows
are checked at signing and admission. Neither a disabled key nor a revoked
human can fill a seat. Two accounts that the operator incorrectly maps to
two distinct human identities remain an external identity risk.

1. A parent signs a link over the policy digest, previous signed link digest
   (the policy digest at the root), link ID, child, time and reduced bounds.
   Keep the original signed link for every use. New links need new IDs.
   Children may narrow scope and destination sets, keep or reduce amounts and
   expiry, and must decrease depth. Only the named parent signs each hop.
2. The action includes the receiver, policy digest, non-reusable permit ID,
   exact chain tip, leaf agent, operation, amount, currency, destination and
   validity window. Signatures use the existing Ed25519 library and the
   float-free RFC 8785 subset. Validity is half-open in UTC epoch seconds.
   Permit lifetime is at most 300 seconds.
3. The leaf signs the action digest. Each required organisation supplies one
   signed human approval and one separate signed ALLOW covering that approval
   and the same digest. The receiver checks distinct pinned identities.
   A signed presentation is a bearer document for its exact action until used.
   This demo provides no device attestation or session-bound proof of possession.
4. Each organisation pushes its own signed, monotonically sequenced complete
   revocation snapshot with at most 60 seconds of validity. Refresh before
   expiry. Missing, stale or suspended organisations stop admission. Apply a
   revocation of any permit, ancestor, link, key or approver at every receiver
   by delivering the update to its shared database. For example, a signed
   `approvers` entry disables all overlapping keys for one principal. The
   receiver rejects rollback, same-sequence changes and dropped tombstones.
   Suspension and revocation are permanent in this agreement. Protect the
   separate revocation publisher keys. There is no automatic delivery service.
5. The receiver serializes both verification and reservation. Every ancestor
   and the common root hold the amount. Siblings share their ancestor cap.
   A refusal consumes no spend. A permit ID stays spent after release.
6. The pinned executor signs a receipt for the exact permit and action digest.
   EXECUTED commits, NOT_EXECUTED releases, and INDETERMINATE holds until a
   definitive receipt arrives. Expiry never frees a hold. Keep the same receipt
   for a retry. A response timeout is unknown until reconciled. Never repeat
   the external action on the strength of a timeout. Trusting a negative
   receipt requires an executor with reliable settlement evidence.

## Dedicated HTTP routes

Construct `agent_dna.api.enterprise.create_app(receiver, token_hashes)`. Provision
distinct random 256-bit secrets and supply their SHA-256 hex digests keyed
by the five scope names. Only the exact matching X-API-Key is accepted.
The default quota is 60 authenticated requests per scope per UTC minute
across replicas. Invalid credentials are refused before quota accounting.
Use ingress throttling and authenticated TLS for any traffic beyond loopback.
Write requests require application/json, at most 65,536 bytes, no duplicate
keys, no unknown fields, no floats, and no coercion. Transport errors and
malformed input are excluded from the decision journal.

| Method and route | Scope | Result |
|---|---|---|
| POST /v1/demo/enterprise/revocations | revocations | Apply one signed snapshot to every replica of the receiver |
| POST /v1/demo/enterprise/admit | admit | 200 reserves once, 403 gives a signed-journal refusal |
| POST /v1/demo/enterprise/outcome | outcome | Apply an executor-signed receipt |
| GET /v1/demo/enterprise/audit | audit | Signed event trail and signed tree head |
| GET /v1/demo/enterprise/checkpoint?since=N | checkpoint | Signed head and consistency proof for the existing peer exchange |

For pairwise exchange, pin the receiver log origin and hex public key at
the peer. Forward the checkpoint route's response to the peer server's
`POST /v1/peers/checkpoints` with its dedicated exchange credential. Inspect
`GET /v1/peers/disputes` with an audit credential. Both signed heads of the
same size with different roots are portable evidence. Use
`agent_dna.checkpoint_exchange.dispute_problem` with the pinned log policy.
See [ADR 0072](adr/0072-checkpoint-exchange-is-pairwise.md). There is no
automatic gossip or automatic payment suspension on a log dispute.

## Storage and release limits

One dedicated database per agreement. Use one SQLite file on one host or
the same writable PostgreSQL primary for all replicas. Never split the
authority across independent stores. The PostgreSQL adapter uses one
transaction advisory lock. SQLite uses BEGIN IMMEDIATE. The receiver verifies
the signed tail and snapshot hash before a decision. An append failure rolls
back the transaction. The export checks the full history. An operator with
write access to the database could still restore a consistent older snapshot.
A policy fingerprint mismatch stops startup. Never start a new database to
rotate a key or reset a budget. Pre-provision overlap. An unplanned trust
change requires a reviewed state migration, which this demo does not supply.

The design rewrites a growing snapshot, retains full messages and replays
the history on export. It has no throughput, retention or multi-region
failover claim. Require a trusted clock, secure key handling, independent
checkpoint storage, a transactionally integrated real executor and tested
reconciliation before a customer deployment. The legacy local admission
helper remains a separate interface for trusted in-process callers.

Run `uv run --frozen --extra dev pytest -q tests/test_enterprise_receiver.py tests/test_enterprise_legacy.py tests/test_cross_org_http_demo.py tests/test_checkpoint_exchange.py tests/test_cross_org_exchange.py tests/test_revocation_distribution.py`.
Set TEST_DATABASE_URL to a disposable PostgreSQL 16 test server with permission
to create databases for the PostgreSQL variants.

## Independent integrity check

An auditor with Python 3.12 and PyNaCl can run `tools/verify_enterprise.py`
outside this checkout. Obtain the policy fingerprint and exact export
checkpoint from an independent trusted channel. For the synthetic demo
only, copy the two values printed by the run into the command.

```bash
python -I tools/verify_enterprise.py enterprise-evidence/policy.json enterprise-evidence/audit.json --policy-sha256 POLICY_HASH --head CHECKPOINT_HASH
```

This second implementation checks the signed tree, event sequence, participant
signatures for successful operations, admitted action bindings and distinct
approvers. A denial can contain an invalid signature by design. The receiver
signs the entire denial. Use the first verifier for the full policy,
revocation and budget replay as well.
