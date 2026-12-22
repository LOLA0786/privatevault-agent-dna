# ADR 0072: Checkpoint exchange is pairwise; peer gossip is a non-goal

- Status: Accepted
- Date: 2026-12-22

## Context

ADR 0071 added a store for the signed tree heads of other organisations, with
disputes when two heads conflict. Three things were missing.

- **It did not check signatures.** It stored any string as one. Anybody able to
  write to it could open a dispute against an honest peer.
- **Its evidence could not be checked by others.** A dispute held two root
  hashes, not the two signed checkpoints.
- **It had no way in.** No route received or served a checkpoint.

A log can also show one history to one peer and another history to a second.
Neither sees a conflict until they compare. Gossip protocols do that
automatically between all peers.

## Decision

1. **Exchange is between two organisations that pinned each other's log keys**
   (`PV_CHECKPOINT_PEERS_FILE`, same format as a witness's log file). It is off
   until that file is set, and `PV_LOG_ORIGIN` must name this log.
2. **A checkpoint is kept only if it verifies.** A pinned key signed it, and an
   RFC 9162 consistency proof links it to the newest one held.
3. **Two signed checkpoints of one size with different roots open a dispute.**
   Both documents are kept whole. `dispute_problem` checks them with the log's
   public key alone. Nothing more is kept from that log until an operator
   resolves the dispute, with a note. Disputes only move forward.
4. **Anyone holding a peer key may hand over a third party's checkpoint.** Its
   signature says whose it is. Two organisations that suspect a split view can
   compare by handing over what they hold.
5. **Automatic peer gossip is a non-goal.** PrivateVault does not discover
   peers, forward checkpoints or schedule exchanges.

| Route | Key | Purpose |
|---|---|---|
| `GET /v1/peers/checkpoint?since=N` | `peers:exchange` | This log's checkpoint and the proof from size N |
| `POST /v1/peers/checkpoints` | `peers:exchange` | Hand over a checkpoint. The body is what the route above answers. |
| `GET /v1/peers/checkpoints` | audit or full | Newest tree held for each peer |
| `GET /v1/peers/disputes` | audit or full | Disputes with both signed checkpoints |
| `POST /v1/peers/disputes/{dispute_id}` | full | Acknowledge or resolve, with a note |

`peers:exchange` is a scope of its own. It opens no record and no audit route,
and a full key does not include it, so the submitter is always named.

## Why gossip is out

Witnesses (ADR 0054) already answer the same question with less machinery: a
verifier can require countersignatures from parties the operator does not run.
Gossip needs peer discovery, peer admission, flood limits and rules for
partitions. Each is new attack surface on the service that decides payments.
A small set of organisations under contract can compare by hand. Revisit this
if a deployment has many organisations that do not know each other.

## Consequences

- A split view is found only when both views reach one organisation, or when a
  witness refuses one of them. Until then it is not detected.
- The first checkpoint from a log is trusted on first sight.
- A checkpoint lists agent names and decision counts. A peer with a key can
  read those.
- A dispute does not block payments by itself. Admission (ADR 0071) does not
  read disputes. An operator decides what to do.
- Scheduling is the operator's: read the held size, fetch from the peer with
  `since`, and post the answer to the own server.
- The two tables from ADR 0071 changed shape. No server route wrote to them
  before.

## Tests

`tests/test_checkpoint_exchange.py`, `tests/test_cross_org_exchange.py` (two API
processes), `tests/test_revocation_distribution.py` (a suspension at one
organisation reaching another's receiver).
