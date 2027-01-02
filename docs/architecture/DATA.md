# Data: every ledger table

Where PrivateVault keeps state, who writes it, who reads it, and where it
lives on each backend. `test_every_table_is_documented` fails if code
creates a table that is not in the tables below.

## Where the data lives

```mermaid
flowchart LR
  subgraph sqlite["SQLite (single host, PV_DB_PATH)"]
    s1[("pv.db<br/>records, envelopes, permits,<br/>approvals, suspensions, grants, lineage")]
    s2[("pv.db.breaker.db<br/>breaker")]
    s3[("pv.db.replay.db<br/>replay inputs (opt-in)")]
    s4["process memory<br/>baselines, cross-agent windows"]
  end
  subgraph pg["PostgreSQL (PV_DATABASE_URL)"]
    p1[("one database<br/>every table, shared by all instances")]
    p3[("replay store<br/>separate path (opt-in)")]
  end
  subgraph recv["System-of-record side"]
    r1[("receiver ledger<br/>PV_LEDGER_PATH")]
  end
```

With `PV_DATABASE_URL` set, every instance behind a load balancer uses the
same database, so permits, approvals, breaker budgets, baselines and
cross-agent windows are enforced across instances
([../benchmarks/MULTI-INSTANCE.md](../benchmarks/MULTI-INSTANCE.md)). On
SQLite, run one instance. The replay store is always separate, because it
retains raw request fields (privacy boundary).

## Decision evidence

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `records` | `agent_dna/decision_recorder.py::DecisionRecorder.record`, `agent_dna/decision_recorder.py::DecisionRecorder.report_outcome` | `/v1/records`, `/v1/verify`, `/v1/audit/export`, `agent_dna/decision_recorder.py::DecisionRecorder.restore_chains`, backups | Hash-chained decision records and execution events, per agent |
| `envelopes` | same transaction as `records` | `/v1/envelope`, `/v1/audit/envelopes`, `tools/verify_records.py` | Signed envelope of each record |

Code: `agent_dna/sqlite_store.py::SQLiteDecisionStore`,
`agent_dna/pg_store.py::PostgresDecisionStore`. Record and envelope commit
together or not at all; on PostgreSQL the per-agent chain head is taken
under an advisory lock so concurrent instances cannot fork a chain.

## The log's Merkle tree (ADR 0056)

In the decision store's database, beside `records`. Written once and never
changed, except the queue (emptied as records are sequenced), the single
state row, and the newest kept checkpoints.

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `log_pending` | a trigger on `records`, in the inserting transaction | `agent_dna/log_tree.py::sequence` | Records not yet given a leaf; one row each, removed when sequenced |
| `log_leaves` | `agent_dna/log_tree.py::sequence` | `agent_dna/log_tree.py::inclusion`, `/v1/audit/export` (export order) | Each record's leaf index; leaf order is the order of the tree and of exports |
| `log_nodes` | `agent_dna/log_tree.py::sequence` | `agent_dna/log_tree.py::range_roots` | The root of every complete subtree, so a proof reads about 2 log2(n) stored hashes |
| `log_state` | `agent_dna/log_tree.py::sequence` | `agent_dna/log_tree.py::current`, `agent_dna/log_tree.py::checkpoint` | The tree's right edge and the checkpoint's counts and agent heads, after the last record sequenced |
| `log_checkpoints` | `agent_dna/checkpointer.py::Checkpointer.tick` | `GET /v1/audit/checkpoint/latest` | The newest scheduled checkpoints (100 kept; the publisher's sinks hold the history) |

## A fingerprint log (ADR 0061)

In the log's own database (`fingerprint_log serve --db`), on the log's host.
Written once and never changed, except the single state row.

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `fp_entries` | `agent_dna/mcp_control/fingerprint_log.py::LogStore.append` | `agent_dna/mcp_control/fingerprint_log.py::LogStore.find`, `agent_dna/log_tree.py::inclusion` | Each package version's entry (its tarball's hashes, publish time, first seen) and its leaf index; one per version, the first answer kept |
| `fp_nodes` | `agent_dna/mcp_control/fingerprint_log.py::LogStore.append` | `agent_dna/log_tree.py::range_roots` | The root of every complete subtree, for inclusion and consistency proofs |
| `fp_state` | `agent_dna/mcp_control/fingerprint_log.py::LogStore.append` | `agent_dna/log_tree.py::current` | The tree's right edge and the checkpoint's counts, after the last entry |
| `fp_checkpoints` | `agent_dna/mcp_control/fingerprint_log.py::LogStore.append` | `GET /v1/checkpoint`, every lookup's answer | The signed `pv-checkpoint/2` of each tree size the log has had |

## Witness state (ADR 0054)

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `heads` | `agent_dna/witness.py::Witness.add_checkpoint` | `agent_dna/witness.py::Witness.head`, `GET /v1/witness/head/{origin}` | The newest tree a witness has countersigned for each log it watches; a new checkpoint must extend it. In the witness's own database, on the witness's host |

## Single-use claims

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `execution_authorization_mint` | `/v1/authorize` via `claim_or_replay_mint` | `/v1/authorize`, revocation scan | One live permit per decision (ADR 0016) |
| `execution_authorization_consume` | the sidecar via `try_consume_unless_suspended` | the sidecar, `decision_execution_status` | A permit is used at most once (ADR 0004) |
| `approval_consume` | `agent_dna/approval_bridge.py::ApprovalBridge.consider` via `try_consume_approval` | the approval bridge | An approval is used at most once (ADR 0020); `not_after` keeps its verified expiry, which caps the permit (ADR 0024) |
| `used_votes` | `agent_dna/multi_agent_security/nonce_ledger.py` (`SqliteNonceLedger.consume`, `PostgresNonceLedger.consume`) | `agent_dna/consensus/checker.py::ConsensusChecker.check`, `agent_dna/multi_agent_security/gate.py::DelegationGate.check` | Quorum votes and delegation presentations that were already used, one row per (identity, nonce), kept 300 s past expiry. In PostgreSQL when `PV_DATABASE_URL` is set, else in the SQLite file named by `PV_CONSENSUS_NONCE_DB`; shared by every replica so a use is single across them. |
| `suspensions` | `agent_dna/grant_revocation.py::GrantRevocationLedger.revoke`, late-revocation path of `/v1/authorize`, the decoy tripwire (ADR 0068), `agent_dna/circuit_breaker.py::CircuitBreaker.stop` and every trip (ADR 0085) | the sidecar (same transaction as consume), `/v1/revocations`, `/v1/decide` and `/v1/authorize` for a suspended agent (ADR 0068) | Permits, agents or organisations that must not dispatch; a suspended agent is refused at decide and mint too |
| `restore_points` | `agent_dna/backup.py::restore`, after it has proved that the target equals the backup | `agent_dna/restore_point.py::restore_point`, for `/v1/decide`, `/v1/authorize` and `/v1/statements` | Since when nothing counts that was signed before (ADR 0086). One row for each restore |

## Grants

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `grant_spend` | `agent_dna/grant_spend.py::GrantSpendLedger`, `agent_dna/pg_store.py::PostgresGrantSpendLedger` | the authorization level of the ladder | Cumulative spend per grant against its budget; a decide refused after the engine charged it gives the spend back (ADR 0046, `agent_dna/api/server.py::_seal_decision`) |
| `grant_revocations` | `pv grants revoke` (`agent_dna/cli.py::cmd_grants_revoke`) | decide, `/v1/authorize`, `/v1/revocations` | Durable revocations with who and why |

## Enforcement state

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `breaker_events` | `agent_dna/circuit_breaker.py::CircuitBreaker.reserve`, `agent_dna/circuit_breaker.py::CircuitBreaker.finalize` | the breaker | Decisions in the sliding window; the amounts allowed, in the major unit, with their currency if a cap names one (ADR 0077) |
| `breaker_state` | the breaker | `agent_dna/circuit_breaker.py::CircuitBreaker.is_tripped` | Tripped or not |
| `breaker_log` | trips and `agent_dna/circuit_breaker.py::CircuitBreaker.reset` | `agent_dna/circuit_breaker.py::CircuitBreaker.verify_log` | Hash-linked trip and reset history |
| `agent_baselines` | `agent_dna/pg_shared_state.py::PostgresAgentBaselines` (PostgreSQL only) | drift scoring | Last ALLOWed capability per agent |
| `cabi_executions` | `agent_dna/pg_shared_state.py::PostgresWindows` (PostgreSQL only) | cross-agent invariants | Recency of each declared execution (LRU) |
| `cabi_events` | `agent_dna/pg_shared_state.py::PostgresWindows` (PostgreSQL only) | cross-agent invariants | Interaction events per execution |

On SQLite the last three live in process memory with the same semantics.
On PostgreSQL the breaker and lineage reuse their SQLite code through
`agent_dna/pg_compat.py::PgCompatConnection`.

## Lineage (ADR 0021)

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `lineage_events` | `agent_dna/lineage.py::LineageLedger.record` | `/v1/lineage`, `/v1/flows`, `tools/verify_lineage.py` | Signed, server-derived lineage of each decision |
| `lineage_dual_control` | `agent_dna/lineage.py::LineageLedger.claim_approval` | lineage resolution | An initiate is approved at most once |

## Agent messages (with `PV_CHANNELS_FILE`, ADR 0063)

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `channel_events` | `agent_dna/channels.py::ChannelLedger.record_write`, `record_read`, `read_message`, `erase_message` | `/v1/channels/events`, `agent_dna/channels.py::verify_events` | One signed hash chain of every write, read and erasure; no message content |
| `channel_contacts` | `agent_dna/channels.py::ChannelLedger.stage` (before the seal) | `agent_dna/channels.py::ChannelLedger.contact_path`, `ChannelLedger.parties` | Writer and reader of every write that may be delivered; who is one party |
| `channel_messages` | `agent_dna/channels.py::ChannelLedger.stage` (channels with `keep: bytes`) | `/v1/channels/messages/{record_hash}` (messages key only) | Kept message content, deleted at `kept_until` or on erasure |

## Decoys (with `PV_DECOYS_FILE`, ADR 0068)

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `decoy_events` | `agent_dna/decoys/ledger.py::DecoyLedger.append` (a tripped decide before its seal and again after it; a sighting; a quiet stop) | `/v1/decoys/incidents`, `/v1/decoys/incidents/{incident_id}`, `agent_dna/decoys/ledger.py::DecoyLedger.verify` | One signed hash chain of every decoy touched: decides refused, sightings, quiet stops |
| `decoy_incidents` | `agent_dna/decoys/ledger.py::DecoyLedger.open_incident` (before the seal) | `/v1/decoys/incidents` | One row per incident and when it opened |
| `decoy_links` | `agent_dna/decoys/ledger.py::DecoyLedger.open_incident` | `DecoyLedger.open_incident` | What each incident was touched through (planted place, agent, credential, payee, execution) and when last, so a touch sharing any of them within a day joins it; a client's address is not a link |
| `decoy_quiet` | `agent_dna/decoys/ledger.py::DecoyLedger.note_quiet` | `DecoyLedger.note_quiet` | Quiet stops in the last hour, per agent, for the quiet rule's cap; older rows are deleted |
| `decoy_sightings` | `agent_dna/decoys/ledger.py::DecoyLedger.accept_sighting` | `DecoyLedger.accept_sighting` | Sighting ids per reporter for a week, so a sighting sent twice is recorded once |
| `decoy_sighting_outbox` | `agent_dna/decoys/ledger.py::DecoyLedger.accept_sighting` | `DecoyLedger.accept_sighting`, `DecoyLedger.lease_sightings`, `DecoyLedger.finish_sighting`, `DecoyLedger.append` | Sightings stored before they are answered and kept until checked: each is leased for 60 s while it is checked, and deleted in the same write as its event (or once it holds nothing planted); one whose check fails stays, with what the reporter sent, and is checked again |

`decoy_placements` (PR 295) is no longer written or read, and can be dropped.

## Memory (channels with `entries`, ADR 0079)

| Table | Written by | Read by | What it is |
|---|---|---|---|
| `memory_events` | `agent_dna/memory/ledger.py::MemoryLedger.write`, `MemoryLedger.erase`, `MemoryLedger.sweep` | `agent_dna/memory/ledger.py::MemoryLedger.catch_up`, `/v1/memory/events` | One signed hash chain of every write, deletion and erasure; names and digests, no texts. The truth about each entry |
| `memory_texts` | the same, in the same transaction | `agent_dna/memory/ledger.py::MemoryLedger.current` | The texts; one that does not match the log is given to nobody |
| `memory_claims` | `agent_dna/memory/ledger.py::MemoryLedger.claim` (before the seal) | the same | Which write may follow the text that is there; good for 30 seconds |

## Guards (with `PV_GUARDS_FILE`, ADR 0078)

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `guard_findings` | `agent_dna/guards/ledger.py::GuardLedger.report`, `GuardLedger.clear`, `GuardLedger.count_request` | `/v1/decide`, `/v1/authorize` (`agent_dna/guards/gate.py::GuardGate.look`), `/v1/guards/findings` | One row per finding, open or cleared: guard, code, a hash of the account or agent, the last four digits, times and counts |
| `guard_answers` | `agent_dna/guards/ledger.py::GuardLedger.count_answers` | `/v1/guards/findings` | For guards that are asked: how often each code, or no answer, met a request |
| `guard_reports` | `agent_dna/guards/ledger.py::GuardLedger.report` | `agent_dna/guards/gate.py::GuardGate.look` | When each guard last reported |
| `guard_events` | `agent_dna/guards/ledger.py::GuardLedger.report`, `GuardLedger.clear` | `agent_dna/guards/ledger.py::GuardLedger.verify`, `GuardLedger.head` | One signed hash chain of every finding and every clearing |

## The data gate (receiver kit with `PV_DATA_FILE`, ADR 0080)

In the receiver's own database, next to `receiver_receipts`.

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `data_events` | `agent_dna/data_gate/ledger.py::DataLedger.add` | `agent_dna/data_gate/ledger.py::DataLedger.catch_up`, `pv data who`, `pv data log` | One signed chain of every field that went out and every refusal after a good permit: receiver, field names, a keyed number for the person, no values. It is the count: there is no table of totals |

## Decide-time reservation (opt-in)

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `decide_reservations` | `agent_dna/decide_reservation.py::DecideReservations.claim` (when `PV_DECIDE_TRANSACTION_KEYS` is set) | `/v1/decide` (`agent_dna/api/server.py::_reserve_transaction`) | At most one live ALLOW per declared business transaction (ADR 0041) |

## Bills and totals (with `PV_BILL_BOOK_FILE` or `PV_TOTAL_BOOK_FILE`)

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `bill_attempts` | `agent_dna/bills/attempts.py::BillAttempts.take`, `BillAttempts.name`, `BillAttempts.release`, `BillAttempts.permit_given` | `/v1/decide` and `/v1/authorize` (`agent_dna/bills/attempts.py::BillAttempts.live`) | The one attempt of each bill (ADR 0082): its ID, the decision that has it and until when, and its permit. A row with a permit goes only with its receiver's signed word (`BillAttempts.free`) |
| `bill_words` | `agent_dna/bills/attempts.py::BillAttempts.free` | the same | The receipt that freed a bill, for which permit, when, and who brought it |
| `total_shares` | `agent_dna/bills/attempts.py::BillAttempts.take`, in one transaction with `bill_attempts` | `agent_dna/bills/attempts.py::BillAttempts.require_fits` | What an attempt takes from the total of an order, a trip or a loan (ADR 0085). It counts for as long as its attempt lasts |
| `statements` | `agent_dna/bills/statements.py::StatementStore.keep`, for `POST /v1/statements` | `agent_dna/bills/statements.py::StatementStore.newest` | What each role has signed about an order or a bill, and who brought it (ADR 0085). No row is changed. The signature is checked again each time one is used |

## Decide-time daily limits (opt-in)

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `decide_limits` | `agent_dna/decide_limits.py::DecideLimits.claim` (when `PV_DECIDE_LIMITS` is set) and `agent_dna/money_limits.py::MoneyLimits.claim` (`PV_MONEY_LIMITS`; its rows are named `money:<id>`) | `/v1/decide` (`agent_dna/api/server.py::_claim_decide_limit`, `::_claim_money_limits`) | Per-key daily count and amount of allowed decisions (ADR 0043, 0077) |

## Delegation budgets (with `PV_DELEGATION_FILE`)

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `delegation_spend` | `agent_dna/multi_agent_security/budget_ledger.py::DelegationBudgets.charge` | `/v1/decide` (`agent_dna/api/server.py::_charge_delegation_budget`) | Cumulative spend per budgeted pv-delegation/2 link (ADR 0042) |

## Policy replay (opt-in)

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `replay_inputs` | `agent_dna/policy_replay.py::ReplayInputStore` (when `PV_REPLAY_FIELDS` is set) | `pv policy check --history-db` retrospective replay (`agent_dna/policy_replay.py::PolicyReplay`) | Selected raw request fields, kept apart from the evidence |

## Receiver side

Owned by the system of record, not by PrivateVault.

| Table | Written by | Read by | Purpose |
|---|---|---|---|
| `receiver_consume` | `agent_dna/receiver/ledger.py::ReceiverLedger.record`, `last_word` | `agent_dna/receiver/ledger.py::ReceiverLedger.is_consumed` | A permit is admitted at most once at the receiver, and never after the receiver has said that it was not |
| `receiver_last_words` | `agent_dna/receiver/ledger.py::ReceiverLedger.last_word` | the same | Which receipt says for good what became of a permit (ADR 0082) |
| `receiver_receipts` | `agent_dna/receiver/ledger.py::ReceiverLedger.record`, `last_word` | `network/receiver_kit/export_receipts.py`, `tools/verify_receiver_receipts.py` | Signed, hash-chained receipt of every evaluated request |
| `receiver_sources` | `agent_dna/receiver/ledger.py::ReceiverLedger.record` | `ReceiverLedger.record` (duplicate check), `ReceiverLedger.source_holder` | The decision and the approval each admitted permit was minted from, claimed once and never released: a second, different permit for either is refused (ADR 0039) |
| `receiver_stated_payments` | `agent_dna/receiver/statements.py::GateStatements.check`, inside `ReceiverLedger.record` | `agent_dna/receiver/statements.py::GateStatements` | How much each admitted permit takes from what other roles have signed for one order, loan or claim (ADR 0085). It counts until its claim in `receiver_transactions` is known not to have been done |
| `receiver_statements` | `agent_dna/receiver/statements.py::GateStatements.bring`, for `POST /.well-known/privatevault/statement` | `agent_dna/receiver/statements.py::GateStatements.check` | What each role has signed, for the gate itself. No row is changed, and the signature is checked again each time |
| `receiver_transactions` | `agent_dna/receiver/ledger.py::ReceiverLedger.record`, `record_outcome`, `resolve_transaction` | `ReceiverLedger.record` (duplicate check), `tools/receiver_transactions.py` | One claim per declared business transaction key, and per bill over all operations (ADR 0082), and its state (ADR 0030). At a gate with guests it is held for `house`, and the permit has its company in front (ADR 0087) |
| `receiver_transaction_events` | the same three methods | `tools/receiver_transactions.py history` | Append-only history of every claim, upstream answer and reconciliation |
| `workloads` | `agent_dna/workload/store.py::WorkloadStore.reserve`, `admit`, `extend`, `stopping`, `ended` | `agent_dna/workload/admission.py`, `agent_dna/workload/reaper.py` | Each cluster Job a permit started, until when, and its state (ADR 0073) |
| `workload_pods` | `agent_dna/workload/store.py::WorkloadStore.pod_seen`, `pod_lost`, `pod_stopped` | `agent_dna/workload/reaper.py` | Which node runs each Pod, and whether that node confirmed its end (ADR 0075) |
| `enforcement_gaps` | `agent_dna/workload/store.py::WorkloadStore.enforcement` | `agent_dna/workload/enforcement.py` | What does not hold now: a missing webhook, label or canary (ADR 0076) |
| `workload_records` | `agent_dna/workload/store.py::WorkloadStore.started`, `extend`, `ended`, `stray_stopped` | `tools/verify_workload_records.py` | Signed, hash-chained record of every start, extension and end |
| `message_deliveries` | `agent_dna/message_permits.py::MessageReceiver.accept` | `MessageReceiver.accept` (duplicate check) | A message permit is accepted at most once per receiver (ADR 0065) |
| `message_receipts` | `agent_dna/message_permits.py::MessageReceiver.accept` | `agent_dna/message_permits.py::export_receipts`, `agent_dna/coverage.py::coverage` (`pv channels coverage`) | Signed, hash-chained receipt of every message and task lookup the receiver was handed, accepted or refused (ADR 0065) |
| `message_meta` | `agent_dna/message_permits.py::MessageReceiver` (first open) | `MessageReceiver` (every open), `export_receipts` | The one receiver and receipt key a ledger belongs to; another key refuses to open it |

## Backups

`agent_dna/backup.py` backs up the PrivateVault database (SQLite file or
PostgreSQL dump from one exported snapshot) with a signed manifest of row
counts and digests per table, and proves a restore against it. Runbook:
[../operations/BACKUP.md](../operations/BACKUP.md).

## Cross-organisation state (ADR 0071, 0072)

The server writes the first two tables when `PV_CHECKPOINT_PEERS_FILE` is set.
The others belong to library code that no API route uses yet.

| Table | Contents |
|---|---|
| `peer_checkpoints` | Verified peer checkpoints, the whole signed document (`agent_dna/checkpoint_exchange.py`). |
| `checkpoint_disputes` | Split views: two signed checkpoints of one size, the state, and who moved it and why. |
| `delegation_revocations` | Shared delegation link and agent revocations across server replicas (`agent_dna/multi_org_revocation.py`). |
| `budget_consumed` | Single-use permit IDs and hashes of endorsement bodies for the local ADR 0071 adapter. |
| `enterprise_state` | One policy fingerprint, sequence and transaction snapshot per demo database. The signed tail commits to balances, link and permit bindings, receipts and current revocations. |
| `enterprise_events` | Signed requests, decisions, input identities and snapshot hashes by sequence for offline review. Includes sensitive action details. |
| `enterprise_quota` | Authenticated request counters per scope and UTC minute across replicas. |
| `budget_accounts` | Two-phase reserved/committed balances per delegation link (`agent_dna/multi_org_budget.py`). |
| `budget_reservations` | Per-decision reservation state machine (`RESERVED`, `INDETERMINATE`, `COMMITTED`, `RELEASED`). |
| `identity_registry` | Key registry with vendor/owner metadata and dual-key rotation status (`agent_dna/identity_registry.py`). |
| `swarm_cohorts` | Cohort status, fan-out limits, and kill-switch state (`agent_dna/swarm_guard.py`). |
| `swarm_peer_edges` | Observed authorized and unauthorized peer-to-peer instruction edges within a cohort. |
