# Flows

What happens, in order, for each thing PrivateVault does. Every step names
the function that does it; `tests/test_architecture_doc.py` fails if any of
those names stops existing. For one `/v1/decide` call in full detail (monitor,
breaker, ladder) see [DECISION-PATH.md](DECISION-PATH.md).

Separation holds only for covered flows where enforcement is enabled and
verified.

## The whole path of a state-changing action

```mermaid
sequenceDiagram
    autonumber
    participant Ag as Agent
    participant API as Decision API
    participant Hu as Approver
    participant SC as Exact-byte sidecar
    participant RG as Receiver gate
    participant Up as System of record
    Ag->>API: POST /v1/decide (action, sealed dispatch values)
    API-->>Ag: 200 allow / 202 approval / 403 block + signed record
    opt 202 approval
        Hu-->>Ag: signed approval artifact (approval_v01)
        Ag->>API: POST /v1/decide again, with the approval
        API-->>Ag: 200 allow (approval consumed once)
    end
    Ag->>API: POST /v1/authorize (record hash, exact bytes)
    API-->>Ag: single-use permit, signed, bound to the bytes
    Ag->>SC: send these bytes with this permit
    SC->>SC: verify permit offline, consume it, freeze bytes
    SC->>RG: same bytes + permit header, over mTLS
    RG->>RG: verify permit, presenter, bytes, revocation, claim once
    RG->>Up: forward
    Up-->>RG: response
    RG-->>SC: response + signed receiver receipt
    SC->>SC: sign dispatch witness and closure
    Ag->>API: POST /v1/outcome (status, response digest)
```

Each box can run without the next one: a deployment can decide without
minting, mint without a receiver gate, and so on. What is enforced is what is
attached; `GET /v1/runtime` reports it.

## HTTP routes

Every route `agent_dna/api/server.py` serves. `test_every_route_is_documented` fails if
a route is added without a row here.

| Method and path | Handler | Key | What it does |
|---|---|---|---|
| `POST /v1/decide` | `agent_dna/api/server.py::decide` | full | Decide one action, seal and sign the record |
| `POST /v1/outcome` | `agent_dna/api/server.py::outcome` | full | Append what happened after an ALLOW |
| `POST /v1/authorize` | `agent_dna/api/server.py::authorize` | full | Mint a single-use permit for a sealed, bound ALLOW |
| `POST /v1/bills/free` | `agent_dna/api/server.py::free_bill` | full | Free a bill whose permit did nothing, with its receiver's signed word (ADR 0082) |
| `POST /v1/statements` | `agent_dna/api/server.py::bring_statement` | full | Keep what a role has signed about an order or a bill (ADR 0085) |
| `GET /v1/runtime` | `agent_dna/api/server.py::runtime_composition` | full | Which enforcement levels are attached, and why the rest are not |
| `GET /v1/records/{agent_id}` | `agent_dna/api/server.py::records` | full (own agent) | That agent's records, one page (ADR 0029) |
| `GET /v1/blocked` | `agent_dna/api/server.py::blocked` | full (own agent) | Blocked records, one page |
| `GET /v1/divergent` | `agent_dna/api/server.py::divergent` | full (own agent) | BLOCKed records the executor reported as executed anyway, one page |
| `GET /v1/lineage/{decision_id}` | `agent_dna/api/server.py::lineage` | full (own agent) | Server-derived lineage of a decision (ADR 0021) |
| `GET /v1/revocations` | `agent_dna/api/server.py::revocations` | `revocations:read`, audit or full | Signed revocation list for receivers |
| `GET /v1/flows/{flow_id}` | `agent_dna/api/server.py::flow_export` | audit or full | Every record in one multi-agent flow |
| `GET /v1/channels/events` | `agent_dna/api/server.py::channel_events` | audit or full | The signed channel event chain, oldest first, without message content (ADR 0063) |
| `GET /v1/channels/messages/{record_hash}` | `agent_dna/api/server.py::channel_message` | messages only | One kept message; the read is itself a signed channel event (ADR 0063) |
| `DELETE /v1/channels/messages/{record_hash}` | `agent_dna/api/server.py::erase_channel_message` | messages only | Erase one kept message early; the record, digest and write event stay (ADR 0063) |
| `GET /v1/memory/events` | `agent_dna/api/server.py::memory_events` | audit or full | The signed log of who wrote, deleted or approved which entry, without texts (ADR 0079) |
| `DELETE /v1/memory/{channel}/{entry:path}` | `agent_dna/api/server.py::erase_memory` | messages only | End an entry without its owner; the log keeps its digest (ADR 0079) |
| `POST /v1/decoys/sightings` | `agent_dna/api/server.py::decoy_sighting` | `decoys:report` only | A value seen in use outside the decide path (the payout simulator, the bank's mail, SMS or payment systems). `202 {}` once the sighting is stored (`DecoyLedger.accept_sighting`), `503` when nothing could be, `422` for an `observed_at` outside the last 30 days and the next 5 minutes; checked after the answer and kept until checked (`_drain_sightings`, also at start-up and when incidents are read): a decoy joins or opens an incident as a signed event, with planted values in its detail redacted, and with `observed_at` (when the reporter saw it, by its clock) if given. A `sighting_id` is recorded once a week per reporter; 600 a minute per reporter (ADR 0068) |
| `GET /v1/decoys/incidents` | `agent_dna/api/server.py::decoy_incidents` | `decoys:read` only | Decoy incidents, newest first, and the event chain's head to keep elsewhere (ADR 0068) |
| `GET /v1/decoys/incidents/{incident_id}` | `agent_dna/api/server.py::decoy_incident` | `decoys:read` only | One incident's signed events and a report draft for review (not filed, not a finding) (none while it has no events) (ADR 0068) |
| `POST /v1/guards/findings` | `agent_dna/api/server.py::guard_report` | `guards:report` only, named like the guard | A guard's findings, or an empty list for "I looked". `202 {}` whatever they say; `422` refuses a report whole (ADR 0078) |
| `GET /v1/guards/findings` | `agent_dna/api/server.py::guard_findings` | `guards:read` only | Each guard's last report and counts, open findings newest first, and the head of the signed log |
| `POST /v1/guards/clear` | `agent_dna/api/server.py::clear_guard_findings` | `guards:read` only, with an approval | End findings by a person's signed approval of `guards.clear` |
| `GET /v1/peers/checkpoint` | `agent_dna/api/server.py::own_peer_checkpoint` | `peers:exchange` only | This log's signed checkpoint and the consistency proof from the size a peer holds (ADR 0072) |
| `POST /v1/peers/checkpoints` | `agent_dna/api/server.py::receive_peer_checkpoint` | `peers:exchange` only | Keep a peer log's checkpoint; 409 when it is refused or proves a split view (ADR 0072) |
| `GET /v1/peers/checkpoints` | `agent_dna/api/server.py::peer_checkpoint_heads` | audit or full | The newest tree held for each peer log (ADR 0072) |
| `GET /v1/peers/disputes` | `agent_dna/api/server.py::peer_disputes` | audit or full | Split views, each with both signed checkpoints (ADR 0072) |
| `POST /v1/peers/disputes/{dispute_id}` | `agent_dna/api/server.py::update_peer_dispute` | full | Acknowledge or resolve a dispute, with a note (ADR 0072) |
| `GET /v1/envelope/{record_hash}` | `agent_dna/api/server.py::envelope` | full | Signed envelope of one record |
| `GET /v1/verify` | `agent_dna/api/server.py::verify` | audit or full | Re-verify every chain in the store |
| `GET /v1/audit/export` | `agent_dna/api/server.py::audit_export` | audit or full | All records as JSONL |
| `GET /v1/audit/export/signed` | `agent_dna/api/server.py::audit_export_signed` | audit or full | The same export and its signed manifest (SHA-256, record count, time, requester; hybrid with an ML-DSA key) as one zip; 503 without a signing key (ADR 0057) |
| `GET /v1/audit/envelopes` | `agent_dna/api/server.py::audit_envelope_export` | audit or full | All envelopes as JSONL |
| `GET /v1/audit/checkpoint` | `agent_dna/api/server.py::audit_checkpoint` | audit or full | Signed commitment to every record held now (count, log head, per-agent heads); `?version=2` adds the origin and Merkle root (ADR 0054); from the kept tree, not a re-read of the log (ADR 0056) |
| `GET /v1/audit/checkpoint/latest` | `agent_dna/api/server.py::audit_latest_checkpoint` | audit or full | The newest scheduled checkpoint (`PV_CHECKPOINT_EVERY`), signed once when made; what `agent_dna.publisher --latest` publishes; 404 until the first (ADR 0056) |
| `GET /v1/audit/proof/inclusion` | `agent_dna/api/server.py::audit_inclusion_proof` | audit or full | RFC 9162 proof that one record is among the first `tree_size` (ADR 0054) |
| `GET /v1/audit/proof/consistency` | `agent_dna/api/server.py::audit_consistency_proof` | audit or full | RFC 9162 proof that the first `first` records are a prefix of the first `second`, for witnesses (ADR 0054) |
| `GET /v1/ops/summary` | `agent_dna/api/server.py::ops_summary` | audit or full | Counts for the operator console |
| `GET /` | `agent_dna/api/server.py::root` | none | Service description |
| `GET /health` | `agent_dna/api/server.py::health` | none | Process is up |
| `GET /ready` | `agent_dna/api/server.py::ready` | none | Store answers a ping; reports auth and signing posture |
| `GET /metrics` | `agent_dna/api/server.py::prometheus_metrics` | none | Prometheus metrics |

"full" is an operator or agent key; "own" means the key must own the
agent. An audit-scoped key reads only the audit routes; it cannot decide,
mint or report outcomes (`agent_dna/api/server.py::require_api_key`). "messages only"
is a key whose scope is exactly `messages`: a full key does not include it,
and it opens nothing else (`agent_dna/api/server.py::require_messages_key`). The same
holds for `peers:exchange` (`agent_dna/api/server.py::require_peers_key`). A
`revocations:read` key opens the list of stopped agents only, and a full or an audit key opens
that too (`agent_dna/api/server.py::require_revocations_key`).

## Decide

Covered in full in [DECISION-PATH.md](DECISION-PATH.md). The order
inside `agent_dna/api/server.py::decide`:

1. Key to principal, and the key must own `agent_id`
   (`agent_dna/api/server.py::_enforce_identity`). With `PV_CHANNELS_FILE` set, a
   `channel.write` has its strings normalized to NFC before anything reads
   them (ADR 0063, `agent_dna/api/server.py::_prepare_channel_write`). DRP 0.2 binding
   checks (`agent_dna/api/server.py::_validate_decide_binding`).
2. An approval, if one is attached, is checked for whether it can be judged
   at all (`agent_dna/api/server.py::_approval_context_for`).
   A bound request its capability does not declare in the operations
   registry is a sealed BLOCK here, before the ladder (ADR 0025,
   `agent_dna/api/server.py::_decide_or_block_undeclared`).
3. The sealed destination and operation are exposed to policy as
   `evidence.bound`; callers cannot set it themselves.
4. Monitor, breaker, engine and precedence ladder
   (`agent_dna/runtime.py::RuntimeMonitor.process`). An allow under a
   budgeted grant commits its spend here
   (`agent_dna/circuit_breaker.py::GuardedEngine._commit_spend`).
5. Cross-agent escalation
   (`agent_dna/connector/cross_agent.py::escalate_with_cross_agent`); it can
   only tighten.
6. Server-side controls, in this order, each of which can only refuse: the
   stated facts against the system of record (ADR 0045,
   `agent_dna/api/server.py::_verify_facts`); one live allow per business transaction
   (ADR 0041, `agent_dna/api/server.py::_reserve_transaction`); daily count and amount
   limits (ADR 0043, `agent_dna/api/server.py::_claim_decide_limit`); the delegation
   chain's budgets (ADR 0042, `agent_dna/api/server.py::_charge_delegation_budget`).
7. A `channel.write` is checked against its pinned channel (ADR 0063,
   `agent_dna/channels.py::ChannelGate.check`,
   `agent_dna/api/server.py::_apply_channel_check`): it can only tighten, and a hold
   it adds is lifted by a signed approval for exactly that write. Then
   lineage escalation (`agent_dna/lineage.py::escalate_with_lineage`); it
   can only tighten, and with channels a checker joined to the maker by
   contact is refused (`agent_dna/api/server.py::_lineage_contact`).
8. The control posture, including the permit evidence (policy bundle and
   grant digests, ADR 0026, `agent_dna/api/server.py::_decided_permit_evidence`), is
   attached to the result as a server-only evidence item. A channel write
   that may be delivered records its contact, and its kept message, here,
   before the seal (`agent_dna/channels.py::ChannelLedger.stage`).
9. Seal, sign and store record and envelope together
   (`agent_dna/api/server.py::_seal_decision`,
   `agent_dna/decision_recorder.py::DecisionRecorder.record`), then record
   the channel event (`agent_dna/channels.py::ChannelLedger.record_write`)
   and the lineage event (`agent_dna/lineage.py::LineageLedger.record`). What
   steps 4 and 6 claimed is kept only by a sealed allow: a refusal, a record
   that cannot be written, or a fault anywhere before the seal releases the
   reservation, the limit claim, the chain-budget charge and the grant spend
   (`agent_dna/api/server.py::_release_claims`, ADR 0046 and 0047).
10. HTTP status from the verdict: 200 allow, 202 approval, 403 block.

## Approval (ADR 0020)

```mermaid
sequenceDiagram
    autonumber
    participant Ag as Agent
    participant API as /v1/decide
    participant E as DecisionEngine
    participant B as ApprovalBridge
    participant S as Store
    Ag->>API: decide + approval (request, artifact, approver receipt)
    API->>E: process(action, approval, approval_context)
    E->>E: ladder says REQUIRE_APPROVAL
    E->>B: consider(...)
    B->>B: verify against the pinned approver trust bundle
    B->>B: same action digest, organisation, subject agent
    B->>B: approver is not the agent and not the caller
    B->>S: claim the approval artifact once
    alt every check holds
        B-->>E: admit
        E-->>API: ALLOW, approval_ref = artifact digest
    else any check fails
        B-->>E: refusal reason
        E-->>API: verdict unchanged
    end
```

| Step | Code |
|---|---|
| Engine hands the approval to the bridge | `agent_dna/decision.py::DecisionEngine._apply_approval` |
| All checks | `agent_dna/approval_bridge.py::ApprovalBridge.consider` |
| Single-use claim | `agent_dna/sqlite_store.py::SQLiteDecisionStore.try_consume_approval` |

An approval never overrides BLOCK and is never consumed by a decision that
was already ALLOW.

## Authorize: minting a permit

`agent_dna/api/server.py::authorize` refuses unless every step passes, in this order:

```mermaid
flowchart TD
  A[POST /v1/authorize] --> B{key owns agent?}
  B -- no --> X1[403]
  B -- yes --> C{stored, sealed, bound ALLOW<br/>for this record hash?}
  C -- no --> X2[refuse]
  C -- yes --> D{approval digest matches<br/>the record?}
  D -- no --> X3[refuse]
  D -- yes --> E{grant revoked?}
  E -- yes --> X4[refuse]
  E -- no --> F{signer loaded and<br/>organisation matches?}
  F -- no --> X5[403 / 503]
  F -- yes --> G{loop gate: required<br/>security events present?}
  G -- no --> X6[422]
  G -- yes --> T{approval, grant and decision<br/>window still valid?}
  T -- no / unknown --> X7[403]
  T -- yes --> O{capability declares this<br/>exact operation?}
  O -- no --> X8[403]
  O -- yes --> P{sealed permit evidence present,<br/>same configuration, caller<br/>values match, in server mode?}
  P -- no --> X9[403 / 422]
  P -- yes --> H[resolve presenter key,<br/>compute bindings digest,<br/>cap expiry at the earliest end]
  H --> I[claim the mint row,<br/>sign inside the claim]
  I --> J{grant revoked<br/>while minting?}
  J -- yes --> K[suspend the new permit, refuse]
  J -- no --> L[200: signed permit]
```

| Step | Code |
|---|---|
| Sealed ALLOW lookup | `agent_dna/api/server.py::_require_sealed_allow_for_authorize` |
| Revoked grant | `agent_dna/api/server.py::_revoked_grant_for` |
| Signer (local seed or KMS) | `agent_dna/api/server.py::_pv_load_signer` |
| Authority still valid; permit expiry capped (ADR 0024) | `agent_dna/authority_deadline.py::authority_deadline` |
| Capability declares this exact operation (ADR 0025) | `agent_dna/api/server.py::_require_declared_operation`, `agent_dna/operation_registry.py::OperationRegistry.check` |
| Permit evidence from the sealed decision (ADR 0026) | `agent_dna/api/server.py::_permit_evidence_for`, `agent_dna/permit_evidence.py::sealed_evidence` |
| Presenter key for mTLS (ADR 0022) | `agent_dna/api/server.py::_resolve_presenter` |
| What the permit binds | `agent_dna/authorize_binding.py::mint_bindings_digest` |
| One live permit per decision (ADR 0016) | `agent_dna/sqlite_store.py::SQLiteDecisionStore.claim_or_replay_mint`, `agent_dna/pg_store.py::PostgresDecisionStore.claim_or_replay_mint` |

A repeat call with the same bindings returns the same permit; a call with
different bindings for the same decision is refused.

## Dispatch: the exact-byte sidecar

`agent_dna/connector/adapters/exact_byte_http.py::ExactByteHttpDispatcher.dispatch`.
Order is fixed and fails closed; nothing goes on the wire until the permit
has verified and been consumed.

```mermaid
sequenceDiagram
    autonumber
    participant Ag as Agent
    participant SC as ExactByteHttpDispatcher
    participant L as Store (consume ledger)
    participant T as TLS transport
    Ag->>SC: dispatch(bytes, permit)
    SC->>SC: freeze the buffer
    SC->>SC: verify permit offline against the pinned trust bundle
    SC->>T: open a per-dispatch TLS session
    SC->>SC: observed peer certificate matches the permit
    SC->>L: consume permit unless suspended (one transaction)
    alt suspended or already consumed
        L-->>SC: refused
        SC-->>Ag: NOT_SENT (permit not burned if suspended)
    else consumed
        SC->>T: send the same bytes object
        SC->>SC: sign dispatch witness (observed_at)
        T-->>SC: response
        SC->>SC: sign closure (status, closed_at)
        SC-->>Ag: EXECUTED, or INDETERMINATE (never retried)
    end
```

| Step | Code |
|---|---|
| Frozen dispatch | `agent_dna/connector/adapters/exact_byte_http.py::ExactByteHttpDispatcher._dispatch_frozen` |
| Pinned verification | `agent_dna/connector/adapters/exact_byte_http.py::ExactByteHttpDispatcher._verify_pinned` |
| Consume unless suspended | `agent_dna/connector/adapters/exact_byte_http.py::ExactByteHttpDispatcher._consume`, `agent_dna/sqlite_store.py::SQLiteDecisionStore.try_consume_unless_suspended` |
| Send and witness | `agent_dna/connector/adapters/exact_byte_http.py::ExactByteHttpDispatcher._transmit_and_attest`, `agent_dna/connector/adapters/exact_byte_http.py::ExactByteHttpDispatcher._attest_after_send` |
| Closure | `agent_dna/connector/adapters/exact_byte_http.py::ExactByteHttpDispatcher._sign_closure` |
| Trust bundle rules (witness key may not also mint, ADR 0009) | `agent_dna/connector/adapters/execution_trust.py::validate_execution_trust_bundle` |

The sidecar is a control on the agent's side of the wire. An agent that holds
the upstream credentials and calls the API directly never meets it; that is
what the receiver gate is for.

## Receiver gate (ADR 0019)

Runs at the system of record, operated by its owner.
`agent_dna/receiver/gate.py::ReceiverGate.check` admits a request only if the
permit it carries verifies offline and binds what actually arrived:

```mermaid
flowchart TD
  R[request arrives] --> S{body within bound?}
  S -- no --> N[refuse + signed receipt]
  S -- yes --> P[read permit header]
  P --> T{signed by a pinned<br/>execution_authorization_signer?}
  T -- no --> N
  T -- yes --> Q{mTLS client key is the<br/>permit's presenter?}
  Q -- no --> N
  Q -- yes --> D{this receiver and destination,<br/>METHOD path exact?}
  D -- no --> N
  D -- yes --> W{inside not_before .. expires_at?}
  W -- no --> N
  W -- yes --> V{not on a fresh revocation list?}
  V -- no --> N
  V -- yes --> B{body digest and length match;<br/>body equals signed parameters?}
  B -- no --> N
  B -- yes --> O{operator local checks pass?}
  O -- no --> N
  O -- yes --> C{claim once in the receiver ledger}
  C -- already used --> N
  C -- claimed --> F[forward upstream + signed receipt]
```

| Step | Code |
|---|---|
| Ordered checks | `agent_dna/receiver/gate.py::ReceiverGate._verify` |
| Permit header | `agent_dna/receiver/gate.py::ReceiverGate._permit_from_headers` |
| Signature and pinned key | `agent_dna/receiver/gate.py::ReceiverGate._verify_trust` |
| Presenter (mTLS) | `agent_dna/receiver/gate.py::ReceiverGate._verify_presenter` |
| Revocation list | `agent_dna/receiver/gate.py::ReceiverGate._verify_not_revoked` |
| Single-use claim and receipt | `agent_dna/receiver/gate.py::ReceiverGate._admit`, `agent_dna/receiver/ledger.py::ReceiverLedger.record` |
| The bill of a permit, once over all operations (ADR 0082) | `agent_dna/receiver/gate.py::ReceiverGate._bill`, `agent_dna/receiver/ledger.py::ReceiverLedger.record` |
| With `PV_GUESTS_FILE`: what this company has agreed to with the one that comes (ADR 0087) | `agent_dna/receiver/gate.py::ReceiverGate._agreed`, `agent_dna/receiver/guests.py::Guests.agreed` |
| What became of a permit, for whoever has it (ADR 0082) | `agent_dna/receiver/gate.py::ReceiverGate.permit_outcome`, `agent_dna/receiver/ledger.py::ReceiverLedger.last_word` |
| What another company has signed, and whether that came in time (ADR 0085) | `agent_dna/receiver/gate.py::ReceiverGate.take_statement`, `agent_dna/receiver/statements.py::GateStatements.bring` |
| The signed word of each role, before a payment counts (ADR 0085) | `agent_dna/receiver/statements.py::GateStatements.check`, inside `agent_dna/receiver/ledger.py::ReceiverLedger.record` |
| HTTP server around the gate (mTLS; the image's command) | `network/receiver_kit/serve.py` |
| Plain-HTTP demo entry point | `network/receiver_kit/app.py` |
| Revocation list refresh, fail closed (ADR 0027) | `network/receiver_kit/revocations.py` |
| With `PV_DATA_FILE`: hand out the named fields, count, and answer every request at one moment (ADR 0080) | `agent_dna/data_gate/gate.py::DataGate.hand_out`, `agent_dna/data_gate/asgi.py::DataGateApp` |

A wrong presenter is refused before the ledger, so the permit is not burned.
Every evaluated request, admitted or refused, gets a signed, hash-chained
receipt. The gate protects only operations routed through it; coverage is a
deployment property.

## Outcome

`agent_dna/api/server.py::outcome` checks the caller owns the decision, refuses
`status=ok` without `dispatched=true`, then appends an execution event to the
same chain (`agent_dna/decision_recorder.py::DecisionRecorder.report_outcome`).
A BLOCKed decision that the executor reports as executed anyway shows up
in `GET /v1/divergent`.

## Grant revocation

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operator (pv CLI)
    participant GR as GrantRevocationLedger
    participant S as Store
    participant API as Decision API
    participant RG as Receiver gate
    Op->>GR: pv grants revoke GRANT --by --reason
    GR->>GR: commit the revocation row first
    GR->>S: suspend every permit minted under the grant
    Note over API: decide: grant no longer authorises<br/>authorize: refuses, re-checks after the mint claim<br/>dispatch: suspended permits are never sent
    RG->>API: GET /v1/revocations (signed list)
    API-->>RG: list with next_update
    Note over RG: listed permit, suspended agent or<br/>organisation: refused. Stale list: refuse all.
```

| Step | Code |
|---|---|
| CLI | `agent_dna/cli.py::cmd_grants_revoke`, `agent_dna/cli.py::cmd_grants_revoked` |
| Revoke and suspend | `agent_dna/grant_revocation.py::GrantRevocationLedger.revoke`, `agent_dna/pg_store.py::PostgresGrantRevocationLedger.revoke` |
| Signed list | `agent_dna/revocation_list.py::build_revocation_list` |
| Receiver's copy (no rollback, fails closed when stale) | `agent_dna/revocation_list.py::RevocationListCache.update`, `agent_dna/revocation_list.py::RevocationListCache.refresh` |

The CLI needs the database, never an agent API key. Actions dispatched before
the revocation committed are not reversed.

## Inline MCP gateway

`python -m agent_dna.gateway` sits between an MCP client and an MCP server.
For each tools/call request it decides, freezes the arguments, forwards only the
frozen bytes, and reports the outcome.

```mermaid
sequenceDiagram
    autonumber
    participant Cl as MCP client (agent)
    participant G as GatewayMediator
    participant API as Decision runtime
    participant Up as MCP server
    Cl->>G: tools/call
    G->>G: framing, size and depth limits, declared tool?
    G->>API: decide (via ConnectorMiddleware)
    alt allow
        G->>Up: forward the frozen request
        Up-->>G: result
        G->>API: outcome
        G-->>Cl: result
    else approval or block
        G-->>Cl: MCP error (approval / denied)
    end
```

| Step | Code |
|---|---|
| Message dispatch | `agent_dna/gateway/mediator.py::GatewayMediator.handle_message` |
| Decide and freeze | `agent_dna/gateway/mediator.py::GatewayMediator.prepare_tools_call` |
| Forward | `agent_dna/gateway/mediator.py::GatewayMediator.forward_pending` |
| Decide and outcome client | `agent_dna/connector/middleware.py::ConnectorMiddleware` |
| Decide on the server first (`pv wrap --server`, ADR 0069) | `agent_dna/gateway/server_decision.py::ServerDecisionMiddleware` |
| This machine's check, sealing nothing | `agent_dna/connector/middleware.py::ConnectorMiddleware.check` |

Redirects, sampling requests, undeclared tools, mutated arguments and a
changed upstream principal are refused.

With `pv wrap --server`, the decide goes to the PrivateVault server first
(`POST /v1/decide`, as the agent it knows) and the outcome to that server's
`POST /v1/outcome`; the gateway's own decision then runs, sealing nothing,
as a check that can only refuse, and its refusal is that call's outcome on
the server's record. An unreachable server refuses the call unless the
gateway was started with `--if-server-unreachable local`.

## Audit connector

`python -m agent_dna.audit_connector` is a read-only MCP server (OAuth in
front) that lets an auditor, for example Claude, query the decision API with
an audit key.

| Tool | Code |
|---|---|
| Blocked actions | `agent_dna/audit_connector/server.py::AuditTools.list_blocked_actions` |
| One agent's actions | `agent_dna/audit_connector/server.py::AuditTools.list_agent_actions` |
| One decision | `agent_dna/audit_connector/server.py::AuditTools.get_decision` |
| Verify the trail | `agent_dna/audit_connector/server.py::AuditTools.verify_audit_trail` |
| Activity summary | `agent_dna/audit_connector/server.py::AuditTools.activity_summary` |
| Revocations | `agent_dna/audit_connector/server.py::AuditTools.list_revocations` |
| Server with OAuth | `agent_dna/audit_connector/server.py::build_oauth_server` |

## Offline verification

Anyone with the exported files and the public keys can check them. The
verifiers use the standard library only and never import `agent_dna`.

| What | Tool |
|---|---|
| Decision records and envelopes | `tools/verify_records.py` |
| Receiver receipts | `tools/verify_receiver_receipts.py` |
| Lineage events | `tools/verify_lineage.py` |
| A running deployment's posture | `tools/verify_deployment.py` |

The offline verifier proves integrity and server-key attestation, not
independent approval; it needs trusted keys and identity bindings.

## Backup and restore

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operator
    participant BK as agent_dna.backup
    participant DB as Ledger database
    participant T as Empty target
    Op->>BK: backup --out DIR --signing-key KEY
    BK->>DB: export one snapshot
    BK->>DB: dump and fingerprint the same snapshot
    BK->>BK: write manifest (row counts, digests), sign it
    Op->>BK: restore DIR --public-key KEY
    BK->>BK: verify dump digest and manifest signature
    BK->>T: load (target must be empty)
    BK->>T: fingerprint again, verify every chain
    BK-->>Op: verified, or failed
```

| Step | Code |
|---|---|
| SQLite | `agent_dna/backup.py::backup_sqlite` |
| PostgreSQL | `agent_dna/backup.py::backup_postgres` |
| Check a backup | `agent_dna/backup.py::verify_backup` |
| Restore and prove | `agent_dna/backup.py::restore` |

Runbook: [../operations/BACKUP.md](../operations/BACKUP.md).

## Separate cross-company demo listener

The opt-in app in `agent_dna/api/enterprise.py` serves `POST /v1/demo/enterprise/admit`,
`POST /v1/demo/enterprise/revocations`, `POST /v1/demo/enterprise/outcome`,
`GET /v1/demo/enterprise/audit` and `GET /v1/demo/enterprise/checkpoint`.
Each has its own API credential. The [demo guide](../ENTERPRISE-PERMIT-DEMO.md)
describes the single shared ledger, the handoff to the existing peer exchange,
and the limits of the evidence.
