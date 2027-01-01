# Architecture

PrivateVault Agent DNA is a pre-execution decision runtime for AI agent
actions. Every action is decided **before** it runs, by a fixed precedence
ladder that fails closed, and every decision is sealed into a signed,
hash-chained record that a separate, stdlib-only verifier can check without
importing this codebase.

The promises this design exists to keep, and the tests that hold them, are
in `INVARIANTS.md`. A new engineer starts at `docs/ONBOARDING.md`.

This file is the map for a new engineer. It is kept true by
`tests/test_architecture_doc.py`: every code reference below must resolve to
a real definition, and the precedence table must equal the pinned contract.
The module-level import graph is generated separately in
`docs/architecture/MAP.md` and enforced by `tests/test_architecture.py`.

The rest of the architecture (repository map, every flow, data, keys,
deployment, module dependencies) is in `docs/architecture/README.md`.

## One decision, end to end

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant A as agent_dna/api/server.py
    participant M as RuntimeMonitor
    participant G as GuardedEngine
    participant B as CircuitBreaker
    participant E as DecisionEngine
    participant X as Cross-agent (CABI)
    participant R as DecisionRecorder
    participant S as ReceiptSigner
    participant D as Store
    C->>A: POST /v1/decide with API key
    A->>A: require_api_key and _enforce_identity (403 if the key does not own agent_id)
    A->>A: _validate_decide_binding (422 on an inconsistent DRP 0.2 binding)
    A->>A: _read_bill (ADR 0082): asks the bill book, a request that is not a free bill exactly is a BLOCK here
    A->>A: _guards_look (ADR 0078): looks up reports and asks the guards that are asked, a finding that stops is a BLOCK here
    A->>M: process(action, evidence)
    M->>G: decide(action, prev_capability, evidence)
    G->>B: reserve(agent_id, amount)
    alt breaker tripped, over budget, or faulting
        B-->>G: reason
        G-->>M: BLOCK (circuit_breaker)
    else within budget
        G->>E: decide
        Note over E: any exception becomes BLOCK (engine_fault)
        E->>E: L0 uaal_constraint, authorization lookup, drift signal
        E->>E: decide_from ladder, first firing level wins (a policy hold adds to the levels below)
        E-->>G: DecisionResult
        G->>G: an ALLOW under a budgeted grant commits its spend
        G->>B: finalize(reservation, verdict)
        G-->>M: DecisionResult
    end
    M-->>A: DecisionResult
    A->>X: escalate_with_cross_agent (can only tighten)
    A->>A: _verify_facts against the system of record (ADR 0045)
    A->>A: _apply_guards: a finding that holds turns an ALLOW into a hold (ADR 0078)
    A->>A: _hold_without_bill: a payment that has no bill waits for a person (ADR 0082)
    A->>A: _reserve_transaction, _take_bill, _claim_decide_limit, _charge_delegation_budget (ADR 0041, 0082, 0043, 0042)
    Note over A: each can only refuse, and a refusal releases every claim, grant spend included (ADR 0046)
    A->>R: record(action, result, execution_action, dispatch_context)
    R->>S: sign the sealed record
    R->>D: record and envelope in one transaction
    A-->>C: HTTP status from STATUS_MAP, with the record
```

| Step | Code |
|---|---|
| HTTP entry | `agent_dna/api/server.py::decide` |
| API key to principal | `agent_dna/api/server.py::require_api_key` |
| Key must own the agent | `agent_dna/api/server.py::_enforce_identity` |
| DRP 0.2 binding checks | `agent_dna/api/server.py::_validate_decide_binding` |
| Per-agent monitor | `agent_dna/api/server.py::_monitor_for`, `agent_dna/runtime.py::RuntimeMonitor.process` |
| Breaker preflight | `agent_dna/circuit_breaker.py::GuardedEngine.decide`, `agent_dna/circuit_breaker.py::CircuitBreaker.reserve` |
| Fail-closed wrapper | `agent_dna/decision.py::DecisionEngine.decide` |
| L0 and authorization lookup | `agent_dna/decision.py::DecisionEngine._decide_unsafe` |
| Precedence ladder | `agent_dna/decision.py::DecisionEngine.decide_from` |
| Cross-agent escalation | `agent_dna/connector/cross_agent.py::escalate_with_cross_agent` |
| Grant spend for an ALLOW | `agent_dna/circuit_breaker.py::GuardedEngine._commit_spend`, `agent_dna/grants.py::GrantRegistry.record_spend` |
| Facts against the system of record (ADR 0045) | `agent_dna/api/server.py::_verify_facts` |
| Guards' findings (ADR 0078) | `agent_dna/api/server.py::_guards_look`, `agent_dna/guards/asking.py::Asker.ask`, `agent_dna/api/server.py::_apply_guards`; again before a permit in `agent_dna/api/server.py::_new_finding` |
| One live ALLOW per business transaction (ADR 0041) | `agent_dna/api/server.py::_reserve_transaction` |
| One attempt for each bill (ADR 0082) | `agent_dna/api/server.py::_read_bill`, `agent_dna/bills/book.py::BillBook.check`, `agent_dna/api/server.py::_take_bill`; again before a permit in `agent_dna/api/server.py::_bill_before_permit` |
| One total for all parts of one thing (ADR 0085) | the same, with `agent_dna/bills/totals.py::TotalBook.check` |
| What each role has signed about it (ADR 0085) | the same, with `agent_dna/bills/statements.py::Statements.require` |
| Daily count and amount limits (ADR 0043) | `agent_dna/api/server.py::_claim_decide_limit` |
| Delegation chain budgets (ADR 0042) | `agent_dna/api/server.py::_charge_delegation_budget` |
| Keep every claim only for a sealed ALLOW (ADR 0046) | `agent_dna/api/server.py::_seal_decision`, `agent_dna/api/server.py::_release_claims` (ADR 0047: also on a fault before the seal) |
| Seal, sign, persist | `agent_dna/decision_recorder.py::DecisionRecorder.record` |
| Record formats | `agent_dna/decision_record.py::build_record` (drp/0.1, audit-only), `agent_dna/decision_record.py::build_record_v02` (drp/0.2, bound) |
| Signature | `agent_dna/signer_bridge.py::ReceiptSigner.sign_record` |
| Restart recovery | `agent_dna/decision_recorder.py::DecisionRecorder.restore_chains` |
| Wiring of all of the above | `agent_dna/composition.py::build_production_runtime` |

## Precedence ladder

Authoritative source: `spec/contracts/precedence-order.json`. Evaluation is
strictly in ascending order; the first level that fires ends evaluation; a
BLOCK is final. Only `drift` is probabilistic.

<!-- precedence:begin -->
| Order | Level | Class | On violation | Meaning |
|---|---|---|---|---|
| 0 | `uaal_constraint` | deterministic | block | Enterprise constraints checked against caller-supplied state |
| 1 | `invariant` | deterministic | block | Forbidden capabilities and transition constraints |
| 2 | `policy` | deterministic | data_driven | Customer rules or OPA; the matched rule declares block or require_approval |
| 3 | `consensus` | deterministic | require_approval | Multi-agent quorum, evidence-gated |
| 4 | `authorization` | deterministic | require_approval | Capability grants: expiry, revocation, budget |
| 5 | `economics` | deterministic | require_approval | Cost anomaly and ROI floor |
| 6 | `drift` | probabilistic | require_approval | Learned behavioral drift |
| 7 | `baseline` | deterministic | allow | No prior level fired |
<!-- precedence:end -->

Outside the ladder: the circuit breaker runs **before** it
(`agent_dna/circuit_breaker.py::GuardedEngine.decide`), any exception inside
it becomes BLOCK `engine_fault`, and cross-agent escalation runs **after** it
and can only tighten a verdict. The URL guard
(`agent_dna/url_guard.py::block_internal_targets`) runs in the monitor
before the engine and denies a network URL argument that is a private,
loopback, link-local or cloud-metadata literal, unless the policy's
`network` object allows it. Names are not resolved.
`agent_dna/approval_fallback.py::apply_no_approver_fallback` is `deny`,
the only mode and the default: a hold stays a hold and becomes an allow
only when a pinned approver signs it. The startup manifest states both
settings (`no_approver_fallback`, `url_guard`).

## Trust boundaries

| Boundary | Enforced by | Failure mode |
|---|---|---|
| Caller identity | `agent_dna/api/server.py::require_api_key`, `agent_dna/api/server.py::_enforce_identity` | 401 / 403, nothing recorded |
| Budget and swarm limits | `agent_dna/circuit_breaker.py::CircuitBreaker.reserve`; groups loaded by `agent_dna/composition.py::load_breaker_groups` | BLOCK `circuit_breaker`; malformed config refuses startup |
| Engine faults | `agent_dna/decision.py::DecisionEngine.decide` | BLOCK `engine_fault`, never ALLOW |
| Capability grants | `agent_dna/grants.py::GrantRegistry` | require_approval |
| Facts the rules read (ADR 0045) | `agent_dna/api/server.py::_verify_facts` | BLOCK; every claim made while deciding is released (ADR 0046) |
| Maker is not checker | `agent_dna/multi_agent/dual_control.py::is_initiate_intent`, `agent_dna/connector/cross_agent.py::escalate_with_cross_agent` | escalate only |
| Execution permit | `agent_dna/api/server.py::authorize` (POST /v1/authorize) | refuses mint without a stored, bound ALLOW |
| Suspension at dispatch | `agent_dna/sqlite_store.py::SQLiteDecisionStore.try_consume_unless_suspended`, `agent_dna/connector/adapters/exact_byte_http.py::ExactByteHttpDispatcher._consume` | DISPATCH_SUSPENDED; nothing sent, permit not burned |
| Evidence integrity | `agent_dna/decision_recorder.py::DecisionRecorder.record` | record and envelope commit together or not at all |
| Independent verification | `tools/verify_records.py` (stdlib; never imports `agent_dna`) | tamper, deletion, divergence reported |
| Python to Rust | only `agent_dna/signer_bridge.py` imports `pv_runtime` | enforced by `tests/test_architecture.py` |

## Where things live

| Path | Responsibility |
|---|---|
| `agent_dna/api/` | FastAPI decision service |
| `agent_dna/` | Runtime core: engine, records, recorder, signer, breaker, composition |
| `agent_dna/gateway/` | Inline MCP gateway: framing, protocol, upstream, egress |
| `agent_dna/connector/` | Connector middleware, MCP and exact-byte HTTP adapters, cross-agent enforcement |
| `agent_dna/multi_agent/` | Cross-agent invariants, dual control, interaction graph |
| `agent_dna/consensus/` | Signed, trust-weighted and Byzantine quorum |
| `agent_dna/policy/`, `agent_dna/adapters_policy/` | Customer policy checker and loaders (local, OPA, skill) |
| `agent_dna/scan/` | Offline log ingest and replay |
| `rust/` | `pv_runtime`: Rust mirror of records and signer, byte-parity with Python |
| `spec/` | Wire contracts, schemas, canonical test vectors |
| `tools/` | Independent verifiers, parity check, benchmarks, `tools/archmap.py` |
| `experimental/` | Quarantined research; not shipped in the wheel or image |
| `docs/adr/` | Architecture decisions, numbered |

## Changing the architecture

1. Check the change against `INVARIANTS.md`; changing a promise takes its own ADR.
2. Write or update an ADR in `docs/adr/`.
3. Make the change with a failing test first and a negative control.
4. Run `python tools/archmap.py` and `python tools/depmap.py` if imports changed;
   commit the regenerated pages.
5. If a precedence level changes, update `spec/contracts/precedence-order.json`,
   the ladder table above, and the engine together; three tests will fail until
   all three agree.
6. State anything you cannot prove in `docs/WHAT-WE-DO-NOT-CLAIM.md`.
