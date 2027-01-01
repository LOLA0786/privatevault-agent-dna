# PrivateVault — HTTP API Surface

Version 0.7.0. This document describes the enforcement and audit
endpoints an external client consumes. It is the contract an operator
console, an SDK, or an integration builds against.

Companion documents:

- **Wire format** — `github.com/LOLA0786/drp-spec` (Apache-2.0 /
  CC-BY-4.0). Record schemas, canonical test vectors, and an independent
  verifier with dependency-free chain mode and optional trusted signatures.
- **Threat model** — `docs/SECURITY.md`
- **Stated limitations** — `docs/WHAT-WE-DO-NOT-CLAIM.md`

---

## Platform ops

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /` | open | Product summary, signing keys (with an ML-DSA key: the key id for each kind it co-signs, `records` among them with `PV_HYBRID_RECORDS=1`, and `pq_backend`, the ML-DSA code that signs; ADR 0058), and `post_quantum_tls`: the key-exchange group a TLS handshake inside the process negotiated, whether it is ML-KEM, and whether `PV_REQUIRE_PQ_TLS` is on (ADR 0055). The OpenSSL version and groups offered are in `GET /v1/runtime` |
| `GET /health` | open | Liveness |
| `GET /ready` | open | Store readiness (orchestration gate) |
| `GET /metrics` | open | Prometheus text exposition |
| `GET /v1/ops/summary` | audit or full | JSON verdict counters for the operator console |

Self-hosted compose profile: `docker-compose.platform.yml`. In-process
proof: `python tools/platform_demo.py`.

## Authentication

The platform table identifies public endpoints. For protected endpoints, supply an API key in the `X-API-Key` header. See the [route table](architecture/FLOWS.md) for the required scope.

Two scopes:

| Scope | Grants |
|---|---|
| `full` | Every endpoint, including enforcement |
| `audit` | Read-only endpoints marked audit or full in the route table, including `/v1/ops/summary` |

An `audit` key is explicitly rejected on enforcement endpoints. Full
scope satisfies audit requirements; the reverse does not.

**Identity binding.** The authenticated credential is the
authoritative agent identity. A key issued for agent A cannot submit
actions as agent B, and cannot read agent B's records — the
`agent_id` in a request body is checked against the credential, not
trusted from it.

**Startup behavior.** The service refuses to start when no keys are
configured, unless `PV_ALLOW_NO_AUTH=1` is set explicitly. Missing
configuration is a refused startup, never an open endpoint.

---

## Enforcement

### `POST /v1/decide`

Submit a proposed action for a decision. This is the enforcement
surface; the HTTP status code carries the verdict.

**Request**

```json
{
  "agent_id": "treasury-agent-07",
  "capability": "payments.transfer",
  "timestamp": 1753000000.0,
  "arguments": {"amount": 4200000, "counterparty": "acme-logistics"},
  "context": {},
  "evidence": {
    "user_request": {"canonical_target": "INV-88412"},
    "planner": {"canonical_target": "INV-88412"},
    "approvals": {"required": false}
  },
  "request_id": "req-9a8b-7c"
}
```

| Field | Type | Notes |
|---|---|---|
| `agent_id` | string | Must match the authenticated credential |
| `capability` | string | Fully-qualified action name |
| `timestamp` | float | Unix seconds |
| `arguments` | object | Action parameters. Digested, never stored raw |
| `context` | object | Optional runtime context |
| `evidence` | object | Declared intent, planner target, approvals |
| `request_id` | string \| null | Correlation id; carried into the sealed record |

**Response status is the verdict**

| Status | Verdict |
|---|---|
| `200` | allow |
| `202` | require_approval |
| `403` | block |

A network URL argument (http, https, ws, wss, ftp, gopher) whose target is
a private, loopback, link-local, shared-address or cloud-metadata literal
is `403`. The reason names the class. Names are not resolved. The sealed
destination of the system of record is not checked. A policy file can list
exceptions in `network.allow_targets` or set `network.block_internal_targets`
to `false`.

`PV_NO_APPROVER_FALLBACK` is `deny`, the only mode and the default. A
`require_approval` stays `202`. With no approver bundle the reason says the
hold is not an allow. A pinned approver leaves that reason unchanged, and a
signed approval from them is what turns the hold into an allow. `allow` and
`queue` are not modes.

**Response body** (same shape for all three)

```json
{
  "decision": "block",
  "triggered_by": "policy",
  "reason": "transfers above the autonomous ceiling require dual control",
  "record": { "...": "the sealed DecisionRecord, see drp-spec" }
}
```

`triggered_by` names the precedence level that fired — this is what a
console should display as the cause. It is a rule name, not a score.

**Client handling.** Read the verdict together with the decision body. A response
without a valid decision record is an error. A hold, block or error cannot
authorize execution. Keep a decision ID for correlation.

### `POST /v1/authorize`

The example above requests an audit-only decision. A bound decision also
supplies `execution_action` and `dispatch_context`. The authorization endpoint
issues a permit for a qualifying sealed allow. See the [full sequence](architecture/FLOWS.md)
and the [bound decision tests](../tests/test_pv001_drp02_authorize.py).

---

### `POST /v1/outcome`

Report what actually happened after a decision. This is what makes
enforcement divergence detectable.

```json
{
  "decision_id": "d-4f13d3c0",
  "status": "ok",
  "detail": "",
  "response_digest": "sha256:ab..."
}
```

`status` is one of `ok`, `error`, `refused`, `indeterminate`. Optional
`response_digest` (`sha256:` + 64 lowercase hex) binds the exact
response bytes to that same execution event. `status=ok` requires
`dispatched=true`; false or omitted `dispatched` returns 409. The
resulting execution event is hash-anchored to the decision it
references.

If a decision was `block` and its outcome reports `ok`, verification
fails with ENFORCEMENT DIVERGENCE. Clients should report outcomes
honestly; the point of the field is to make dishonesty visible, not to
be a formality.

---

## Query surface

These are the endpoints a console renders. All are scoped to the
authenticated agent unless the credential is an operator key.

### Pages

`/v1/records`, `/v1/blocked` and `/v1/divergent` return one page, oldest
first: `?limit=` 1 to 1000 (default 100), and `?cursor=` set to the previous
response's `next_cursor`. `next_cursor` is null on the last page. A
malformed `limit` or `cursor` is a 422. Each page is an indexed query on the
ledger (ADR 0029).

### `GET /v1/records/{agent_id}`

One agent's decision history, in chain order, one page at a time.

```json
{
  "agent_id": "treasury-agent-07",
  "records": [ {"...": "DecisionRecord"}, "..." ],
  "next_cursor": "4182"
}
```

### `GET /v1/blocked`

The caller's blocked decisions, one page at a time.

```json
{"blocked": [ {"...": "DecisionRecord"}, "..." ], "next_cursor": null}
```

### `GET /v1/divergent`

The caller's BLOCKed decisions that the executor reported as executed
anyway. For an operator console this is the highest-priority view.

```json
{"divergent": [ {"...": "DecisionRecord"}, "..." ], "next_cursor": null}
```

### `GET /v1/lineage/{decision_id}`

The chain of decisions leading to one decision, root-most first, ending at
`decision_id`: at most `limit` records (1..1000, default 100) in one
recursive query. If the chain is longer, `next_cursor` is the next older
decision; pass it as `cursor` to get the page before. Pages are seal- and
link-checked; a cursor must be a decision of the caller's own agent.

```json
{"lineage": [ {"...": "DecisionRecord"}, "..." ], "next_cursor": null}
```

### `GET /v1/runtime`

Composition manifest: which enforcement levels are attached and why
the rest are not. An honesty surface, so an operator can see what a
deployment actually enforces rather than what it advertises.

```json
{"composition": {"...": "per-level status and detail"}}
```

`composition.baseline_capabilities` lists the normalized
`PV_BASELINE_CAPABILITIES` override (`override=true`, status
`attached`) or `override=false` with an empty list when the
variable is not set. That override changes the synthetic drift
baseline; auditors must be able to see when it is active.

---

## Audit surface

`GET /v1/verify` runs chain verification across all agents.
The boolean `chain_integrity_verified` reports chain integrity. Display a
positive result only for an explicit `true`. Show `signatures` and
`not_verified` separately when reporting the scope of verification.
`GET /v1/audit/export` streams the full record set as JSONL in the DRP
wire format. `GET /v1/envelope/{record_hash}` returns the Ed25519
signature envelope for a sealed record. Export and verify require
`audit` or `full` scope.

`GET /v1/audit/export/signed` returns a zip of that export (`records.jsonl`)
and `manifest.json`: the file's SHA-256, its record count, when and for
which key it was exported, signed with the service's key, hybrid with an
ML-DSA key (ADR 0057). `verify_records.py records.jsonl --manifest
manifest.json --trusted-key ...` checks the file is the one exported. It is
refused (503) without a signing key.

`GET /v1/audit/checkpoint` returns a signed `pv-checkpoint/1` commitment to
every record the store holds at that moment: the record count, a running
hash over all record hashes in append order, and each agent's chain head.
Chains and signatures cannot show that records are missing from the end of
a chain, that an agent is missing, or that an execution event was removed.
A checkpoint can: `verify_records.py --checkpoint` fails any export that
does not extend it. It only helps if someone other than the operator keeps
it, so fetch it on a schedule into storage this service cannot write.

With `PV_CHECKPOINT_EVERY=1` the service also makes a version 2 checkpoint
every second, or as soon as `PV_CHECKPOINT_EVERY_RECORDS` records wait
(default 1000), signed once, hybrid with an ML-DSA key: `GET
/v1/audit/checkpoint/latest` returns the newest, 404 until the first. Both
come from a tree kept as records arrive, so their cost does not grow with
the log (ADR 0056).

Signatures are over the `record_hash`, never over a re-serialized
body. Rationale in `drp-spec/docs/SIGNING.md`.

## Checkpoint exchange between organisations

Off until `PV_CHECKPOINT_PEERS_FILE` pins the log keys of at least one other
organisation. `GET /v1/peers/checkpoint?since=N` returns this log's signed
checkpoint with a consistency proof from size N. The other side sends that
answer unchanged to its own `POST /v1/peers/checkpoints`. Both need a key with
the scope `peers:exchange`, which opens nothing else. A refused checkpoint is a
409 with `held_tree_size`, the size to ask from. A split view is a 409 with a
`dispute_id`. See [ADR 0072](adr/0072-checkpoint-exchange-is-pairwise.md).

## Guards

Off until `PV_GUARDS_FILE` lists them ([GUARDS.md](GUARDS.md)). A guard sends its codes to
`POST /v1/guards/findings` with a key of the scope `guards:report`, which opens nothing
else. People read findings at `GET /v1/guards/findings` and end them at `POST
/v1/guards/clear`, with a `guards:read` key and, to end one, an approver's signature. A
decide that a finding holds answers 202 with `guard_findings`: the list a person has to
read, and the digest that the approval has to name. A guard with `asks` in the file is
called by the server about each request it covers. `POST /v1/authorize` refuses with
`AUTHORIZE_GUARD_FINDING` when a finding came after the decision.

## Bills

Off until an operation in `PV_OPERATIONS_FILE` names its `bill` and `PV_BILL_BOOK_FILE` says
which service knows it ([BILLS.md](BILLS.md)). An answer of `/v1/decide` for such an
operation has `bill`: its `id`, `version` and `digest`, and `first_attempt` when another
decision has it (`BILL_TAKEN`). `dispatch.idempotency_key_digest` of `/v1/authorize` has to
be that digest, and `sha256:` with 64 zeros for a request that pays no bill; anything else is
refused with `AUTHORIZE_BILL_REFUSED`.

`POST /v1/bills/free` takes `{"receipt": {...}}`, the receiver's signed word that a permit
never got in or did nothing, and answers `{"bill", "word", "freed": "now" | "before"}`. Any
key with scope `full` may bring it. Everything else is `BILL_WORD_REFUSED` (403).

## Totals

Off until an operation in `PV_OPERATIONS_FILE` says what it is a part of (`total`) and
`PV_TOTAL_BOOK_FILE` says which service knows what that comes to ([TOTALS.md](TOTALS.md)). An
answer of `/v1/decide` for such an operation has `total`: what it is `of`, the `id`, the `part`,
the most that all parts may come to, and `digest`, which `dispatch.idempotency_key_digest` of
`/v1/authorize` has to be. `triggered_by` is `total` when it does not fit. `POST /v1/bills/free`
frees a part as it frees a bill.

## Statements

Off until an operation in `PV_OPERATIONS_FILE` lists the roles whose word it needs
(`statements`) and `PV_STATEMENTS_FILE` has who is in them ([STATEMENTS.md](STATEMENTS.md)).
`POST /v1/statements` takes `{"statement": {...}}`, signed by an agent of the role, and answers
`{"statement": "<digest>", "newest": true | false}`. Any key with scope `full` may bring it.
One that does not count is `STATEMENT_REFUSED` (403). An answer of `/v1/decide` for such an
operation has `statements`: for each role who said it, how much, in which words and when.
`triggered_by` is `statement` when a role has not said enough.

## Memory

Off until a channel in `PV_CHANNELS_FILE` has `entries` ([MEMORY.md](MEMORY.md)). Texts are
written and read through `/v1/decide`; the answer has them in `memory`. `GET
/v1/memory/events` (audit or full) is the signed log, without texts. `DELETE
/v1/memory/{channel}/{entry}` (`messages` key only) ends an entry without its owner.

## Operational

`GET /` returns service metadata including a `calibration` field.
`GET /health` is liveness. `GET /metrics` is Prometheus exposition and
requires `audit` or `full` scope.

## Verification is independent by design

A record's validity must never depend on the code that displays it.

`drp-spec` ships `verify_records.py` without importing this runtime.
Its chain-only mode uses the Python standard library. Trusted signature
verification additionally consumes `/v1/audit/envelopes`, requires PyNaCl,
and accepts one or more public keys supplied independently by the auditor.

For a console this is a hard constraint: it renders evidence and must
not become a component an auditor has to trust. It should never be the
only path to verification, never re-serialize records before hashing,
and never present a derived view that could be mistaken for the record
itself.

## What this API does not do

- It does not mediate actions that never pass through it. Complete
  mediation requires infrastructure containment on the customer side.
- Single-instance. No multi-node coordination.
- Not load-tested at high concurrency; no latency or throughput
  figures are published.
- Behavioral profiles are calibrated on synthetic traces until a pilot
  supplies independently labelled real outcomes.
