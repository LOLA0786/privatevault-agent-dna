# PrivateVault Agent DNA

[![ci](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/ci.yml/badge.svg)](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/ci.yml)
[![CodeQL](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/codeql.yml/badge.svg)](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/codeql.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)

Decision security runtime for autonomous AI agents. Sits between an
agent and its executors, evaluates every action against a fixed
precedence of deterministic rules before it runs, and writes a
hash-chained record of what was decided and why. The audit trail has an independent chain verifier that uses only the
Python standard library. Trusted origin verification additionally consumes
detached envelopes and auditor-supplied Ed25519 public keys.

The learned component (behavioral drift scoring) is advisory. It can
escalate an action for review. It cannot approve one. Enforcement is
deterministic, replayable, and fail-closed: an internal fault in the
decision path produces a BLOCK, not an exception and not a pass.

```
agent ──► POST /v1/decide ──► precedence engine ──► 200 / 202 / 403
                                    │
                                    ▼
                          hash-chained records ──► verify_records.py
```

## Quick start

```bash
pip install -e ".[dev]"
python -m pytest -q                    # 4035+ tests
```

Three properties worth checking before reading further:

```bash
# fail-closed enforcement, end to end, with a log-tamper demo
python examples/composed_line_demo.py

# 16 adversarial scenarios against the precedence ladder
python tools/run_adversarial.py

# chain verification: standard library only
python tools/verify_records.py <audit export .jsonl>

# trusted signature verification: requires PyNaCl
python tools/verify_records.py <audit export .jsonl> \
  --envelopes <envelope export .jsonl> \
  --trusted-key <trusted public key>

# completeness: the export must extend a signed checkpoint you hold
curl -H "x-api-key: $AUDIT_KEY" $PV/v1/audit/checkpoint > checkpoint.json
python tools/verify_records.py <audit export .jsonl> \
  --envelopes <envelope export .jsonl> \
  --trusted-key <trusted public key> \
  --checkpoint checkpoint.json

# deterministic cross-agent security loop discovery
pv loop discover --input examples/loop_discovery/clean.jsonl \
  --json /tmp/loop-report.json

# offline policy discovery: mine, replay, evaluate, propose (never apply)
pv discover run --history-db decisions.db \
  --replay-db decisions.db.replay.db --replay-fields amount \
  --adversarial-fixture examples/discovery_loop/adversarial.jsonl \
  --json /tmp/discovery-report.json --out-dir /tmp/discovery-proposals
python tools/verify_discovery.py /tmp/discovery-report.json
```

As a service (dev, auth off):

```bash
PV_ALLOW_NO_AUTH=1 docker compose up --wait  # local development only
curl -i -X POST localhost:8000/v1/decide \
  -H 'Content-Type: application/json' \
  -d '{"agent_id":"a1","capability":"crm.read_contact","timestamp":0}'
```

Self-hosted platform profile (auth on, console, Prometheus):

```bash
uv run python tools/init_platform_keys.py
export PV_API_KEYS_FILE=$PWD/deploy/platform/keys.json
docker compose -f docker-compose.platform.yml up --build --wait
# console http://localhost:8080  ·  metrics http://localhost:9090  ·  API :8000
uv run python tools/platform_demo.py   # in-process proof without Docker
```

The HTTP status code is the verdict: `200` allow, `202`
require_approval, `403` block.

Production startup is fail-closed: configure `PV_API_KEYS_FILE`, or the service
refuses to start. `PV_ALLOW_NO_AUTH=1` is an explicit local-development escape
hatch and must never be used on a networked deployment.

## PrivateVault Discovery Loop

`agent_dna.discovery` closes a low-compute, offline experimental cycle over
sealed decision evidence: mine candidate controls, run additive shadow replay
against history and a committed adversarial corpus, evaluate deterministic
gates and structural probes, then emit ranked, evidence-linked PR proposals.
Nothing is applied automatically. The report has a strict wire contract and an
independent standard-library verifier. Learned validation remains advisory and
the online L0-L7 path is unchanged. See `docs/DISCOVERY-LOOP.md` and
`spec/discovery-loop-v1/`.

## Multi-agent enforcement (live path)

Cross-agent behavioral invariants (CABI) attach by default in production
composition. On `POST /v1/decide` and the connector, a declared
`execution_id` (or MCP `_pv_execution_id`) opens a correlation window.
Definitional dual-control blocks the same agent initiating and approving
in that window; structural approval cycles are hard blocks. Verdicts only
escalate — never relax. Disable with `PV_CROSS_AGENT=0`.

## Agent security loop detector

`agent_dna.security.loop_discovery` performs bounded, deterministic graph
analysis before consequential multi-agent dispatch. On
`POST /v1/authorize`, supply `security_events` to refuse `BLOCK`/`REVIEW`
before a single-use permit is minted. It distinguishes circular
authority from ordinary request/response traffic:

| Evidence | Outcome |
|---|---|
| Delegation or approval cycle | `BLOCK` |
| Reused single-use authorization | `BLOCK` |
| Causal parent cycle, cross-trace parent, or excess depth | `BLOCK` |
| Second identical action in one lineage | `REVIEW` |
| Third identical action in one lineage | `BLOCK` |
| Bidirectional invocation without stronger evidence | `REVIEW` |

The analyzer uses strict schemas, rejects unknown fields, emits stable witness
paths and report digests, and makes no model or network calls. A digest is an
integrity identifier, not proof of dispatch; production adapters must retain the
input events and report beside signed authorization, witness, and closure
evidence. See `docs/LOOP-DISCOVERY.md` and `spec/loop-discovery-v1/`.

## Decision model

Every action descends a strict precedence order. First firing level
wins. The order is committed as a hash-pinned contract
(`spec/contracts/precedence-order.json`) and CI fails the build if
the code drifts from it (`tests/test_precedence_contract.py`).

| Level | Layer                 | Nature                          | On trigger              |
|-------|-----------------------|---------------------------------|-------------------------|
| L0    | Enterprise constraints| deterministic, evidence-checked | BLOCK                   |
| L1    | Behavioral invariants | deterministic contract          | BLOCK                   |
| L2    | Customer policy       | deterministic, data-driven      | BLOCK / REQUIRE_APPROVAL|
| L3    | Multi-agent consensus | pinned roster, signed votes     | REQUIRE_APPROVAL        |
| L4    | Capability grants     | deterministic authz             | REQUIRE_APPROVAL        |
| L5    | Economics             | deterministic cost/ROI check    | REQUIRE_APPROVAL        |
| L6    | Learned drift         | probabilistic, advisory only    | REQUIRE_APPROVAL        |
| L7    | Baseline              |                                 | ALLOW                   |

Properties that hold across the engine, each backed by named tests:

- A deterministic DENY is final. No signal below it, learned or
  otherwise, converts it to an allow.
- Missing evidence causes a check to SKIP, visibly, in the record.
  It is never treated as a pass (`test_fail_closed.py`).
- Any exception inside the decision path becomes `engine_fault` and a
  BLOCK (`test_api_fail_closed.py`, `test_nonfinite_guard.py`).
- Denied actions never advance the behavioral baseline
  (`test_runtime_enforcement.py`).
- The store survives restarts with chain state intact
  (`test_restart_survival.py`) and concurrent writers
  (`test_multi_writer_safety.py`).
- Payload mutation after ALLOW, permit replay, group-budget exhaustion,
  and run-scoped chain bijection against Fineract
  (`tests/pilot/test_fineract_enforcement.py`).

## Audit trail

Each decision is a sealed record: SHA-256 over canonical content,
chained per agent, optionally signed with Ed25519. Execution outcomes
are anchored back to the decision that authorized them.

| Tampering attempt                       | Detected by            |
|-----------------------------------------|------------------------|
| Edit any field of any record            | record_hash mismatch   |
| Delete a record mid-chain, or reorder   | per-agent chain break  |
| Delete the end of a chain, a whole agent, or an execution event | signed checkpoint (`--checkpoint`) |
| Forge an execution result               | anchor mismatch        |
| BLOCK recorded, action ran anyway       | enforcement divergence |

`tools/verify_records.py` re-derives chain integrity from the record export.
With detached envelopes and independently supplied keys, it also verifies
trusted signing origin. Chains and signatures show the records present are
genuine; they cannot show that records are missing from the end of a chain.
For that, fetch `GET /v1/audit/checkpoint` on a schedule, keep the
checkpoints where the operator cannot rewrite them, and pass them with
`--checkpoint`: an export that does not extend every checkpoint fails. A
checkpoint can also carry a hybrid Ed25519 + ML-DSA-65 signature, so the
records it covers keep their proof of origin even against a quantum computer
that forges Ed25519 (ADR 0050; records themselves are Ed25519 unless
`PV_HYBRID_RECORDS=1`, below).
Set `PV_RECEIPT_PQ_SIGNING_KEY` to sign them that way, then pin the ML-DSA key
id that `GET /` reports with `--trusted-pq-key-id`: both halves must verify,
and a checkpoint stripped back to Ed25519 fails. The two halves sign one
message that names both keys (ADR 0051), so neither half can be stripped off
or paired with another key, and `spec/test-vectors/hybrid` holds vectors for
every case. Export manifests and counterparty acknowledgements are signed
the same way (ADR 0057): `GET /v1/audit/export/signed` returns the export with
a manifest of its SHA-256, record count, time and requester, and
`verify_records.py records.jsonl --manifest manifest.json --trusted-key ...
--trusted-pq-key-id ...` checks that the file is the one exported.

**Independent log (ADR 0054).** `GET /v1/audit/checkpoint?version=2` adds a
Merkle root over the same records, with inclusion and consistency proofs.
Witnesses run by someone other than the operator (`python -m
agent_dna.witness serve`) countersign a checkpoint only if it extends the last
one they saw, and the publisher (`python -m agent_dna.publisher`) sends each
checkpoint to them on a schedule and writes the bundle once to a directory or
an S3 bucket with Object Lock. `verify_records.py --min-witnesses K` requires
K pinned witnesses on a checkpoint, and `tools/verify_inclusion.py` proves one
decision is in a witnessed log without the rest of it.
`uv run python examples/witnessed_log_demo.py` runs it end to end: two
witnesses, the operator's rewrite refused, one decision proven.

**A checkpoint every second (ADR 0056).** The log keeps its Merkle tree as
records arrive, so a checkpoint or a proof costs the same at 100 records or
a million: on a 100,000-record log a scheduled round takes about 8 ms where
re-reading the log took 1.3 s. `PV_CHECKPOINT_EVERY=1` signs one every
second (hybrid with an ML-DSA key), and `python -m agent_dna.publisher
--latest --every 1` takes each to the witnesses: every decision is under an
ML-DSA signature someone else holds within about a second. CI's `latency`
job checks decision latency stays within budget with it on, on a log kept
in RAM (`tools/latency_guard.py`).
`uv run python examples/post_quantum_checkpoint_demo.py` shows it end to
end: a log forged with the Ed25519 key passes an Ed25519-only check and
fails once the ML-DSA key is pinned.

**Every record post-quantum, signed in Rust (ADR 0058).** With the
`pv_runtime` wheel installed (`maturin build --release -m rust/Cargo.toml`),
ML-DSA-65 signs in Rust (libcrux, AVX2 or NEON code picked at run time), and
OpenSSL still checks every signature before it is used. `PV_HYBRID_RECORDS=1`
then signs every decision record and execution event Ed25519 + ML-DSA-65, so
each is post-quantum evidence on its own, not only once a checkpoint covers
it; `verify_records.py --envelopes ... --trusted-pq-key-id ...
--require-hybrid-records` checks both halves of every one.
`python tools/bench_record_signing.py` measures what it costs: on a two-core
2.1 GHz Xeon a hybrid record adds 0.87 ms at the median with the wheel and
1.45 ms without it, and stores 14.4 KB per decision against 2.3 KB.
The verifier prints whether origin and completeness were verified, so a PASS
without them is not misread. Wire format, JSON Schemas, and canonical vectors are
published
separately as the DRP specification
([github.com/LOLA0786/drp-spec](https://github.com/LOLA0786/drp-spec),
Apache-2.0 / CC-BY-4.0), so verification does not depend on trusting
this repository.

## HTTP API

`POST /v1/decide` is the enforcement surface. Companion endpoints:
`/v1/outcome` (executor feedback), `/v1/envelope/{hash}` (signature
retrieval), `/v1/blocked`, `/v1/divergent`, `/v1/lineage/{id}`
(queries), `/v1/verify`, `/v1/audit/export` (verifier-ready
JSONL) and `/v1/audit/checkpoint` (signed completeness commitment), `/metrics` (Prometheus),
`/v1/channels/events` and `/v1/channels/messages/{hash}` (ADR 0063). API
keys are SHA-256-hashed at rest and scoped; an audit-scoped key cannot call
`/v1/decide` (`test_api_audit_scope.py`), and only a `messages`-scoped key
can read a kept message (`test_channels.py`).

Persistence: SQLite by default (`PV_DB_PATH`). Set
`PV_DATABASE_URL=postgresql://...` (install the `postgres` extra) to keep
the decision ledger -- records, envelopes, permit and approval claims,
mints, suspensions -- in PostgreSQL with the same guarantees, proven
against a live server in CI (`tests/test_pg_store.py`). Grant spend and
grant revocation move with it, so every instance shares one budget and
one kill switch (`tests/test_pg_grants.py`), and so do the lineage and
circuit-breaker ledgers (`tests/test_pg_ledgers.py`); opt-in replay inputs
can go to a separate PostgreSQL database via `PV_REPLAY_DB`. Each agent's
drift baseline and the cross-agent (CABI) windows are shared there too
(`tests/test_pg_shared_state.py`), so no enforcement state is left in one
process. CI runs two real API processes on one database and checks budget,
single mint, maker≠checker, a process killed mid-load and a database
outage (`tests/multi_instance/`); numbers and limits are in
[docs/benchmarks/MULTI-INSTANCE.md](docs/benchmarks/MULTI-INSTANCE.md).
Kubernetes: a Helm chart (`deploy/helm/privatevault`) installs it as two
hardened replicas on PostgreSQL; CI installs it on kind and verifies the
running deployment ([chart README](deploy/helm/privatevault/README.md)).
Backups: `python -m agent_dna.backup` dumps the ledgers with a signed
manifest and restores only what it can prove identical
([docs/operations/BACKUP.md](docs/operations/BACKUP.md)).
Separation holds only for covered flows where enforcement is enabled and
verified.

## Agent messages (ADR 0063)

Agents can pass each other messages no person can read. PrivateVault never
needed to read them: a message to another agent, a note to a later run and
a post to a shared store are all `channel.write` actions on `/v1/decide`,
to channels the operator pins in `PV_CHANNELS_FILE`. Each channel carries
`text` (normalized to NFC; JSON numbers past a limit refused; hidden
characters and encoded runs held for a person) or `vectors` (size only),
and every write is a signed, chained channel event with contact between
writer and readers. Kept messages need `keep_days` and a `messages`-scope
key to read. Agents joined by contact are one party: a checker that talked
to the maker cannot approve, and `require_distinct.party` counts voters who
talked once. Details: [docs/MULTI-AGENT-SECURITY.md](docs/MULTI-AGENT-SECURITY.md);
tests: `tests/test_channels.py`.

## The only path between agents (ADR 0065)

A message carries its decision: an allowed `channel.write` comes back with
its signed record, and the receiving agent accepts the message only with
that permit, for exactly those bytes, once, recently, from a key it pins,
keeping a signed receipt of everything it was handed. The paths agents
actually use go through it: A2A through a gateway (`python -m agent_dna.a2a
gateway`) that decides every message, task lookup and answer, with
`A2AReceiver` in front of each agent's A2A server; Claude Code subagent
hand-offs; OpenAI Agents SDK, LangGraph, CrewAI and Google ADK hand-offs
(`agent_dna/handoffs.py`); and shared memory and vector stores behind
`pv wrap --store`. The Helm chart runs the gateway and locks agent pods
down to it. `pv channels coverage` matches every delivery to its decision:
"N delivered, N decided, 0 went around". SDKs: `agent_dna/messages.py` and
`sdk/typescript`. Tests: `tests/test_a2a.py`, `tests/test_coverage.py`.

## MCP

Two integration layers:

1. Advisory tools over the composed decision line
   (`agent_dna/mcp_server.py`): `pv_decide`, `pv_report_outcome`,
   `pv_verify`, `pv_lineage`, `pv_blocked`, `pv_divergent`. Run with
   `python -m agent_dna.mcp_server`.
2. Transport-level enforcement: the connector wraps any FastMCP
   server so every `tools/call` passes through the precedence line
   before the tool executes, with per-session agent identity and
   signed refusals in-band (`tests/connector/`).
3. Read-only audit connector for risk and audit teams
   (`agent_dna/audit_connector/`): a Streamable HTTP MCP server that lets
   Claude answer "which agent actions were blocked, who approved this,
   does the trail verify" from the sealed records. Six tools, all
   `readOnlyHint`; it holds only an audit-scoped key, which the API
   refuses on every enforcement endpoint. Two modes:
   - local: one operator-held audit key, loopback only:
     `PV_AUDIT_API_KEY=<audit key> python -m agent_dna.audit_connector`
   - hosted, with OAuth 2.0 sign-in (Dynamic Client Registration, PKCE
     S256, rotating refresh tokens): each user signs in with their
     organisation's audit-scoped key, checked live against the API; a
     full-scope key is refused. Redirects are limited to Claude's callback
     and loopback.
     `python -m agent_dna.audit_connector --public-url https://audit.example.com --host 0.0.0.0`
     behind your TLS proxy; users add `https://audit.example.com/mcp` to Claude.
   (`tests/audit_connector/`)
4. MCP Control: which MCP servers a project may run, by their exact files
   (ADR 0059, `agent_dna/mcp_control/`). AppSec approves a server by a
   SHA-256 over every file in its install folder (`pv mcp approve`) and
   signs the list Ed25519 + ML-DSA-65 with its own key (`pv mcp sign`);
   `pv wrap --name notes --allowlist list.json --trust trust.json` starts the
   approved command only when the list verifies, is in force and the files on
   disk match, and seals every launch decision, allowed or refused, in the
   server's signed ledger. `pv mcp report` writes the client's evidence: the
   approved catalog, every launch, and the ledgers the standalone verifier
   checks. `uv run python -m demos.mcp_control` shows it end to end in about
   15 seconds (`tests/test_mcp_control.py`).
5. `pv pin`: the same guarantee for one developer, with nothing to set up
   (ADR 0060). `pv pin add notes -- npx -y @acme/notes-mcp` installs the
   server into a read-only folder of its own with install scripts off,
   fingerprints every file, its dependencies included, and pins it; `pv wrap
   --name notes --pin` then starts it only from those files, and a changed
   file, a changed command or a newer upload is refused and recorded until
   `pv pin update notes` shows what changed and you accept it. Works for
   `uvx` servers too; `pv wrap --name notes --pin -- npx -y @acme/notes-mcp`
   pins on first start (`tests/test_mcp_pins.py`).
6. A public fingerprint log for MCP packages (ADR 0061), as Go's checksum
   database is for Go modules: the log records the hash of every npm package
   version once, fetched from the registry itself, in a Merkle tree under
   checkpoints signed Ed25519 + ML-DSA-65 that witnesses countersign.
   `pv pin log https://fingerprints.example --key <hex>` makes every pin
   check every package in the server's tree against it, with proofs, and
   refuse bytes that differ from what everyone else got; private packages
   are never looked up, and `--min-age DAYS` waits for new versions to age
   (`tests/test_fingerprint_log.py`).
7. The report check page (ADR 0062): every `pv mcp report` folder carries
   `verify.html`. A reviewer opens it, drops the folder on it, and their
   browser runs the verifier's checks on every ledger (same verdict, same
   output, line for line), the allowlist's signature and dates, and matches
   `launches.csv` and `report.json` to the signed records. Nothing to install,
   and its Content-Security-Policy lets it load and send nothing. Tests run
   it and the Python on the same inputs, a few thousand of them fuzzed
   (`tests/test_browser_check.py`); `docs/mcp-control/verify.html` is the
   published copy.

## Claude Code plugin

`integrations/claude-code/privatevault` is a Claude Code plugin. Its
`PreToolUse` hook sends every Bash command, file write, web fetch and MCP
tool call to `POST /v1/decide` before it runs: block is refused (even under
`--dangerously-skip-permissions`), require-approval asks you, allow defers
to Claude Code's own permissions, and no answer refuses. It ships a starter
policy (destructive and wrapped commands, secret egress, a program
allowlist). Two steps, no clone:

```bash
uvx --from git+https://github.com/LOLA0786/privatevault-agent-dna pv up
```

then in Claude Code `/plugin marketplace add LOLA0786/privatevault-agent-dna`
and `/plugin install privatevault@privatevault`. `pv up` runs the API on
127.0.0.1 only, without authentication, with state in `~/.privatevault`; the
plugin warns at session start if it is not running. `pv claude` starts
Claude Code with its OS sandbox around Bash, so credential files and
PrivateVault's state are denied in the kernel (ADR 0034). `pv wrap` runs an MCP
server behind the gateway so its API key stays with PrivateVault, not in
Claude Code (ADR 0032). `pv up` signs a checkpoint of the whole log every
second, Ed25519 + ML-DSA-65, and `pv verify` checks the log as an auditor
would, including that it only grew since the last check. Setup and limits
are in the plugin's README (`tests/test_claude_code_plugin.py`,
`tests/test_quickstart.py`, `tests/test_pv_wrap.py`, `tests/test_pv_verify.py`).

The live refund demo (`demos/live_checkout`) runs a real Claude agent
through the whole path, with a log witness and the checkpoint publisher
beside it; its end screen checks the decision log as an auditor would and
measures how soon each decision was witnessed.

## Model validation

The drift scorer is evaluated with a sealed report format,
`pv-validation/1`: per-segment reliability (agent, capability,
agent×capability) with Wilson intervals, an exact decomposition of
global AUC into within-segment and between-segment contributions,
and calibration metrics (Brier, log loss, ECE) computed only for
scores declared as probabilities. Requesting calibration numbers for
a ranking score raises, and the independent verifier
(`tools/verify_validation.py`, stdlib only) rejects such a report
even if correctly resealed.

A validation report can tighten the drift threshold at runtime
(`ValidationGuard`, env `PV_VALIDATION_REPORT`). It cannot loosen
it, and it cannot reach L0 through L4. Formulas and limitations:
`docs/VALIDATION-MATH.md`.

## Architecture

```
execution traces
      │
CapabilityManifold      capability vocabulary, argument distributions
BehaviorDynamics        Markov transition model over capability order
      │
DriftScorer ──► AdvisorySignal (score, severity, reasons)
      │
DecisionEngine          L0..L7 precedence, fail-closed
RuntimeMonitor          enforcing streaming path
DecisionRecorder        sealed, hash-chained records
DecisionStore           append-only (JSONL, SQLite/WAL, or PostgreSQL via PV_DATABASE_URL)
ReceiptSigner           optional Ed25519 over record_hash
ExecutionEvents         executor feedback, anchored per decision
DecisionGraph           lineage, blocked, divergence queries
      │
tools/verify_records.py independent chain and signature verifier
```

## Layout

| Path | Contents |
|---|---|
| `agent_dna/trace.py` | Data contract: `AgentAction`, `ExecutionTrace` |
| `agent_dna/manifold.py`, `dynamics.py` | Learned profile |
| `agent_dna/scorer.py`, `advisory.py` | Drift score with per-factor reasons |
| `agent_dna/decision.py` | Precedence engine. The enforcement boundary |
| `agent_dna/uaal_layer.py` | L0 enterprise constraints |
| `agent_dna/policy/` | L2 customer policy: YAML/JSON rules, first match wins |
| `agent_dna/consensus/` | L3 signed multi-agent voting, evidence-gated |
| `agent_dna/grants.py` | L4 capability grants: expiry, revocation, budgets |
| `agent_dna/economics/` | L5 cost-ratio anomaly and ROI floor |
| `agent_dna/validation/` | pv-validation/1 metrics, reports, runtime guard |
| `agent_dna/circuit_breaker.py` | Spending and frequency breakers, group suspension |
| `agent_dna/multi_agent/` | Cross-agent topology, temporal, authority, trust, and consensus invariants |
| `agent_dna/security/loop_discovery.py` | Deterministic authority/replay/causal-loop analyzer |
| `agent_dna/discovery.py` | Offline mine/replay/evaluate/rank policy discovery runner |
| `agent_dna/decision_record.py`, `decision_recorder.py`, `decision_graph.py` | Sealed records, chaining, lineage |
| `agent_dna/decision_store.py`, `sqlite_store.py` | Append-only persistence |
| `agent_dna/signer.py`, `apikeys.py` | Ed25519 receipts, hashed API keys |
| `api/server.py` | FastAPI decision service |
| `agent_dna/mcp_server.py`, `connector/` | MCP tools and transport enforcement |
| `agent_dna/connector/adapters/exact_byte_http.py` | Sidecar exact-byte egress (verify+consume → send → witness) |
| `spec/` | Wire format: schemas, canonical vectors, precedence contract |
| `tools/` | Independent verifiers, benchmarks, and adversarial runners |
| `integrations/claude-code/` | Claude Code plugin: PreToolUse gate through `/v1/decide` |
| `experimental/` | Unwired sketches. Nothing here carries claims |

## Exact-byte egress (how you actually send)

After `POST /v1/authorize`, route outbound bytes through the production
sidecar (`ExactByteHttpDispatcher` + `TlsHttpsSidecarTransport`). The
deployment pins `PV_EXECUTION_TRUST_BUNDLE_FILE` at startup. The sidecar
offline-verifies the permit, opens a per-dispatch TLS session, checks
the observed peer, consumes at-most-once, transmits the **same** `bytes`
object, then signs witness and closure over what it observed. Mutated
payloads, attacker trust bundles, and replayed permits are refused
before a connection is opened. After send begins, failure is
`INDETERMINATE` and is not retried. In-process use is not complete
mediation.

```bash
uv run python tools/adversarial_egress_demo.py   # allow / mutate / replay / offline verify
```

Adapter conformance (MCP + exact-byte): `tests/test_adapter_conformance.py`.
What this guarantees — and what integrators must still do — is spelled out
in `docs/WHAT-WE-DO-NOT-CLAIM.md` under “Exact-byte egress”.

## Secure-defaults profile

Set `PV_SECURE_PROFILE=1` (on in `docker-compose.platform.yml`) to refuse
startup unless API keys, grants, receipt signer, trust roots, and
`PV_EXECUTION_TRUST_BUNDLE_FILE` are present; cross-agent `execution_id`
and authorize-time loop events are forced on. `PV_ALLOW_NO_AUTH=1` remains
for local development and prints an explicit UNSAFE banner — it is
incompatible with the secure profile.

Provision everything it needs in one step, start it, and check it:

```bash
uv run python tools/init_secure_profile.py --out ~/.privatevault/secure \
  --org acme.example --grant treasury-agent=payments.pay_invoice
set -a; . ~/.privatevault/secure/secure.env; set +a
uv run uvicorn api.server:app --port 8000 &
uv run python tools/verify_deployment.py --url http://127.0.0.1:8000 \
  --api-key "$PV_OPERATOR_KEY" --agent-id operator   # VERDICT: PASS
```

## Authorization window

`PV_AUTHORIZATION_TTL_SECONDS` (default 60, allowed 1 to 300) is how long a
minted permit lives. `PV_AUTHORIZATION_NOT_BEFORE_LEEWAY_SECONDS` (default 0,
allowed 0 to 30) moves `not_before` that many seconds before mint time so a
dispatching host whose clock is slightly behind does not refuse a fresh
permit; it never moves `expires_at`. Both are validated at startup and a bad
value refuses to start (`tests/test_authorize_window_config.py`).

## Request bounds

Every HTTP request body is read up to `PV_MAX_REQUEST_BYTES` (default 1 MiB,
allowed 1 KiB to 64 MiB) and refused with 413 beyond that, with or without a
`Content-Length`. JSON bodies nested deeper than 32 levels are refused with
400 before any parser sees them, and authority artifacts carry the same
32-level bound in the library, so hostile nesting is a format error rather
than a `RecursionError` (`tests/test_request_bounds.py`,
`tests/test_json_depth_bound.py`).

## Post-quantum TLS

On OpenSSL 3.5 or later every TLS connection the runtime opens or accepts
offers hybrid ML-KEM (X25519MLKEM768, FIPS 203) first, so traffic recorded
today cannot be decrypted later by a quantum computer. The official image is
built on such a base and its build stops if it is not. At startup a TLS
handshake inside the process shows the group: `GET /` reports it under
`post_quantum_tls`, and `PV_REQUIRE_PQ_TLS=1` refuses to start without ML-KEM
(ADR 0055). TLS usually ends before the API, at an ingress or load balancer.
The first command below shows this machine's TLS stack; the second, what an
endpoint actually chooses (any Python 3.12+, standard library only):

```bash
uv run python -m agent_dna.pq_tls
python3 tools/check_pq_tls.py api.example.com:443 --require
```

## Approvals

A policy or authorization `REQUIRE_APPROVAL` can be satisfied by a signed
human approval presented in the `approval` field of `/v1/decide`
(ADR 0020). Pin the approvers with `PV_APPROVER_TRUST_BUNDLE` (a trust
bundle whose approver keys carry usage `approval_signer`). The approval must
bind the exact execution action, come from someone other than the agent or
the caller, and is single-use; `/v1/authorize` mints only with the sealed
approval digest. Without the bundle, approval blocks are refused outright
(`tests/test_approval_bridge.py`, `tests/test_api_approval_bridge.py`).

## Limitations

Read `docs/WHAT-WE-DO-NOT-CLAIM.md` before depending on this in
production. The short version:

- The behavioral profile the API ships is fit on synthetic traces.
  `python -m agent_dna.scan.calibrate` can fit another from a log you
  supply, and `PV_PROFILE_TRACES` makes the service use that log.
  Label fields and blocked outcomes are left out of the fit. No
  accuracy number is produced, and no labelled public corpus is
  bundled. `GET /` states which profile is loaded.
- No SOC 2 or ISO 27001 certification, and none in progress.
- Determinism means replayability under a pinned policy version, not
  formal verification.
- MCP transport enforcement has not been load-tested under high
  concurrent client counts. `POST /v1/decide` has a Locust harness
  (`benchmarks/locustfile.py`). The numbers in
  [docs/benchmarks.md](docs/benchmarks.md) are from one run on one
  machine, with and without hybrid record signatures. They are not a
  capacity claim.
- Cross-agent invariants are wired only when a connector supplies a declared
  execution correlation window. The runtime does not infer missing correlation.
- Loop discovery is a deterministic analyzer and CLI; each production adapter
  remains responsible for invoking it at the authority boundary and retaining
  its report with dispatch evidence.
- The offline Discovery Loop proposes policy changes but cannot approve, merge,
  or deploy them. Corpus Wilson intervals are not production accuracy claims.
- Complete mediation still requires routing every consequential effect through
  an adapter that passes the conformance suite (or an out-of-process observer).

## Security

Threat model, trust assumptions, and residual risks:
`docs/SECURITY.md`. Vulnerability reports:  chandan.galani@privatevault.ai.
Signing keys are a seed, a KMS reference, or an envelope-wrapped
seed (ADR 0066), and are never committed;
found-and-fixed issues (a timing side-channel in HMAC comparison, a
scope-enforcement regression) are documented there with their
regression tests.

## License

Apache-2.0. See `LICENSE`. The DRP wire specification is published
under Apache-2.0 / CC-BY-4.0 in its own repository.

PrivateVault is developed by Pentaprime Solutions, Inc., a Delaware corporation.
