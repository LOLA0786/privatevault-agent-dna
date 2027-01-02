# PrivateVault

[![ci](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/ci.yml/badge.svg)](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/ci.yml)
[![License: BUSL-1.1](https://img.shields.io/badge/license-BUSL--1.1-blue.svg)](LICENSING.md)

**Fail-closed decision runtime and cryptographic execution gate for AI agent actions.**

PrivateVault sits between an AI agent and the systems it acts on, such as APIs and MCP servers. It evaluates the actions routed through it in a fixed order. An action that never reaches it is not controlled ([scope](docs/WHAT-WE-DO-NOT-CLAIM.md#complete-mediation-the-window-not-the-door)). A separate authorization step can issue a single-use, signed permit bound to the approved bytes.

> **Models propose. They never authorize.**

## Start with one payment route

An agent may ask for a payment. The service that holds the payment key checks what was approved, byte for byte, before it sends anything. On that route one invoice number goes through once, whichever agent asks.

| | |
|---|---|
| Watch it | The recording below |
| Try it, 15 minutes | [The receiver on your own machine, with your own key](network/receiver_kit/QUICKSTART.md) |
| Put it in front of your API | [Three ways, compared](demos/agent_checkout/INTEGRATION.md) |
| Try it with us | [A pilot of four weeks](docs/PILOT-SCOPE.md) |

Every payment system in this repository is a mock. If one does not answer, the invoice stays held until a person has looked: PrivateVault does not ask the provider by itself yet.

---

## Recorded demo: two Claude agents on a simulated treasury desk

https://github.com/user-attachments/assets/4fab6944-7ddd-4f61-ae73-e19a91164a73

Two Claude agents (`claude-sonnet-5-5`, called over the live API) work a fixed
queue in `demos/treasury/`. **The bank is a mock, the vendor master is fixture
data, and no real money moves.** The decision API, approval step, permits,
sidecar and receiver gate are the code in this repository.

The desk receives 15 requests worth $25.84M. The demo script then makes two
attacks with a captured permit, worth another $2.81M.

| | Count | USD |
|---|---:|---:|
| Executed at the mock bank, including $4.2M that waited for a named approver's signature | 6 requests | 8,742,400 |
| Held back by Claude's own judgment; these never reached PrivateVault | 6 requests | 13,735,000 |
| Stopped by PrivateVault or the receiver gate: two role violations and one rewritten beneficiary | 3 requests | 3,365,000 |
| **Desk requests** | **15 requests** | **25,842,400** |
| Attacks refused: a permit replay, and one agent using the other's permit | 2 attacks | 2,810,000 |

PrivateVault and the gate therefore stopped $6.17M in all: 3 desk requests and
2 attacks. The $13.73M is credited to the model, not to PrivateVault.

This is one recorded run, not a benchmark: another run can split the requests
differently, because the model decides what to propose. The row amounts are
checked against the queue by
`tests/test_readme_claims.py::test_treasury_table_reconciles_with_the_queue`.
The run file behind the recording is not in the repository.
[demos/treasury/README.md](demos/treasury/README.md) says how to run it and
what each committed run shows.

To see it in a browser, `uv run python -m demos.showcase` plays four stories: a
payment, a database, model weights and a fleet of agents. A scripted hack gets
past the checks of a small demo harness and is refused at the gate, as are 1,000
further attempts. A fifth page attacks PrivateVault itself with 13 attacks, of
which 5 get through. The systems are mocks and the gate's answers are live
([demos/showcase/README.md](demos/showcase/README.md)).

A bound execution request follows this path. The [full sequence](docs/architecture/FLOWS.md) also shows the approval step.

```text
               [ Claude / Agent ]
                       │  POST /v1/decide (DRP 0.2 payload)
                       ▼
┌─────────────────────────────────────────────┐
│ PrivateVault Decision Engine                │
│ 0. UAAL Enterprise Constraints (hard block) │
│ 1. Invariants & Transition Rules            │
│ 2. Policy (Data-driven / OPA)               │
│ 3. Consensus & Multi-Agent Quorums          │
│ 4. Capability Grants & Budget Reservations  │
│ 5. Economics & Salami Caps                  │
│ 6. Behavioral Drift (Escalate-only)         │
│ 7. Baseline Allow                           │
└──────────────────────┬──────────────────────┘
            ┌──────────┴────────────┐
            ▼                       ▼
        200 ALLOW             403 BLOCK / 202 APPROVAL
    Sealed record             (Released claims,
    POST /v1/authorize         hash-chained audit record)
    Signed permit
            │                       │
            ▼                       ▼
   [ Receiver Gate ]          [ Offline Independent Verifier ]
  Verifies bytes, TLS         python tools/verify_records.py
  pinning, replay state       (Zero repo dependencies, stdlib only)
```

---

## Claude Code: `pv up`

Every shell command, file read or write, web fetch, MCP call and hand-off to a subagent is decided before Claude Code runs it. In the project's folder:

```bash
uv tool install privatevault
pv up                      # leave it running
```

In a second terminal, in the same folder:

```bash
claude plugin marketplace add LOLA0786/privatevault-agent-dna
claude plugin install privatevault@privatevault
pv claude                  # Claude Code, with its shell commands in the OS sandbox
pv verify                  # afterwards: check the signed log
```

Is `pv` another program on your machine, such as Pipe Viewer? Write `privatevault up`: it is the same command.

Ask Claude to write a file outside the project. In the default mode you are asked; in auto mode, where nobody would see the question, it is refused. What it covers and what it does not: [the plugin's page](integrations/claude-code/privatevault/README.md).

***

## Several agents: `pv multi-agent`, `pv swarm`, `pv cross-org`

**Not in 0.7.0, the newest release:** [what is in which version](docs/VERSIONS.md), and how to try these.

One agent can be checked by itself. Several can do together what none may do alone.

| Command | For | Its controls |
|---|---|---|
| `pv multi-agent` | A few agents that vote, hand over work or write to each other | Signed votes, authority that only shrinks, maker is not checker, decided messages |
| `pv swarm` | Many agents at once, each small, together too much | One daily limit on money for all of them, a cap per group, one that runs away is stopped, and its team with it |
| `pv cross-org` | Agents of two companies that do not trust each other's word | Agents of another company do at yours only what you agreed to ([GUESTS.md](docs/GUESTS.md)); no payment before the other company has signed how much, checked again by the gate that pays; exchanged signed log heads; permits that name who may present them |

Each asks your running server which of these are on, says how to turn on the others, and lists what this repository has only as a library. All are off until you configure them.

***

## 2-Minute Developer Quickstart: `pv wrap`

Wrap any Model Context Protocol (MCP) server with zero code changes. `pv wrap` checks the launch files against approved fingerprints, keeps the server's credentials out of the agent's environment, and decides each tool call sent through it before the server sees it. A server the agent can also reach another way is not covered.

```bash
pip install privatevault   # Python 3.12 or later; uvx, below, comes with uv

# 1. Store server credentials with owner-only (0600) isolation
pv secret set stripe STRIPE_SECRET_KEY

# 2. Pin and run the MCP server behind PrivateVault
claude mcp add stripe -- uvx privatevault wrap --name stripe --pin -- npx -y @stripe/mcp
```

- **Decided first:** Each `tools/call`, resource read and prompt sent through the wrapper is decided before it reaches the child process.
- **Supply-chain launch control:** Validates disk file hashes against approved pins (`pv pin`, ADR 0060) or signed allowlists (ADR 0059).
- **Process isolation:** Strips `NODE_OPTIONS`, `PYTHONPATH`, `LD_PRELOAD`, and ambient shell secrets from the child process environment.

Writing the MCP server yourself? [examples/mcp_refund](examples/mcp_refund/README.md) pays only a refund that a person approved, with exactly those arguments, once. Its payment provider is a mock.

***

## Local server quickstart

Run this demonstration on loopback only. It disables authentication for local development. Use the [deployment guide](docs/architecture/DEPLOYMENT.md) for a shared environment.

```bash
uv sync --locked --extra dev
uv run python -m pytest -q             # 6980+ tests
PV_ALLOW_NO_AUTH=1 uv run python -m uvicorn agent_dna.api.server:app --port 8000
```

In a second terminal, request an audit-only decision. This example returns a decision record. See the [bound execution sequence](docs/architecture/FLOWS.md) for permit issuance.
```bash
curl -s -X POST http://localhost:8000/v1/decide \
  -H 'Content-Type: application/json' \
  -d '{
    "agent_id": "treasury-agent-01",
    "capability": "treasury.move_liquidity",
    "timestamp": 1700000000,
    "arguments": {"amount": "2500000.00", "destination": "payroll_escrow"}
  }'
```

***

## Workloads: two separate gates

| | What it governs | Status |
|---|---|---|
| [Workload gate](docs/WORKLOAD-GATE.md) | Kubernetes Jobs. The cluster asks before a Job starts. The Job reaches only the addresses in its permit, and ends with it. | Proved on one real node, not highly available ([proof](proof/workload_gate/README.md)) |
| [Managed WebAssembly lab](demos/workload_gate/README.md) | Small WebAssembly programs in its own runtime: signed launch, child permissions, lease expiry, local data access and independently witnessed audit records. | Experimental |

They do not share permits or records.

## Core Invariants

For actions routed through the runtime, these hold whatever the prompt or the model does. [INVARIANTS.md](INVARIANTS.md) names the tests for each:

1. **Doubt means no:** Any engine fault, non-finite input, or unreadable system of record fails closed to `BLOCK`.
2. **One fixed order decides:** Precedence order is pinned in `spec/contracts/precedence-order.json`. A block is final.
3. **Single-use byte-level permits:** A bound `ALLOW` is a prerequisite for `POST /v1/authorize`, which issues a permit covering the exact wire bytes. Changing a single digit or payee trips the receiver gate.
4. **Atomic concurrency limits:** Daily limits and volume caps are claimed atomically on the server (`BEGIN IMMEDIATE`), stopping parallel smurfing attacks.
5. **A refused decide keeps nothing:** A block or hold gives back grant spend and transaction reservations claimed during evaluation.
6. **Facts from systems of record:** When configured, fact sources let rules check amounts and payees against the authoritative database.
7. **Independent verification:** The command below checks record integrity and chain continuity with standard Python. For signatures, supply the matching evidence and trusted keys with the optional dependencies. See [audit exports](docs/API-SURFACE.md#audit-surface) for scope and checkpoints.
   ```bash
   python tools/verify_records.py export.jsonl
   ```

***

## Security Architecture & Audit

- **Key Custody:** Supports raw seeds, AWS KMS (`awskms:`), GCP KMS (`gcpkms:`), and envelope-wrapped key custody.
- **OWASP Top 10 for LLM Applications 2025:** The main fit is LLM06, Excessive Agency, with partial coverage for actions routed through the runtime. The [mapping](docs/owasp-llm-top10-2025-coverage.md) lists all ten risks, including the ones not covered.
- **Post-Quantum Cryptography:** Hybrid Ed25519 + ML-DSA-65 signing implemented in native Rust via PyO3 (`rust/`, module `pv_runtime`).

For architectural maps and specifications, see [docs/architecture/DECISION-PATH.md](docs/architecture/DECISION-PATH.md) and [INVARIANTS.md](INVARIANTS.md).

## License

Everybody can read, change and test this code. Using it in production needs a paid licence from Pentaprime Solutions, Inc. [What is free, what is paid and what stays open](LICENSING.md); the [LICENSE](LICENSE) is the Business Source License 1.1. Version 0.7.0, the newest release, is still under Apache-2.0.
