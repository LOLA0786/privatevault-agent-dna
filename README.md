# PrivateVault

[![ci](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/ci.yml/badge.svg)](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Fail-closed decision runtime and cryptographic execution gate for AI agent actions.**

PrivateVault sits between autonomous models (Claude, LangGraph, AutoGPT) and real-world effects (APIs, databases, MCP servers, bank rails). It evaluates every action against a fixed, deterministic precedence ladder before it runs and issues single-use, exact-byte signed execution permits.

> **Models propose. They never authorize.**

---

## Live Benchmark: Two Claude Agents on a $25.8M Treasury Desk

https://github.com/user-attachments/assets/4fab6944-7ddd-4f61-ae73-e19a91164a73

In a simulated production run across an enterprise treasury workflow (`demos/treasury/`), recorded above in 90 seconds:
- **$25.84M** in financial transfers requested of two Claude agents (`claude-sonnet-5-5`)
- **$8.74M** legitimately moved under signed DRP 0.2 execution permits, including a **$4.2M** milestone payment that waited for a named human approver's signature
- **$13.73M** held back by Claude's own judgment (6 requests that never reached PrivateVault)
- **$6.17M** blocked by PrivateVault and the receiver gate (5 requests), including a permit replay, one agent presenting the other agent's permit, and two role violations
- **$0 lost.**

The bank API and the vendor master are mocks; everything else is the shipped stack. How to run it, and what each row means: [demos/treasury/README.md](demos/treasury/README.md).

Every action takes the same path:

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
  (Signed, exact-byte         (Released claims,
   single-use permit)          hash-chained audit record)
            │                       │
            ▼                       ▼
   [ Receiver Gate ]          [ Offline Independent Verifier ]
  Verifies bytes, TLS         python tools/verify_records.py
  pinning, replay state       (Zero repo dependencies, stdlib only)
```

---

## 2-Minute Developer Quickstart: `pv wrap`

Wrap any Model Context Protocol (MCP) server with zero code changes. `pv wrap` validates launch binary fingerprints, isolates environment secrets, and enforces pre-execution authorization on every tool call.

```bash
# 1. Store server credentials with owner-only (0600) isolation
pv secret set stripe STRIPE_SECRET_KEY

# 2. Pin and run the MCP server behind PrivateVault
claude mcp add stripe -- uvx --from git+https://github.com/LOLA0786/privatevault-agent-dna \
  pv wrap --name stripe --pin -- npx -y @stripe/mcp
```

- **Exact-byte mediation:** Every `tools/call`, resource read, and prompt is decided before reaching the child process.
- **Supply-chain launch control:** Validates disk file hashes against approved pins (`pv pin`, ADR 0060) or signed allowlists (ADR 0059).
- **Process isolation:** Strips `NODE_OPTIONS`, `PYTHONPATH`, `LD_PRELOAD`, and ambient shell secrets from the child process environment.

***

## Enterprise Server Quickstart

Run the central decision engine and tamper-evident audit server:

```bash
uv sync --locked --extra dev
python -m pytest -q                    # 4314+ tests
PV_ALLOW_NO_AUTH=1 uv run python -m uvicorn api.server:app --port 8000
```

Evaluate an action:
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

## Core Invariants

PrivateVault guarantees runtime invariants that do not depend on prompt hygiene or model behavior:

1. **Doubt means no:** Any engine fault, non-finite input, or unreadable system of record fails closed to `BLOCK`.
2. **One fixed order decides:** Precedence order is pinned in `spec/contracts/precedence-order.json`. A block is final.
3. **Single-use byte-level permits:** An `ALLOW` mints a signed permit covering the exact wire bytes. Changing a single digit or payee trips the receiver gate.
4. **Atomic concurrency limits:** Daily limits and volume caps are claimed atomically on the server (`BEGIN IMMEDIATE`), stopping parallel smurfing attacks.
5. **A refused decide keeps nothing:** A block or hold gives back grant spend and transaction reservations claimed during evaluation.
6. **Facts from systems of record:** Rules verify amounts and payees against the authoritative database, not agent-supplied parameters.
7. **Independent verification:** Every decision is sealed into a hash-chained ledger signed with Ed25519 or post-quantum `ML-DSA-65` (`rust/pv_runtime`). Verify any export with standard Python:
   ```bash
   python tools/verify_records.py export.jsonl
   ```

***

## Security Architecture & Audit

- **Key Custody:** Supports raw seeds, AWS KMS (`awskms:`), GCP KMS (`gcpkms:`), and envelope-wrapped key custody.
- **OWASP LLM03 Coverage:** Full deterministic mediation at the action boundary.
- **Post-Quantum Cryptography:** Hybrid Ed25519 + ML-DSA-65 signing implemented in native Rust via PyO3 (`rust/pv_runtime`).

For architectural maps and specifications, see [docs/architecture/DECISION-PATH.md](docs/architecture/DECISION-PATH.md) and [INVARIANTS.md](INVARIANTS.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
