# Repository map

Every top-level entry in the repository, what it is, and whether it ships.
`test_every_top_level_entry_is_mapped` fails if a tracked top-level
directory is missing from this page.

**Status** means:

- **ships**: in the Python package (`agent_dna*`, `api*`), the Docker image,
  the Helm chart, or a published package;
- **runs**: a tool, test or kit you run, not part of the package;
- **demo**: shows the product working, with scripted or real agents;
- **reference**: data, specs or docs;
- **quarantined**: research, excluded from the package and every claim.

## How the parts relate

```mermaid
flowchart TB
  subgraph product["Ships"]
    agent_dna["agent_dna/<br/>runtime core"]
    api["api/<br/>decision service"]
    rust["rust/<br/>pv_runtime wheel"]
    gate["privatevault-gate/<br/>npm"]
    helm["deploy/helm/"]
  end
  subgraph verify["Checks it"]
    tests["tests/"]
    tools["tools/<br/>verifiers, generators"]
    spec["spec/<br/>contracts, vectors"]
    proof["proof/"]
  end
  subgraph around["Uses it"]
    network["network/receiver_kit"]
    demos["demos/, agents/, examples/"]
    dashboard["dashboard/"]
    distributions["distributions/"]
    pilot["pilot/<br/>lab experiment"]
  end
  experimental["experimental/<br/>quarantined"]

  api --> agent_dna
  agent_dna -. "signer_bridge only" .-> rust
  helm --> api
  gate --> api
  tests --> agent_dna & api & spec
  tools -. "stdlib verifiers never import agent_dna" .-> spec
  network --> agent_dna
  demos --> api & agent_dna
  dashboard --> api
  proof --> agent_dna
  pilot --> network
  experimental --> agent_dna
```

## Core

| Path | Status | What it is |
|---|---|---|
| `agent_dna/` | ships | Runtime core: engine, records, recorder, signers, breaker, ledgers, connector, gateway, receiver gate, audit connector, backup. Module by module: [DEPENDENCIES.md](DEPENDENCIES.md) |
| `agent_dna/api/` | ships | FastAPI decision service, `agent_dna/api/server.py` |
| `api/` | checkout and image | The service's old name, `api.server`, for commands written before v0.7 |
| `rust/` | ships | `pv_runtime`: Rust mirror of the record format and signer, byte-for-byte equal to Python (ADR 0012) |
| `spec/` | reference | Wire contracts, JSON schemas and canonical test vectors (DRP records, execution, approval, authority) |
| `vectors/` | reference | Conformance vectors in other specifications' layouts: `aat02/` holds pv-delegation/2 in the AAT -02 suite's layout and the same scenarios as AAT -02 tokens (`tools/gen_aat02_vectors.py`, `tools/check_aat02_analogues.py`) |
| `tests/` | runs | The test suite; every claim names a test (ADR 0011) |
| `integrations/` | ships | Claude Code plugin (`claude-code/privatevault`): a PreToolUse hook that sends each tool call to `/v1/decide`, with a starter policy |
| `tools/` | runs | Stdlib-only verifiers, key and profile bootstrap, generators for the generated docs and pages, benchmarks, smoke tests |
| `scripts/` | runs | `scripts/purge-history.sh`: git-filter-repo rewrite the owner runs after review. It does not run in CI |
| `Dockerfile` | ships | API image (`agent_dna`, `api`, `tools`, `spec`) |
| `pyproject.toml`, `requirements.txt`, `uv.lock` | ships | Package metadata and pinned dependencies |

## Deployment and partner side

Deployment assets live under `deploy/`; the receiving side of the permit
network lives under `network/`.

| Path | Status | What it is |
|---|---|---|
| `deploy/helm/` | ships | Helm chart for Kubernetes, see [DEPLOYMENT.md](DEPLOYMENT.md) |
| `deploy/platform/` | demo | Console, nginx and Prometheus config for `docker-compose.platform.yml` |
| `deploy/partners/` | runs | Partner sandbox packs (black-box test kit) |
| `docker-compose.yml`, `docker-compose.platform.yml` | runs | Single-host and platform compose files |
| `network/` | ships | Receiver kit: the system-of-record side of the permit network (`network/receiver_kit`) |
| `privatevault-gate/` | ships | npm package: MCP gate for coding agents |
| `sdk/` | ships | `sdk/typescript`: send agent messages through PrivateVault and accept one only with its signed permit (ADR 0065); the Python side is `agent_dna/messages.py` |
| `distributions/` | ships | Standalone bundles: `pvscan` (read-only agent capability inventory) and a coding-agent evaluation harness |
| `dashboard/` | ships | Operator console: read-only web view of health, composition, blocked actions, divergence and chain state |

## Demonstrations and evidence

| Path | Status | What it is |
|---|---|---|
| `demos/` | demo | Agent checkout, live refund agent, enterprise treasury desk (real agents, real processes over HTTP), receiver lab (one remedy per case behind the receiver gate), environment gate (a permit for one environment opens only that one) |
| `agents/` | demo | Config-driven agent template where every action goes through decide, approval and authorize |
| `examples/` | demo | Demos of individual features, most of them one file; `examples/mcp_refund` is a small MCP server |
| `proof/` | demo | Before/after demonstrations that the binding stops an agent with valid credentials |
| `pilot/` | runs | Lab experiment: an independent system of record as counterparty for the exact-byte adapter. Deletable; nothing in the product depends on it (`tests/test_pilot_isolation.py`) |
| `benchmarks/` | runs | Live-agent session log, and the Locust harness for `POST /v1/decide` (`benchmarks/run_decision_load.py`) |
| `evaluation/` | runs | Adversarial and benchmark evaluation harness |
| `data/` | reference | AMLSim-shaped sample data used by examples. `transactions.csv` is not committed; `tools/generate_amlsim_sample.py` writes a synthetic stand-in |
| `profiles/` | reference | Sample grants and an agent profile |
| `end_to_end_coding_agents_demo.py`, `opa_decision_demo.py` | demo | Root-level demo scripts |
| `docs/generated/` | reference | Generated HTML pages (`tools/gen_architecture.py`, `tools/gen_scenarios.py`, `tools/gen_meeting_dashboard.py`) |

## Quarantined

| Path | Status | What it is |
|---|---|---|
| `experimental/` | quarantined | Research code. Not in the package, the image, or any compliance claim |

## Repository files

| Path | What it is |
|---|---|
| `README.md` | Product overview and quick start |
| `docs/architecture/DECISION-PATH.md` | One decision end to end, precedence ladder, trust boundaries |
| `INVARIANTS.md` | The promises that hold whatever model drives the agent, each with the tests that enforce it |
| `AGENTS.md`, `CONTRIBUTING.md` | How to work in this repository |
| `SECURITY.md`, `.well-known/` | Vulnerability reporting |
| `CHANGELOG.md` | What changed in each release |
| `LICENSE`, `LICENSING.md` | The licence, and what it means: what is free, what is paid, what stays open |
| `LICENSES/` | The Apache License 2.0, for the open parts and for what was published before |
| `THIRD_PARTY_NOTICES.md` | Code by others that the repository, the package or the image includes, with the notices its licences require |
| `.github/` | CI (`ci.yml`, `rust.yml`, `codeql.yml`, `policy-gate.yml`), Dependabot, PR template |
| `docs/` | Everything else: [../README.md](../README.md) |

Build output (the Rust target directory, `__pycache__`, egg-info) is never
committed; `test_no_build_output_is_tracked` checks it.
