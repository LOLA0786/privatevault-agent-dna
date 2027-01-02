# Documentation

Start with the [architecture overview](architecture/README.md). Every
document in `docs/` is listed below with its status;
`test_every_doc_is_indexed` fails if one is added without a row here.

**Status** means:

- **current**: describes the code as it is; code references are checked by
  tests where marked "checked";
- **reference**: stable background, mapping or method; read with the
  current pages;
- **historical**: a point-in-time record (a brief, a pre-change map, a
  proposal); kept for the reasoning, not as a description of today;
- **experimental**: describes code in `experimental/`, which does not ship.

Separation holds only for covered flows where enforcement is enabled and
verified.

## Start here, by role

| You are | Read, in order |
|---|---|
| New engineer | [ONBOARDING.md](ONBOARDING.md), [../INVARIANTS.md](../INVARIANTS.md), [architecture/README.md](architecture/README.md), [architecture/DECISION-PATH.md](architecture/DECISION-PATH.md), [architecture/REPO-MAP.md](architecture/REPO-MAP.md), [architecture/DEPENDENCIES.md](architecture/DEPENDENCIES.md), [adr/README.md](adr/README.md) |
| Integrating an agent | [architecture/FLOWS.md](architecture/FLOWS.md), [HARNESS_INTEGRATION.md](HARNESS_INTEGRATION.md), [integration-patterns/enforcement-middleware.md](integration-patterns/enforcement-middleware.md), [API-SURFACE.md](API-SURFACE.md) |
| Operating a deployment | [architecture/DEPLOYMENT.md](architecture/DEPLOYMENT.md), [architecture/DATA.md](architecture/DATA.md), [operations/BACKUP.md](operations/BACKUP.md), [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md) |
| Security reviewer | [architecture/TRUST-AND-KEYS.md](architecture/TRUST-AND-KEYS.md), [SECURITY.md](SECURITY.md), [THREAT-MODEL.md](THREAT-MODEL.md), [WHAT-WE-DO-NOT-CLAIM.md](WHAT-WE-DO-NOT-CLAIM.md), [PRODUCTION-HARDENING.md](PRODUCTION-HARDENING.md) |
| Auditor or risk team | [WHAT-WE-DO-NOT-CLAIM.md](WHAT-WE-DO-NOT-CLAIM.md), [compliance/soc2/control_mapping.md](compliance/soc2/control_mapping.md), [AGENTIC-TRUST-CONTROLS-MAPPING.md](AGENTIC-TRUST-CONTROLS-MAPPING.md), [owasp-llm-top10-2025-coverage.md](owasp-llm-top10-2025-coverage.md) |
| Evaluating or piloting | [EVALUATE.md](EVALUATE.md), [../LICENSING.md](../LICENSING.md), [PILOT-SCOPE.md](PILOT-SCOPE.md), [pilot/CAMPFIRE-BLACKBOX.md](pilot/CAMPFIRE-BLACKBOX.md) |

## Architecture

| Document | Status | What it covers |
|---|---|---|
| [architecture/README.md](architecture/README.md) | current, checked | Overview: system context, the parts that run, layers |
| [architecture/REPO-MAP.md](architecture/REPO-MAP.md) | current, checked | Every top-level directory and whether it ships |
| [architecture/FLOWS.md](architecture/FLOWS.md) | current, checked | Sequence diagrams for every flow, and every HTTP route |
| [architecture/DATA.md](architecture/DATA.md) | current, checked | Every ledger table, its writers and readers |
| [architecture/TRUST-AND-KEYS.md](architecture/TRUST-AND-KEYS.md) | current, checked | Every key, what it signs, who verifies it |
| [architecture/DEPLOYMENT.md](architecture/DEPLOYMENT.md) | current, checked | Deployment shapes, Kubernetes, multi-instance, receiver side |
| [architecture/DEPENDENCIES.md](architecture/DEPENDENCIES.md) | current, generated | Who depends on whom, module by module, in layers |
| [architecture/MAP.md](architecture/MAP.md) | current, generated | Directory-level import graph |
| [architecture/DECISION-PATH.md](architecture/DECISION-PATH.md) | current, checked | One decision end to end, precedence ladder, trust boundaries |
| [adr/README.md](adr/README.md) | current | Architecture decision records 0001 to 0023 |

## Security and claims

| Document | Status | What it covers |
|---|---|---|
| [WHAT-WE-DO-NOT-CLAIM.md](WHAT-WE-DO-NOT-CLAIM.md) | current | The limits of every claim |
| [PYPI.md](PYPI.md) | current, checked | The page of the `privatevault` package on PyPI |
| [AAT02-VECTORS.md](AAT02-VECTORS.md) | current | pv-delegation/2 as AAT -02 conformance vectors: coverage, the depth-counting difference, what is not covered |
| [SECURITY.md](SECURITY.md) | current | Security model |
| [THREAT-MODEL.md](THREAT-MODEL.md) | reference | Threats indexed by attack, with the test for each |
| [releases/v0.7.0.md](releases/v0.7.0.md) | reference | Release notes for v0.7.0: `pip install privatevault`, and a server from the package alone |
| [releases/v0.6.2.md](releases/v0.6.2.md) | reference | Release notes for v0.6.2: approved addresses open on Cilium, and Jobs are made with the new version |
| [releases/v0.6.1.md](releases/v0.6.1.md) | reference | Release notes for v0.6.1: no false alarm at the gate's install, and a check for cloud clusters |
| [releases/v0.6.0.md](releases/v0.6.0.md) | reference | Release notes for v0.6.0: the workload gate, upgrade steps and limits |
| [releases/v0.5.0.md](releases/v0.5.0.md) | reference | Release notes for v0.5.0: changes, upgrade steps and limits |
| [SECURITY-MIGRATION-v0.5.md](SECURITY-MIGRATION-v0.5.md) | reference | Migration notes for DRP 0.2 mintable decisions |
| [PRODUCTION-HARDENING.md](PRODUCTION-HARDENING.md) | reference | Hardening capabilities, each marked shipped, scoped or not started |
| [ENTERPRISE-READINESS.md](ENTERPRISE-READINESS.md) | reference | Enterprise security-review checklist: status per area with verified file paths |
| [owasp-llm-top10-2025-coverage.md](owasp-llm-top10-2025-coverage.md) | reference | OWASP Top 10 for LLM Applications 2025: coverage, evidence and limits for each risk |
| [AGENTIC-TRUST-CONTROLS-MAPPING.md](AGENTIC-TRUST-CONTROLS-MAPPING.md) | reference | Agentic trust controls mapped to the code |
| [MULTI-AGENT-SECURITY.md](MULTI-AGENT-SECURITY.md) | current | Multi-Agent Security Layer: delegation that only shrinks, voter independence, single-use quorums across replicas, mutual checkpoints, and what each does not cover |
| [DECOYS.md](DECOYS.md) | current | Decoys on the agent's path (ADR 0068): planting values the bank owns so they cannot be filtered out, each event and its response, which paths enforce it, how quickly (measured), what the agent is told, quiet rules, sightings, the payout simulator, incidents and the report draft for review, a leaked decoy key, and the limits |
| [GUARDS.md](GUARDS.md) | current | Guards (ADR 0078): programs that watch and report. Setting one up, what a finding does, approving and clearing, and limits |
| [BILLS.md](BILLS.md) | current | One bill is paid once (ADR 0082, steps 1 and 2): the bill book the server asks, one attempt for each bill over all routes, what frees it, and limits. Not for real payments yet |
| [STATEMENTS.md](STATEMENTS.md) | current | A payment waits until each role has signed how much may be paid (ADR 0085, steps 4 and 5): who is in a role, how stores says it, how another company does and takes it back, what counts and until when, and limits. Not for real payments yet |
| [GUESTS.md](GUESTS.md) | current | Agents of other companies at your gate (ADR 0087, step 1): what each may order, until when, what may happen once, how to try it, what a guest hears, and limits. Not for payments |
| [TOTALS.md](TOTALS.md) | current | All payments for one order, trip or loan together stay within its total (ADR 0085, step 3): what the ledger is asked, what counts and until when, and limits. Not for real payments yet |
| [DATA-GATE.md](DATA-GATE.md) | current | The gate beside a customer database (ADR 0080): which fields go to whom, the count, the one no, who has what about whom, and limits |
| [MEMORY.md](MEMORY.md) | current | What agents remember (ADR 0079): one owner for each entry, a person's approval, who wrote what, and limits |
| [compliance/soc2/control_mapping.md](compliance/soc2/control_mapping.md) | reference | SOC 2 control mapping |
| [findings/PHASE1-FOLLOW-UPS.md](findings/PHASE1-FOLLOW-UPS.md) | current | Open follow-ups from Phase 1 |
| [findings/EXTERNAL-REVIEW-2026-11-10.md](findings/EXTERNAL-REVIEW-2026-11-10.md) | reference | External review: what was reproduced from a clean clone, and three portability fixes |
| [findings/ADVERSARIAL-REVIEW-2026-11-10.md](findings/ADVERSARIAL-REVIEW-2026-11-10.md) | current | Adversarial review of the enforcement core, verifier and consensus: ten findings, their status and the tests that pin each fix |

## Integrating and operating

| Document | Status | What it covers |
|---|---|---|
| [WORKLOAD-GATE.md](WORKLOAD-GATE.md) | current | The receiver inside a Kubernetes cluster: Jobs start with a permit, end with it and reach only the addresses in it; settings and limits |
| [ENTERPRISE-PERMIT-DEMO.md](ENTERPRISE-PERMIT-DEMO.md) | current demo | Cross-company delegation, signed receipts, replica races and offline audit |
| [API-SURFACE.md](API-SURFACE.md) | reference, incomplete | HTTP API detail; predates `/v1/authorize`, `/v1/revocations` and `/v1/flows`. The complete route list is in [architecture/FLOWS.md](architecture/FLOWS.md) |
| [HARNESS_INTEGRATION.md](HARNESS_INTEGRATION.md) | reference | Wiring an agent harness to PrivateVault |
| [integration-patterns/enforcement-middleware.md](integration-patterns/enforcement-middleware.md) | reference | The enforcement middleware pattern |
| [ENGINEERING-STANDARD.md](ENGINEERING-STANDARD.md) | reference | Standard every connector must meet |
| [POLICY-GATE.md](POLICY-GATE.md) | reference | Putting a control change through code review |
| [POLICY-REPLAY.md](POLICY-REPLAY.md) | reference | What policy replay retains, where, and how to turn it on |
| [DISCOVERY-LOOP.md](DISCOVERY-LOOP.md) | reference | Discovery loop |
| [LOOP-DISCOVERY.md](LOOP-DISCOVERY.md) | reference | Agent security loop discovery at the authority boundary |
| [VALIDATION-MATH.md](VALIDATION-MATH.md) | reference | pv-validation/1 mathematics |
| [operations/BACKUP.md](operations/BACKUP.md) | current | Backup, verify and restore runbook |
| [operations/purge-git-history.md](operations/purge-git-history.md) | current | How the owner rewrites history to drop the transactions extract and Rust build artifacts |
| [benchmarks.md](benchmarks.md) | current | One measured Locust run of `POST /v1/decide`, with and without hybrid records |
| [benchmarks/MULTI-INSTANCE.md](benchmarks/MULTI-INSTANCE.md) | current | Several instances on one PostgreSQL: what holds, measured |
| [good-first-issues.md](good-first-issues.md) | current | Small gaps in the code, each with a file to start from |
| [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md) | reference | Release steps |
| [VERSIONS.md](VERSIONS.md) | current | What the newest release has, and what is only in this repository so far |

## Evaluation and pilots

| Document | Status | What it covers |
|---|---|---|
| [EVALUATE.md](EVALUATE.md) | reference | Evaluating PrivateVault in one day |
| [PILOT-SCOPE.md](PILOT-SCOPE.md) | current | A pilot of four weeks on one payment route: scope, exercises, blanks to fill in and sign |
| [pilot/CAMPFIRE-BLACKBOX.md](pilot/CAMPFIRE-BLACKBOX.md) | reference | Black-box partner sandbox |
| [ROADMAP.md](ROADMAP.md) | current | Roadmap and known limitations |

## Experimental

| Document | Status | What it covers |
|---|---|---|
| [GLOBAL_DEPLOYMENT.md](GLOBAL_DEPLOYMENT.md) | experimental | Multi-region residency is not shipped |
| [NETWORK_EFFECTS.md](NETWORK_EFFECTS.md) | experimental | Cross-organization profiles are not shipped |

## Keeping the docs true

- Code references in the checked pages must resolve
  (`tests/test_architecture_doc.py`), and every file and test cited by the
  claim pages must exist (`tests/test_docs_structure.py`). That checks
  structure; whether a claim is still true is a human review, done again
  after every external review.
- Generated pages are regenerated, never edited:
  `python tools/archmap.py && python tools/depmap.py`; CI fails if they are
  stale.
- A new document gets a row here, in the right section, with its status.
  The one exception is the deletable lab experiment under `pilot/`, which
  the product must not reference (`tests/test_pilot_isolation.py`).
