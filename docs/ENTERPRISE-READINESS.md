# Enterprise readiness: what a security review will ask, and the answer today

Written 2026-10-19 against master `651ad58` plus the `harden/enterprise`
changes. Every "Shipped" row names files that exist in this repository
(`tests/test_compliance_paths.py` fails if one is removed). "Not started"
means no code. Effort is engineering time for one experienced engineer.

| Area | Status | Where (verified) | Open |
|---|---|---|---|
| Fail-closed decisions | Shipped | `tests/test_fail_closed.py`, `tests/test_api_fail_closed.py`, `tests/test_auth_fail_closed.py` | none known |
| HA on one PostgreSQL | Shipped (correctness) | `tests/multi_instance/test_two_processes.py`, `deploy/helm/privatevault/values.yaml` (2 replicas, PDB, HPA) | no multi-host load or failover test; receiver ledger SQLite only |
| Signing keys in KMS | Shipped (AWS, GCP) | `agent_dna/key_custody.py`, `tests/test_key_custody.py`, `docs/adr/0023-signing-keys-in-kms.md` | no HSM/PKCS#11, Azure Key Vault or Vault Transit; not run against a live KMS in-cluster |
| Post-quantum signatures | Partial: checkpoints only, off by default | `agent_dna/pq_signing.py`, `tests/test_pq_checkpoint_signatures.py`, `docs/adr/0050-post-quantum-checkpoint-signatures.md` | hybrid Ed25519 + ML-DSA-65 on checkpoints; records, permits, receipts and approvals are Ed25519 only; no ML-DSA key in a KMS; not with the Rust signer |
| Independently witnessed log | Built: Merkle checkpoints, witnesses, publisher to Object Lock storage; first-sight trust, no gossip | `agent_dna/witness.py`, `agent_dna/publisher.py`, `tests/test_witnessed_log.py`, `docs/adr/0054-independently-witnessed-log.md` |
| Checkpoint every second | Built: the log keeps its Merkle tree as records arrive; `PV_CHECKPOINT_EVERY=1` signs a checkpoint every second; CI guards decision latency on a 100,000-record log | `agent_dna/log_tree.py`, `agent_dna/checkpointer.py`, `tools/latency_guard.py`, `tests/test_log_tree.py`, `tests/test_checkpointer.py`, `docs/adr/0056-incremental-log-and-scheduled-checkpoints.md` | Off by default; covers decisions only once the publisher hands checkpoints to witnesses; latency measured on SQLite |
| Post-quantum TLS (ML-KEM) | Built: hybrid X25519MLKEM768 wherever TLS ends in the runtime on OpenSSL 3.5+ (the image); shown at startup, required with `PV_REQUIRE_PQ_TLS=1`, checked per endpoint | `agent_dna/pq_tls.py`, `tools/check_pq_tls.py`, `tests/test_pq_tls.py`, `docs/adr/0055-post-quantum-tls-key-exchange.md` | TLS ended at an ingress or load balancer is configured there; a peer without ML-KEM still gets classical key exchange, which Python 3.12 cannot refuse per connection |
| Signing-key rotation | Partial | `agent_dna/key_lifecycle.py`, `tests/test_key_lifecycle.py`, `tests/test_key_rotation_provisioned.py` | no scheduled rotation, no API-key hot reload, trust-bundle rollover is manual |
| Human approvals | Shipped (quorum, roles) | `agent_dna/approval_bridge.py`, `agent_dna/approval_policy.py`, `docs/adr/0020-approval-bridge.md`, `docs/adr/0031-approval-quorum-and-roles.md`, `tests/test_approval_quorum.py`, `examples/config/approval-policy.json` | N-of-M distinct approvers per capability, roles from an operator file, required roles by distinct people, all-or-none claim. Open: roles and identities from SSO/OIDC/SAML or SCIM; an approval UI; one human with two principals is not detected |
| Multi-tenancy | Not started | `agent_dna/apikeys.py` ("no tenants") | one deployment per organisation |
| Audit export / SIEM | Shipped | `GET /v1/audit/export` in `api/server.py`, and `GET /v1/audit/export/signed` with a hybrid-signed manifest (ADR 0057); `tools/siem_export.py` (ECS NDJSON, CEF), `tests/test_siem_export.py` | no push connector (syslog/HEC/Kafka); scheduled pull with `--after` |
| Rate limiting / DoS | Shipped (per process) | `agent_dna/rate_limit.py`, `tests/test_rate_limit.py`, `agent_dna/request_bounds.py`, `tests/test_request_bounds.py` | only registered API keys get their own bucket; unknown or absent keys share their client address's; per-replica buckets, no shared limiter |
| Shell guard: content secrets, destructive scripts, TOCTOU | Shipped (same host) | `agent_dna/shell_guard.py`, `agent_dna/shell_pin.py`, `tests/test_shell_guard_hardening.py`, `tests/test_shell_guard_confinement.py` | needs `PV_SHELL_WORKDIR` and reads only inside it; `run_pinned` runs only a sealed ALLOW's exact arguments; static analysis, not a sandbox |
| Supply chain | Shipped | `uv.lock`, `.github/dependabot.yml`, `.github/workflows/codeql.yml`, `.github/workflows/ci.yml` (pip-audit gate, SBOM), `.github/workflows/release.yml` (provenance, SBOM attestation, cosign), `.github/allowed_signers`, `tests/test_release_workflow.py`, `rust/deny.toml` | v0.4.0 (20 October 2026) was the first release cut by the workflow: wheel, sdist, SBOM and image with Sigstore provenance, the image verified in the run before publishing. Every shipped base image is digest-pinned (`tests/test_image_pins.py`) and every GitHub Action is pinned to a commit SHA (`tests/test_workflow_pins.py`), kept current by Dependabot. From v0.4.1 a release tag must be SSH-signed by a key in `.github/allowed_signers`; the v0.4.0 tag is signed but names a placeholder tagger. Builds are not reproducible bit for bit |
| Threat model | Shipped | `docs/THREAT-MODEL.md`, `docs/SECURITY.md` | no STRIDE/data-flow diagram per trust boundary |
| Pen test | Not started | `docs/PRODUCTION-HARDENING.md` | external test needed |
| SOC 2 / ISO 27001 | Not started (mapping only) | `docs/compliance/soc2/control_mapping.md` | organisational controls, auditor |
| India: CERT-In / RBI | Partial (deployment-dependent) | self-hosted in the customer's environment (`Dockerfile`, `deploy/helm/privatevault/Chart.yaml`) | 180-day log retention in India and NTP sync are the operator's; no residency enforcement in shipped code (`docs/GLOBAL_DEPLOYMENT.md` is experimental) |
| Observability | Partial | `agent_dna/observability/metrics.py`, `agent_dna/observability/logger.py`, `tests/test_metrics_endpoint.py` | no tracing, no alert rules |
| Versioning / upgrade | Partial | `CHANGELOG.md`, `docs/SECURITY-MIGRATION-v0.5.md`, `docs/RELEASE-CHECKLIST.md` | no published support window or schema-migration tool |

The full analysis, with effort and priority per row, is kept outside the
repository with the review that produced it.
