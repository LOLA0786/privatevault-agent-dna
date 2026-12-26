# 4 · Vendor questionnaire and reviewer worksheet

Answer for the exact release and profile in scope. Never present a proposal as an existing entitlement. Use the [deployment](PACK-2-OPERATIONS.md), [release](PACK-2-RELEASE.md), [identity](PACK-3-IDENTITY.md) and [support](PACK-4-SUPPORT.md) records with this sheet.

| ID | Procurement question | Answer available today | Evidence or person who must close the gap |
|---|---|---|---|
| 01 | Who operates it? | Buyer self-hosts one organisation per deployment. No shared tenant isolation claim. | Deployment inventory and [readiness](../../docs/ENTERPRISE-READINESS.md) |
| 02 | What is the install time? | Automated local drill exists. A first-time unaided installation in under one hour is unverified. | Independent engineer's timer sheet |
| 03 | Is deployment available by digest? | Yes for v0.4.0, v0.5.0, v0.6.0, v0.6.1 and v0.6.2. v0.7.0 is prepared but not published. The approval desk has no image. | Release record and exact buyer image |
| 04 | Are signatures and SBOMs available? | v0.4.0 has a release workflow, signature and provenance evidence and a listed CycloneDX SBOM. v0.5.0, v0.6.0, v0.6.1 and v0.6.2 also have an image inventory and the image digest among their release files. | Release engineer verifies installed artifact |
| 05 | Is the build reproducible? | Dependency locks and pinned build inputs exist. No bit-for-bit claim. | [Image checker](../image/check.py) |
| 06 | What scale is proven? | Small measurements only: one process with its log in RAM, one worker on SQLite, and two processes with PostgreSQL on one 2-vCPU machine. None shows capacity. Kubernetes resource values are starting points. | [Two processes](../../docs/benchmarks/MULTI-INSTANCE.md) and [one worker](../../docs/benchmarks.md). Capacity test under buyer load outstanding |
| 07 | Are HA, RPO and RTO guaranteed? | No. PostgreSQL supports shared state. Neither managed failover nor contractual recovery targets have been validated. | Platform owner and recovery drill |
| 08 | Is offline operation supported? | A local file-key trial works with loopback. Full air-gap validation, mirror and external integrations remain deployment-specific. | Egress and transfer checks in Pack 2 |
| 09 | How are backups proven? | Signed manifest when a signer is supplied, independent public pin, table fingerprints, new target and decision-chain verification. Older snapshots require reconciliation. | [Runbook](../../docs/operations/BACKUP.md) |
| 10 | Does rollback revert the database? | No. Test compatibility or use controlled recovery with a mint cutoff and revocation reconciliation. | Upgrade owner and signed rehearsal |
| 11 | Which KMSs work? | AWS and GCP signing backends. No tested in-cluster KMS evidence. Vault Transit can wrap a stored seed but does not sign. No Azure Key Vault or PKCS#11. | Signing adapter, cloud configuration and smoke record |
| 12 | Are there access controls? | Hashed API keys have scopes. `full` decides, `audit` only reads, and four narrow scopes each open one feature. Per-agent grants and signed quorum rules are available. | [Key registry](../../agent_dna/apikeys.py) and approval policy |
| 13 | Is SSO available? | OIDC pilot on a dedicated approval page, on one SQLite host or several replicas on PostgreSQL. Tested locally only. No live provider acceptance, no Kubernetes run, no SAML. Stock console remains separate. | Buyer IT acceptance in Pack 3 |
| 14 | Does quorum count people? | Stock rules distinguish principals. Pilot requires independently maintained person mappings. | Identity owner validates aliases and conflicting assignments |
| 15 | Is MFA required? | Enforce at IdP. Pilot checks authentication freshness for protected confirmations. | IT provides MFA policy and step-up evidence |
| 16 | How fast is deactivation? | Pilot invalidates authority on every replica when it answers the provisioning request. Delivery latency and previously issued authority require separate treatment. | Record remote change, local acknowledgement and attempted approval |
| 17 | Can audit users modify decisions? | Audit-only key and portal role have separate read paths. The portal auditor cannot approve. | Role tests and application routes |
| 18 | Can we export logs? | Signed pull export plus ECS NDJSON or CEF transformation. Pilot adds separate signed identity evidence. No push connector. | [SIEM converter](../../tools/siem_export.py) and sample verification |
| 19 | Is sensitive information stored? | Yes. Parameters, identities, records and backups may contain sensitive data. | Buyer completes data register in Pack 4 |
| 20 | Are storage encryption and retention automatic? | Buyer must configure infrastructure controls, retention and disposal. No universal built-in guarantee. | Storage and privacy owners |
| 21 | Are data residency and Indian compliance guaranteed? | No. Validate legal applicability, time synchronisation, logs, reporting and hosting separately. | Buyer and vendor legal reviewers |
| 22 | Who are the subprocessors? | Register unverified. Buyer-selected and vendor-operated services must be assessed separately. | **Hold** until provider list and contracts are reviewed |
| 23 | Can support access production? | No access is needed for the local drill. Any customer access requires separate approval and logging. | Confirm deployment and contract |
| 24 | Where do we report security issues? | security@privatevault.ai with a published 72-hour acknowledgement aim. | [Security policy](../../SECURITY.md) |
| 25 | Is 24×7 support or an uptime SLA included? | No such commitment is established. No support terms are published. | **Hold** for signed service schedule and escalation contact |
| 26 | Which versions get security fixes? | No version support policy is published. | **Hold** for release support matrix |
| 27 | What incident notice is guaranteed? | Verify applicable law and the executed contract. No incident notice terms are published. | Legal and incident leads |
| 28 | Is there a SOC 2 report or ISO 27001 certification? | No. Both recorded as not started. Control mapping only. | [Non-claims](../../docs/WHAT-WE-DO-NOT-CLAIM.md) |
| 29 | Can you supply an external penetration test? | No completed assessment is evidenced. Readiness register says not started. | Security lead confirms status |
| 30 | Can data be deleted on exit? | Operator-led process across all copies subject to retention and legal holds. No universal record-deletion guarantee. | Signed inventory, backup expiry and deletion record |

## Independent review form

| Field | Reviewer entry |
|---|---|
| Reviewer, date, vendor entity and buyer | Pending |
| Tag, digest, deployment profile and contractual schedule | Pending |
| IDs answered solely from approved material | Pending |
| IDs needing a call, contradictory wording or missing proof | Pending |
| Exception, owner, due date and retest result for each gap | Pending |
| Decision and sign-off | Held pending independent review |

Give the reviewer only the approved packs, contract, exact release record and buyer questionnaire. Require an evidence reference for each answer. Mark every unsupported yes, stale tag, conflicting term or unapproved commitment as a failure. Record truthful negative answers separately from missing evidence. Pass when the reviewer can complete the buyer's questionnaire without a call and the responsible owners have signed every contractual answer. This worksheet has not been signed by an independent reviewer.
