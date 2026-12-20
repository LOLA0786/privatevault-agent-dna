# 4 · Support, incident handling and data responsibilities

**Internal draft for Chandan · 20 December 2026**
Proposals require staffing, contracting and privacy review. Nothing here changes an existing contract. Do not forward the draft as a service commitment.

## Terms for founder review

| Decision | Proposed pilot term | Before approval |
|---|---|---|
| Coverage | Monday to Friday, 10:00–19:00 IST (Asia/Kolkata). Email for pilots. Optional shared Slack for paid pilots. | Name the monitored address, primary and backup engineer, published holiday calendar and authorised customer contacts. Approve tools and retention. |
| Sev 1 | Incorrect admission, suspected unauthorised execution, or complete loss of a protected critical path. Human response within 4 covered hours. | Demonstrate escalation, containment and coverage. Exclude unattended live money movement pending an agreed out-of-hours plan. |
| Sev 2 | Material degradation with a safe workaround. Human response within 1 business day. | Confirm the workaround is safe and document an owner. |
| Sev 3 | Configuration help or non-blocking question. Human response within 2 business days. | Assign case owner. |
| Availability | Buyer operates the service and infrastructure. No hosted uptime percentage or service credit is offered by this draft. | Agree responsibilities for application defects, database, network, backup and recovery. |
| Maintenance | Proposed email notice 5 business days before a planned breaking change and changelog per release. | Agree urgent security exceptions, notice channel, affected versions and migration owner. |
| Version support | Proposed security fixes for latest patch in current and previous published minor lines. | Publish named eligible versions, support end dates, backport owner and funded testing plan before offering coverage. |

The proposed clock measures first substantive human response. One business day equals nine covered hours, two equal eighteen. The clock starts at receipt through the approved intake channel, counting only covered hours. A Sev 1 at 18:00 Friday would be due 13:00 Monday if both are working days. Acknowledgement does not guarantee remediation or restoration. No 24×7 on-call coverage is established. For a critical function the buyer must have immediate authority to stop execution independently.

**Security reports already have a public route.** Email [security@privatevault.ai](mailto:security@privatevault.ai) privately. The published acknowledgement aim is 72 hours under [SECURITY.md](../../SECURITY.md). Keep vulnerability reports separate from ordinary tickets. No support or status address has been approved for this draft.

## Incident procedure

1. **Contain immediately.** The operator pauses the affected workflow, isolates the implicated credentials and preserves logs, policy revisions and affected decision IDs. Keep blocked and uncertain actions on hold. Do not retry an ambiguous financial effect without reconciliation.
2. **Acknowledge and classify.** Record discovery, intake and acknowledgement in UTC and IST, incident ID, service version and digest, scope, customer contact, owner and next update. Never request secrets or raw payloads over chat. Separate infrastructure outages from application errors.
3. **Notify.** The incident lead and customer legal contact assess affected data, regulator and contract clocks immediately. Follow binding obligations regardless of support hours. Notify the customer before any public statement that identifies them where lawful. Name no customer without authority.
4. **Recover.** Agree a safe workaround and recovery owner. Verify controls on a copy, reconcile outstanding side effects and obtain operator sign-off before reopening. Preserve evidence of each action. Follow [rollback](PACK-2-OPERATIONS.md) and [identity quarantine](PACK-3-IDENTITY.md).
5. **Review.** Proposed written cause and corrective-action note within five business days of containment. If investigation is incomplete, issue an interim note with next review date. Record the timeline, impact, evidence quality, remediation owner, regression test and due date.

## Data register and deletion procedure

| Data | Location and purpose | Required controls |
|---|---|---|
| Decisions, action arguments, identifiers, lineage, grants and spend, approvals, claims, permits, revocations, receipts | Buyer runtime ledger, exports and backups. Fields depend on enabled features and receiver deployment. | Minimise parameters at source. Exclude secrets. Restrict export permissions, encrypt volumes and backups, log access and keep public verification keys separately. |
| SCIM IDs, names, permitted attributes, group membership, issuer, subject, workforce IDs, principal mapping, authentication times and approval events | Optional pilot database and operator config. Review queue includes action parameters. | Protect config and state. Bind identities under dual review. Use expiry, session revocation, signed exports and separate identity recovery. |
| Hashed session identifiers, CSRF values, one-time login state, PKCE verifier and temporary nonces | Pilot SQLite state. The browser holds secure cookies. | Expiry limits usability. Expiry is separate from storage erasure. Protect snapshots and exclude these values from tickets and web logs. |
| Signing material, SCIM bearer, client secret and API keys | Buyer-controlled files, supported signing backend or secret manager. | Separate roles and keys, rotate after compromise, preserve old public pins. Never share private keys with support. |
| Support contact data and redacted incident extracts | Only through buyer-approved support channels. Retention and region pending approval. | Minimise and authorise transfer, track recipients and deletion dates. No blanket access to runtime data. |

Before onboarding, the buyer and privacy owner must record purpose, categories, regions, access roles, retention, backup expiry, legal holds, deletion and evidence owner for each row. No automatic buyer-specific retention policy, universal field-level erasure, forced data residency or application-wide encryption-at-rest guarantee is provided. Retention of append-only evidence must be reconciled with applicable obligations.

**Offboarding.** Stop new writes and processing. Inventory runtime databases, receiver stores, identity state, mounted volumes, snapshots, replicas, exports, SIEM copies and ticket attachments. Obtain lawful retention instructions. Export required evidence and independently verify it before deleting anything. Revoke credentials and remote access. After authorisation, delete controlled copies or expire them under policy, track immutable backups to expiry and verify restoration cannot revive deleted access. Record any retained material, basis, owner, final disposal date and signed closure. Dropping a deployment alone is insufficient.

## Service providers and India deployment

The base local profile can run in buyer infrastructure. Do not assert that the company has no subprocessors. Buyer-selected cloud, KMS, identity and log services require a role and data-flow assessment. Vendor-operated email, ticketing, status, shared chat, support storage, analytics and remote support arrangements require a verified provider register. No contracts or provider inventory were supplied.

| Proposed function | Data that could leave the buyer | Status before publication |
|---|---|---|
| Support email, ticketing and escalation | Contact details and redacted case data | Confirm legal vendor, processing countries, retention, DPA, transfer mechanism and deletion path. |
| Shared Slack channel | Membership, messages and files | Optional. Confirm workspace owner, processor terms, guest access, retention and customer consent. |
| Status and maintenance notices | Email addresses, operational updates | Determine whether email alone suffices. No hosted public status service claimed. |
| Remote assistance and diagnostics | Screen content, logs or files | Disabled by default in this proposal. Require per-session permission, access logging and deletion owner. |

**India review.** For in-scope entities the [CERT-In directions](https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf) address clock synchronisation, secure rolling 180-day logs, location and reporting of listed incidents within six hours of noticing or being informed. The [official FAQ](https://www.cert-in.org.in/PDF/FAQs_on_CyberSecurityDirections_May2022.pdf) qualifies log-location handling. Confirm applicability, financial-record rules, time-source exceptions and sector requirements with counsel. For a conservative India pilot, retain protected logs in India, document the NIC/NPL time source or permitted traceability, appoint a contact, drill reporting and preserve access to required logs. The operator configures these controls. Each party must assess its own legal duties. Business-hour support does not postpone notification deadlines.

## Assurance milestones for approval

The [readiness register](../../docs/ENTERPRISE-READINESS.md) lists control mapping only. SOC 2 examination, ISO/IEC 27001 certification and independent penetration testing are recorded as **not started**. Reconfirm with management at every questionnaire date. Engineering tests cannot substitute for these activities.

| Internal target | Action and owner | Evidence needed |
|---|---|---|
| 27 Dec 2026 | Founder and support lead review hours, coverage, terms and provider inventory | Signed decision register and rota or recorded deferral |
| 3 Jan 2027 | Security lead scope external testing and map data flows | Written scope, budget decision, open risks and proposed assessor |
| 10 Jan 2027 | Engineering and customer IT perform recovery, access removal and incident tabletop | Redacted test evidence, owners and unresolved gaps |
| 17 Jan 2027 | Independent risk reviewer tests [questionnaire](PACK-4-QUESTIONNAIRE.md) against contract and evidence | Reviewer sign-off or explicit publication hold |

Dates are proposed review checkpoints. They do not promise audit completion, certification, an external report or a release.
