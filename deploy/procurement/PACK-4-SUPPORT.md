# 4 · Incident handling and data responsibilities

No support terms are published: no coverage hours, response times, uptime
commitment or version support window. Nothing here changes an existing
contract. The buyer operates the service and its infrastructure. For a critical
function the buyer must have immediate authority to stop execution
independently.

**Security reports.** Email [security@privatevault.ai](mailto:security@privatevault.ai) privately. The published acknowledgement aim is 72 hours under [SECURITY.md](../../SECURITY.md). Keep vulnerability reports separate from ordinary tickets.

## Incident procedure

1. **Contain immediately.** The operator pauses the affected workflow, isolates the implicated credentials and preserves logs, policy revisions and affected decision IDs. Keep blocked and uncertain actions on hold. Do not retry an ambiguous financial effect without reconciliation.
2. **Acknowledge and classify.** Record discovery, intake and acknowledgement in UTC and IST, incident ID, service version and digest, scope, customer contact, owner and next update. Never request secrets or raw payloads over chat. Separate infrastructure outages from application errors.
3. **Notify.** The incident lead and customer legal contact assess affected data, regulator and contract clocks immediately. Follow binding obligations regardless of support hours. Notify the customer before any public statement that identifies them where lawful. Name no customer without authority.
4. **Recover.** Agree a safe workaround and recovery owner. Verify controls on a copy, reconcile outstanding side effects and obtain operator sign-off before reopening. Preserve evidence of each action. Follow [rollback](PACK-2-OPERATIONS.md) and [identity quarantine](PACK-3-IDENTITY.md).
5. **Review.** Write a cause and corrective-action note after containment. If the investigation is incomplete, issue an interim note with the next review date. Record the timeline, impact, evidence quality, remediation owner, regression test and due date.

## Data register and deletion procedure

| Data | Location and purpose | Required controls |
|---|---|---|
| Decisions, action arguments, identifiers, lineage, grants and spend, approvals, claims, permits, revocations, receipts | Buyer runtime ledger, exports and backups. Fields depend on enabled features and receiver deployment. | Minimise parameters at source. Exclude secrets. Restrict export permissions, encrypt volumes and backups, log access and keep public verification keys separately. |
| SCIM IDs, names, permitted attributes, group membership, issuer, subject, workforce IDs, principal mapping, authentication times and approval events | Optional pilot database and operator config. Review queue includes action parameters. | Protect config and state. Bind identities under dual review. Use expiry, session revocation, signed exports and separate identity recovery. |
| Hashed session identifiers, CSRF values, one-time login state, PKCE verifier and temporary nonces | Pilot identity database, SQLite or PostgreSQL. The browser holds secure cookies. | Expiry limits usability. Expiry is separate from storage erasure. Protect snapshots and exclude these values from tickets and web logs. |
| Signing material, SCIM bearer, client secret and API keys | Buyer-controlled files, supported signing backend or secret manager. | Separate roles and keys, rotate after compromise, preserve old public pins. Never share private keys with support. |
| Agent names, decision counts and hashes in signed checkpoints | Sent to witnesses and, if checkpoint exchange is on, to each organisation that holds a `peers:exchange` key. | Off by default for other organisations. Agree in writing what they may keep before issuing a key. |
| Guards' findings: a hash and the last four digits of a bank account, agent names, times | Buyer runtime ledger, only with `PV_GUARDS_FILE`. | A hash of an account number can be guessed by trying all of them: protect it like the number. What a guard itself reads, such as a mailbox, stays with the guard and needs its own row. |
| Bill IDs, the decision and the permit of each, times, and the receiver's receipt that freed one | Buyer runtime ledger, only with `PV_BILL_BOOK_FILE` or `PV_TOTAL_BOOK_FILE`. With the second also the amount of each part of an order, a trip or a loan. The receiver's ledger has digests of bills. | No account in these tables. A row whose bill has a permit is what stops a second payment, at the server and at the receiver: do not delete it to save space. |
| What each role has signed about an order or a bill: its ID, an amount, one line of text, who signed it and who brought it | Buyer runtime ledger, only with `PV_STATEMENTS_FILE`, and the ledger of a receiver that has that file. A decision that used one has a copy of these fields in its record. | Old ones can go when their orders are closed. Deleting the newest one of an order that is still open makes the one before it count again. |
| Support contact data and redacted incident extracts | Only through buyer-approved support channels. Retention and region to be agreed with the buyer. | Minimise and authorise transfer, track recipients and deletion dates. No blanket access to runtime data. |

Before onboarding, the buyer and privacy owner must record purpose, categories, regions, access roles, retention, backup expiry, legal holds, deletion and evidence owner for each row. No automatic buyer-specific retention policy, universal field-level erasure, forced data residency or application-wide encryption-at-rest guarantee is provided. Retention of append-only evidence must be reconciled with applicable obligations.

**Offboarding.** Stop new writes and processing. Inventory runtime databases, receiver stores, identity state, mounted volumes, snapshots, replicas, exports, SIEM copies and ticket attachments. Obtain lawful retention instructions. Export required evidence and independently verify it before deleting anything. Revoke credentials and remote access. After authorisation, delete controlled copies or expire them under policy, track immutable backups to expiry and verify restoration cannot revive deleted access. Record any retained material, basis, owner, final disposal date and signed closure. Dropping a deployment alone is insufficient.

## Service providers and India deployment

The base local profile can run in buyer infrastructure. Do not assert that the company has no subprocessors. Buyer-selected cloud, KMS, identity and log services require a role and data-flow assessment. Vendor-operated email, ticketing, status, shared chat, support storage, analytics and remote support arrangements require a verified provider register. No provider register is published.

| Function | Data that could leave the buyer | Before use |
|---|---|---|
| Support email, ticketing and escalation | Contact details and redacted case data | Confirm legal vendor, processing countries, retention, DPA, transfer mechanism and deletion path. |
| Shared Slack channel | Membership, messages and files | Optional. Confirm workspace owner, processor terms, guest access, retention and customer consent. |
| Status and maintenance notices | Email addresses, operational updates | Determine whether email alone suffices. No hosted public status service claimed. |
| Remote assistance and diagnostics | Screen content, logs or files | Not offered by default. Require per-session permission, access logging and a deletion owner. |

**India review.** For in-scope entities the [CERT-In directions](https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf) address clock synchronisation, secure rolling 180-day logs, location and reporting of listed incidents within six hours of noticing or being informed. The [official FAQ](https://www.cert-in.org.in/PDF/FAQs_on_CyberSecurityDirections_May2022.pdf) qualifies log-location handling. Confirm applicability, financial-record rules, time-source exceptions and sector requirements with counsel. For a conservative India pilot, retain protected logs in India, document the NIC/NPL time source or permitted traceability, appoint a contact, drill reporting and preserve access to required logs. The operator configures these controls. Each party must assess its own legal duties. Support hours never postpone notification deadlines.

## Assurance status

The [readiness register](../../docs/ENTERPRISE-READINESS.md) lists control mapping only. SOC 2 examination, ISO/IEC 27001 certification and independent penetration testing are recorded as **not started**. Engineering tests cannot substitute for these activities.
