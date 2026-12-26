# 3 · Identity and human approval pilot

This source-only option adds a small approval dashboard at `/people/` to a secure runtime. It runs as one worker on SQLite, or as several replicas on PostgreSQL. It is excluded from the standard wheel, Docker image, Helm chart, React console and standalone MCP wrapper. Do not claim general SSO, SCIM conformance, SAML, organisation-wide RBAC or a certified IdP integration. No live tenant has passed acceptance. The replicas have run as local processes only, not on Kubernetes.

## What the pilot enforces

An operator policy decides which actions require approval. For those holds the original signed approval must **also** have a current human confirmation. Ordinary policy allows remain ordinary allows. Configure an explicit `require_approval` rule for every protected capability. Test a plain request without an approval first. If it succeeds, stop the rollout and correct policy.

| Role from an assigned SCIM group | Page and permissions |
|---|---|
| Maker | Submit one existing signed approval block for review. Cannot confirm it. |
| Checker | Inspect the signed request's action, parameters, principal, digest and expiry. Approve or decline only the block bound to that checker's principal. |
| Auditor | Download the signed combined export. Cannot submit or confirm. |
| Admin | Revoke one SCIM user's sessions and pending reviews. No implicit checker, export or policy-edit rights. |

A single person may have several IdP accounts. Bind each exact `(issuer, sub)` to an immutable local SCIM resource ID, an operator-verified stable workforce person ID and a distinct approval principal. Use the **same person ID for all aliases**. Neither two distinct subjects nor two email addresses establish that two people participated. The gate checks distinct mapped people across the set and excludes its recorded makers. The original bridge still checks requester identity strings and the signed authority chain. Mapping mistakes, collusion, shared credentials and an unrecorded person behind an agent remain risks.

## Start a local technical acceptance test

```bash
uv sync --locked --extra dev --extra pilot
.venv/bin/python -m pytest -q tests/test_procurement_pilot.py
```

This uses generated RSA tokens with a local stand-in for the IdP's HTTPS responses, the secure API lifespan, real signed approval blocks, HTTP test clients and signed exports. It uses SQLite. Set `TEST_DATABASE_URL` to a disposable PostgreSQL 16 server to repeat every desk test there, and add `tests/multi_instance/test_identity_replicas.py` for two replicas. The two-checker fixture deliberately maps two subjects to one person as a negative control. See [fixture](../../tests/test_procurement_pilot.py). No IdP credentials, outbound calls, customer actions or payments are required.

## Connect a test tenant

1. Prepare a **separate** secure profile as described in [operations](PACK-2-OPERATIONS.md). Use a test organisation and its own keys. Set an explicit narrow grant, an exact operation in `operations.json`, a matching policy hold and `PV_APPROVAL_POLICY_FILE`. Install the approver public trust bundle and per-capability policy. No private approver key belongs in this portal. See [policy format](../../agent_dna/approval_policy.py), [bridge](../../agent_dna/approval_bridge.py) and [operator example](../../examples/config/approval-policy.json).
2. Register a confidential web client at the IdP. Enable authorization code, PKCE S256, RS256 ID tokens, `openid`, `auth_time` and the intended MFA policy. Register exactly `https://approvals.example.org/people/callback` with the real portal host substituted. Use a dedicated HTTPS origin. Copy [identity.example.json](identity.example.json) to the protected config location. Pin the exact client, issuer, authorization, token and JWKS URLs from the tenant's published metadata. The sample uses the Okta organisation authorization server. A custom authorization server has different paths. Do not mix their issuers.
3. Supply the OIDC secret via the buyer's secret manager. Create a distinct random SCIM bearer, audit-only runtime key and identity signing seed. Set owner-only permissions. The commands below assume the generated secure profile and operator-reviewed policy files already exist. They refuse to overwrite generated secrets.

```bash
umask 077
PV_HOME="$HOME/pv-review"
set -a
. "$PV_HOME/secure.env"
set +a
export PV_POLICY_FILE="$PV_HOME/policy.json"
export PV_APPROVER_TRUST_BUNDLE="$PV_HOME/approvers.json"
export PV_APPROVAL_POLICY_FILE="$PV_HOME/approval-policy.json"
export PV_PEOPLE_CONFIG="$PV_HOME/identity.json"
export PV_PEOPLE_DB="$PV_HOME/people.db"
export PV_OIDC_SECRET_FILE="$PV_HOME/oidc-secret"
export PV_SCIM_TOKEN_FILE="$PV_HOME/scim-token"
export PV_PEOPLE_SEED_FILE="$PV_HOME/people-seed"
export PV_PEOPLE_AUDIT_FILE="$PV_HOME/audit-key"
.venv/bin/python - <<'PY'
import os, secrets
from nacl.signing import SigningKey
key = SigningKey.generate()
for name, value in [
    ("PV_SCIM_TOKEN_FILE", secrets.token_urlsafe(48)),
    ("PV_PEOPLE_SEED_FILE", bytes(key).hex()),
    ("PV_PEOPLE_AUDIT_FILE", os.environ["PV_AUDITOR_KEY"]),
]:
    with open(os.environ[name], "x") as f:
        f.write(value)
print("Escrow identity public key", bytes(key.verify_key).hex())
PY
unset PV_OPERATOR_KEY PV_AUDITOR_KEY
.venv/bin/python -m uvicorn deploy.procurement.runtime:app \
  --host 127.0.0.1 --port 8000 --workers 1 --no-access-log
```

4. Terminate TLS at the buyer-controlled reverse proxy. Forward the original Host and Origin. Suppress callback query strings, authorization, cookies and bodies in logs. Limit access, request size and rates at ingress. Expose `/people/` to users and `/scim/v2/` only to the provisioning service. Route authenticated machine API traffic privately to this **same launcher**. Do not route any protected decision to `agent_dna.api.server:app` on its own. Reject direct access to the original server and disallow alternate unguarded writers. Test router policy in the target environment.
5. Set the provisioning base to `https://approvals.example.org/scim/v2` and configure the dedicated bearer secret. Disable password sync. Initially leave `groups` and `bindings` empty. Push users and role groups. Obtain generated resource IDs from provisioning responses or authenticated GETs on `/scim/v2/Users` and `/scim/v2/Groups`. Match subjects through the IdP administrator's controlled record, never by email alone. Review and replace the two maps in the configuration. Example fragments follow.

```json
{
  "groups": {
    "local-group-id-1": "maker",
    "local-group-id-2": "checker",
    "local-group-id-3": "auditor",
    "local-group-id-4": "admin"
  },
  "bindings": {
    "subject-81": {"uid": "local-user-id-1", "person": "staff-001", "principal": "maker"},
    "subject-82": {"uid": "local-user-id-2", "person": "staff-002", "principal": "checker-a"},
    "subject-83": {"uid": "local-user-id-3", "person": "staff-003", "principal": "checker-b"},
    "subject-84": {"uid": "local-user-id-4", "person": "staff-004", "principal": "auditor"}
  }
}
```

6. Restart the pilot to load the reviewed file. A configuration fingerprint change clears flows, sessions and pending reviews. New IdP users need an explicit binding before first use. Group names, roles sent by the browser and email claims confer no authority. An unmapped or inactive subject and a subject with conflicting mapped roles cannot sign in. Business roles such as treasury and controller are assigned separately in the standard approval policy.
7. For a controlled test, the approver's existing signing process produces one block per checker, with `request`, `artifact` and `approver_authority_receipt`. The maker pastes **one block at a time**. The page checks the block before displaying its action. Each checker independently confirms. The client submits the same blocks to the normal bound `POST /v1/decide` as `approval.approvals`. This separate human confirmation never mints, modifies or replaces an approver signature. Keep the signing channel and signer keys independent. Declines leave the hold in place. Use a newly issued block if a fresh review is needed.

## Several replicas on PostgreSQL

Create two databases, one for the runtime and one for identities, each with its own role. Set both URLs with `sslmode=verify-full`, and leave `PV_PEOPLE_DB` unset. The launcher refuses one URL without the other, and refuses to put both stores in one database. Give every replica the same configuration, policy and secret files. Then start this launcher on each host behind the proxy in step 4. Sticky sessions are not needed.

```bash
unset PV_PEOPLE_DB
export PV_DATABASE_URL="$(cat "$PV_HOME/runtime-database-url")"
export PV_PEOPLE_DATABASE_URL="$(cat "$PV_HOME/people-database-url")"
.venv/bin/python -m uvicorn deploy.procurement.runtime:app \
  --host 127.0.0.1 --port 8000 --workers 1 --no-access-log
```

| Situation | What happens |
|---|---|
| Two replicas use the same approvals at once | One action is released. |
| A deactivation reaches one replica | It holds on every replica as soon as the SCIM request is answered. An approval check in progress finishes first. |
| Replicas have different identity configurations | The last one started wins. The others answer 503 and release nothing until they restart with the same file. A change clears sessions and pending reviews. |
| The identity database is unreachable | Held actions stay held. The desk and SCIM answer 503, so the directory can retry. |
| A replica stops | Sessions and reviews continue on the others. |

One lock serialises all identity work, so throughput does not grow with replicas. Each replica opens up to 8 connections to the identity database, besides the runtime pool. Keep the hosts' clocks within 30 seconds of each other. Not tested: database failover, connection poolers such as PgBouncer, replicas on separate hosts, and this launcher on Kubernetes. The Helm chart does not deploy it.

## Identity, freshness and lifecycle

- **Login.** Pinned issuer and audience, nonce, browser-bound one-use state, 5-minute login transaction, PKCE S256 and RS256. The client uses `client_secret_basic` or `client_secret_post` as configured. HTTPS only. Wrong issuer, audience, nonce, authorised party, missing authentication time or unknown key fail closed. Token and authentication times may differ from the local clock by up to 30 seconds. No local passwords.
- **Providers.** Test Okta first. Entra needs a single tenant-specific issuer and the exact matching metadata. Google Workspace requires a verified `hosted_domain` configured to check the signed `hd` field. Use a separate deployment configuration per issuer. The provider must supply all required claims and support fresh authentication. Neither Entra nor Google interoperability or native provisioning is verified. Directory provisioning is independent of login.
- **Step-up.** Each `thresholds` key is `action/currency`. The example uses `crm.read/INR` with an illustrative value of 5000 in the operation's integer units. Define units in the operation schema. At or above the threshold, or when the amount, currency or rule is unknown, require authentication in the past 120 seconds at confirmation **and** at use. Relaunch login with `max_age=0` and `prompt=login`. The IdP must enforce MFA. A recent timestamp alone cannot prove MFA.
- **Session.** Secure, HttpOnly, SameSite=Lax host cookies, hashed opaque session handles, origin and CSRF checks, 10-minute idle and 30-minute absolute limits. Logout removes the local session. Admin revocation also clears reviews. Suspend the user in the directory to prevent a new login.
- **Provisioning.** The SCIM subset supports GET lists and single resources, POST, PUT, selected PATCH operations and DELETE for Users and Groups. Equality filters on userName/displayName, max 100 results per page, member add/remove/replace, group renames and boolean active updates. A rename may repeat the group's own `id`, as Okta sends it. Any other `id` is refused. Text values such as `"false"` for `active` are refused. No schema discovery, bulk service, nested groups or general filter language. New users default inactive when `active` is omitted. Unsupported requests can fail. Monitor delivery and reconcile IDs.
- **Revocation.** Deactivation and membership changes invalidate reviews and local sessions. After the local SCIM transaction commits, the next bridge check sees current roles. A remote disable awaiting delivery is invisible. An already committed decision, minted permit or external effect needs its own withdrawal or reconciliation process. Provisioning, the human check and the bridge claim run one at a time, across replicas on PostgreSQL. The identity and runtime databases do not commit together: if the identity commit fails after the runtime claimed the approval, the action stays held and a new approval is needed.

## Export and recovery

The auditor downloads `privatevault-pilot.zip`. An independent Ed25519 signature covers the outer manifest with hashes of `identity.jsonl` and the unchanged signed `runtime.zip`. Events include configuration fingerprints, provisioning, membership, login, review, revocation and bridge outcomes. Join by approval artifact digest or aggregate approval set using the recorded list. An approval event is separate from the execution outcome. Two snapshots are taken sequentially. The export signature cannot establish pre-export database integrity or sequence completeness before storage. Protect the DB and escrow periodic exports off-host.

```bash
.venv/bin/python -m deploy.procurement.audit privatevault-pilot.zip \
  --identity-key "$PEOPLE_PUBLIC_HEX" --receipt-key "$PV_TRUSTED_PUBLIC_KEYS"
```

Use a single independent receipt key for this pilot verifier. It checks both manifests, file hashes and identity sequence. Use `tools/verify_records.py` for decision chains and any additional key pins. The combined download is memory-bound and suited to small pilots. The web route rejects inner archives at 50 MB and the verifier limits each archive's uncompressed entries in total to 100 MB. Plan separate operator exports and archiving before those limits. Never send raw exports to support without an approved transfer and minimisation process.

Stop writers. Back up the runtime and `PV_PEOPLE_DB` **separately** with the signed SQLite procedure in Pack 2. Store both encrypted, escrow pins, and retain policy and configuration revisions independently. Restore both into fresh paths, verify fingerprints and signatures, then run the following on the restored identity copy **before** serving requests.

```bash
.venv/bin/python -m deploy.procurement.recover --quarantine-restored-copy "$FRESH_PEOPLE_DB"
```

For PostgreSQL, back up with `--database-url`, restore into a new empty database, and name the variable that holds its URL:

```bash
.venv/bin/python -m deploy.procurement.recover --quarantine-restored-database FRESH_PEOPLE_DATABASE_URL
```

This disables users, removes memberships, login flows, sessions and reviews, and preserves identity events. Reconcile the full current directory, reapply subsequent revocations, validate both databases together and reissue pending approvals. Restore the runtime mint cutoff from the **runtime** restore report. A restored identity ledger has no runtime decision chains.

## Buyer IT acceptance · open

Run the [Okta test plan](OKTA-TEST-PLAN.md) for the first three rows and the deactivation row.

| Trial | Pass condition and attached evidence |
|---|---|
| Okta test organisation | IT registers client and provisioning. Save redacted issuer settings, MFA policy and callback result. |
| Signed action | Before approval a known hold returns 202. Required independent confirmations produce one 200, followed by refusal on reuse. Save decision and artifact digests. |
| Same person and stale login | Aliases bound to one workforce ID cannot fill two seats. Old authentication cannot approve at threshold. Reauthentication keeps the same subject. |
| Deactivation | Record remote change, successful SCIM response and next attempt UTC separately. Session fails. A previously confirmed pending block cannot release the hold. Reactivation does not revive the review. |
| Auditor and admin | Auditor verifies both signatures and cannot approve. Admin can revoke a session and cannot approve. |
| Recovery and failure | Restore a copy, quarantine it and reconcile. Confirm unavailability of identity storage or failed signature checks never releases a held action. Test loss of provisioning delivery and alert the operator. |

Sources for integration review include [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html), [OAuth security guidance](https://www.rfc-editor.org/rfc/rfc9700.html), [SCIM protocol](https://www.rfc-editor.org/rfc/rfc7644.html), [Okta SCIM](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/), [Microsoft Entra](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc) and [Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect).
