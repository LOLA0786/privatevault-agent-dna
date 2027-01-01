# 2 · Operating a self-hosted deployment

Use the [install card](PACK-2-INSTALL.md) first. `tests/test_procurement_packs.py` checks the settings, limits, routes and defaults named in these packs against the code. The optional [human approval pilot](PACK-3-IDENTITY.md) has its own launcher and state. Never put a standard API replica in its traffic pool.

## Persistent single instance

Run from the repository root on an isolated machine. Use an account whose home directory and local disks are protected. Use Bash without tracing. Keep private material outside the checkout, container build context and support tickets.

```bash
umask 077
uv sync --locked --extra dev --extra pilot
PV_HOME="$HOME/pv-review"
.venv/bin/python tools/init_secure_profile.py --out "$PV_HOME" --org trial.example \
  --grant operator=crm.read --baseline-from-grants
set -a
. "$PV_HOME/secure.env"
set +a
.venv/bin/python -m uvicorn agent_dna.api.server:app --host 127.0.0.1 --port 8000 \
  --workers 1 --no-access-log
```

The grant and baseline are for this disposable review only. A second shell can source the same file and run `curl -fsS http://127.0.0.1:8000/ready`. Check `auth_enabled` and `signing_enabled`. From the second shell run the following once against a **new** empty trial ledger.

```bash
export PV_HOME="$HOME/pv-review"
.venv/bin/python - <<'PY'
import os
from pathlib import Path
import httpx2
from deploy.procurement.trial import probe
from shlex import split
folder = Path(os.environ["PV_HOME"])
keys = dict(item.split("=", 1) for item in split((folder/"secure.env").read_text(), comments=True))
out = folder/"first-export"
out.mkdir(mode=0o700)
with httpx2.Client(base_url="http://127.0.0.1:8000", trust_env=False) as c:
    print(probe(c, keys, out))
PY
```

| Settings emitted by `tools/init_secure_profile.py` | Required use |
|---|---|
| `PV_SECURE_PROFILE=1`, `PV_LINEAGE=enforce`, `PV_UNGRANTED_DECISION=block` | Keep the secure profile. Leave `PV_ALLOW_NO_AUTH` off. |
| `PV_DB_PATH`, `PV_API_KEYS_FILE`, `PV_GRANTS_FILE` | SQLite path, hashed key registry and explicit grants. Use `PV_DATABASE_URL` for PostgreSQL replicas. |
| `PV_RECEIPT_SIGNING_KEY`, `PV_TRUSTED_PUBLIC_KEYS` | Receipt seed or supported signer reference and trusted hex public keys. |
| `PV_EXECUTION_SIGNER_KEY`, `PV_DISPATCH_WITNESS_KEY` | Separate seed files or supported KMS references. |
| `PV_TRUST_BUNDLE`, `PV_EXECUTION_TRUST_BUNDLE_FILE`, `PV_PRESENTER_BUNDLE`, `PV_OPERATIONS_FILE` | Pin the trust, presenter and operation files. New operations file is empty. |
| `PV_BASELINE_CAPABILITIES=crm.read` | Synthetic trial only. Review each baseline separately before deployment. |
| `PV_OPERATOR_KEY`, `PV_AUDITOR_KEY` | Client secrets in the initial environment file. Distribute privately and remove plaintext client keys from the normal server environment. |

Declare method, transport, destination, resource constraints and parameter schema in `operations.json` before enabling any minting. Say in each entry what the operation moves (`moves`, [ADR 0077](../../docs/adr/0077-money-has-one-meaning.md)); without it the secure profile does not start. A mintable request needs both execution action and dispatch context under DRP 0.2. Give each sidecar its own certificate and seed. Give the receiver the CA certificate and take the CA private key offline. Refer to [operation matching](../../agent_dna/operation_registry.py) and [migration notes](../../docs/SECURITY-MIGRATION-v0.5.md).

## Helm after the trial

Use Kubernetes 1.27 or later, Helm 3, a network policy capable CNI, a fresh namespace and a dedicated external PostgreSQL database. Select the approved kube context. Store its TLS-verified database URL as a single line without a trailing newline in `$PV_HOME/database-url` with mode 0600. Set `DIGEST` to a verified image digest from [release evidence](PACK-2-RELEASE.md). Verify compatibility with this chart and record the test. Never assume that an older image matches later source.

```bash
set -eu
umask 077
PV_HOME="$HOME/pv-review"
. "$PV_HOME/secure.env"
test -s "$PV_HOME/database-url"
test -n "$DIGEST"
printf '%s' "$PV_RECEIPT_SIGNING_KEY" > "$PV_HOME/receipt-seed"
kubectl config current-context
kubectl create namespace privatevault
kubectl -n privatevault create secret generic pv-secrets \
  --from-file=keys.json="$PV_HOME/keys.json" \
  --from-file=execution-signer.key="$PV_HOME/execution-signer.key" \
  --from-file=dispatch-witness.key="$PV_HOME/dispatch-witness.key" \
  --from-file=receipt-signing-key="$PV_HOME/receipt-seed" \
  --from-file=database-url="$PV_HOME/database-url"
kubectl -n privatevault create configmap pv-config \
  --from-file=grants.json="$PV_HOME/grants.json" \
  --from-file=trust-bundle.json="$PV_HOME/trust-bundle.json" \
  --from-file=operations.json="$PV_HOME/operations.json" \
  --from-file=presenter-bundle.json="$PV_HOME/presenter-bundle.json"
helm install pv deploy/helm/privatevault -n privatevault --wait --timeout 5m \
  --set secrets.name=pv-secrets --set config.name=pv-config \
  --set config.operationsKey=operations.json \
  --set config.presenterBundleKey=presenter-bundle.json \
  --set-string signing.trustedPublicKeys="$PV_TRUSTED_PUBLIC_KEYS" \
  --set-string image.digest="$DIGEST"
helm test pv -n privatevault
kubectl -n privatevault get pods -o wide
kubectl -n privatevault port-forward svc/pv-privatevault 8000:8000
```

Use a supervised secret manager in production. Validate actual Secret and ConfigMap keys and permissions before install. The chart checks their **names**, replica/storage combinations, lineage, presenter configuration, trusted receipt key presence and optional digest format. It does not look up the live resources, require a digest by default or verify image signatures. Check network reachability and trust boundaries separately. See [chart](../helm/privatevault/README.md), [values](../helm/privatevault/values.yaml) and [render checks](../helm/privatevault/templates/_helpers.tpl).

## Capacity and resilience

| Item | Evidence and consequence |
|---|---|
| Default API | Two replicas on one PostgreSQL service. Pool size 10 per pod. Budget for ≥20 connections plus migration, monitoring, surge and administration. PDB minimum one, topology spread, non-root, read-only root, dropped capabilities, NetworkPolicy. Inspect placement and enforcement in the target cluster. |
| Sizing | Per-pod request 250m CPU and 256Mi memory, memory limit 512Mi. Starting values only. CI's PostgreSQL values request 50m and 128Mi. No validated load at chart defaults. Measure storage growth with the buyer's actual payload sizes, backup schedule and retention. |
| Single process | [CI measurement](https://github.com/LOLA0786/privatevault-agent-dna/actions/runs/50628967632/job/156223190237) on `278748f`. SQLite log in RAM with 103,300 records. 2,000 decisions per variant. With a checkpoint every second, `POST /v1/decide` p50 1.61 ms and p99 2.62 ms. Covers only this endpoint and workload. |
| Two processes | [One 2-vCPU machine](../../docs/benchmarks/MULTI-INSTANCE.md) ran the load generator, two API processes and PostgreSQL together: 200 requests a second at concurrency 8. It measures that machine, not how the system scales. |
| HA | [Base CI](https://github.com/LOLA0786/privatevault-agent-dna/actions/runs/50628967632) covers kind with PostgreSQL. Shared-state correctness differs from multi-host capacity or disaster recovery. No managed cluster, customer ingress, live in-cluster KMS or failover sign-off. |
| Keys | [Signing backends](../../agent_dna/key_custody.py) include AWS KMS and GCP KMS. Default image includes AWS. Custom Google SDK builds require their own inventory. No Azure Key Vault or PKCS#11 support. Vault Transit can wrap a stored seed ([envelope custody](../../agent_dna/envelope_custody.py)) but does not sign, so the runtime still holds the key in memory. Test workload identity and denied permission behaviour in staging. |
| SIEM | Pull the signed archive with an audit-scoped key, verify it, then run `python tools/siem_export.py records.jsonl --format ecs` or `--format cef`. Schedule and deduplicate in buyer tooling. No push connector. The pilot identity stream is a separate file. |

**Staging observation.** Run `.venv/bin/python -m deploy.procurement.observe https://STAGING_HOST --count 300 > host-a.jsonl` from each of two hosts. Use unique output paths. Normal TLS verification is on. Verify hostname, complete certificate chain and renewal path, permitted ingress sources, backend TLS boundary and absence of public access to internal routes. Base mode reads readiness. For a dedicated synthetic deployment preconfigure a narrow `crm.read` grant and baseline, then add `--write-synthetic /private/path/to/test-key --agent operator`. This mode appends decisions. Never run against buyer data. The tool sends at most two sequential requests per second per host and performs no infrastructure changes.

Have the platform owner first drain one staging replica and, in a separate run, trigger the database provider's documented switchover. Record fault and recovery UTC, successful and failed calls, p50/p99, CPU, memory, pool waits, database latency and achieved recovery time. Compare successful response hashes against the verified export, investigate ambiguous timeouts and check for repeated business actions. Stop traffic on missing records or inconsistent decisions. Agree target load, recovery time, data loss budget and mean/peak rates in writing before testing. Use a separate approved capacity exercise for sustained load. This bounded probe cannot certify throughput.

## Upgrade and rollback

1. Record the current image digest, chart archive, Helm revision, configuration, keys and their public pins, schema snapshot, source commit and the exact rollback owner. Check [release notes](../../CHANGELOG.md) and protocol compatibility. No universal automatic down-migration is offered. [proof/upgrade.py](../../proof/upgrade.py) takes a small ledger from the last release to this version and back. It does not replace step 3 with your data.
2. Quiesce writers and dispatchers. Preserve signed exports and take a signed database backup with an independent key. Back up external configuration, IdP mappings and key references separately. Follow the [backup runbook](../../docs/operations/BACKUP.md). A dump can include sensitive parameters. Encrypt it off-host.
3. Restore into an empty isolated target using the independently held public key. Compare fingerprints and chain verification. Start the proposed digest against the copy. Diff schema before and after, rehearse the prior digest against a separate clone and run positive, refusal and export checks. Require written compatibility or a tested forward fix. Do not mix incompatible replicas.
4. Use versioned Secrets and ConfigMaps. Review the rendered deployment and apply `helm upgrade pv deploy/helm/privatevault -n privatevault -f approved-values.yaml --set-string image.digest="$NEXT_DIGEST" --wait --timeout 5m`. Confirm pod image IDs, readiness, signed decisions, policy hold, approval flow when used, refused action and export before switching traffic. Stop on any mismatch.
5. On failure keep traffic frozen. If prior code and the **current database** passed backward-compatibility tests, restore exact prior configuration and use `helm rollback pv "$PREVIOUS_REVISION" -n privatevault --wait --timeout 5m`. Verify the digest and repeat checks. Helm does not roll back the database, external Secrets or ConfigMaps.
6. If incompatible, prefer a tested forward correction. A snapshot restore needs explicit data-loss approval and reconciliation. Restore into a fresh target, reapply later revocations and suspensions, reconcile spend, permits and receiver effects, and set `PV_MINT_NOT_BEFORE` unless `agent_dna.backup restore` was used (ADR 0086). Approvals, votes and statements from before the restore do not count any more; ask for what is still open again. Invalidate identity sessions and pending reviews and reconcile provisioning against the IdP before resuming. Preserve the failed database for investigation.

```bash
# SQLite example. BACKUP_SEED_FILE points to a separate protected 32-byte seed.
.venv/bin/python -m agent_dna.backup backup --sqlite "$PV_DB_PATH" \
  --out "$SNAP" --signing-key "$BACKUP_SEED_FILE"
.venv/bin/python -m agent_dna.backup verify "$SNAP" --public-key "$BACKUP_PUBLIC_B64"
.venv/bin/python -m agent_dna.backup restore "$SNAP" \
  --sqlite "$FRESH_DB" --public-key "$BACKUP_PUBLIC_B64"
```

For PostgreSQL use `--database-url` in place of `--sqlite` and matching server-major tools. Protect the connection string from process listings. Backup signing is optional in the underlying CLI and required by this procedure. The pilot identity database is outside the runtime backup. See [identity recovery](PACK-3-IDENTITY.md). No support window is published. See [support](PACK-4-SUPPORT.md).

## Disconnected operation

Verify image, chart, inventories, source, licence and signatures on a connected staging station. Save the verified image with `docker image save -o pv-image.tar "$REF"`, package the chart with `helm package deploy/helm/privatevault`, and include the release files, verification logs, pinned public trust data, `LICENSE` and `THIRD_PARTY_NOTICES.md`. Authenticate the transfer manifest independently. Recheck hashes after transfer. Use `docker image load -i pv-image.tar` or mirror into a private registry, verify the imported manifest digest and image identity before installation, and configure the chart repository, digest and pull policy for that registry. Stop if the mirror changed the digest without separate approval. Transfer all infrastructure and tool images too.

The standard service has no licence-file setting in the reviewed startup path. Preserve `LICENSE`, `LICENSING.md` where the release has it, and `THIRD_PARTY_NOTICES.md`, and separately check contractual terms: 0.7.0 is under Apache-2.0, and from 0.8.0 production use needs a commercial licence. A local SQLite drill with file keys observed only loopback through Python socket hooks. No blanket outbound-traffic guarantee follows. Restrict egress and record DNS and network logs across startup, decisions, idle, recovery and upgrade. KMS, remote policy, connectors, PostgreSQL, external identity and alerting each require explicit connectivity. A truly disconnected deployment needs local equivalents or those features disabled. No disconnected-cluster acceptance has been completed.
