# 2 · First install and recovery drill

**Internal candidate · 20 December 2026 · base 278748f plus this patch**
One organisation per deployment. Start in a clean, disposable environment. Record UTC start time **before** installing prerequisites. This test never dispatches an external action.

### 1 · Run the isolated Docker trial

Use a Linux Docker engine with access to the build inputs, a clean checkout with this patch applied, Bash and a new destination on encrypted storage. Run from the repository root.

```bash
date -u
out="$HOME/pv-evidence-$(date -u +%Y%m%dT%H%M%SZ)"
bash deploy/procurement/trial.sh "$out"
cat "$out/evidence.json"
date -u
```

The script builds the default image, runs with no external network, creates disposable signing material and an authenticated SQLite ledger, then removes that container and its anonymous volume. The build needs connectivity unless cached. To use a verified local image, set `PV_TRIAL_IMAGE` to its local ID. The Docker trial runs the standard runtime with a test script on stdin. It excludes the identity pilot.

The script checks `/ready` for auth and signing, calls `POST /v1/decide` twice as `operator` for one synthetic customer, then uses the separate auditor key to fetch `GET /v1/audit/export/signed`. Expect `crm.read` to return 200 and `crm.delete` to return 403. Only the read capability has a grant. Both decisions must appear in the verified archive. These are audit-only decisions. No execution permit or real CRM call is made.

Keep `audit.zip`, `records.jsonl`, `manifest.json`, `envelopes.jsonl`, `checkpoint.json`, the signed `backup/` and `evidence.json` together. Check `export_verified`, `restore.verified` and `restore.origin_verified` are true, `chains_verified` is positive and `problems` is empty. The independent verifier must report PASS for the manifest, record signatures and coverage through the captured checkpoint. A locally captured checkpoint has no outside witness. The second SQLite file, server and seeds are disposable. The receipt and independent backup public keys are captured before verification. Escrow public pins separately for retained systems.

**Alternative for engineers with Python 3.12 and uv on Linux**
Run `uv sync --locked --extra dev --extra pilot` then `.venv/bin/python -m deploy.procurement.trial "$out"` with a fresh output directory. This runs the same HTTP and recovery checks on loopback.

### 2 · Configure a persistent installation

[Operations](PACK-2-OPERATIONS.md) lists exact settings, digest checks, Helm commands, sizing and rollback. The root Compose file publishes port 8000, mounts `pv_data` at `/data` and probes `/ready`. It passes the key-file path without mounting that file. The isolated trial avoids this configuration dependency. Never use anonymous mode to get a green health check.

### Independent acceptance

Record engineer, machine, source revision, image ID, UTC start and end, evidence location, failures and help received. Pass only after a new engineer completes all steps unaided in under 60 minutes. The scripted duration excludes prerequisites and is insufficient on its own. A tested Kubernetes recovery requires a separate database drill.
