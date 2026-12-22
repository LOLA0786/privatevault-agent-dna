# PrivateVault procurement packs 2–4

Guides for a buyer's deployment, identity and procurement review of the
self-hosted runtime and of the optional human approval pilot in this folder.
No service commitment is published here.

| Pack | Start here | Evidence still needed |
|---|---|---|
| 2 · Deployment | [Install](PACK-2-INSTALL.md) · [Operations](PACK-2-OPERATIONS.md) · [Release record](PACK-2-RELEASE.md) | Timed clean-machine Docker installation by an unaided engineer. Signed candidate release. Managed cluster and failover evidence before making those claims. |
| 3 · Identity | [Integration and IT acceptance](PACK-3-IDENTITY.md) · [Okta test plan](OKTA-TEST-PLAN.md) · [Sample configuration](identity.example.json) | Live Okta sandbox, delivery timings, independent alias review, deployment controls and signed approval workflow. |
| 4 · Support | [Incident handling and data responsibilities](PACK-4-SUPPORT.md) · [30-question worksheet](PACK-4-QUESTIONNAIRE.md) | Published support terms and provider register, contract cross-check and a risk reviewer completing the buyer's questionnaire without assistance. |

## Try it locally

```bash
uv sync --locked --extra dev --extra pilot
.venv/bin/python -m pytest -q tests/test_procurement_pilot.py
.venv/bin/python -m deploy.procurement.trial "$HOME/pv-trial-evidence"
```

Use a new output directory for the trial. The tests exercise the optional
approval desk. The trial starts a synthetic local runtime, verifies its signed
export and restores the ledger into a new database. The browser interface needs
the separate setup in Pack 3. Use one worker and one protected host, or the
PostgreSQL setup for several replicas.

These packs do not claim a paid pilot, customer reference, certification or
buyer sign-off.
