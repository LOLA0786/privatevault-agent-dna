# PrivateVault · Procurement packs 2–4

**Internal review copy · 20 December 2026 · Chandan Galani**
Base [278748f](https://github.com/LOLA0786/privatevault-agent-dna/tree/278748f6ec09932578a86f158774d635ec7c3cf3) plus a proposed patch. Subsequent [a66ebfa](https://github.com/LOLA0786/privatevault-agent-dna/commit/a66ebfa01826e7114e5c584e74a2e7a872b8f26d) adds a demo smoke test. This copy has no published service commitments.

| Pack | Start here | Acceptance evidence still needed |
|---|---|---|
| 2 · Deployment | [Install](PACK-2-INSTALL.md) · [Operations](PACK-2-OPERATIONS.md) · [Release record](PACK-2-RELEASE.md) | Timed clean-machine Docker installation by an unaided engineer. Signed candidate release. Managed cluster and failover evidence before making those claims. |
| 3 · Identity | [Integration and IT acceptance](PACK-3-IDENTITY.md) · [Sample configuration](identity.example.json) | Live Okta sandbox, delivery timings, independent alias review, deployment controls and signed approval workflow. |
| 4 · Support | [Terms and data policy](PACK-4-SUPPORT.md) · [30-question worksheet](PACK-4-QUESTIONNAIRE.md) | Approved coverage, providers, contract cross-check and a risk reviewer completing the buyer's questionnaire without assistance. |

## Three decisions pending

| Choice | Recommended working default | Approval |
|---|---|---|
| Support staffing | Monday–Friday 10:00–19:00 IST. Initial responses in 4 covered hours, 1 business day or 2 business days by severity. No round-the-clock or uptime commitment. | Pending staffing and founder approval |
| Identity scope | Okta first and a separate minimal review page. Keep the existing signed-approval process. Entra and Workspace require separate validation. | Pending pilot selection |
| Maintenance | Latest patch in the current and previous released minor lines. Identify actual eligible tags and end dates before offering support. | Pending capacity and founder approval |

## Four-week plan for closing evidence gaps

| Proposed dates | Lead | Evidence to collect |
|---|---|---|
| 21–27 Dec 2026 | Deployment engineer and founder | Clean timer run, fresh database recovery, digest verification, support and privacy decisions |
| 28 Dec 2026–3 Jan 2027 | Identity engineer and buyer IT | Test tenant registration, subject mapping, SCIM group push, independent signers and fresh authentication |
| 4–10 Jan 2027 | Platform and security leads | Deactivation timing, restored identity quarantine, loss of identity storage, managed TLS, staging load and recovery observations |
| 11–17 Jan 2027 | Independent risk reviewer and release owner | Questionnaire dry run, unresolved risks, contract alignment, release artifacts and explicit publication decision |

## Review the change

```bash
uv sync --locked --extra dev --extra pilot
.venv/bin/python -m pytest -q tests/test_procurement_pilot.py
.venv/bin/python -m deploy.procurement.trial "$HOME/pv-review-evidence"
```

Use a new output directory. The first test suite exercises the optional portal. The second command launches a synthetic local stock API trial and restores a new database. The browser interface requires the separate setup in Pack 3. Use one worker and one protected host. Maintain separate approvals for operational rollout and buyer publication.

The original 4/10 estimate was a founder draft. There is no measured conversion from documentation to a procurement score. Track the gates above individually. Do not claim that a paid pilot, reference, certification or buyer sign-off has been obtained.
