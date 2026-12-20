# PrivateVault Operator Console

Read-only operational surface for runtime health, enforcement composition,
blocked actions, execution divergence, and audit-chain state. API keys remain
in component memory and are never written to browser storage. Enter the key
in the console. Builds no longer prefill `VITE_PV_DEMO_API_KEY`. Keep operator
credentials out of client build settings.

```bash
npm ci
VITE_PV_API_URL=http://localhost:8000 npm run dev
```

For a same-origin deployment, leave `VITE_PV_API_URL` unset and reverse proxy
`/health`, `/ready` and `/v1/*` to the PrivateVault API. The console does not weaken API
scope rules: runtime data requires a full-scope key and audit verification
accepts audit or full scope according to the API contract.

Edit the connection settings and select Refresh to apply them. Editing the URL
clears the previous API key. Each request has a 15-second timeout. A newer
refresh cancels the one in progress.

Active controls count entries marked attached or enabled by the runtime.
Blocked actions and divergence count the first page within the caller's scope.
A plus sign indicates more results. A dash means the count is unavailable.
Audit chain reports only the server's chain integrity result. Signatures and
completeness require separate evidence. A partial refresh retains the panels
that responded.

Release gates

```bash
npm run test:deps
npm run audit:check
npm run lint
npm run build
```
