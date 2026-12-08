# MCP Control demo

A client project runs only the MCP servers it approved, by their exact files,
and the client gets evidence they can check themselves (ADR 0059).

```
uv run python -m demos.mcp_control
```

Offline, about 15 seconds, everything in `demos/mcp_control/.run/` (replaced on
every run; `--out DIR` puts it elsewhere). It exits 0 only if every step turns
out as below.

## What it shows

1. **AppSec approves.** AppSec makes its own signing keys (`pv mcp keygen`),
   approves the `notes` server for the project `acme/client-x` by a SHA-256
   over every file in its install folder (`pv mcp approve`), and signs the
   list Ed25519 + ML-DSA-65 for 30 days (`pv mcp sign`).
2. **Claude Code starts `notes` through `pv wrap --allowlist`.** It starts,
   and a tool call goes through the gateway as usual.
3. **One byte of `notes` changes:** refused, `MCP_ARTIFACT_CHANGED`, with
   both fingerprints.
4. **A server nobody approved:** refused, `MCP_NOT_ALLOWLISTED`.
5. **A copy of the list that has expired:** refused, `MCP_ALLOWLIST_EXPIRED`.
6. **A developer edits a copy of the list to approve their own server:**
   refused, `MCP_ALLOWLIST_SIGNATURE`.
7. **The evidence report** (`pv mcp report`): `report.html` with the approved
   catalog and every launch, `launches.csv` with each launch's full record
   hash and the line of its record in the ledger, and an `evidence/` folder
   holding the signed list and each server's whole ledger. The standalone
   verifier passes on every ledger. Each launch names the list it was checked
   against by content hash, so the expired and edited copies show as such
   (both ship in `evidence/other-allowlists/`), and each ledger says what its
   records are: `notes` holds three launch decisions plus the decision on
   the one tool call made in step 2 and the record of that call ending. The
   page shows the demo's paths and machine as `/opt/acme/...` and
   `acme-laptop` (`--show-as`); `report.json`, `launches.csv` and the evidence
   keep the real values, which are what the signatures cover.
8. **One refusal rewritten as an allowance** in that evidence: the verifier
   fails it.

| Part | In the demo |
|---|---|
| Allowlist signing and checking | Real: Ed25519 + ML-DSA-65 in the bound envelope (ADRs 0051, 0057), AppSec's own keys |
| File fingerprint | Real: every file, folder, link and executable bit (`agent_dna/mcp_control/artifact.py`) |
| `pv wrap`, gateway, tool-call decisions | Real, as for any wrapped server |
| Launch decisions | Real: signed, hash-chained records in each server's ledger |
| Auditor's check | Real: `tools/verify_records.py` |
| The `notes` server | A harmless stand-in (`servers/notes/server.py`): no files, no network |
| The managed machine | A folder. In a deployment IT installs it (below) |

## In a real project

- **AppSec**, once: `pv mcp keygen --out appsec/ --issuer appsec@your-company.example`.
  The two key files stay with whoever signs lists; `trust.json` goes to every
  machine.
- **AppSec**, per change: `pv mcp approve ...` then `pv mcp sign ...`. An
  approval names the server's folder, version and command; the command's
  program is a full path (inside the folder, or an interpreter like
  `/usr/bin/python3`), never a name looked up on a developer's PATH.
- **IT**, through device management: install each approved server folder where
  the list says, with the list and `trust.json`, writable only by an
  administrator. Then use Claude Code's enterprise managed settings to fix
  which MCP servers each machine runs, each started as
  `pv wrap --name <server> --allowlist <list> --trust <trust.json>`. Check
  Claude Code's documentation for the current managed-settings files on each
  operating system; this demo does not configure them.
- **For the client:** `pv mcp report --allowlist <list> --trust <trust.json>
  --out report/` on a machine, and send the `report/` folder. Add
  `--other-allowlist <file>` for each earlier revision still in the ledgers,
  so launches checked against it are named; `--show-as REAL=SHOWN` changes
  how a path or machine name reads on the page, never in the evidence.

## What it does not show

The check holds on the managed launch path: a developer who can start a
program some other way, or write to the approved folder, is outside it.
Approval fixes which files run, not that they are safe; a remote MCP server's
code is not covered by approving its URL; files the command reads from outside
its folder are not covered, and the interpreter is pinned by path, with its
fingerprint recorded, not checked. There is no fleet view yet: which machines
stopped reporting. See `docs/WHAT-WE-DO-NOT-CLAIM.md`.
