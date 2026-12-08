# 0059: MCP servers run only as a signed allowlist approves them, by their exact files

Status:     proposed (2026-12-07). Accept on review.
Date:       2026-12-07
Pinned by:  tests/test_mcp_control.py::test_wrap_starts_the_approved_server_and_records_it;
            tests/test_mcp_control.py::test_wrap_refuses_a_changed_byte_and_never_starts_it;
            tests/test_mcp_control.py::test_wrap_refuses_an_unlisted_server_and_an_expired_list;
            tests/test_mcp_control.py::test_allowlist_refuses_the_ed25519_half_alone;
            tests/test_mcp_control.py::test_report_shows_every_launch_and_verifies;
            tests/demos/test_mcp_control_demo.py::test_the_demo_turns_out_as_it_says

## Context

Teams that build software for clients are now asked which AI tool software
runs on their developers' machines. An MCP server is a program the coding
agent starts on the developer's machine with the developer's access.
Allow and deny controls that name a server, a command or a package let an
updated or tampered copy of that server start under the same name. And a
setting is not something a client's reviewer can check afterwards.

`pv wrap` (ADR 0036) already starts each server as its own child, decides
every tool call before it reaches the server, and seals those decisions in
a signed, hash-chained ledger. What it did not do is ask which files it was
starting.

## The decision

**A fingerprint of the exact files** (`agent_dna/mcp_control/artifact.py`):
SHA-256 over every file (its bytes and executable bit), folder and link in
the server's install folder, by path, sorted. Ownership and times are left
out, since two machines holding the same files differ in those. Links are
recorded, not followed; a link leading outside the folder, a pipe or
device, and a folder over 100,000 entries or 2 GiB are refused, not
half-checked. One format covers npm packages, Python environments and
binaries.

**A signed allowlist** (`allowlist.py`, `pv-mcp-allowlist/0.1`): per server,
its name, version, folder, fingerprint, the command that runs it, who
approved it and when; for the list, its project id, revision, issuer and
the times it is in force (30 days by default). It is signed by AppSec's
own key (`pv mcp keygen`), not a developer's, as a bound Ed25519 + ML-DSA-65
envelope over the list's canonical hash: the same signature and the same
verification rule as checkpoints and export manifests (ADRs 0051, 0057).
A machine accepts the issuers its `trust.json` names; when that file pins the
issuer's ML-DSA key, a list signed with the Ed25519 key alone is refused, and
a list must name as issuer the holder of the key that signed it. Fields are
checked exactly. An approved command must run something from the approved
folder, and its program is a full path: a bare name would be looked up on the
developer's PATH.

**The launch** (`launch.py`, `pv wrap --allowlist --trust`): the list must
verify and be in force, name the server, and the files on disk must have its
fingerprint. Then the approved command runs, never one typed after `--`, and
`--pass-env` cannot pass a variable that changes which code runs
(NODE_OPTIONS, PYTHONPATH, LD_PRELOAD, ...). Otherwise nothing starts and pv
wrap exits 3. Refusals: `MCP_ALLOWLIST_INVALID`, `_SIGNATURE`, `_EXPIRED`,
`_NOT_YET_VALID`, `MCP_NOT_ALLOWLISTED`, `MCP_ARTIFACT_CHANGED`,
`MCP_ARTIFACT_UNREADABLE`, `MCP_COMMAND_UNUSABLE`.

**Every launch decision is evidence.** Allowed or refused, it is sealed and
signed in the server's own ledger before anything starts, as capability
`mcp-launch.<name>` (tools are `mcp.<name>.<tool>`, so the names cannot
clash): the reason with its code, `policy_id` naming the list and revision,
and evidence items holding the list's hash, both fingerprints, the version,
the program's path and fingerprint, and the machine. A launch that cannot be
recorded does not happen.

**The report** (`report.py`, `pv mcp report`): one folder per project, with a
page of the approved catalog and every launch, the signed list and trust
file, and each server's ledger whole (the hash chain runs through the
tool-call records too). The report runs the standalone verifier over each
ledger and shows its verdict; the client re-runs the same command.

A reviewer reading it must not be able to mistake what they see:

- **Each launch names the list it was checked against**, by the content hash
  its record carries: "this list", or "a different list" with that list's
  hash, revision and expiry. A launch refused under an expired copy or an
  edited one cannot read as the list at the top of the page expiring or
  failing its signature. Lists given with `--other-allowlist` (an earlier
  revision, a copy) are named by file, checked again against the trust file,
  and shipped in `evidence/other-allowlists/`.
- **Each ledger says what its records are**, as the verifier counts them:
  launch decisions, the gate's decisions on tool calls made after launch,
  and execution records of how allowed calls ended. A ledger with more
  records than launches is then not something missing.
- **`launches.csv`** gives every launch's full record hash and decision ID,
  and the file and line of its record, so a row on the page can be found in
  the ledger the verifier passed. The page shows hashes cut to 12 hex.
- **`--show-as REAL=SHOWN`** puts a display name in place of a path or
  machine name, on the page only, and the page says which names are display
  names. `report.json`, `launches.csv` and the evidence keep what the
  machine recorded: those are what the signatures cover, and editing them
  would break the signatures. A path is replaced as a whole path or the
  start of one; any other name only where a value is exactly it.

**The demo** (`demos/mcp_control`, about 15 seconds, offline) walks through
an approved launch, a one-byte change, an unapproved server, an expired list,
an edited list, the report, and a refusal rewritten as an allowance failing
the verifier.

## Consequences

- A launch costs one pass over the server's files, plus its program's
  fingerprint: milliseconds for a small server, about a second for a few
  hundred MB of node_modules.
- The fingerprint pins the files distributed, not a package name: approve
  the folder IT installs, since two installs of one package can differ
  (platform-specific dependencies, build output).
- The list says how long it is in force; AppSec re-signs before it lapses,
  or every launch under it is refused.

## What it does not do

- **Enforce outside the managed launch path.** It holds where Claude Code
  starts servers only through `pv wrap --allowlist` (fixed by managed
  settings) and developers cannot write to the approved folders, the list or
  the trust file. A developer with administrator rights, or another way to
  start a program, is outside it.
- **Check between the fingerprint and the start.** The files are read, then
  the server starts; a change in between is not caught. Write-protected
  folders close that window.
- **Pin the interpreter's contents**, or files the command reads from outside
  its folder: the program is pinned by path, and its fingerprint is recorded.
- **Judge behavior.** Approval fixes which files run, not what they do; no
  vulnerability scan is run.
- **Cover remote MCP servers.** Approving a URL does not fix the code behind it.
- **Show a fleet.** Which machines stopped reporting needs a central
  collector; the report covers one machine's ledgers.

## Alternatives

- **The package manager's integrity hash** (npm's `integrity`): checked at
  install, for one ecosystem, and not at each launch.
- **Downloading and checking the package at every launch**: network at
  launch, and the files that run are still whatever lands on disk.
- **Container image digests**: a strong pin, but not how Claude Code starts
  local servers, and too heavy for a pilot.
- **Publisher code signatures**: few MCP servers are signed, and a signature
  says who published a version, not that this project approved it.
- **Approval by name or command only**: what a setting already gives, and
  what an updated or tampered copy passes.
