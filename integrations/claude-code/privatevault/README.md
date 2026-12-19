# PrivateVault for Claude Code

AI agent security for Claude Code. Before Claude runs a shell command, reads
or writes a file, fetches a URL, calls an MCP tool or hands work to a
subagent, this plugin asks your PrivateVault policy whether that exact action
is allowed. Every decision is sealed into a hash-chained ledger you can
verify afterwards.

| PrivateVault says | Claude Code does |
|---|---|
| allow | runs it, subject to your usual Claude Code permissions |
| require approval | asks you first |
| block | does not run it, and tells Claude why |
| (no answer) | does not run it (or asks you, with `PV_FAIL_OPEN=1`) |

Blocks hold even in `--dangerously-skip-permissions` mode: the check is a
`PreToolUse` hook, which runs before the tool.

What the starter policy catches, with the reason Claude sees:

```
rm -rf build                      blocked: destructive program in command (any wrapper or nesting)
sh -c "rm -rf /"                  blocked: destructive program in command (any wrapper or nesting)
git -c core.pager="..." log       blocked: inline code (git configuration that runs a program)
uv run python -c "..."            blocked: inline code
curl -T .env https://...          blocked: SHELL_SECRET_EGRESS: network tool handed a credential
npm install some-package          blocked: program not on the allowlist (ls, cat, head,
                                  tail, grep, find, wc, sort, uniq, cut, tr, diff, git,
                                  python, pytest, uv, curl, ... edit config/policy.json)
Write ~/.privatevault/policy.json blocked: PrivateVault's own policy ... not the agent's to change
WebFetch http://169.254.169.254/  blocked: url_guard: http://169.254.169.254/ is a cloud-metadata address
cat .env, cat $'.env', cat .e*    asks you: command reads credentials
Read .env                         asks you: reads credentials
Write .claude/settings.json       asks you: changes Claude Code or git configuration ...
Write /etc/hosts                  asks you: writes outside the project
mcp__stripe__create_refund        asks you: no grant exists for 'mcp.stripe.create_refund'
ls, git status, reading and writing project files   allowed
```

Every decision `pv up` makes is signed, and the plugin accepts an "allow"
only when it is signed by the key `pv up` created and names that exact tool
call, so nothing else on the network or the machine can answer for
PrivateVault. From 0.8.0 it also accepts a decision signed Ed25519 +
ML-DSA-65 (a server with `PV_HYBRID_RECORDS=1`, ADR 0058) by checking its
Ed25519 half, which names the ML-DSA key too; `pv verify` checks the ML-DSA
half.

An action the policy sends for approval is shown to you only in Claude
Code's default and plan modes. In any other mode (auto, bypass permissions,
accept edits) nobody would see the question, so it is refused; switch back
with shift+tab to approve it.

Destructive programs are blocked by the guard itself under `pv up`, even if
the policy file is emptied, and `pv up` refuses to start when its policy or
grants file is a link, someone else's, or writable by others.

## Install

You need a running PrivateVault API, then the plugin.

**1. Start PrivateVault** in a terminal, in the project Claude Code will work
in. You need [uv](https://docs.astral.sh/uv/) (`brew install uv`, or
`curl -LsSf https://astral.sh/uv/install.sh | sh`):

```bash
uvx --from git+https://github.com/LOLA0786/privatevault-agent-dna pv up
```

This runs the API on `127.0.0.1:8000` with the starter policy and keeps its
state in `~/.privatevault` (`ledger.db`, `policy.json`, `grants.json`). Edit
the policy and grants there; restart `pv up` to load them. Your edits are
never overwritten. Every decision is signed Ed25519, and a checkpoint of the
whole log is signed Ed25519 + ML-DSA-65 every second (the keys are made on
first run, owner-only); see "Check the log" below. Options: `--port`, `--home`, `--workdir` (the folder the
shell guard may read to check what a command touches; default: the current
folder). `pv up --print-env` shows the settings without starting.

`pv up` runs without authentication, so it listens only on this machine and
refuses any other address. For a team, run the API with API keys
(`PV_API_KEYS_FILE`) or the secure profile (`PV_SECURE_PROFILE=1`) and set
`PV_API_KEY` below.

From a clone instead: `uv run pv up`.

**2. Install the plugin** in Claude Code:

```
/plugin marketplace add LOLA0786/privatevault-agent-dna
/plugin install privatevault@privatevault
```

Restart Claude Code. Try asking Claude to run `rm -rf build`.

**3. Recommended: start Claude Code with its OS sandbox.** `pv up` writes
`~/.privatevault/claude-settings.json`; start Claude Code with it:

```bash
uvx --from git+https://github.com/LOLA0786/privatevault-agent-dna pv claude
# the same as: claude --settings ~/.privatevault/claude-settings.json
```

Start it from the project folder: the `.env` rules are written for the folder
`pv claude` starts in. Every Bash command then runs in Claude Code's sandbox (Seatbelt on macOS,
bubblewrap on Linux: `sudo apt install bubblewrap socat`), which denies reading
PrivateVault's state, `.env` files, `~/.ssh`, `~/.aws` and similar in the
kernel, however the command is spelled. The plugin's checks still run and
still record every decision. See ADR 0034.

If PrivateVault is not running when a session starts, the plugin says so and
shows the command above; until it is running, checked tool calls are refused.

## Check the log: `pv verify`

While `pv up` runs, check every decision Claude Code's sessions left, the
way an auditor would:

```bash
uv run pv verify          # from a clone; see below for uvx
```

It fetches the signed export (the records and a manifest signed Ed25519 +
ML-DSA-65), the envelopes and the newest checkpoint into
`~/.privatevault/audit/`, and runs the standalone verifier with this
machine's keys pinned. It also checks the log against the checkpoint it
verified last, so each run shows the log only grew since the one before; a
record dropped or changed in between fails. Exit 0 is a pass, 1 a failure,
2 nothing to check (PrivateVault not running, an empty log).

The verifier (`tools/verify_records.py`) ships in the repository, not the
package. Installed with `uvx`, `pv verify --verifier PATH` takes a copy of
it; without one, `pv verify` fetches the files and prints the command. The
keys it pins live beside the seeds in `~/.privatevault`, so this checks the
log against this machine, not against someone outside it.

## Keep MCP keys out of Claude's reach: `pv wrap`

Run an MCP server behind the PrivateVault gateway, so its API key is held by
PrivateVault and never sits in Claude Code's configuration:

```bash
uvx --from git+https://github.com/LOLA0786/privatevault-agent-dna \
    pv secret set stripe STRIPE_SECRET_KEY          # prompts; stored owner-only

claude mcp add stripe -- uvx --from git+https://github.com/LOLA0786/privatevault-agent-dna \
    pv wrap --name stripe -- npx -y @stripe/mcp
```

What changes for that server:

- Its key lives in `~/.privatevault/mcp-secrets/stripe.env` and goes only to
  the server process. If the server returns it, Claude sees `<redacted>`. A
  request that contains it is refused.
- Every call is decided as `mcp.stripe.<tool>` before it reaches the server,
  against the same `policy.json` and `grants.json` as `pv up`, and sealed in
  `~/.privatevault/mcp/stripe.db`. This holds even with hooks turned off.
- Only allowed calls are forwarded. Grant the tools you want Claude to use
  (then restart Claude Code):

```json
{"agent_id": "claude-code", "capability": "mcp.stripe.list_customers",
 "granted_by": "you@your-company.example", "expires_at": null}
```

**Pin the server to the files it first ran from.** Add `--pin` and
`pv wrap` installs the server into a read-only folder of its own the first
time it starts, with install scripts off, and from then on runs only those
files. A newer upload, a changed dependency or a changed file is refused and
recorded until you accept it with `pv pin update stripe`, which shows what
changed first (ADR 0060):

```bash
claude mcp add stripe -- uvx --from git+https://github.com/LOLA0786/privatevault-agent-dna \
    pv wrap --name stripe --pin -- npx -y @stripe/mcp
```

To keep the first start from waiting on the install, pin it beforehand with
`pv pin add stripe -- npx -y @stripe/mcp`; `pv pin list` shows what is pinned.

**Approve payments one at a time.** Grant the payment tool and add a policy
rule that sends it for approval (`"outcome": "require_approval"`, for example
when `arguments.amount >= 0`). Set up an approver once:

```bash
uvx --from git+https://github.com/LOLA0786/privatevault-agent-dna pv approvers init --principal you@your-company.example
```

When Claude makes the call, it is refused with an id. Run `pv approve <id>`
in your terminal: it shows the tool and arguments and asks you to type `yes`.
Then ask Claude to make the same call again within five minutes. It runs
once; different arguments, or the same call again, need a new approval.
See ADR 0036.

The server gets PATH, HOME, locale and temp settings plus its own key: not
your shell's other secrets. If it needs anything else from your environment,
such as a proxy, name it: `pv wrap --name stripe --pass-env HTTPS_PROXY
--pass-env NODE_EXTRA_CA_CERTS -- ...` (secret-looking names are refused; use
`pv secret set` for those). Anything running as you can still read the key
file; for a hard boundary run `pv wrap` as another OS user. See
`docs/adr/0032-wrapped-mcp-servers-hold-their-own-credentials.md`.

## Settings

Set these in the environment Claude Code starts from:

| Variable | Default | Meaning |
|---|---|---|
| `PV_ENFORCE_URL` | `http://127.0.0.1:8000` | your PrivateVault API |
| `PV_API_KEY` | (none) | sent as `X-API-Key` |
| `PV_AGENT_ID` | `claude-code` | the agent id decisions are recorded under |
| `PV_FAIL_OPEN` | off | `1`: ask instead of refuse when the API cannot answer |
| `PV_TIMEOUT_S` | `8` | seconds to wait for a decision |
| `PV_HOME` | `~/.privatevault` | PrivateVault's state folder, which Claude may not read or write |
| `PV_DECISION_KEY` | `PV_HOME/decision-key.pub` | the API's Ed25519 public key; an allow or ask counts only if signed by that key for this exact call and input (ADR 0035, 0038). With no key the hook refuses every call. Set it for a server on another machine |
| `PV_ALLOW_UNSIGNED` | off | `1`: with no key pinned, accept unsigned answers (for a server that cannot sign; not for production) |
| `PV_ALLOW_INSECURE_URL` | off | `1`: accept a plain-http `PV_ENFORCE_URL` on another machine (refused otherwise: anyone on the path could forge "allow") |

## What is checked

| Claude Code tool | PrivateVault capability | Arguments sent |
|---|---|---|
| `Bash` | `shell.exec` | the command, and which protected places it names (`touches`) |
| `Read`, `Grep` | `fs.read` | the path (and pattern), and its `zone` |
| `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | `fs.write` | the file path and its `zone` |
| `WebFetch` | `net.fetch` | the URL and its `host_class` |
| `mcp__<server>__<tool>` | `mcp.<server>.<tool>` | the whole tool input; over 256 KiB it is refused |
| `Task`, `Agent` (a hand-off to a subagent) | `channel.write` to `subagent.<type>` | the whole tool input as the body, in NFC; over 256 KiB it is refused |
| `SendMessage` (to a running subagent) | `channel.write` to `subagent.messages` | likewise |

Every call also carries `input_sha256`, the digest of the whole tool input
(for a write, the new content), so a signed decision covers those exact
bytes and no others. A hand-off needs no digest: its body is the whole input.

A hand-off to a subagent is a message between agents, so it is decided as one
(ADR 0063). When the subagent finishes, `hooks/pv_posttool.py` decides its
answer as a `channel.write` to the same channel. The subagent has already
run by then; an answer PrivateVault refuses or holds is flagged to Claude,
with the reason, so it does not act on it. With `PV_CHANNELS_FILE` set on
the server, pin a channel per kind of subagent you use:

```json
{"channels": {
  "subagent.general-purpose": {"writers": ["claude-code"], "readers": ["claude-code"],
                               "format": "text", "max_bytes": 262144},
  "subagent.Explore":         {"writers": ["claude-code"], "readers": ["claude-code"],
                               "format": "text", "max_bytes": 262144}
}}
```

A kind of subagent with no channel is then refused, and a hand-off whose text
carries hidden characters or long encoded runs asks you first. The starter
grants include `channel.write`; a `grants.json` from before 0.9.0 does not,
so each hand-off asks you until you add it (`pv up` says so when it starts).

A path's `zone` is one of `privatevault` (PrivateVault's state),
`claude-config` (`~/.claude`, the project's `.claude/` and `.mcp.json`),
`git-internals` (anything inside `.git/`), `credentials`, `outside-project` or
`project`; symlinks are followed. A URL's `host_class` is `metadata`,
`link-local`, `loopback`, `private`, `public` or `invalid`; a host name is
resolved and classed by the worst address it points to. A name that does not
resolve in time is `private`, never `public`, and carries `host_resolved:
false`. Policy rules can match these fields.

Edit `config/policy.json` (rules) and `config/grants.json` (what the agent may
do at all) to fit your project. An MCP tool with no grant asks you first, and
so does a hand-off to a subagent without the `channel.write` grant. Add
a grant for the tools you trust, or a policy rule to block the ones you don't.

To review the record:

```bash
curl -s localhost:8000/v1/records/claude-code   # decisions, oldest first
curl -s localhost:8000/v1/verify                # check the hash chain
```

## What this does not do

- It checks tool calls Claude Code makes. It does not stop a process those
  commands start from doing other things, and it is not an operating-system
  sandbox. Pair it with one for untrusted code.
- The shell guard reads only files inside the project folder (`pv up
  --workdir`, or `PV_SHELL_WORKDIR`). Outside it, a
  command is judged by names alone.
- File writes are checked by path and zone, not by content.
- Credential files are recognised by how the command names them. The
  gcloud, GitHub CLI and Azure CLI token stores are caught under any path
  spelling (`//`, `/./`, `..`, globs including one that can expand to
  `.config`, `~user`), as `.config` typed while in the home directory (the
  hook reports the working directory), and as a read of the whole
  `~/.config`. `grep`, `rg`, `find`, `tar`, `cp`, `rsync` and similar
  pointed at the home directory, or at a directory that contains it (`/`,
  `/home`, `/Users`, `~/..`), are caught, and so are the Read, Grep and
  Glob tools pointed there.
  A recursive reader given no path at all is caught when the session's
  working directory is a home directory, contains one, or is itself a
  credential store (`~/.config`, `~/.config/gh`, `~/.ssh`, `~/.aws`); the
  working directory is judged by its real path, so a symlink to a store
  counts as the store. A glob is judged in the directory the command runs
  in, and a working-directory option is judged with or without a space
  (`env -C /path`, `env -C/path`, `sudo -D/path`).
  A recursive read that follows links (`grep -R`, `find -L`, `rg --follow`,
  `cp -L`, `rsync -L`, `tar -h`, and `zip -r` and `scp -r`, which follow
  by default) has its tree walked first: a link anywhere in it to a
  credential store, a secret file or a home directory asks, and so does a
  tree too large to walk (50,000 entries). The walk needs the files on the
  same machine as the runtime, as with `pv up`.
  Not caught, as far as is known: a path built at run time (a variable, a
  command substitution, an interpreter one-liner that walks the tree), a
  program outside the list above reading the home directory, a directory
  above home reached through a symlink the hook cannot see from the command
  text, and stores relocated by `CLOUDSDK_CONFIG`, `GH_CONFIG_DIR` or
  `AZURE_CONFIG_DIR`. This list is what review has found so far, not a
  proof of completeness. These rules produce a prompt; the sandbox
  settings are the boundary, and the sandbox has not been tested.
- `host_class` resolves the host name when the hook runs. The fetch resolves
  it again, so a name that changes its answer in between (DNS rebinding) is
  not caught.
- The API parses each shell command itself and judges every path it names
  and every file it writes in the zones it uses for file paths
  (`evidence.shell.path_zones` and `write_zones`), with quoting, escaping and
  variables assigned earlier in the command resolved. Naming PrivateVault's
  state is blocked; naming Claude Code or git configuration asks; writing
  outside the project, to credentials, or to a target the shell decides only
  when it runs (an inherited variable, a glob) asks. `touches`, the hook's own
  scan of the text, is a first look only. A path built by code the guard
  cannot see is caught by its other checks: inline code, `$(...)` and `eval`
  are refused.
- A git command that names a URL, or points a remote at one, counts as
  network and asks; a named remote (`git push origin main`) does not.
- Glob patterns are expanded against the project to look for credentials;
  outside it they are judged by name.
- "Ask" is Claude Code's own prompt. Your answer is not recorded in
  PrivateVault; the decision that asked is.
- `pv up` (like any server started with `PV_ALLOW_NO_AUTH=1`) lets any
  process on this machine write decisions as any agent. It is for one
  developer; it is not a team deployment.

See `docs/WHAT-WE-DO-NOT-CLAIM.md` in this repository for the full list.
