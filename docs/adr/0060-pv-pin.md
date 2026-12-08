# 0060: Each MCP server runs only from the files it was pinned to (`pv pin`)

Status:     proposed (2026-12-08). Accept on review.
Date:       2026-12-08
Pinned by:  tests/test_mcp_pins.py::test_pin_npm_installs_read_only_and_starts_only_from_its_files;
            tests/test_mcp_pins.py::test_pin_refuses_a_changed_byte_and_a_changed_command;
            tests/test_mcp_pins.py::test_pin_on_first_use_from_pv_wrap;
            tests/test_mcp_pins.py::test_pin_update_shows_the_change_and_needs_consent;
            tests/test_mcp_pins.py::test_pin_install_scripts_stay_off;
            tests/test_mcp_pins.py::test_pin_installs_are_reproducible;
            tests/test_mcp_pins.py::test_pin_uvx_runs_a_console_script_from_its_folder

## Context

Most MCP servers are configured as `npx -y some-package` or `uvx some-tool`.
Each start runs what the registry serves that day: a new version, new
dependencies resolved from their version ranges, or a hijacked maintainer's
upload, under the same name. Writing a version into the command does not
stop it, since the dependencies still resolve again.

ADR 0059 stops this for a managed fleet: AppSec signs an allowlist of exact
files, and `pv wrap --allowlist` runs nothing else. An individual developer
has no AppSec, no keys and no one installing servers for them. They need the
same guarantee from one command, with nothing to set up.

## The decision

**pv installs each server into a folder of its own.** `npx` servers are
installed with `npm install --prefix` into
`~/.privatevault/pins/installs/<name>/<version>/`, and `uvx` servers with
`uv pip install --target`. Install scripts are off unless `--allow-scripts`
is given: they run as the developer, before anything is pinned. The folder
is fingerprinted as in ADR 0059, every dependency included, and made
read-only. A Python server runs as
`python -I -B -c <launcher> {artifact} module:function`. `-I` ignores
PYTHONPATH, the user's site packages and the working folder, and `-B` keeps
it from writing bytecode into the folder.

**The same package installs to the same files.** Installs go to a fixed
path, one at a time under the store's lock, and then move. npm writes the
folder's name into its lockfiles, and compiled Python records the path it
was compiled at. With `SOURCE_DATE_EPOCH` set, Python compiles to hash-based
bytecode instead of recording when each file was unpacked. An update can
therefore say "nothing changed".

**Pins are an ADR 0059 allowlist**: `pins/local`, issued by
`pv-pin@this-machine` and signed Ed25519 + ML-DSA-65 by keys pv makes in
`~/.privatevault/pins/keys` the first time. It is valid for ten years,
because a pin does not lapse: a change is what needs a decision. Every
signed revision is kept in `pins/history/`. `pins.json` beside it records
what each pin came from:

- the command as written
- the package and version
- npm's integrity hash for every package in the tree, from its lockfile
  (what the public fingerprint log will check)

**`pv wrap --name <name> --pin`** runs the ADR 0059 launch check against the
pins, so every launch decision is the same signed record in the server's
ledger. With a command after `--`, it pins a server that is not pinned yet:
the first start is the pin. A command that is not the pinned one is
refused as `MCP_PIN_COMMAND_CHANGED` and recorded. The reason names no
argument, since an argument can hold a credential and the ledger keeps
none. The person sees both commands on stderr.

**`pv pin update <name>`** installs the newest files the command asks for
beside the pinned ones, and shows:

- the version
- packages changed, added and removed
- both fingerprints

It switches only on consent: at a terminal prompt, or with `--yes`. The old
folder is deleted afterwards. **`pv pin add`, `list`, `check` and `remove`**
complete the set. A local server is pinned with `--artifact FOLDER`, and pv
never installs into that folder or deletes it.

## Consequences

- Each launch fingerprints the installed folder. Measured here, 20,000
  files (80 MB) take about half a second with the files in cache.
- The first install needs the network and npm or uv, as `npx` and `uvx` do.
  After that a server starts from its folder with no network.
- Packages that need their install scripts, such as native builds, fail
  until pinned with `--allow-scripts`.
- `node` and the Python interpreter are named by the path they were found
  at, not resolved. An interpreter upgrade does not break the pin, and the
  program's fingerprint in each launch record shows what ran.
- A server that writes into its own folder fails, because the folder is
  read-only.
- `pv mcp report --allowlist ~/.privatevault/pins/allowlist.json --trust
  ~/.privatevault/pins/keys/trust.json` reports a developer's own machine.
  Add `--other-allowlist` with each file in `pins/history/` to name launches
  under earlier revisions.

## What it does not do

- The first install is trusted as found (trust on first use). Checking a
  first install against everyone else's is the public fingerprint log's job.
- The keys sit in the same account as the pins. Pins stop silent changes and
  other people's code, not someone who already runs commands as the
  developer.
- Remote MCP servers, `docker run`, `pnpm dlx` and `bunx` are not pinned.
  `pv pin` says so rather than guess.
