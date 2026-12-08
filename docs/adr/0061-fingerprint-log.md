# 0061: A public fingerprint log for MCP packages, checked by `pv pin`

Status:     proposed (2026-12-08). Accept on review.
Date:       2026-12-08
Pinned by:  tests/test_fingerprint_log.py::test_log_records_what_the_registry_serves_once;
            tests/test_fingerprint_log.py::test_log_is_witnessed_and_a_rewritten_history_refused;
            tests/test_fingerprint_log.py::test_pin_refuses_bytes_the_log_did_not_record;
            tests/test_fingerprint_log.py::test_pin_never_asks_the_log_about_private_packages;
            tests/test_fingerprint_log.py::test_pin_waits_until_versions_are_old_enough

## Context

`pv pin` (ADR 0060) trusts a server's first install as found. That install
can be the odd one out:

- a compromised or misconfigured company mirror
- a network attacker holding a certificate the machine trusts
- a registry serving this machine bytes that no one else gets

Nothing compares one machine's install with everyone else's. Go solved this
for modules with its checksum database: the hash of every module version is
recorded once in a public, append-only log, and every `go` command checks
against it. MCP servers have nothing like it.

The pieces are already here: RFC 9162 Merkle trees (`agent_dna.merkle`,
kept incrementally by `agent_dna.log_tree`), signed `pv-checkpoint/2`
checkpoints (ADR 0054), and witnesses that countersign only append-only
extensions.

## The decision

**The log records, it does not accept submissions**
(`agent_dna/mcp_control/fingerprint_log.py`). The first time anyone asks for
an npm package version, the log fetches it from the registry itself and
records an entry:

    {"spec": "pv-fingerprint/1", "ecosystem": "npm",
     "package": "@acme/notes-mcp", "version": "1.0.0",
     "integrity": "sha512-...", "sha1": "sha1-...",
     "published": "2026-12-01T10:00:00.000Z", "first_seen": "2026-12-08T09:00:00Z"}

Before recording, it checks the tarball against the registry's own
`integrity` and `shasum`, and checks that the tarball comes from the
registry's own host over http(s). It never changes an entry: the first answer
stands, whatever the registry serves later. Clients only look up, so nobody
can claim a version first with the wrong bytes.

**Every answer is proved.** Each entry is a leaf, `sha256(0x00 ||
sha256(canonical entry))`, and each new tree is a `pv-checkpoint/2` signed
Ed25519 + ML-DSA-65 by the log's key. A lookup returns the entry with an
inclusion proof against a signed checkpoint, and `GET /v1/consistency`
proves a later tree extends an earlier one. Checkpoints are ordinary
`pv-checkpoint/2`, so ADR 0054 witnesses countersign them unchanged, and a
history rewritten after a witness has seen it can no longer get its
countersignature.

**One request per install.** `POST /v1/npm` takes up to 2,000 package
versions, a large server's whole tree. The log fetches the ones it has not
seen, eight at a time, signs one checkpoint for the batch, and proves every
answer against it.

**`pv pin` checks every npm package against the log**
(`agent_dna/mcp_control/log_check.py`). The developer names the log once:

    pv pin log https://fingerprints.example --key <Ed25519 hex>

This pins the key and adopts the ML-DSA key id the log advertises
(`--pq-key-id` pins it explicitly). After that, every npm install, by
`pv pin add`, `pv pin update` or a first-use `pv wrap --pin`, is checked
before anything is pinned:

- Every package in the tree from the public registry, or from a mirror named
  with `--mirror`, is looked up in one request.
- The checkpoint must be signed by the pinned keys, both halves.
- Each entry must be proved into that tree by its inclusion proof.
- The tree must extend the newest one this machine has seen, by a
  consistency proof. That tree is kept in `pins/log-state.json`, so a log
  that shows this machine a shorter or different history is refused.
- The hash npm installed must be the one the log recorded.

A different hash, a version the log cannot find, a log that cannot be
reached, or a proof that fails all refuse the install, and nothing is left
on disk. `--no-log` proceeds without the check, and records that it did.
What the log said goes into `pins.json` for each package: its leaf index,
its publish time, and the tree it was checked in.

**Private names stay private.** A package npm got from another registry, or
from a scope named with `--private`, is never looked up.

**Age.** Entries carry the registry's publish time. `pv pin log --min-age
DAYS` refuses any package in the tree published less than DAYS ago. Most
hijacked versions are found and pulled within that window.

Running a log:

    python -m agent_dna.mcp_control.fingerprint_log keygen --keys log-keys/
    python -m agent_dna.mcp_control.fingerprint_log serve --keys log-keys/ \
        --db fingerprints.db --port 8790

`keygen` prints the log's name and keys, which go to every developer and to
the witnesses that watch it.

## Consequences

- An install makes one request to the log per 2,000 packages. The first
  lookup of a version costs the log one registry fetch of the version, its
  tarball and its publish times. Later lookups of it are database reads.
- With a log named, `pv pin` needs it reachable to install a server. Servers
  already pinned start without it.
- A log operator runs the service, keeps its keys, and asks witnesses to
  watch its origin. No public instance is configured by default.

## What it does not do

- PyPI packages are not in the log. Once uv has installed a wheel, its file
  name and hash are not known, so `uvx` servers are pinned and marked
  "not checked".
- The log proves everyone got the same bytes, not that the bytes are safe. A
  version that was malicious when published is recorded as published, and
  `--min-age` is the only defence here.
- The log sees which public packages a machine installs, as Go's checksum
  database does. There is no private lookup.
- The log fetches from one vantage point. If the registry serves the log
  bad bytes first, the log records them. Witnesses vouch for the log's
  history, not for the bytes in it.
- Clients do not yet require witness countersignatures on the checkpoints
  they accept.
