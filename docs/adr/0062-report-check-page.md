# 0062: The report check page: a `pv mcp report` folder checked in the reviewer's browser

Status:     proposed (2026-12-08). Accept on review.
Date:       2026-12-08
Pinned by:  tests/test_browser_check.py::test_fuzzed_ledgers_check_the_same;
            tests/test_browser_check.py::test_allowlists_check_as_pv_mcp_check;
            tests/test_browser_check.py::test_ed25519_answers_as_libsodium;
            tests/test_browser_check.py::test_the_page_can_load_and_send_nothing;
            tests/demos/test_mcp_control_demo.py::test_the_report_check_page_finds_each_change

## Context

A `pv mcp report` folder (ADR 0059) is checked with `tools/verify_records.py`,
which needs Python, PyNaCl and cryptography. The person who receives the
report is often a client's security reviewer. Without that toolchain they
read `report.html`, and every verdict on it is the verdict of the machine
that made the report.

Two of the report's files are not signed at all. `report.json` holds the
summary the page renders. `launches.csv` lists the launches for a
spreadsheet. Only the reviewer's own effort ties either one back to the
signed ledgers.

## The decision

**One page, the same for every report** (`agent_dna/mcp_control/verify_page.py`).
`pv mcp report` writes `verify.html` into every report folder. Open it in a
browser and drop the folder on it, or choose the folder. The page then checks
the folder:

- **Every ledger.** It runs `tools/verify_records.py` checks 1 to 11 against
  the folder's decision key, the checks the report itself runs
  (`agent_dna/mcp_control/browser/check.js`). The verdict is the same as the
  Python's, and so is the output, line for line.
- **The allowlist and every other list the report names.** It applies
  `allowlist.check`'s field rules, its signature rules (Ed25519, parallel or
  bound hybrid, and both halves when the trust file pins the issuer's ML-DSA
  key) and its dates. It checks each list as it stood when the report was
  made, and the main list as it stands today.
- **`launches.csv` and `report.json`.** The page reads the launches from the
  signed records, as `pv mcp report` does. Both files must list exactly those
  launches, field for field and in the same order. `report.json`'s ledger
  counts, verifier verdicts, decision key and allowlist results must agree
  with what the page finds.
- **Keys the reviewer holds.** The reviewer can enter the machine's decision
  key and the allowlist issuer's key. The check then trusts those keys and
  not the folder's.

**It loads and sends nothing.** The page is one HTML file with its scripts
and style inlined. Its Content-Security-Policy is `default-src 'none'`, with
no `connect-src`, and it lets in only its own three scripts and its style,
each by SHA-256. Content from the folder is never put into the page as
markup, only as text.

**It answers as the Python does, and the tests show it.** The page reads JSON
as `json.loads` does with the verifier's hooks, down to the wording of every
error. It hashes records with `json.dumps`' canonical form, prints values as
`repr` does, and compares and keys values as Python does. It splits lines by
universal newlines and strips Python's whitespace. Where the Python would
stop with a traceback, the page reports FAIL.

`tests/test_browser_check.py` runs the page's code under Node and the Python
on the same inputs and requires the same verdicts and outputs. The inputs are:

- the spec vectors, and 12 signed ledgers with and without their envelopes
- 260 fuzzed ledgers
- about 2,200 near-JSON strings and 3,000 floats
- 220 allowlists and 90 envelopes
- crafted Ed25519 signatures: S + L, small-order keys and R, and order-8
  parts on R and on the key
- ML-DSA-65 signatures with flipped bits, the hint bytes included

The demo's own report, and changed copies of it, are checked in
`tests/demos/test_mcp_control_demo.py`.

**Pinned, rebuildable cryptography.** `crypto.js` bundles @noble/hashes
2.4.0, @noble/curves 2.4.0 and @noble/post-quantum 0.7.1 (MIT). It is built
with esbuild 0.28.2 from `tools/browser_check`, whose lock file holds each
package's integrity hash. CI rebuilds it and requires the committed bytes.

Ed25519 is checked as libsodium, and so PyNaCl, checks it:

- S below the group order
- neither the key nor R of small order
- canonical encodings
- the cofactorless equation, compared as bytes

noble's own check is cofactored, and it accepts signatures libsodium refuses.

**Where to get the page.** `pv mcp report` writes the same bytes into every
report from a given PrivateVault version. `docs/mcp-control/verify.html` in the
repository is that page, and a test keeps the two equal. A page that came
inside a folder is only as trustworthy as whoever made the folder. Compare
the folder's copy with the published one, or keep your own copy and drop any
report folder on it.

Writing the page:

    python -m agent_dna.mcp_control.verify_page --out verify.html

## Consequences

- Each report folder gains a 153 KB file.
- The page checks about one Ed25519 signature every 1.5 ms. A 3,000-record
  ledger takes about five seconds.
- A change to `check.js`, `page.js`, `page.html` or `crypto.js` changes the
  page. Regenerate the published copy with the command above; the tests fail
  until it matches.
- The python CI job installs Node 22 to run the page's code. A new job
  rebuilds `crypto.js`.

## Where the page and the Python can differ

- **JSON nested more than 900 levels deep.** The page refuses the line.
  Python reads up to its recursion limit, which depends on its version and
  build: about 1,000 levels before 3.12 and about 8,000 in 3.12.
- **Characters assigned after Unicode 15.0.** Python 3.12's `repr` escapes
  them. A browser with newer tables can print them as they are.
- **Failure messages holding a lone surrogate.** Python stops when its UTF-8
  output cannot encode the line, and the page reports that stop. A Python
  set to escape such characters (UTF-8 mode, `PYTHONIOENCODING`) prints the
  line instead.
- **`allowlist.json`, `trust.json` and `report.json`.** The page reads them
  strictly: UTF-8 only, no repeated keys, no NaN. Python's plain `json.loads`
  reads more. A file that only the lenient reading accepts is refused here.
- **Years before 1000.** strftime's `%Y` writes year 1 as `1` with glibc
  and as `0001` on macOS (and in Pythons that pad it themselves). The page
  writes four digits and accepts either form in `launches.csv` and
  `report.json`.

## What it does not do

- **Completeness.** The folder carries no checkpoint. Records removed from
  the end of a ledger, or a whole ledger left out, are not caught. The
  verifier says `completeness NOT VERIFIED`, here as in Python.
- **Key provenance.** The keys in the folder are whatever its maker put
  there. Only the keys a reviewer enters are the reviewer's own.
- **The page itself.** Whoever made a folder can ship a different page in
  it. Use the published copy or your own.
- **`report.html`.** It renders `report.json` with display names. The page
  shows its own table of launches, read from the records, in its place.
- **Checks 12 to 16** of `verify_records.py`: checkpoints, manifests and
  witness cosignatures. The report does not ship them.
