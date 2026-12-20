# The report check page's cryptography

`agent_dna/mcp_control/browser/crypto.js` is built here (ADR 0062). It is the
only code in the report check page that this repository did not write. It
gives the page, as `PVCrypto`:

- SHA-256, from @noble/hashes
- Ed25519, from @noble/curves, checked as libsodium (PyNaCl) checks it: see
  `entry.js`
- ML-DSA-65 (FIPS 204), from @noble/post-quantum

The versions are pinned exactly in `package.json`, and `package-lock.json`
holds each package's integrity hash. CI rebuilds the file and requires the
committed bytes (`.github/workflows/ci.yml`, job `browser-check`).

To rebuild it and check that it is the committed file:

    cd tools/browser_check
    npm ci
    npm run build
    git diff --exit-code -- ../../agent_dna/mcp_control/browser/crypto.js

To move to new versions:

1. Change the exact versions in `package.json`. @noble/post-quantum pins its
   own @noble/curves and @noble/hashes; use the same versions here, so the
   page carries one copy of each.
2. Run `npm install`, then `npm run build`.
3. Update the versions in `THIRD_PARTY_NOTICES.md`. `build.mjs` writes the
   bundle's banner, versions and licence, from the installed packages.
4. Regenerate the published page:

       python -m agent_dna.mcp_control.verify_page --out docs/mcp-control/verify.html

5. Run `tests/test_browser_check.py`. It checks the new code against the
   Python verifier, including the Ed25519 and ML-DSA-65 edge cases.
