# 2 · Release evidence and publication gate

**20 December 2026 · Internal record.** Separate the published tag from the code under review.

## Published v0.4.0 · 20 October 2026

| Evidence | Recorded value |
|---|---|
| Source | [e9c2dfc2ef6c37963a4df0dbc5c4096198765843](https://github.com/LOLA0786/privatevault-agent-dna/commit/e9c2dfc2ef6c37963a4df0dbc5c4096198765843) |
| Changes and assets | [GitHub release](https://github.com/LOLA0786/privatevault-agent-dna/releases/tag/v0.4.0) · [tagged changelog](https://github.com/LOLA0786/privatevault-agent-dna/blob/v0.4.0/CHANGELOG.md) |
| Image verified in the [release job](https://github.com/LOLA0786/privatevault-agent-dna/actions/runs/39415762360/job/118604251544) | `ghcr.io/lola0786/privatevault-agent-dna@sha256:e66f1b84a45a9f4ffc48557a3958e13d63b82960046c32d9d373f740cf9ba826` |
| [Wheel](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.4.0/privatevault_agent_dna-0.4.0-py3-none-any.whl) · SHA-256 | `95b8929b0e9418c7b41c96118e354a43c76edf6f9b46f532702727c02d1c4d3a` |
| [Source distribution](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.4.0/privatevault_agent_dna-0.4.0.tar.gz) · SHA-256 | `98f0626c2ddb20410e1a0c7371b23035e76de4bd3b9c846b12672df10b08a1e2` |
| [CycloneDX SBOM](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.4.0/sbom.cdx.json) · SHA-256 | `54a67e48f22bea8513b42dfada2a1b8d6734cfc0dbc4ac1cc9b1865f9185cafb` |
| [SHA256SUMS](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.4.0/SHA256SUMS) · SHA-256 | `28d269d5fe9b4ad43dbc4fa2382798d0f3ab47d5d4d220cde4186fefed9d0330` |

The asset hashes above are from release metadata. The image reference is the release job's verification input. Repeat independent checks before deployment. The tag lists a single SBOM. Do not attribute December's separate image inventory, later demos or this pilot to the October tag. No bit-for-bit rebuild guarantee.

```bash
set -eu
REPO=LOLA0786/privatevault-agent-dna
TAG=v0.4.0
REF=ghcr.io/lola0786/privatevault-agent-dna@sha256:e66f1b84a45a9f4ffc48557a3958e13d63b82960046c32d9d373f740cf9ba826
gh release download "$TAG" --repo "$REPO" --dir "$TAG"
cosign verify "$REF" \
  --certificate-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "oci://$REF" --repo "$REPO" \
  --signer-workflow "$REPO/.github/workflows/release.yml"
gh attestation verify "$TAG"/*.whl --repo "$REPO"
```

Compare all downloaded hashes above using `sha256sum "$TAG"/*` before accepting the files. Reject branch-signed dry runs as release artefacts. Keep verifier outputs with the installed digest.

## 278748f · unreleased baseline

[Revision](https://github.com/LOLA0786/privatevault-agent-dna/tree/278748f6ec09932578a86f158774d635ec7c3cf3) includes a cross-organisation HTTP demonstration, console corrections and image dependency/inventory changes. [CI](https://github.com/LOLA0786/privatevault-agent-dna/actions/runs/50628967632) records the base revision. The new procurement patch has separate local evidence. The chart's appVersion and package version still read `0.4.0`. Neither identifies a new image for this commit.

The [Dockerfile](../../Dockerfile) uses a digest-pinned base and hashed requirements for the default build. [CI](../../.github/workflows/ci.yml) runs checks including dependency audit. The [tag workflow](../../.github/workflows/release.yml) declares a wheel dependency CycloneDX SBOM, an SPDX image SBOM for the pushed digest, Sigstore attestations and cosign verification. These describe a build process. A custom image needs fresh evidence. The human portal runs from a source checkout and is excluded from the standard wheel and image.

## For each future tag

Copy this record to a page named for that tag. Fill every row using the actual release job. If evidence is missing leave the release blocked. Follow the [existing checklist](../../docs/RELEASE-CHECKLIST.md).

| Required field | Owner and proof |
|---|---|
| Tag, signed commit, chart and package versions | Release engineer links immutable source and changelog, including migrations and breaking changes. |
| Image repository and digest, distribution hashes, chart digest | Release engineer verifies published assets against the run and records a clean pull. |
| Wheel and image inventories | Attach both SBOM files and attestation results. Confirm each inventory matches its own artifact. |
| Signer and build provenance | Save cosign and GitHub results for the precise tag, source and subject. Verify image SPDX predicate `https://spdx.dev/Document/v2.3`. |
| Known limits, exceptions and patch window | Engineering and support sign which profiles and versions are actually covered. |
| Buyer acceptance | Record timed clean install, restore, backwards compatibility, independent reviewer, outstanding exceptions and approval date. |

**December candidate publication is blocked.** No new signed tag, release digest, published inventories or support window have been assigned to the local changes.
