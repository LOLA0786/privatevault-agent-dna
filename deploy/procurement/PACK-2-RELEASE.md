# 2 · Release evidence and publication gate

Separate the published tag from unreleased code.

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

The asset hashes above are from release metadata. The image reference is the release job's verification input. Repeat independent checks before deployment. The tag lists a single SBOM. Do not attribute the later separate image inventory, demos or approval pilot to v0.4.0. No bit-for-bit rebuild guarantee.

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

## v0.5.0 · prepared, not published

The source reads version `0.5.0`. That does not identify a published image. The [release notes](../../docs/releases/v0.5.0.md) list the changes and limits. Fill in this table from the published release. Until every row is filled, no v0.5.0 artefact is approved for a buyer.

| Evidence | Recorded value |
|---|---|
| Source commit and its passing master CI run | Pending |
| Image digest, from `image-digest.txt` | Pending |
| Wheel, source distribution and `SHA256SUMS` hashes | Pending |
| Wheel inventory `sbom.cdx.json` and image inventory `sbom-image.spdx.json` | Pending |
| Release job, including the `published` job that installed and ran the downloaded files | Pending |

The [tag workflow](../../.github/workflows/release.yml) refuses a commit without a passing master CI run and keeps the release a draft until the downloaded wheel and image have run. The [Dockerfile](../../Dockerfile) uses a digest-pinned base and hashed requirements for the default build. A custom image needs fresh evidence. The approval desk runs from a source checkout and is not in the wheel or the image.

Changes merged after the v0.5.0 commit are listed under Unreleased in the [changelog](../../CHANGELOG.md). They belong to no release.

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

**No release after v0.4.0 has been published.** No new signed tag, release digest, published inventories or support window exist for later changes.
