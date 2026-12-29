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

## Published v0.5.0 · 22 December 2026

| Evidence | Recorded value |
|---|---|
| Source, with a passing master CI run | [4c27cedebe3f292f0b50595c300c7fd97ebfde12](https://github.com/LOLA0786/privatevault-agent-dna/commit/4c27cedebe3f292f0b50595c300c7fd97ebfde12) |
| Changes and limits | [GitHub release](https://github.com/LOLA0786/privatevault-agent-dna/releases/tag/v0.5.0) · [release notes](../../docs/releases/v0.5.0.md) |
| [Release job](https://github.com/LOLA0786/privatevault-agent-dna/actions/runs/50989942646), including `published`, which installed and ran the downloaded files | Completed, success |
| Image, from [image-digest.txt](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.5.0/image-digest.txt) | `ghcr.io/lola0786/privatevault-agent-dna@sha256:59834928615e487b0877f2e3eb1b5917454a7fce9edcd8df829bfe7d16b0ec8a` |
| [Wheel](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.5.0/privatevault_agent_dna-0.5.0-py3-none-any.whl) · SHA-256 | `de81b6650d3af981ad5bfdb884d089300e310de43a963be0131ca2938899f724` |
| [Source distribution](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.5.0/privatevault_agent_dna-0.5.0.tar.gz) · SHA-256 | `25ba4f547304adcb6f31df30349ea457312743c37e04cf35e8e769e2869b1a93` |
| [Wheel inventory](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.5.0/sbom.cdx.json) · SHA-256 | `3f3ab1f04c54e12ea90fd9b4a8b6f08b0dbc64a8c9cc05db750c9c9996785562` |
| [Image inventory](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.5.0/sbom-image.spdx.json) · SHA-256 | `a98ab6b9bf06b4c3ea6a9336540ecc17517b1065d40cb46990b48bed22a9e453` |
| [SHA256SUMS](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.5.0/SHA256SUMS) · SHA-256 | `a76ca1207fc0489a401eb4e58187c634d522efc8597f5816038d801e4c9136bc` |

The files were also downloaded again after publication. Their hashes matched, and the wheel passed `tools/release_smoke.py`. Buyer acceptance and an independent review are not recorded yet. Verify the image and the attestations with the commands above, using `TAG=v0.5.0` and this image reference.

The [tag workflow](../../.github/workflows/release.yml) refuses a commit without a passing master CI run and keeps the release a draft until the downloaded wheel and image have run. The [Dockerfile](../../Dockerfile) uses a digest-pinned base and hashed requirements for the default build. A custom image needs fresh evidence. The approval desk runs from a source checkout and is not in the wheel or the image.

## Published v0.6.0 · 24 December 2026

| Evidence | Recorded value |
|---|---|
| Source, with a passing master CI run | [9389b6546adadb0e1774c76eeb7ecdfba48dd4c0](https://github.com/LOLA0786/privatevault-agent-dna/commit/9389b6546adadb0e1774c76eeb7ecdfba48dd4c0) |
| Changes and limits | [GitHub release](https://github.com/LOLA0786/privatevault-agent-dna/releases/tag/v0.6.0) · [release notes](../../docs/releases/v0.6.0.md) |
| [Release job](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/release.yml?query=branch%3Av0.6.0), including `published`, which installed and ran the downloaded files | The release is public, which only this job makes it, at its end |
| Image, from [image-digest.txt](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.0/image-digest.txt) | `ghcr.io/lola0786/privatevault-agent-dna@sha256:ab6ed3f485a16dc62b7cdd01263602d3b1068da5de9f993a526291969871c0e5` |
| [Wheel](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.0/privatevault_agent_dna-0.6.0-py3-none-any.whl) · SHA-256 | `fd18d4bd5d46654d2740e45cac0b2a9cee5d3094be51c762416a99624035940f` |
| [Source distribution](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.0/privatevault_agent_dna-0.6.0.tar.gz) · SHA-256 | `d82147e7c6fc636bbc47d1b13c66ea8cc06cca912ed9f90a6767e5e0332a7a4d` |
| [Wheel inventory](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.0/sbom.cdx.json) · SHA-256 | `aa6cdacf11ca9fcf06a9cba2c1c22952f65f7747440609edbdaf0765a3aba772` |
| [Image inventory](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.0/sbom-image.spdx.json) · SHA-256 | `f1d486801359a18518159e036561a78180d1f497f70b4fbe3299af041e020d05` |
| [SHA256SUMS](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.0/SHA256SUMS) · SHA-256 | `d01d65d13c888fc25d8540e351397241fa5d3d38f5a79f8f7da372c9c10bb6a7` |

The files were also downloaded again after publication. Their hashes matched, and the wheel passed `tools/release_smoke.py`. The image was not pulled again. Every install of the workload gate from this release raises one false alarm, which v0.6.1 mends. Buyer acceptance and an independent review are not recorded yet.

## Published v0.6.1 · 25 December 2026

| Evidence | Recorded value |
|---|---|
| Source, with a passing master CI run | [c02a6945298b26a4ea90fb671620375beb676397](https://github.com/LOLA0786/privatevault-agent-dna/commit/c02a6945298b26a4ea90fb671620375beb676397) |
| Changes and limits | [GitHub release](https://github.com/LOLA0786/privatevault-agent-dna/releases/tag/v0.6.1) · [release notes](../../docs/releases/v0.6.1.md) |
| [Release job](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/release.yml?query=branch%3Av0.6.1), including `published`, which installed and ran the downloaded files | The release is public, which only this job makes it, at its end |
| Image, from [image-digest.txt](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.1/image-digest.txt) | `ghcr.io/lola0786/privatevault-agent-dna@sha256:c7c04545f426557ff1fb363e4cc8db34aebe911e33057958c4213d41185067b5` |
| [Wheel](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.1/privatevault_agent_dna-0.6.1-py3-none-any.whl) · SHA-256 | `4d6514d38016c59bb8f1871c04796df42cc2794454c28041d668a276416ca0a7` |
| [Source distribution](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.1/privatevault_agent_dna-0.6.1.tar.gz) · SHA-256 | `72f8be374f238f8373c95d966d1b9d51b04e72d4fdf84773b5c75dae2a4ca477` |
| [Wheel inventory](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.1/sbom.cdx.json) · SHA-256 | `154340b182bf21fa5993ea8f0f9ab515f866cc482db3019adb3dd6c621e9c8fb` |
| [Image inventory](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.1/sbom-image.spdx.json) · SHA-256 | `cc167064b758a8a65891fe7e6a63e3e8c21438ba79c76cf5b72fd26a46918e20` |
| [SHA256SUMS](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.1/SHA256SUMS) · SHA-256 | `c04b3f458328e21a061855a9bcc3e34b7af1774c06d8641c927859a1cb45d75e` |

The files were also downloaded again after publication. Their hashes matched, and the wheel passed `tools/release_smoke.py`. The image was not pulled again. **Not for a cluster with Cilium:** the workload gate of this release never opens an approved address there. v0.6.2 mends that. Buyer acceptance and an independent review are not recorded yet.

## Published v0.6.2 · 26 December 2026

| Evidence | Recorded value |
|---|---|
| Source, with a passing master CI run | [b65b33d764c4876bb795002ae760ad946cee4da5](https://github.com/LOLA0786/privatevault-agent-dna/commit/b65b33d764c4876bb795002ae760ad946cee4da5) |
| Changes and limits | [GitHub release](https://github.com/LOLA0786/privatevault-agent-dna/releases/tag/v0.6.2) · [release notes](../../docs/releases/v0.6.2.md) |
| [Release job](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/release.yml?query=branch%3Av0.6.2), including `published`, which installed and ran the downloaded files | The release is public, which only this job makes it, at its end |
| Image, from [image-digest.txt](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.2/image-digest.txt) | `ghcr.io/lola0786/privatevault-agent-dna@sha256:715a8e1e84e39aad8e86056ac5fcb42bc22db97db30f05bd3cb2816bbc5668ae` |
| [Wheel](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.2/privatevault_agent_dna-0.6.2-py3-none-any.whl) · SHA-256 | `a69980b75a4167535b394f5c34960559f1f6c5c1effb9073dcf3b97390606823` |
| [Source distribution](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.2/privatevault_agent_dna-0.6.2.tar.gz) · SHA-256 | `7e9d4ba6baff91accf4f93eb7ce9c27b2cefeddc8737f00be2e122a17b2d6d7b` |
| [Wheel inventory](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.2/sbom.cdx.json) · SHA-256 | `e6ed720f064b29923faf49cf556b46ec9e81c4eaad3fc8987b2112cbca54ac9d` |
| [Image inventory](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.2/sbom-image.spdx.json) · SHA-256 | `fb7512b9773421215f635f1b4e888b177af7df7462c7b0fa76e31942cfe58f69` |
| [SHA256SUMS](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.6.2/SHA256SUMS) · SHA-256 | `f0b026ed8d2c66259b8cffd5dfec5e3f326c95e809cab57028c439027ce72a19` |

The files were also downloaded again after publication. Their hashes matched, and the wheel passed `tools/release_smoke.py`. The image was not pulled again. Buyer acceptance and an independent review are not recorded yet.

## Published v0.7.0 · 26 December 2026

| Evidence | Recorded value |
|---|---|
| Source, with a passing master CI run | [8786403c74977e5a1b9d5fd697ee189d98d5d448](https://github.com/LOLA0786/privatevault-agent-dna/commit/8786403c74977e5a1b9d5fd697ee189d98d5d448) |
| Changes and limits | [GitHub release](https://github.com/LOLA0786/privatevault-agent-dna/releases/tag/v0.7.0) · [release notes](../../docs/releases/v0.7.0.md) |
| [Release job](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/release.yml?query=branch%3Av0.7.0), including `published`, which installed and ran the downloaded files | The release is public, which only this job makes it |
| Image, from [image-digest.txt](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.7.0/image-digest.txt) | `ghcr.io/lola0786/privatevault-agent-dna@sha256:b25c277ee9ce040d7e1abb20b8d3a3ccd0c1e0c2ecc579152cd852bd61893d94` |
| [Wheel](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.7.0/privatevault-0.7.0-py3-none-any.whl) · SHA-256 | `dd3fbeef1f3fb966112892a36fa94ab5c278a51e54f37851d2cb165e5ffad749` |
| [Source distribution](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.7.0/privatevault-0.7.0.tar.gz) · SHA-256 | `23e0b969e30a6692291be9a08d00eb960367f11ce1ad8acf0af23471543580ca` |
| [Wheel inventory](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.7.0/sbom.cdx.json) · SHA-256 | `9e4c4340abe5e5d995d0bf0f01f47f9490471188459796cc9674a56ed6f59dea` |
| [Image inventory](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.7.0/sbom-image.spdx.json) · SHA-256 | `12e9c30daeeb8eec754cf99146bcea594e53b3907cc0d09c8aedafd81efb8eed` |
| [SHA256SUMS](https://github.com/LOLA0786/privatevault-agent-dna/releases/download/v0.7.0/SHA256SUMS) · SHA-256 | `bfae5bce3e490e8128eb8d5aec1d3b62bb03b55f3fab836cbf4292535b662dbf` |
| On [PyPI](https://pypi.org/project/privatevault/0.7.0/) | The same wheel and source distribution |
| Receiver that this release supports | One host, with its ledger in a file, over mutual TLS |
| What came after it | [Not in this release](../../docs/VERSIONS.md) |

On 29 December 2026 `tools/published.py` downloaded the files again. PyPI and the GitHub release have the same two files, and the version from PyPI passed `tools/release_smoke.py` in an empty environment. PyPI's own provenance for both names this repository and `release.yml`, and no environment. The image was not pulled again. Buyer acceptance and an independent review are not recorded yet.

## For each future tag

Copy this record to a page named for that tag. `python tools/published.py --record` prints the rows with hashes from the published files. Fill every other row using the actual release job. If evidence is missing leave the release blocked. Follow the [existing checklist](../../docs/RELEASE-CHECKLIST.md).

| Required field | Owner and proof |
|---|---|
| Tag, signed commit, chart and package versions | Release engineer links immutable source and changelog, including migrations and breaking changes. |
| Image repository and digest, distribution hashes, chart digest | Release engineer verifies published assets against the run and records a clean pull. |
| Wheel and image inventories | Attach both SBOM files and attestation results. Confirm each inventory matches its own artifact. |
| Signer and build provenance | Save cosign and GitHub results for the precise tag, source and subject. Verify image SPDX predicate `https://spdx.dev/Document/v2.3`. |
| Known limits, exceptions and patch window | Engineering and support sign which profiles and versions are actually covered. |
| Buyer acceptance | Record timed clean install, restore, backwards compatibility, independent reviewer, outstanding exceptions and approval date. |

**No release after v0.7.0 has been published.** Later changes have no signed tag, release digest or published inventories. [They are listed](../../docs/VERSIONS.md). No version has a published support window.
