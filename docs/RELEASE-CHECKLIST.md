# Release checklist

## Cutting the release

1. Merge the version change and `docs/releases/<tag>.md` to master.
2. Wait until every master workflow passes on that commit. If a later push
   cancelled its CI run, rerun it or release the later commit.
3. A release manager listed in `.github/allowed_signers` signs and pushes the
   tag. The tagger email must be the listed one. Nobody else can do this step.

   ```bash
   git fetch origin && git tag -s v0.7.0 -m v0.7.0 <commit> && git push origin v0.7.0
   ```
4. The release workflow refuses a commit whose CI has not passed. It builds,
   signs and drafts the release, then installs and runs the downloaded files
   and image before it makes the release public. If that last job fails, the
   release stays a draft.
5. The last two jobs send the wheel and the source archive of that release to PyPI,
   install them from there and run them. A version on PyPI cannot be replaced. If the
   job `pypi` fails, rerun it: the release is already public and stays as it is. A tag
   with a pre-release part does not go to PyPI.
6. Record the published digest and hashes in
   [the release record](../deploy/procurement/PACK-2-RELEASE.md), and move what is
   released now in [VERSIONS.md](VERSIONS.md). `python tools/published.py --record`
   prints the hashes, and without `--record` it checks both pages. GitHub runs it once a
   week, so a page that was forgotten turns that run red.

### Once: tell PyPI to trust this workflow

There is no PyPI token, in GitHub or anywhere else. The owner of the PyPI account adds
a trusted publisher at <https://pypi.org/manage/account/publishing/>, before the first
release as a pending one:

| Field | Value |
|---|---|
| PyPI project name | `privatevault` |
| Owner | `LOLA0786` |
| Repository name | `privatevault-agent-dna` |
| Workflow name | `release.yml` |
| Environment name | `pypi` |

Do fill in the environment. PyPI also takes the form without one, and then any job of
`release.yml` can upload. After a release, the publisher that PyPI shows for a file names
the environment: `https://pypi.org/integrity/privatevault/<version>/<file>/provenance`.

A pending publisher does not hold the name: whoever publishes first has it. In GitHub,
Settings, Environments, `pypi`, allow only tags `v*`, and add a reviewer if a person
should say yes before each upload.

## Integrity

- [ ] Version matches `pyproject.toml`, FastAPI metadata, API docs, and changelog.
- [ ] `uv.lock` is current and CI uses the locked environment.
- [ ] Python lint, format, typing, tests, proof generation, and spec vectors pass.
- [ ] Dashboard lockfile, lint, and production build pass.
- [ ] Rust formatting, clippy, tests, parity vectors, audit, and deny checks pass.

## Package and image checks

- [ ] Use uv 0.13.15 and Python 3.12. After changing `uv.lock`, run
      `uv run --locked --extra dev python deploy/image/check.py --refresh`
      and review the exported versions and hashes. In CI, `--check-lock`
      checks the committed export without modifying it.
- [ ] Run `uv build -o dist` in a clean worktree. Run
      `uv run --locked --extra dev python deploy/image/check.py --dist dist`
      to compare the package modules, notices, quickstart JSON and browser
      files with the wheel and source archive. Governance packs and their
      sources are examples for use in a checkout. They stay out of the
      Python distributions. The container copies the source tree separately.
- [ ] The default image includes the PostgreSQL and AWS extras. Compare
      its `python -m pip list --format=json` output with `--installed` on
      Linux and Python 3.12. When overriding `PV_DB_PACKAGES` or
      `PV_KMS_PACKAGES`, freeze and check that custom profile separately.
- [ ] Compare the wheel inventory with the runtime export across platforms
      using `--wheel-sbom`. Check the image inventory by digest with `--sbom`.
      Verify the checksums, signatures and attestations for the candidate.
      A workflow dry run pushes and signs an image in the registry.

## Security

- [ ] New authority paths have malformed, unavailable, replay, and reuse tests.
- [ ] `REVIEW`, `BLOCK`, and indeterminate execution paths cannot dispatch.
- [ ] Exact-byte witness and closure evidence remain independently verifiable.
- [ ] Loop discovery is run for consequential multi-agent traces and its report
      digest is retained with execution evidence.
- [ ] Offline Discovery Loop reports pass `tools/verify_discovery.py`; every
      emitted proposal has a named human owner and no auto-apply path.
- [ ] No secret, local database, cache, dependency tree, or generated build output
      is present in the release archive.

## Claims and operations

- [ ] `CHANGELOG.md`, API docs, threat model, and non-claims match shipped code.
- [ ] Container starts as a non-root user and refuses unauthenticated startup by
      default.
- [ ] `python -m proof.upgrade` starts from the last published release and proves
      the upgrade and the way back on SQLite and PostgreSQL.
- [ ] Upgrade, rollback, backup, and key-rotation steps are reviewed for the target
      deployment.
- [ ] Release tag, source archive checksum, image digest and proof-of-run artifact are recorded.
