# Release checklist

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
- [ ] Upgrade, rollback, backup, and key-rotation steps are reviewed for the target
      deployment.
- [ ] Release tag, source archive checksum, and proof-of-run artifact are recorded.
