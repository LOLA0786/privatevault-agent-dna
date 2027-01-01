# Backing up and restoring the ledgers

The ledgers are the evidence: decision records and their signatures,
permit mints and single-use claims, suspensions and revocations, grant
spend, lineage, the circuit breaker and receiver receipts. Losing them loses
the audit trail; restoring them wrongly is worse, because a ledger that
looks complete but is not would still be trusted. So a backup here comes
with the means to prove its restore.

## Take a backup

```sh
# PostgreSQL (PV_DATABASE_URL); pg_dump of the server's major version on PATH
python -m agent_dna.backup backup --database-url "$PV_DATABASE_URL" \
    --out /backups/pv-$(date -u +%Y%m%dT%H%M%SZ) \
    --signing-key awskms:arn:aws:kms:REGION:ACCOUNT:key/BACKUP_KEY   # or a seed file

# SQLite (single instance, and the receiver kit's ledger)
python -m agent_dna.backup backup --sqlite data/privatevault.db --out /backups/pv-...
```

The directory holds the dump and `manifest.json`: the dump's SHA-256, and a
fingerprint of every table (row count and a SHA-256 over every row) plus the
latest decision hash per agent. On PostgreSQL the fingerprint and the dump
come from one exported snapshot, so a backup taken while agents keep
deciding is exact. With `--signing-key` the manifest is signed (local seed
or KMS, ADR 0023); use a key that is not one of the runtime's signing keys.

Store backups outside the database's failure domain (another account or
region), encrypted at rest by the storage (for example S3 with SSE-KMS and
Object Lock). The dump contains everything the ledgers contain, including
action parameters.

## Check a backup

```sh
python -m agent_dna.backup verify /backups/pv-... --public-key BASE64_BACKUP_KEY
```

Refuses a changed or truncated dump, an edited manifest, a manifest signed
by another key, or an unsigned manifest when a key is required.

## Restore, and prove it

```sh
createdb pv_restored
python -m agent_dna.backup restore /backups/pv-... \
    --database-url postgresql://.../pv_restored --public-key BASE64_BACKUP_KEY
```

Restores only into an empty database (or a new SQLite file), then compares
every table with the manifest and re-verifies every decision chain. If
anything differs it reports failure, even though the data was loaded. Point
`PV_DATABASE_URL` at the restored database only after it reports
`"verified": true`.

Run this as a drill on a schedule, not only in an emergency: a backup that
has never been restored is a hope. CI restores a live-written backup on
every commit (`tests/test_backup.py`).

## Always pass `--public-key`

`verify` and `restore` refuse to run without `--public-key`. Without it the
only key to check against is the one written inside the manifest, and a
forged backup carries its forger's key there, so the signature verifies and
proves nothing. `--trust-embedded-key` exists for checking a copy for
corruption; it does not establish where a backup came from, and its output
says so: `"origin_verified": false` with a warning.

An empty key is refused, not ignored. `--public-key "$BACKUP_KEY"` with the
variable unset passes an empty string; that is an error, never a fall-back
to the key inside the backup.

The dump a manifest names must be a plain file name inside the backup
folder. A manifest pointing at `../`, an absolute path, or a symlink that
leads out of the folder is refused.

## Restoring an older backup rolls state back

A restore proves the restored database equals the backup. It cannot prove
the backup is the latest one. Everything written after the backup was taken
is gone, including:

- grant and delegation revocations, stops of agents, and guards' findings;
- the records that make a permit single-use, and that mark an approval or a
  vote as used;
- which bills have a permit, and what a role such as stores has said since.

After restoring a backup that is older than the database it replaces:

1. Re-apply every revocation and stop made since the backup. The tool
   cannot know what they were.
2. **If you did not use `agent_dna.backup restore`**, such as after a disk
   snapshot or `pg_restore` by hand, start the server with
   `PV_MINT_NOT_BEFORE` set to the moment of the restore, in seconds since
   1970 (`date +%s`). The tool writes that moment into the database itself.
   Nothing notices when a snapshot is put back and this is forgotten.
3. Ask people to approve again, and roles to say again, what is still open.
   No decision, approval, vote or statement that was signed up to the
   restore counts any more (ADR 0086), also the honest ones.
4. Compare the payments since the backup with the bank before anybody
   approves a bill again. The server has forgotten them. A receiver with a
   ledger of its own refuses a bill that it knows.

If `PV_MINT_NOT_BEFORE` is set to anything that is not a finite number (an
empty string, `nan`), nothing counts until it is fixed: a broken cut-off must
not read as no cut-off.

`/v1/verify` reports a correctly restored older backup as intact, because
its chains are. It says nothing about whether newer state existed.

## What this is not

- Point-in-time recovery. Use the database platform for that (WAL archiving,
  or a managed database's automated backups); this is the logical copy you
  can verify and restore anywhere, and the one an auditor can check.
- A guard against an operator who controls both the database and the backup
  signing key.
