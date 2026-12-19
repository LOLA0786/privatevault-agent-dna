# 0066: Ed25519 and ML-DSA seeds can be wrapped at rest

Status:     proposed. Accept on review.
Date:       2026-12-11
Pinned by:  tests/test_envelope_custody.py::test_file_store_holds_ciphertext_and_signs;
            tests/test_envelope_custody.py::test_rotation_keeps_old_records_verifiable;
            tests/test_envelope_custody.py::test_ml_dsa_rotation_keeps_both_hybrid_envelopes;
            tests/test_envelope_custody.py::test_aws_kms_envelope_wraps_with_a_data_key_and_fails_closed;
            tests/test_envelope_custody.py::test_vault_transit_does_not_log_or_raise_the_token

## What forced the decision

ADR 0023 puts Ed25519 signing in AWS KMS or Cloud KMS. ADR 0053 can put
an ML-DSA-65 key in a signer process, or in AWS KMS as `ML_DSA_65` if
that key spec exists. A deployment whose KMS only wraps symmetric keys
still had the ML-DSA seed in the environment, and a local seed file for
the signer process was plaintext. A copy of either seed forges every
later hybrid signature.

## The decision

`PV_KEY_CUSTODY` names a wrapping backend. `PV_RECEIPT_SIGNING_KEY` and
`PV_RECEIPT_PQ_SIGNING_KEY` may be `custody:<name>` instead of a seed.

| Backend | What wraps the seed |
|---|---|
| `file:<path>` | AES-256-GCM. The key is scrypt of `PV_KEY_CUSTODY_PASSPHRASE`. The file is mode 0600 and is refused if it is a symlink or group-readable. |
| `awskms:<key id>` | KMS `GenerateDataKey` (`AES_256`). The seed is AES-256-GCM under that data key. KMS is not asked to sign ML-DSA. The ciphertext file is `PV_KEY_CUSTODY_STORE`. |
| `vault:<url>` | Vault Transit encrypt/decrypt. The token is `PV_VAULT_TOKEN`, read from the environment, never from an argument. |

The passphrase and the token are not arguments, so they do not appear
in the process list. Logs and `repr` of the store name the key and the
version. They do not contain the seed, the passphrase, or the token. A
backend error is reported as an exception type or an HTTP status, not
as the response body.

Each key has versions. `rotate` appends a version and marks the previous
one retired. Retired public keys stay in the store. A verifier that
trusts `public_keys()` still accepts a record signed by the retired
key. Trusting only the new public key rejects the old record, which is
the check that the version was recorded. Destroying a version is not
implemented; that would be a revocation, and it is not this change.

The process unwraps the seed to sign. Envelope custody is not the same
as ADR 0023, where Ed25519 signing happens inside KMS and the private
key never enters the process.

## What this costs us

A scrypt derivation or a KMS or Vault round trip when a signer is
opened, not on every byte. The unwrapped seed then lives in the signer
object. Python cannot reliably wipe `bytes` objects; the code zeroes
the `bytearray` copies it holds.

## What this does not do

- It does not keep the seed out of process memory.
- It has not been run against a live KMS key or a live Vault. The tests
  use a stand-in that speaks `GenerateDataKey` / `Decrypt`, and a
  stand-in for the Transit HTTP call.
- Google Cloud KMS envelope wrapping and PKCS#11 are not wired.
- `PV_SECURE_PROFILE=1` does not require `custody:` or a KMS reference.
- `rotate_and_record` in `agent_dna/key_lifecycle.py` is unchanged: it
  still does not install the new seed.

## What would make us revisit

A KMS or HSM that signs ML-DSA-65 itself, so the seed never comes back
to the process. Until then, wrapping is the custody that matches the
keys KMS actually holds.
