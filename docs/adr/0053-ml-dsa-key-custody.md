# 0053: The ML-DSA key can sign without its seed being in the API process

Status:     proposed (2026-12-03). Accept on review.
Date:       2026-12-03
Pinned by:  tests/test_pq_custody.py::test_no_request_returns_the_seed;
            tests/test_pq_custody.py::test_the_signer_process_signs_bound_messages_only;
            tests/test_pq_custody.py::test_a_wrong_signature_from_the_process_is_refused_not_used;
            tests/test_pq_custody.py::test_an_unreachable_signer_refuses_the_checkpoint;
            tests/test_pq_custody.py::test_an_aws_kms_ml_dsa_key_signs_the_bound_message

## What forced the decision

`PV_RECEIPT_PQ_SIGNING_KEY` was a 64-hex seed in the API's environment.
That is how the key is configured, and it is the thing an attacker inside
the API process copies: with the seed, checkpoints can be forged anywhere
and for ever, including after Ed25519 falls, which is the one case the
ML-DSA half exists for. ADR 0050 refused KMS references because no custody
was wired.

## The decision

`PV_RECEIPT_PQ_SIGNING_KEY` names where the key is, not only what it is:

| Value | Where the key lives |
|---|---|
| 64 hex | a local seed, in this process (the default, as before) |
| `unix:/path/to.sock` | a signer process, `python -m agent_dna.pq_custody serve` |
| `awskms:<key id or ARN>` | an `ML_DSA_65` key in AWS KMS (`ML_DSA_SHAKE_256`, RAW) |
| `gcpkms:...` | refused: not wired yet |

The signer process reads a seed file it refuses to use if group or others
can read it, listens on an owner-only Unix socket, and answers two requests:
its public key, and a signature over a bound hybrid message (ADR 0051). It
has no request that returns the seed, it refuses any message that is not a
bound message naming its own ML-DSA key, and `--ed25519-public-key`
restricts it to messages naming one Ed25519 key. Run it as a different user
from the API.

Every custody signer signs the bound envelope only. Its ML-DSA half uses
the empty FIPS 204 context, which is all AWS KMS's `Sign` offers; the
parallel envelope's context is refused, not produced another way. Every
signature a custody signer returns is verified against its public key
before use, and a signer that is unreachable, refuses, or returns a
signature that does not verify fails the checkpoint. Nothing falls back to
Ed25519 alone.

## What this costs us

One more process to run, or a KMS call per checkpoint. Checkpoints are
infrequent, so neither is on the decide path.

## What this does not do

- An attacker in the API process can still ask the signer for signatures
  while it is there. What custody removes is the seed: the forgery stops
  when the access does, and the key cannot be used from anywhere else.
- The signer process is software custody, not an HSM. Its seed is a file
  on its host.
- Google Cloud KMS and PKCS#11 HSMs are not wired.
- `PV_SECURE_PROFILE=1` does not yet require custody for the ML-DSA key,
  as it does not for the Ed25519 receipt key.

The AWS adapter is tested against botocore's Stubber, which checks each
request against the installed KMS API model (`ML_DSA_65`,
`ML_DSA_SHAKE_256`, `RAW`); it has not been run against a live KMS key.
