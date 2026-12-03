# 0051: Both halves of a hybrid signature sign one bound message

Status:     proposed (2026-12-03). Amends the envelope of ADR 0050: new
            checkpoints are signed bound; checkpoints signed under ADR 0050
            keep verifying under its rule. Accept on review.
Date:       2026-12-03
Pinned by:  tests/test_pq_checkpoint_signatures.py::test_a_bound_signature_stripped_to_ed25519_fails_even_without_a_pin;
            tests/test_pq_checkpoint_signatures.py::test_another_ml_dsa_key_cannot_be_paired_with_the_ed25519_half;
            tests/test_pq_checkpoint_signatures.py::test_the_ml_dsa_half_signs_the_bound_message_with_an_empty_context;
            tests/test_pq_checkpoint_signatures.py::test_a_forger_holding_the_ed25519_key_needs_the_pinned_ml_dsa_key;
            tests/test_pq_checkpoint_signatures.py::test_a_parallel_checkpoint_still_verifies_under_its_own_rule;
            tests/test_hybrid_vectors.py::test_every_hybrid_vector_case_holds

## What forced the decision

ADR 0050 shipped a parallel hybrid: Ed25519 and ML-DSA-65 each signed the
checkpoint hash and nothing else. Three things followed from that.

- The halves were separable. Remove the ML-DSA half and what is left is a
  valid plain Ed25519 checkpoint signature. Only a verifier that pinned the
  ML-DSA key refused it.
- The halves could be re-paired. Any ML-DSA key that signed the same hash
  could sit beside the honest Ed25519 half, and only the pin told them apart.
  A holder could not learn the right ML-DSA key from a checkpoint, because
  nothing the trusted Ed25519 key signed named it.
- The ML-DSA half used the FIPS 204 context string `pv-hybrid-envelope/1`.
  A KMS or HSM that offers only the empty context could not have produced it.

## The decision

Both halves sign one message:

```
M = "pv-hybrid-envelope/2" 0x00 || hash (32) || Ed25519 public key (32) || ML-DSA key id (32)
```

`hash` is the raw 32 bytes of `signed_hash`. The ML-DSA key id is the
sha256 of the raw ML-DSA-65 public key, the value verifiers pin. Every field
after the fixed prefix has a fixed length, so no two inputs encode to the
same message (117 bytes). Ed25519 signs `M`. ML-DSA-65 signs `M` with an
EMPTY context string: the prefix is the domain separation, and an empty
context is what a key held in a KMS or HSM can produce.

The envelope is the ADR 0050 envelope plus one field,
`"binding": "pv-hybrid-envelope/2"`. A verifier:

1. MUST check the field set and every length exactly, and recompute the key
   id from the public key, as for ADR 0050.
2. MUST refuse an unknown `binding` value.
3. MUST verify BOTH halves over `M`, whether or not an ML-DSA key is pinned.
4. With a pinned ML-DSA key id, MUST refuse any other key.
5. Without one, MAY accept and MUST say the ML-DSA key is not pinned: only
   the Ed25519 key vouches for it, and a forger holding the Ed25519 key can
   vouch for its own.

What this buys:

- A stripped bound signature fails everywhere. Its Ed25519 half signed `M`,
  not the bare hash, so it is not a valid plain signature for any verifier.
- A re-paired one fails everywhere. `M` names the ML-DSA key id, so an
  Ed25519 half signed for one ML-DSA key does not verify beside another.
- A holder can learn the ML-DSA key. While Ed25519 is unbroken, a bound
  signature from a trusted Ed25519 key authenticates the ML-DSA key it
  names. A holder can record it and refuse anything less afterwards.

The signer emits bound envelopes from now on. Checkpoints signed under ADR
0050 (no `binding` field) verify under ADR 0050's rule, unchanged.

## What this costs us

- A verifier that knows only ADR 0050 refuses a bound envelope: the field
  set does not match. That is the intended failure, and the reference
  verifier and the specification copy are updated together.
- 35 more bytes per checkpoint signature (the `binding` field).

## What this does not do

- It does not make a pin unnecessary. Against a forger holding the Ed25519
  key, the ML-DSA key must be pinned, by configuration or learned before the
  Ed25519 key fell.
- It is our own format, modelled on the IETF LAMPS composite-signature
  work: one message, domain-separated, signed by both components. We do not
  claim byte compatibility with any draft. We could not check the current
  draft when this was written, and aligning with it is open work.

## What would make us revisit

A published composite format for ML-DSA-65 with Ed25519 that a buyer asks
for by name. It would replace the prefix and layout, not the rules above.

## Vectors

`spec/test-vectors/hybrid/` holds a fixed export, its envelopes, and a
checkpoint signed in each way a verifier must accept or refuse, bound and
parallel, with the expected verdict and message in `manifest.json`. ML-DSA
signing is hedged, so the committed files are the vectors; regenerating
them (`tools/gen_hybrid_vectors.py`) gives new, equally valid ones.
`tools/check_hybrid_vectors.py` runs any verifier with the same command line
over them.
