# 0050: Checkpoints can carry a hybrid post-quantum signature

Status:     proposed (2026-12-03). Built and off by default: nothing changes
            until an operator sets `PV_RECEIPT_PQ_SIGNING_KEY`. Accept on
            review. The envelope is amended by ADR 0051 (bound halves);
            checkpoints signed under this ADR keep verifying under its rule.
Date:       2026-12-03
Pinned by:  tests/test_pq_checkpoint_signatures.py::test_a_parallel_checkpoint_still_verifies_under_its_own_rule;
            tests/test_pq_checkpoint_signatures.py::test_a_stripped_parallel_checkpoint_is_refused_only_by_the_pin;
            tests/test_pq_checkpoint_signatures.py::test_claiming_the_pinned_key_id_for_another_key_fails;
            tests/test_pq_checkpoint_signatures.py::test_a_parallel_ml_dsa_signature_needs_its_context_string;
            tests/test_pq_checkpoint_signatures.py::test_the_rust_signer_refuses_while_a_pq_key_is_set;
            tests/test_pq_checkpoint_signatures.py::test_the_live_server_signs_checkpoints_hybrid_and_names_the_key

## What forced the decision
Every signature PrivateVault makes is Ed25519: decision receipts, permits,
dispatch witnesses, receiver receipts, approvals, revocation lists and
checkpoints. A large, error-corrected quantum computer running Shor's
algorithm would forge Ed25519. It would not break SHA-256 (Grover's
algorithm only halves its strength), so the hash chains would keep their
meaning while the proof of who sealed them would not.

INVARIANTS.md promise 8 says every decision is evidence for years. A record
sealed today may have to prove its origin to an auditor after such a
machine exists, and the customers we sell to (banks, government, defence)
ask about it now. NIST published ML-DSA as FIPS 204 in August 2024, and its
transition draft (NIST IR 8547, initial public draft) deprecates
quantum-vulnerable signatures from 2030 and disallows them after 2035.

## The decision

### Hybrid, not a replacement
A checkpoint may be signed with Ed25519 AND ML-DSA-65, and a hybrid
signature is valid only when both halves verify. ML-DSA is young
mathematics (SIKE, another post-quantum candidate, fell to a classical
attack in 2022); Ed25519 is not quantum-safe. Requiring both keeps the
signature sound while either one holds.

ML-DSA-65 (NIST security category 3) comes from pyca/cryptography 50 over
OpenSSL 4, which `uv.lock` already pins. There is no new dependency, and
no cryptography of our own.

### Checkpoints first
A checkpoint (`pv-checkpoint/1`) commits to every record before it through
a SHA-256 accumulator, plus counts and each agent's chain head. Someone who
can forge Ed25519 still cannot change, remove or insert a covered record
without a SHA-256 second preimage. So one ML-DSA signature per checkpoint
protects the whole history before it, at about 10 KB per checkpoint rather
than 10 KB per record, and the decide and authorize paths do not change.

### The envelope
The ordinary Ed25519 envelope, with `algorithm` set to
`"Ed25519+ML-DSA-65"` and exactly three more fields:

| Field | Value |
|-------|-------|
| `pq_public_key` | hex of the 1,952-byte ML-DSA-65 public key |
| `pq_key_id` | `sha256(raw public key)`, hex: the value verifiers pin |
| `pq_signature` | hex of the 3,309-byte ML-DSA-65 signature |

Both halves sign the same bytes: the ASCII hex of `signed_hash`, which is
what the Ed25519 half has always signed. The ML-DSA half uses the FIPS 204
context string `pv-hybrid-envelope/1`, so a signature the same key makes for
any other purpose never verifies here.

### Verification
- With a pinned ML-DSA key (`--trusted-pq-key-id` in
  `tools/verify_records.py`, `trusted_pq_key_ids` in
  `agent_dna.checkpoint.signature_problem`), the checkpoint MUST be hybrid
  and both halves must verify. An Ed25519-only checkpoint then fails: that
  is what stops a signature stripped back to its classical half.
- With no pinned ML-DSA key, the Ed25519 half is verified as before, the
  ML-DSA half is checked for shape, and the verifier prints that the
  post-quantum half was NOT VERIFIED.
- `pq_key_id` is recomputed from `pq_public_key`, never taken from the
  envelope. The field set and every length are exact, so another parameter
  set (ML-DSA-44, ML-DSA-87) is refused rather than accepted.
- The independent verifier stays independent: it implements the check
  itself, and imports `cryptography` only when it has a post-quantum half to
  check, just as it imports PyNaCl only for Ed25519. Chain checks still run
  on the standard library alone.
- `examples/post_quantum_checkpoint_demo.py` runs these checks against an
  honest log and a log forged with the Ed25519 key, and asserts each
  verdict (CI: `tests/test_post_quantum_checkpoint_demo.py`).

### Keys
`PV_RECEIPT_PQ_SIGNING_KEY` is a 64-hex ML-DSA seed (the 32-byte FIPS 204
seed). `python -m agent_dna.pq_signing keygen --out FILE` writes one with
mode 0600 and prints the key id to pin, and `GET /` reports it as
`signing.checkpoints.pq_key_id`. On Kubernetes it goes through the chart's
`extraEnv` from a Secret; the chart has no dedicated value for it yet. Each of these refuses rather than signs
without the post-quantum half:
- a `gcpkms:` reference for the ML-DSA key (AWS KMS and a separate signer
  process were wired by ADR 0053);
- an ML-DSA seed equal to the Ed25519 seed;
- a cryptography or OpenSSL build without ML-DSA;
- `PV_USE_RUST_SIGNER=1`, because the Rust runtime has no ML-DSA.

An ML-DSA key with no Ed25519 key (`PV_RECEIPT_SIGNING_KEY` unset) signs
nothing. `python -m agent_dna.checkpoint` refuses, since its only job is a
signed checkpoint. The runtime starts unsigned, as it does with no key at
all, and its signing status (the startup banner and the composition
manifest) says the ML-DSA key is unused. Refusing to start instead stopped
the treasury demo and the proof gate (`tools/prove.py`) whenever they ran
from a shell with only the ML-DSA key exported.
`PV_SECURE_PROFILE=1` already refuses to start without the Ed25519 key.

## What this costs us
- Size. A hybrid checkpoint signature is about 10.5 KB of hex, against
  about 300 bytes for Ed25519 alone. On every record envelope it would be
  roughly 36 times today's size, which is why records are not hybrid yet.
- Time. One ML-DSA signature and one self-verification per checkpoint.
  Not benchmarked here; checkpoints are infrequent.
- ML-DSA signing is randomised ("hedged"), so two signatures of the same
  checkpoint differ. Nothing relies on byte-identical signatures for
  checkpoints, unlike the Ed25519 Rust and Python parity test.
- The window. Records after the newest hybrid checkpoint that someone else
  holds are protected by Ed25519 alone. Fetch checkpoints on a schedule.
- We claim no FIPS 140-3 validation: the implementation is OpenSSL's, used
  through pyca/cryptography.

## What this does not do
- Record envelopes, permits, dispatch witnesses, receiver receipts,
  approvals, revocation lists, export manifests and counterparty
  acknowledgements are still Ed25519 only. A quantum forger could forge any
  of them on its own; the records a held hybrid checkpoint covers stay
  pinned. (ADR 0057 signs export manifests and acknowledgements hybrid.)
- ML-DSA keys cannot live in AWS KMS or Google Cloud KMS through
  `agent_dna.key_custody` yet.
- The counterparty ledger verifies only the Ed25519 half of a hybrid
  checkpoint; it has no ML-DSA pins yet.
- PrivateVault does no key exchange of its own. TLS key exchange for the
  receiver kit and the sidecar is whatever the TLS stack negotiates; ML-KEM
  is out of scope here. ADR 0055 checks and reports it.
- The DRP specification describes the envelope (docs/SIGNING.md Rule 7 in
  drp-spec) and carries its vectors (test-vectors/hybrid).

## What would make us revisit
Hybrid record envelopes, once their size is acceptable or a compact
key-id-only form is designed; ML-DSA custody in a KMS or HSM; a weakness
found in ML-DSA or a revised parameter set; NIST finalising IR 8547; or a
customer that needs ML-DSA-87 (category 5) for CNSA 2.0.
