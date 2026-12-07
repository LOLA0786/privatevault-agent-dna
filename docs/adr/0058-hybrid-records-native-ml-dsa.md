# 0058: Every record can be signed hybrid, and ML-DSA signs in Rust

Status:     proposed (2026-12-07). Accept on review.
Date:       2026-12-07
Pinned by:  tests/test_hybrid_records.py::test_every_record_and_execution_event_is_signed_hybrid;
            tests/test_hybrid_records.py::test_the_verifier_checks_both_halves_with_the_key_pinned;
            tests/test_hybrid_records.py::test_an_auditor_can_require_every_record_hybrid;
            tests/test_hybrid_records.py::test_a_permit_mints_for_a_hybrid_signed_decision;
            tests/test_hybrid_records.py::test_a_native_signature_openssl_rejects_is_never_returned;
            tests/test_rust_mldsa_parity.py::test_rust_signatures_verify_in_openssl_and_openssl_ones_in_rust;
            tests/test_signed_decisions.py::test_hook_accepts_a_record_signed_hybrid;
            rust/tests/mldsa.rs::a_fixed_seed_gives_the_key_openssl_derives

## Context

ADR 0057 measured signing every record hybrid and rejected it: +1.4 ms at
the median and +4 ms at p99 per decision, and five times the storage.
Records reach post-quantum assurance instead through the hybrid checkpoint
that commits to them within about a second (ADR 0056). That leaves two
gaps. A record shown on its own, without the log and a checkpoint someone
else holds, is protected by Ed25519 alone. And for that first second it is
covered by nothing post-quantum at all.

Most of the 1.4 ms was OpenSSL's ML-DSA. Measured here (two-core Xeon at
2.1 GHz, OpenSSL 4.0.1 through pyca/cryptography 50), it takes 1,024 µs to
sign and 190 µs to verify; libcrux-ml-dsa's AVX2 code takes 201 µs and
82 µs, and RustCrypto's pure-Rust fips204 crate 690 µs and 154 µs. The
OpenSSL path also verified every ML-DSA signature twice: once in
`MLDSASigner.sign`, again in `bound_envelope`.

## The decision

**ML-DSA signs in Rust.** `pv_runtime` gains `RustMlDsa65Signer`
(`rust/src/mldsa.rs`) on libcrux-ml-dsa 0.0.12, pinned exactly because it is
pre-1.0. libcrux picks its code at run time: AVX2 on x86_64 processors that
have it, NEON on aarch64, portable code otherwise. A key comes from the
32-byte FIPS 204 seed, so a seed gives the same key as OpenSSL's
`from_seed_bytes`; signing is hedged with 32 fresh bytes from the operating
system; each signature is verified against its own key before Rust returns
it; the seed and the expanded key are wiped (best effort, as for the
Ed25519 signer). Signing releases the GIL.

`MLDSASigner` uses it when the wheel is installed. `PV_MLDSA_BACKEND` is
`auto` (the default), `rust` (refuse to start without the wheel, rather than
fall back) or `openssl`; `backend` says which signs (`rust-libcrux-avx2`,
`-neon`, `-portable`, or `openssl`), and `GET /`'s signing status and the
composition manifest report it. Two rules keep the evidence verifiable by
what auditors run: the Rust key is refused unless OpenSSL derives the same
public key from the same seed, and every signature, from either
implementation, is verified by OpenSSL before it is used. `bound_envelope`
no longer checks a second time when the signer declares
`verifies_own_signatures`; custody signers (ADR 0053) are still checked
there. `agent_dna.pq_signing` is now the second core module that imports
`pv_runtime`, beside `signer_bridge`; `tests/test_architecture.py` names both.

**Records, when asked.** With `PV_HYBRID_RECORDS=1` every decision record
and execution event carries the bound envelope of ADR 0051, through
`ReceiptSigner.sign_record_hybrid` (Rule 4: an unsealed or tampered record
is refused before anything is signed). Asked for hybrid records without an
ML-DSA key, the recorder refuses to start rather than sign half. It is off
by default: verifiers older than this one refuse a hybrid record envelope,
and so does the Claude Code plugin before 0.8.0.

**Envelopes leave memory.** The recorder held every envelope in memory and
loaded them all at start; at about 11 KB a hybrid envelope, that grows by
11 KB per decision ever made. With a store that keeps envelopes,
`EnvelopeMap` holds the 4,096 most recent and reads older ones back from the
store; without one, every envelope stays in memory as before.

**Checks.** `verify_envelope` and `verify_trusted_envelope` check a bound
envelope whole, so the stored decision `/v1/authorize` re-checks before it
mints a permit, and `/v1/verify`, accept a hybrid record and refuse one
whose ML-DSA half was changed. In `tools/verify_records.py`, check 10 takes
an Ed25519 or a bound hybrid record envelope, checked whole as checkpoints
are; `--trusted-pq-key-id` may now come with `--envelopes` alone and pins the
records' ML-DSA key, and fails when no record envelope carries the ML-DSA
half and no checkpoint or manifest was given, since nothing post-quantum was
then checked; `--require-hybrid-records` refuses any record envelope signed
Ed25519 alone. The origin line says how many record envelopes were hybrid
and whether their ML-DSA key was pinned. The verifier is the protocol's: the
drp-spec copy is synced byte for byte and its SIGNING.md says so.

**Where it is on.** The live demo signs every record hybrid, its auditor's
check passes `--require-hybrid-records`, and the end screen says how many
records carried both halves. The Claude Code plugin (0.8.0) checks a hybrid
record's Ed25519 half over the bound message, which names the ML-DSA key;
the ML-DSA half needs more than the standard library the hook runs on, and
`pv verify` checks it. `pv up` keeps record envelopes Ed25519 until
installed plugins are 0.8.0: a plugin updates on its own schedule.

## Consequences

`tools/bench_record_signing.py` records 2,000 decisions per configuration
into SQLite after 100 warm-up, timing the sealing, signing and store write
(the part of `/v1/decide` signing changes). Three runs on the machine above:

| record signature                  | p50 ms    | p99 ms  | envelope | store per decision |
|-----------------------------------|-----------|---------|----------|--------------------|
| Ed25519 alone                     | 0.59-0.65 | 2.9-3.3 | 398 B    | 2.3 KB             |
| hybrid, ML-DSA through OpenSSL    | 2.06-2.12 | 7.0-7.7 | 11.1 KB  | 14.4 KB            |
| hybrid, ML-DSA in Rust            | 1.45-1.50 | 5.6-5.8 | 11.1 KB  | 14.4 KB            |

- A hybrid record costs about 0.87 ms more than an Ed25519 one at the
  median, not 1.45 ms. Profiled, signing is now 0.57 ms of it: ML-DSA with
  its own check 243 µs, the OpenSSL check 196 µs, Ed25519 and its check
  80 µs. The rest is writing 12 KB more per decision. Checkpoints, witness
  cosignatures, manifests and acknowledgements sign in Rust too.
- Storage is the cost that does not shrink: 14.4 KB per decision against
  2.3 KB. The ML-DSA public key is 3.9 KB of every envelope.
- Without the wheel nothing changes but the dropped second check: OpenSSL
  signs, as before.
- libcrux-ml-dsa is pre-1.0. Its README says the portable and AVX2 code for
  field arithmetic, NTT and serialization is formally verified (hax, F*),
  not the whole scheme. Because OpenSSL checks every signature, one OpenSSL
  rejects is refused, never stored; `tests/test_rust_mldsa_parity.py` checks
  1,200 signatures across the two implementations in both directions.
- CI builds and tests the wheel on x86_64 only, so the AVX2 and portable
  paths are tested there and the NEON path (Apple silicon, Graviton) is not
  measured or tested in CI.
- New Rust dependencies: libcrux-ml-dsa, five libcrux crates under it, and
  hax-lib's procedural macros, which bring proc-macro-error2, flagged
  unmaintained (RUSTSEC-2026-0173); it runs at compile time only. `cargo
  audit` and `cargo deny` pass.
- A decide response carries the 11 KB envelope with the record.

## Still Ed25519

- **Permits.** A permit is used once within 60 seconds, so a forger would
  need to break Ed25519 inside that minute. ML-DSA would need a permit
  version every gate accepts and push the permit header to about 8 KB, the
  per-header limit nginx ships with.
- **Receiver receipts**: the next step. They are kept for years and,
  unlike records, no checkpoint covers them.
- Approvals, revocation lists, dispatch witnesses, backup manifests and
  lineage events.

## Alternatives

- **Trust libcrux's own check alone**: about 0.2 ms less per record, and a
  signature OpenSSL rejected would be stored and fail every auditor. Not
  while the crate is pre-1.0.
- **Batch signing**: one hybrid signature over a few milliseconds of
  decisions, each with a Merkle proof to it; the least storage and the
  highest throughput, and a new proof format every verifier must learn.
  Next, if volume needs it.
- **Name the ML-DSA key by id in record envelopes**: 3.9 KB less per record;
  a new envelope form, and an export that carries the key once.
- **fips204 (pure Rust)**: 690 µs to sign here, against libcrux's 201 µs.
- **Hybrid records on by default**: older verifiers and plugins would refuse
  every record the day the runtime was upgraded.
