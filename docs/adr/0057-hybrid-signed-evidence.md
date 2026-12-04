# 0057: Export manifests and counterparty acknowledgements are signed hybrid

Status:     proposed (2026-12-04). Accept on review.
Date:       2026-12-04
Pinned by:  tests/test_hybrid_evidence.py::test_evidence_is_signed_hybrid_once_an_ml_dsa_key_is_set;
            tests/test_hybrid_evidence.py::test_a_pinned_key_refuses_a_manifest_resigned_with_ed25519_alone;
            tests/test_hybrid_evidence.py::test_the_standalone_verifier_checks_custody_and_both_halves;
            tests/test_hybrid_evidence.py::test_library_and_standalone_verifier_agree;
            tests/test_hybrid_evidence.py::test_the_signed_export_is_the_export_with_a_hybrid_manifest;
            tests/test_hybrid_evidence.py::test_a_pinned_holder_key_refuses_an_ack_resigned_with_ed25519_alone

## Context

Checkpoints carry a bound Ed25519 + ML-DSA-65 signature once
`PV_RECEIPT_PQ_SIGNING_KEY` is set (ADRs 0050, 0051), witnesses countersign
the same way (ADR 0054), and with ADR 0056 every decision is under such a
checkpoint within about a second. Signing every record that way was measured
and rejected: +1.4 ms p50 and +4 ms p99 per decision, and five times the
storage.

Two artifacts that leave the operator stayed Ed25519:

- **Export manifests** (`agent_dna/export_manifest.py`): the SHA-256 of an
  export, its record count, when and for whom it was made, signed. It is
  what shows that the file an auditor holds is the file the operator
  exported. Only the library could make or check one: no route produced it,
  and the standalone verifier did not read it.
- **Counterparty acknowledgements** (`pv-checkpoint-ack/1`): the holder's
  signed "I hold checkpoint X", which the issuer keeps as proof it disclosed.

Both are kept to be relied on years later, which is where a signature that
a future quantum computer can forge matters most: an acknowledgement of a
checkpoint never held, or a manifest for an altered export, could be made
then and dated now. Both are rare, one per export or exchange, so a hybrid
signature costs nothing on the decision path.

## The decision

**One helper signs evidence** (`agent_dna.pq_signing.sign_evidence`): bound
hybrid when the signer holds an ML-DSA key, else Ed25519. Checkpoints,
witness cosignatures, export manifests and acknowledgements all go through
it, so none signs classically by oversight once the key is set.

**One rule checks it** (`agent_dna.checkpoint.envelope_problem`): an envelope
over any hash, under the rules of ADRs 0050 and 0051. A bound envelope is
checked whole, pinned or not; a pinned ML-DSA key requires a hybrid
signature by it with both halves valid; Ed25519 alone passes only where
nothing is pinned. `signature_problem` for checkpoints is now that rule over
the checkpoint's hash.

**Export manifests.** `create_export_manifest` signs with the helper.
`verify_export_manifest(..., trusted_pq_key_ids=...)` checks with the rule
and reports `post_quantum_verified`, true only for a valid hybrid signature
under a pinned key. `GET /v1/audit/export/signed` (audit or full scope)
returns one zip: `records.jsonl`, the bytes `GET /v1/audit/export` returns,
and `manifest.json`, naming its SHA-256, its record count, the time and the
requesting key's name. It is refused (503) without a signing key, since an
unsigned manifest proves nothing about custody. `tools/verify_records.py
--manifest` (check 16, CUSTODY) checks the file's SHA-256 and record count
and the manifest's signature exactly as it checks a checkpoint's, so
`--trusted-pq-key-id` applies to it; `--trusted-key` may come with
`--manifest` alone. The verifier prints custody on its own line: it says who
exported this file and when, not who sealed each record.

**Acknowledgements.** `CounterpartyLedger.acknowledge` signs with the
helper. `verify_acknowledgement(..., holder_pq_key_ids=...)` refuses one
signed with Ed25519 alone, or by another ML-DSA key, under a pin.

**The verifier is the protocol's.** `tools/verify_records.py` is vendored in
drp-spec byte for byte; the copy there is synced in lockstep, its pin in
`tests/test_verifier_spec_parity.py` updated, and drp-spec's
`docs/EXPORT-MANIFEST.md` describes the manifest.

## Consequences

- Measured: a hybrid manifest or acknowledgement takes about 1 ms to sign
  (median of 50; worst 2.4 ms), against 0.04-0.2 ms for Ed25519, and grows
  from about 0.7 KB to 11.4 KB. The decision path is unchanged, and the
  latency guard with it.
- Formats are unchanged: a manifest has the same fields and an
  acknowledgement the same spec; only the envelope inside may be hybrid.
  Ed25519 manifests and acknowledgements made before still verify where no
  ML-DSA key is pinned.
- A manifest covers custody from export on. An operator who rewrote the log
  before exporting can sign a manifest over the rewritten file; origin still
  needs the envelopes, and completeness checkpoints someone else holds.
- The signed export does not carry the envelopes. Their export keeps
  orphaned envelopes visible on purpose, and a consistent pair needs both
  read in one snapshot; an auditor fetches them as before, and a decision
  arriving between the two downloads makes them disagree.

## Still Ed25519

Record envelopes, permits, dispatch witnesses, receiver receipts, approvals,
revocation lists and backup manifests: on the decision path, or the
operator's own. Records reach post-quantum assurance through the hybrid
checkpoints that cover them.

## Alternatives

- **Every record hybrid**: the measurements above.
- **The manifest in a response header**: a hybrid envelope is about 10.5 KB
  of hex, past common header limits.
- **A separate manifest route**: two requests see two exports once a
  decision arrives in between.
- **Envelopes in the zip, filtered to the exported records**: it would hide
  the orphaned envelopes the export keeps visible so a verifier refuses them.
