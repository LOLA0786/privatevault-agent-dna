# Good first issues

Each item is a gap that is already visible in the code. None of them
is a claim that the work is small in calendar time. A useful change
adds a test that fails if the gap comes back, and updates
`docs/WHAT-WE-DO-NOT-CLAIM.md` if the limit it names goes away. Read
[the licence of what you contribute](../CONTRIBUTING.md#the-licence-of-what-you-contribute)
first.

1. **Cloud KMS envelope backend.** `agent_dna/pq_custody.py` refuses
   `gcpkms:` for ML-DSA. `agent_dna/envelope_custody.py` wraps with a
   local file, AWS KMS `GenerateDataKey`, or Vault Transit, and has no
   Cloud KMS symmetric wrap. Add one beside `AwsKmsEnvelope`, with a
   stand-in client, and keep the seed out of the error text.

2. **Attach learned invariants when a log is configured.**
   `agent_dna/invariants.py::InvariantLearner` already fits allowed
   predecessors. `agent_dna/composition.py` still sets the invariant
   level to `not_configured` after `PV_PROFILE_TRACES` has fit a
   scorer. Wire the learner only in that case, and test that an unseen
   transition is refused.

3. **Score each agent against its own profile.**
   `agent_dna/scan/calibrate.py` writes one fingerprint per agent and
   then tells the operator that the service fits a single manifold
   from the whole file. `agent_dna/profile_store.py` can load a
   snapshot. The runtime scorer does not. Load the snapshot for
   `action.agent_id`, and fail closed when that agent has none.

4. **Stop the signer process reading a plaintext seed.**
   `agent_dna/pq_custody.py` (`serve`, `_read_seed_file`) requires a
   mode-0600 hex file. Let it open a `custody:` name from
   `agent_dna/envelope_custody.py` so the seed is not also sitting in
   a second file.

5. **Make `rotate_and_record` install the new public key.**
   `agent_dna/key_lifecycle.py` records a rotation and does not change
   the active signer or `PV_TRUSTED_PUBLIC_KEYS`. The limit is stated
   in `docs/WHAT-WE-DO-NOT-CLAIM.md`. Do not write the new seed to a
   log or to the record.

6. **Require custody when the secure profile is on.**
   `agent_dna/composition.py` checks that `PV_RECEIPT_SIGNING_KEY` is
   set when `PV_SECURE_PROFILE=1`. It accepts a raw seed. ADR 0053
   says the same for the ML-DSA key. Refuse a bare seed in that
   profile, and keep the development path working without it.

7. **Bring `docs/API-SURFACE.md` up to the route list.** The index
   says the page predates several routes. `docs/architecture/FLOWS.md`
   is the list `tests/test_docs_structure.py` checks. Update the older
   page so the two do not disagree, or point every section at FLOWS
   and delete the stale route tables.

8. **Load-test the MCP path.** `benchmarks/locustfile.py` posts only
   to `/v1/decide`. The README still says MCP transport enforcement
   has not been load-tested. Add a task that drives a wrapped
   `tools/call`, and record a failure count of zero before writing a
   number down.

9. **Fit the AMLSim-shaped example without a no-op scorer.**
   `examples/amlsim/run_amlsim_sample.py` uses `NoOpScorer` and says
   no behavioral profile has been trained. `agent_dna/scan/calibrate.py`
   can fit a profile from the transfer rows. Do it without reading
   `IS_FRAUD` into the features. The generator's labels are synthetic;
   do not report them as AMLSim ground truth.
