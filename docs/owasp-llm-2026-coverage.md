# PrivateVault control notes by LLM risk topic

These notes describe selected PrivateVault features. The [OWASP 2025 index](owasp-llm-top10-2025-coverage.md)
lists the published identifiers. A control applies only to the operations
it mediates. A named test documents one scenario.

| Topic | Project assessment | Evidence and scope |
|---|---|---|
| Prompt Injection        | NOT COVERED | We do not prevent injection. The runtime evaluates proposed actions routed through it. See [scope](WHAT-WE-DO-NOT-CLAIM.md). |
| Sensitive Info Disclosure | PARTIAL | `pv wrap` redacts a wrapped server's credential in the reply it shows the client (`tests/test_pv_wrap.py::test_session_end_to_end` checks the text `my key is <redacted>`). That is the redaction the test shows. It is not a general claim that every secret in every tool result is removed. |
| Excessive Agency        | PARTIAL     | Examples include test_precedence_order, test_bundle_silence_cannot_authorize, test_gate_cannot_override_policy_deny, test_raising_authorizer_fails_closed, test_unauthorized_effect_no_matching_decision. |
| Supply Chain            | NOT COVERED | Model/adapter/corpus supply chain is out of scope. We sign decision artifacts, not model artifacts. |
| Data & Model Poisoning  | ADJACENT    | We detect behavioural consequence at runtime (drift, baseline integrity); we do not prevent training or corpus poisoning. |
| Unbounded Consumption   | PARTIAL     | Have: causal depth bounds, per-action budget, concurrent budget contention, cost-ratio anomaly, ROI floor. Missing: wall-clock limits, loop-detection state hashing, per-user rate limits, token-level accounting. |
| Misinformation          | PARTIAL     | Evidence integrity: COVERED (forged/misattributed evidence, self-labelled ground truth refused, cross-agent outcome reporting blocked). Model groundedness: NOT COVERED. |
| Hidden Context Exposure | ADJACENT    | test_verified_context_digest_mismatch_blocks binds context integrity at decision time. We do not defend against context extraction. |
| Vector & Embedding      | NOT COVERED | No embedding or retrieval surface. |
| Improper Output Handling| PARTIAL     | Tool-call argument validation before dispatch. Not browser/shell/SQL sink encoding. |

## Execution evidence
Authority provenance and execution evidence: signed, hash-chained decision
records binding an action to the policy version and authority in force at
decision time. See [evidence scope](WHAT-WE-DO-NOT-CLAIM.md).

## Honesty is enforced in code
test_authority_cli_claim_is_honest
test_unsigned_runtime_does_not_claim_signature_verification
test_all_claim_sites_agree_with_each_other
