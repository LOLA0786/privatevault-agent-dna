# Threat model, indexed by attack

`docs/SECURITY.md` describes the security model from the defender's side:
adversaries, defenses, trust assumptions, residual risks. This document
is the other index: one row per attack, the control that stops it, the
ADR that decided the control, and the test that fails if the control is
removed. `tests/proof/test_docs_pin_tests.py` fails if any test named here
stops existing, so this table cannot quietly go stale.

The setting throughout: an agent holds valid credentials for a system of
record. The model proposes actions; PrivateVault decides them; money
actions execute only through a single-use permit bound to the exact bytes,
which the receiver gate at the system of record verifies and consumes.

## Attacks

| Attack | Where it is stopped | Control | Evidence |
|---|---|---|---|
| Amount changed after approval, inside the agent process | Sidecar refuses before any byte; receiver gate refuses if the sidecar is bypassed | Permit binds the exact wire bytes (ADR 0017); receiver verifies them (ADR 0019) | `tests/connector/test_exact_byte_http.py::test_mutated_payload_never_calls_send`, `tests/receiver/test_receiver_gate.py::test_amount_swap_refused`, `tests/agents/test_finance_ops.py::test_amount_change_after_approval_is_refused_twice`, `tests/proof/test_compare.py::test_amount_change_passes_three_controls_and_is_refused_by_the_gate` |
| Payee changed after approval | Same two places | Same | `tests/receiver/test_receiver_gate.py::test_payee_swap_refused`, `tests/proof/test_injection.py::test_payee_injected_after_approval_is_refused`, `tests/agents/test_property_broker.py::test_payee_change_after_approval_is_refused` |
| Direct call to the system of record with credentials and no permit | Receiver gate | Verification at the system of record (ADR 0019) | `tests/receiver/test_receiver_gate.py::test_direct_call_without_permit_is_refused`, `tests/receiver/test_receiver_http.py::test_proxy_blocks_bypass_and_forwards_permitted_call_once` |
| Replay of a consumed permit, including concurrent replays | Receiver ledger and sidecar ledger | Single-use against a durable ledger (ADR 0004, ADR 0019) | `tests/receiver/test_receiver_gate.py::test_replay_refused_by_receiver_ledger`, `tests/receiver/test_receiver_gate.py::test_concurrent_admit_exactly_once`, `tests/test_consume_ledger.py::test_second_verify_refused_as_consumed` |
| Permit minted for another receiver or route presented here | Receiver gate | Audience and operation bound into the permit (ADR 0019) | `tests/receiver/test_receiver_gate.py::test_audience_mismatch_refused`, `tests/receiver/test_receiver_gate.py::test_wire_action_mismatch_refused` |
| Attacker-supplied trust bundle, peer, or send callback at dispatch | Sidecar | Deployment-pinned trust bundle (ADR 0007) | `tests/connector/test_exact_byte_http.py::test_attacker_controlled_trust_bundle_never_sends`, `tests/connector/test_exact_byte_http.py::test_caller_supplied_peer_identity_is_refused` |
| Expired permit presented with a caller-stated earlier time | Sidecar | Validity judged by the sidecar's own clock (SECURITY.md, fixed issues) | `tests/connector/test_exact_byte_http.py::test_expired_permit_refused_even_when_caller_claims_earlier_time` |
| One changed wire byte, forged witness, or changed observed destination | Dispatch verification | Witness signed after send over what was observed (ADR 0008) | `tests/test_dispatch_v01.py::test_one_changed_wire_byte_blocks_dispatch`, `tests/test_dispatch_v01.py::test_forged_witness_signature_is_invalid`, `tests/test_dispatch_v01.py::test_changed_observed_destination_blocks_dispatch` |
| Second permit for the same decision, including a mint race | Mint claim ledger | One live permit per decision (ADR 0016) | `tests/test_authorize_mint_claim.py::test_sequential_mint_returns_byte_identical_authorization`, `tests/test_authorize_indeterminate_race.py::test_concurrent_claims_converge_on_one_permit` |
| Approval reused for a second ALLOW or a second permit | Approval bridge | Single-use approvals (ADR 0020) | `tests/test_approval_bridge.py::test_approval_is_consumed_atomically_and_durably`, `tests/test_api_approval_bridge.py::test_approval_reuse_yields_no_second_permit` |
| Agent approves its own action, or the caller is the approver | Approval bridge | Separation of duties (ADR 0020) | `tests/test_approval_bridge.py::test_approver_must_differ_from_requester`, `tests/test_api_approval_bridge.py::test_self_approval_is_refused` |
| Approval for action X presented for action Y; expired approval; approver not in the pinned bundle; forged signature | Approval bridge | Approval bound to the exact action digest and verified against the pinned approver bundle (ADR 0020) | `tests/test_approval_bridge.py::test_approval_for_other_action_is_refused`, `tests/test_approval_bridge.py::test_expired_approval_is_refused`, `tests/test_approval_bridge.py::test_unpinned_approver_is_refused` |
| Approval presented when no approver bundle is pinned | API | Refused outright, no decision recorded (ADR 0020) | `tests/test_api_approval_bridge.py::test_approval_block_refused_when_no_bundle_is_pinned` |
| Prompt injection in an invoice rewrites the payee; the model obeys | Decide (policy), then sidecar and receiver if injected later | Vendor master as policy; permit binding | `tests/proof/test_injection.py::test_injected_payee_is_blocked_at_decide`, `tests/proof/test_injection.py::test_model_follows_the_injection` |
| Amount above a hard cap, with or without an approval | Decide | Customer policy `block` is not approvable (ADR 0020) | `tests/agents/test_finance_ops.py::test_unknown_payee_and_hard_cap_are_blocked`, `tests/test_approval_bridge.py::test_approval_cannot_override_block_and_is_not_burned_on_allow` |
| Valid permit dispatched after the agent was suspended | Sidecar, inside the consume transaction | Suspension checked with the claim (ADR 0018) | `tests/test_suspension.py::test_dispatcher_refuses_before_send_for_a_suspended_agent`, `tests/test_suspension.py::test_no_claim_started_after_a_committed_suspension_succeeds` |
| An agent pays an account that a guard reported, and does not mention the report | Decide, and again at the mint | The server looks findings up by itself (ADR 0078) | `tests/test_guard_attacks.py::test_the_agent_cannot_leave_a_finding_out`, `tests/test_guard_attacks.py::test_a_finding_after_the_decision_stops_the_permit` |
| An approval signed before a guard's warning is used after it | Approval bridge | The approval names the findings it was signed for (ADR 0078) | `tests/test_guard_attacks.py::test_an_approval_covers_only_the_findings_it_was_signed_for` |
| A guard is taken over: it reports nonsense, withdraws a finding, floods or goes silent | Report route and decide | A guard has one key that reports, cannot clear, and is held against when silent or flooded (ADR 0078) | `tests/test_guard_attacks.py::test_reports_only_tighten`, `tests/test_guard_attacks.py::test_a_guard_can_do_nothing_but_report`, `tests/test_guard_attacks.py::test_a_silent_guard_holds_what_it_covers`, `tests/test_guard_attacks.py::test_a_flood_hides_nothing` |
| An agent pays an account that the owner never accepted, or stays under a limit with many small payments | Decide, and again at the mint | The vendor book is asked about each payment and counts it; no answer holds (ADR 0078) | `tests/test_payment_guard.py::test_only_an_account_the_owner_knows_is_paid`, `tests/test_payment_guard.py::test_small_payments_add_up_to_the_limit`, `tests/test_payment_guard.py::test_what_is_not_an_answer_holds` |
| One bill is asked for twice: by two agents, over another payment system, in another spelling, or again after a lost answer | Decide, and again at the mint | The bill book says what a bill is, and each has one attempt over all routes, which time does not end (ADR 0082) | `tests/test_bills.py::test_two_agents_at_the_same_moment_get_one_permit`, `tests/test_bills.py::test_a_second_route_is_not_a_second_payment`, `tests/test_bills.py::test_another_spelling_is_no_bill`, `tests/test_bills.py::test_time_does_not_free_a_bill_that_has_a_permit` |
| Somebody says that a bill was not paid, so that it can be paid again: unsigned, signed by another receiver, for another permit, or while the permit can still be used | `POST /v1/bills/free` | Only the receiver that the permit is for can say it, with its receipt key, and an unused permit only after its end; saying so uses the permit up (ADR 0082) | `tests/test_bill_words.py::test_no_other_word_frees_a_bill`, `tests/receiver/test_receiver_bills.py::test_it_is_let_in_or_said_to_be_unused_and_never_both`, `tests/receiver/test_receiver_bills.py::test_a_clock_that_is_set_back_does_not_let_it_in` |
| Two agents each refund a part of one order, or pay an advance and the whole freight, before either is in the ledger | Decision server | All parts of one thing are counted together against what the book says, at the ALLOW and again before the permit; a share comes back only with the receiver's signed word (ADR 0085) | `tests/test_totals.py::test_two_agents_cannot_refund_more_than_the_order` |
| The server is restored from a backup, and an approval that was used or taken back since looks current | Decision server and receiver | Nothing that was signed up to the restore counts: decisions, approvals, votes, statements, and permits at a restored receiver (ADR 0086) | `tests/test_restore_point.py::test_an_approval_from_before_a_restore_is_not_used` |
| Purchase and finance agree to a payment, and the goods never came, or came in part | Decision server | Each role that the operation lists signs how much may be paid for that version of the order; the smallest number counts for all its payments together, and neither the payer nor a stopped agent can say it (ADR 0085) | `tests/test_statements.py::test_nobody_else_can_stand_in_for_stores` |
| One of two lenders pays its part, and the other has signed nothing, has signed for less, or has taken it back after the permit. Somebody has the payer's decision server and its signing key | Receiver | The gate that pays has the public key of the other company. It lets in only what that company has signed for this loan, counts all payments against the number, and takes a zero from it directly. The answer is signed, so that a take-back that did not arrive is noticed (ADR 0085). Two payments of two companies are still not one | `tests/test_two_companies.py::test_the_bank_cannot_pay_around_the_nbfc`, `tests/receiver/test_receiver_statements.py::test_it_is_paid_or_taken_back_in_time_and_never_both` |
| The server of another company, whose agents act at ours, is in the wrong hands and signs what it likes: orders that were never agreed, for another company, for a thing that somebody else has already had, or for one thing in the name and another in the address | Receiver | Our gate has a file of its own with what each company may order, and compares action, name, address and body with it. What may happen once is claimed for the house, whoever asks. Each company has its own keys, list and end (ADR 0087). What was agreed it can still do | `tests/receiver/test_guests.py::test_a_hacked_vendor_gets_in_with_nothing_that_was_not_agreed`, `tests/receiver/test_guests.py::test_no_company_speaks_for_another`, `tests/test_visitors.py::test_somebody_has_the_key_of_one_forwarder` |
| Another company's agent sends an order that was agreed, and with it `X-User: admin`, the name of a third company, or a word that its body is a form, for the system behind our gate | Receiver | Only plain headers and those that the entry names go on. The gate itself says which company comes, and that the body is JSON (ADR 0087). At a gate for one company other headers go on unchanged | `tests/receiver/test_guests.py::test_what_a_guest_says_about_itself_goes_no_further`, `tests/receiver/test_guests.py::test_a_guest_cannot_have_its_body_read_as_something_else` |
| The server where another company lists its stopped agents sends our gate an endless answer, a drop at a time, or to an address inside our network | Receiver | The gate does not wait for it, reads 2 MB at most and follows no redirect. Only that company is refused (ADR 0087) | `tests/network/test_guests_kit.py::test_a_hacked_list_server_stops_only_its_own_company`, `tests/network/test_guests_kit.py::test_a_list_server_sends_the_gate_nowhere_else` |
| An agent runs away, or meets a decoy, and the others of its team go on, or it uses what it was allowed before | Decision server and receiver | The agent, and its team if that stops together, gets no decision and no permit, and the signed list tells receivers; only a person starts them again (ADR 0085). Agents that are not listed go on | `tests/test_team_stop.py::test_one_runs_away_and_its_team_stops` |
| A payment company says "received" and later "failed", or something on the way sends the payment twice and it answers 400 "exists already" | Receiver | For an operation that is declared to end later no HTTP status finishes or frees the bill; a person says how it ended (ADR 0084). Undeclared, that 400 frees it | `tests/receiver/test_ends_later.py::test_a_double_send_on_the_way_is_no_second_payment` |
| The decision server is started from an old backup and gives a second permit for a paid bill | Receiver | The receiver claims the bill in its own ledger, over all of its routes (ADR 0082) | `tests/test_bill_words.py::test_a_server_from_yesterdays_backup_pays_no_bill_twice` |
| The right bill is paid to another account or with another amount, or was corrected after the decision | Decide, and again at the mint | Receiver, amount and currency equal the book's, letter for letter; no approval lifts it (ADR 0082) | `tests/test_bills.py::test_the_right_bill_with_anything_else_is_refused`, `tests/test_bills.py::test_a_correction_after_the_decision_gives_no_permit` |
| Oversize body or thousands of nested brackets | Request bounds middleware and library depth bound | Bounded before parsing | `tests/test_request_bounds.py::test_oversize_body_is_413`, `tests/test_request_bounds.py::test_deep_nesting_is_refused_on_decide`, `tests/test_json_depth_bound.py::test_receiver_refuses_deep_permit_header_as_malformed` |
| Mint key used as its own dispatch witness | Startup | A key may not both mint and witness (ADR 0009) | `tests/test_secure_profile.py::test_execution_bundle_refuses_mint_key_as_its_own_witness` |
| Receiver receipt tampered or signed with another key | Independent verifier | Receiver-operator receipts, hash-chained (ADR 0019) | `tests/network/test_receiver_kit.py::test_export_and_independent_verifier`, `tests/receiver/test_receiver_independent_verifier.py::test_cli_verifies_real_ledger_in_isolation` |
| TLS traffic recorded today and decrypted once a quantum computer breaks X25519 ("harvest now, decrypt later") | TLS wherever it ends in the runtime: client calls out, the receiver gate | Hybrid ML-KEM (X25519MLKEM768) from OpenSSL 3.5+, shown by a handshake inside the process at startup; `PV_REQUIRE_PQ_TLS=1` refuses to start without it (ADR 0055). An ingress in front of the API is checked with `tools/check_pq_tls.py` | `tests/test_pq_tls.py::test_self_test_completes_a_real_handshake_on_this_openssl`, `tests/test_pq_tls.py::test_startup_refuses_without_ml_kem_when_required`, `tests/network/test_receiver_hardened.py::test_require_pq_tls_needs_tls_and_ml_kem` |

## Evidence

Run the pinning tests:

```sh
uv run pytest -q tests/receiver tests/connector/test_exact_byte_http.py tests/test_approval_bridge.py tests/test_api_approval_bridge.py tests/proof tests/agents
```

Run the proofs end to end (`proof/README.md`):

```sh
docker compose -f proof/docker-compose.yml up --build --abort-on-container-exit
```

`tools/prove.py` runs the full suite plus the adversarial set and seals a
proof-of-run; `tools/verify_receiver_receipts.py` verifies a receiver's
receipt chain without importing this package.

## Non-goals

Stated so nobody reads more into the table than it says.

- Complete mediation of raw sockets. An agent that never calls the
  sidecar and whose network can reach the upstream directly is stopped
  only if the upstream sits behind a receiver gate. Making the gate the
  sole network path is a deployment property.
- A compromised receiver operator or receiver receipt key. Receipts prove
  what the gate admitted; they are the receiver's own statement.
- Model quality. The proofs use scripted models on purpose; nothing here
  claims a model cannot be talked into proposing a bad action. The claim is
  that proposing it does not move money.
- Durable grant budgets. The cumulative budget is held in process and
  resets on restart (`docs/WHAT-WE-DO-NOT-CLAIM.md`).
- Multi-host single-use. The ledgers are single SQLite files.
- TLS peer identity in the demos. The demo transport uses a fixed label;
  the production transport derives peer identity from the handshake.
- One human holding two credentials. Separation of duties compares
  identity strings the deployment supplies.
- Multi-approver quorum, and approval of drift, consensus, or economics
  escalations.
- What the upstream does after admission. Reconciliation against the
  system's own ledger is separate.
