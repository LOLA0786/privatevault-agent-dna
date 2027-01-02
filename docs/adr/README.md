# Architecture decision records

Numbered decisions that will look optional in a decade unless the
rejected alternative and its cost are written down. Code shows
what we do. These files show why we refused the other thing.

Format: `NNNN-short-slug.md`. Status is `accepted`, `open`,
`proposed`, or `superseded by NNNN`. `Pinned by` is a real
`path::test_name` that fails if the decision is undone, or an
explicit statement that no such test exists.

| ID | Decision | Status | Pin |
|----|----------|--------|-----|
| [0001](0001-enforcement-boundary-is-the-action.md) | The enforcement boundary is the action, not the model | accepted | `tests/test_precedence_contract.py::test_drift_can_never_block` |
| [0002](0002-decision-path-deterministic-fail-closed.md) | The decision path is deterministic and fail-closed | accepted | `tests/test_fail_closed.py::test_raising_scorer_fails_closed` |
| [0003](0003-authorization-bound-by-action-digest.md) | Authorization and execution are bound by action_digest (DRP 0.2) | accepted | `tests/test_pv001_drp02_authorize.py::test_drp01_record_cannot_mint` |
| [0004](0004-permits-single-use-durable-ledger.md) | Permits are single-use against a durable ledger | accepted | `tests/test_consume_ledger.py::test_second_verify_refused_as_consumed` |
| [0005](0005-burned-permit-is-not-retried.md) | A permit burned by transport failure is not retried | accepted | `tests/connector/test_exact_byte_http.py::test_transport_write_then_raise_is_indeterminate` |
| [0006](0006-indeterminate-is-first-class.md) | INDETERMINATE is a first-class outcome, not an error | accepted | `tests/test_execution_feedback.py::test_indeterminate_is_not_ok_and_not_divergence` |
| [0007](0007-execution-trust-bundle-deployment-pinned.md) | The execution trust bundle is deployment-pinned, not caller-supplied | accepted | `tests/connector/test_exact_byte_http.py::test_attacker_controlled_trust_bundle_never_sends` |
| [0008](0008-dispatch-witness-signed-after-send.md) | The dispatch witness is signed after send, never before | accepted | `tests/connector/test_exact_byte_http.py::test_callback_sending_different_bytes_is_not_executed` |
| [0009](0009-key-may-not-mint-and-witness.md) | A key may not both mint permits and witness them | accepted | `tests/test_dispatch_v01.py::test_same_public_key_is_not_independent` |
| [0010](0010-secure-profile-refuses-allow-no-auth.md) | PV_SECURE_PROFILE refuses PV_ALLOW_NO_AUTH rather than warning | accepted | `tests/test_secure_profile.py::test_secure_profile_refuses_allow_no_auth` |
| [0011](0011-every-claim-pinned-to-named-test.md) | Every claim is pinned to a named test, count enforced in CI | accepted | `tests/test_claim_counts.py::test_documented_test_count_matches_reality` |
| [0012](0012-python-rust-ci-parity.md) | Python and Rust maintain CI parity | accepted | `rust/tests/canonical_parity.rs::float_repr_matches_cpython` |
| [0013](0013-open-core-split.md) | Open-core split: drp-spec Apache-2.0, runtime commercial | accepted | no pinning test for the commercial license (verifier independence is pinned; see ADR) |
| [0014](0014-peer-identity-format.md) | Peer identity format for the production TLS sidecar | open | no pinning test |
| [0015](0015-loop-discovery-at-authority-boundary.md) | Loop discovery sits at the authority boundary | accepted | predates this series; see that file |
| [0016](0016-one-live-permit-per-decision.md) | One live stored permit per decision | accepted | `tests/test_authorize_mint_claim.py::test_sequential_mint_returns_byte_identical_authorization` |
| [0017](0017-wire-action-binding.md) | Trusted action↔wire binding at authorize | accepted | `tests/test_wire_action_binding.py` |
| [0019](0019-receiver-gate.md) | The system of record verifies the permit (receiver gate) | accepted | `tests/receiver/test_receiver_gate.py::test_direct_call_without_permit_is_refused` |
| [0020](0020-approval-bridge.md) | A verified, single-use approval satisfies REQUIRE_APPROVAL | accepted | `tests/test_approval_bridge.py::test_approval_is_consumed_atomically_and_durably` |
| [0021](0021-server-derived-lineage.md) | Multi-agent dual control runs on server-derived lineage, not a caller-chosen id | accepted | `tests/test_lineage_dual_control.py::test_split_execution_ids_no_longer_bypass` |
| [0024](0024-permit-never-outlives-its-authority.md) | A permit never outlives the authority behind its ALLOW | accepted | `tests/test_authority_freshness.py::test_mint_after_approval_expiry_is_refused` |
| [0025](0025-capabilities-declare-their-operations.md) | A capability covers only the operations the operator declared | accepted | `tests/test_operation_registry.py::test_read_grant_cannot_obtain_a_transfer_permit` |
| [0026](0026-permit-evidence-is-the-servers.md) | The evidence a permit cites is the server's, not the caller's | accepted | `tests/test_permit_evidence.py::test_secure_profile_refuses_the_reviews_probe` |
| [0027](0027-receiver-kit-hardened-by-default.md) | The receiver kit is hardened by default | accepted | `tests/network/test_receiver_hardened.py::test_unreachable_api_ends_in_refusals_not_admissions` |
| [0028](0028-secure-profile-binds-presenters.md) | The secure profile binds every permit to its presenter | accepted | `tests/test_secure_profile_presenters.py::test_default_receiver_admits_only_the_bound_agent` |
| [0029](0029-routine-reads-are-indexed-queries.md) | Routine reads are indexed queries, one page at a time | accepted | `tests/test_indexed_reads.py::test_api_reads_never_load_the_whole_ledger` |
| [0030](0030-one-business-transaction-one-effect.md) | The receiver admits each business transaction once | accepted | `tests/receiver/test_receiver_transactions.py::test_second_permit_for_the_same_invoice_is_refused` |
| [0031](0031-approval-quorum-and-roles.md) | N distinct approvers, by role, satisfy an approval | accepted | `tests/test_approval_quorum.py::test_two_of_two_with_roles_allows_and_seals_the_set` |
| [0032](0032-wrapped-mcp-servers-hold-their-own-credentials.md) | A wrapped MCP server's credentials stay with the gateway | accepted | `tests/test_pv_wrap.py::test_session_end_to_end` |
| [0033](0033-the-agent-cannot-rewrite-its-own-guardrails.md) | The agent cannot rewrite its own guardrails | accepted | `tests/test_redteam_claude_code.py::test_hook_decisions` |
| [0034](0034-bash-runs-in-the-os-sandbox.md) | Claude Code's Bash runs in the OS sandbox | accepted | `tests/test_claude_sandbox_settings.py::test_settings_shape` |
| [0035](0035-the-plugin-accepts-only-signed-decisions.md) | The plugin accepts only signed decisions | accepted | `tests/test_signed_decisions.py::test_hook_refuses_a_forged_answer` |
| [0036](0036-a-person-approves-one-wrapped-call.md) | A person approves one wrapped call (pv approve) | accepted | `tests/test_pv_approve.py::test_one_approval_runs_one_call` |
| [0037](0037-an-approval-needs-a-person.md) | An approval needs a person to see it (no "ask" in auto mode) | accepted | `tests/test_signed_decisions.py::test_an_ask_no_one_would_see_is_refused` |
| [0038](0038-the-pin-is-required-and-the-whole-input-is-bound.md) | The pin is required, and a decision binds the whole input | accepted | `tests/test_signed_decisions.py::test_a_decision_covers_only_its_content` |
| [0039](0039-single-use-is-enforced-where-the-money-moves.md) | A decision and an approval execute at most once, enforced by the receiver's own ledger | accepted | `tests/receiver/test_receiver_sources.py::test_second_permit_for_the_same_decision_is_refused_and_not_consumed` |
| [0040](0040-a-receiver-names-its-business-key.md) | The receiver kit does not start without a business transaction key unless explicitly relaxed; the refund demo declares one | accepted | `tests/network/test_receiver_hardened.py::test_transaction_key_is_required` |
| [0041](0041-the-server-reserves-a-transaction-at-decide.md) | With a declared key, the server seals at most one live ALLOW per business transaction | accepted | `tests/test_decide_reservation.py::test_second_allow_for_one_transaction_is_blocked` |
| [0042](0042-delegation-budgets-constraints-depth.md) | pv-delegation/2 links carry a cumulative budget, argument constraints and a depth limit; budgets are charged atomically on /v1/decide | accepted | `tests/multi_agent_security/test_delegation_v2.py::test_server_budget_is_cumulative` |
| [0043](0043-daily-limits-are-counted-on-the-server.md) | Per-key daily count and amount limits are claimed atomically on the server at decide | accepted | `tests/test_decide_limits.py::test_server_count_limit_holds` |
| [0044](0044-receiver-clock-skew-is-configurable.md) | The receiver kit's clock tolerance is configurable (0 to 30 s) and time refusals report the offset | accepted | `tests/network/test_receiver_hardened.py::test_clock_skew_setting` |
| [0045](0045-facts-are-checked-against-the-system-of-record.md) | Decision facts are checked against the system of record; stale, false or unreadable facts block | accepted | `tests/demos/test_live_checkout_facts.py::test_refund_during_approval_wait_is_caught` |
| [0046](0046-a-refused-decide-gives-back-its-grant-spend.md) | A decide refused after the engine charged a grant gives the spend back; only a sealed ALLOW keeps it | accepted | `tests/demos/test_live_checkout_grant_spend.py::test_refused_decides_give_back_the_grant_spend` |
| [0047](0047-a-fault-before-the-seal-gives-back-every-claim.md) | A decide that fails between the engine and the seal gives back every claim and fails closed | accepted | `tests/test_decide_fault_releases_claims.py::test_fault_before_the_seal_releases_the_reservation` |
| [0048](0048-the-delegation-cap-counts-delegations.md) | The delegation cap counts delegations: a root and at most eight below it, nine links, as AAT -02 counts | accepted | `tests/multi_agent_security/test_delegation.py::test_the_cap_counts_delegations` |
| [0049](0049-single-use-across-receiver-hosts.md) | Single use across receiver hosts: one shared PostgreSQL ledger, synchronously replicated (recommended; B, C and D rejected) | proposed | `tests/receiver/test_receiver_ledger_shared.py` (step 1); step 2 adds the two-process race test |
| [0050](0050-post-quantum-checkpoint-signatures.md) | Checkpoints can carry a hybrid Ed25519 + ML-DSA-65 signature; with a pinned ML-DSA key both halves must verify and a stripped signature fails | proposed | `tests/test_pq_checkpoint_signatures.py::test_a_stripped_parallel_checkpoint_is_refused_only_by_the_pin` |
| [0051](0051-bound-hybrid-envelope.md) | Both halves of a hybrid signature sign one message naming the hash and both keys, so neither can be stripped off or re-paired; ML-DSA uses an empty context so a KMS key can sign | proposed | `tests/test_pq_checkpoint_signatures.py::test_a_bound_signature_stripped_to_ed25519_fails_even_without_a_pin` |
| [0052](0052-holders-pin-or-learn-the-ml-dsa-key.md) | The counterparty ledger pins the ML-DSA key or learns it from the first bound checkpoint, then refuses Ed25519-only checkpoints and other ML-DSA keys | proposed | `tests/multi_agent_security/test_counterparty_pq.py::test_an_unpinned_ledger_learns_the_key_and_refuses_a_downgrade` |
| [0053](0053-ml-dsa-key-custody.md) | The ML-DSA key can sit in a separate signer process or AWS KMS and sign bound messages without returning its seed; a failed signer refuses the checkpoint | proposed | `tests/test_pq_custody.py::test_no_request_returns_the_seed` |
| [0054](0054-independently-witnessed-log.md) | Merkle checkpoints (pv-checkpoint/2) with inclusion and consistency proofs; independent witnesses countersign only append-only extensions; a publisher writes witnessed bundles to create-only storage | proposed | `tests/test_witnessed_log.py::test_a_witness_refuses_rewritten_history` |
| [0055](0055-post-quantum-tls-key-exchange.md) | TLS uses OpenSSL's hybrid ML-KEM (X25519MLKEM768) where OpenSSL is 3.5 or later; a handshake inside the process shows the group at startup, `PV_REQUIRE_PQ_TLS=1` refuses to start without it, and `tools/check_pq_tls.py` reports what an endpoint chooses | proposed | `tests/test_pq_tls.py::test_startup_refuses_without_ml_kem_when_required` |
| [0056](0056-incremental-log-and-scheduled-checkpoints.md) | The log keeps its Merkle tree as records arrive (a trigger-fed queue, one sequencer, leaf order the sequencer's), so a checkpoint or proof costs the same at any size; `PV_CHECKPOINT_EVERY=1` signs one every second, the publisher's `--latest` takes each to witnesses, and CI guards decision latency on a 100,000-record log | proposed | `tests/test_log_tree.py::test_a_late_commit_is_appended_not_inserted` |
| [0057](0057-hybrid-signed-evidence.md) | Export manifests and counterparty acknowledgements are signed hybrid like checkpoints, by one helper and checked by one rule; `GET /v1/audit/export/signed` returns an export with its signed manifest and `verify_records.py --manifest` checks custody | proposed | `tests/test_hybrid_evidence.py::test_a_pinned_key_refuses_a_manifest_resigned_with_ed25519_alone` |
| [0058](0058-hybrid-records-native-ml-dsa.md) | ML-DSA-65 signs in Rust (`pv_runtime`, libcrux, AVX2/NEON picked at run time; every signature checked by OpenSSL before use), and `PV_HYBRID_RECORDS=1` signs every record and execution event Ed25519 + ML-DSA-65; the recorder reads old envelopes back from the store, and `verify_records.py --require-hybrid-records` makes an auditor's check require them | proposed | `tests/test_hybrid_records.py::test_an_auditor_can_require_every_record_hybrid` |
| [0059](0059-mcp-launch-control.md) | MCP servers start only as a signed allowlist approves them, by a fingerprint of their exact files: AppSec signs the list Ed25519 + ML-DSA-65 with its own key, `pv wrap --allowlist` runs the approved command or nothing, every launch decision is a signed ledger record, and `pv mcp report` gives the client the evidence | proposed | `tests/test_mcp_control.py::test_wrap_refuses_a_changed_byte_and_never_starts_it` |
| [0060](0060-pv-pin.md) | `pv pin`: one developer, no setup. Each `npx` or `uvx` server is installed into a read-only folder of its own (install scripts off, every dependency fingerprinted, reproducibly), pinned in an ADR 0059 list signed by keys pv makes, and `pv wrap --pin` starts it only from those files; a changed file or command is refused and recorded, and `pv pin update` shows what changed before switching | proposed | `tests/test_mcp_pins.py::test_pin_update_shows_the_change_and_needs_consent` |
| [0061](0061-fingerprint-log.md) | A public fingerprint log for MCP packages: the log fetches each npm version from the registry itself, checks it against the registry's own hashes and records it once in an RFC 9162 tree under `pv-checkpoint/2` checkpoints signed Ed25519 + ML-DSA-65 (witnessed as ADR 0054); `pv pin` checks every npm package in a server's tree against it, with proofs, refuses bytes the log did not record, never looks up private packages, and can wait for versions to age | proposed | `tests/test_fingerprint_log.py::test_pin_refuses_bytes_the_log_did_not_record` |
| [0062](0062-report-check-page.md) | The report check page: `pv mcp report` writes `verify.html`, one page the same for every report, which checks the folder in the reviewer's browser with nothing installed and nothing sent: tools/verify_records.py checks 1-11 with the same verdict and output line for line, the allowlists as `pv mcp check` checks them, and `launches.csv` and `report.json` against the launches the signed records hold; tests run it and the Python on the same inputs, fuzzed and crafted | proposed | `tests/test_browser_check.py::test_fuzzed_ledgers_check_the_same` |
| [0063](0063-agent-messages-are-actions.md) | Agent messages are actions: a message, a note to a later run and a post to a shared store are writes to a channel pinned in `PV_CHANNELS_FILE`, decided on `/v1/decide` as `channel.write`; text is normalized to NFC, and a `text` channel refuses oversize bodies, JSON numbers past its limit and strings that are not text, and holds hidden characters and encoded-looking text for a person, while a `vectors` channel checks size and that strings are text; each write adds a signed channel event, kept messages need `keep_days` and a `messages`-scope key to read; agents joined by contact in the window are one party for maker != checker and for `require_distinct.party` | accepted | `tests/test_channels.py::test_numbers_on_a_text_channel_are_refused` |
| [0065](0065-the-only-path-between-agents.md) | The only path between agents: a message carries its decision (the signed ALLOW of `channel.write` is its permit) and the receiver accepts it only for exactly those bytes, once, recently, from a pinned key, keeping its own signed receipts; A2A goes through a gateway that decides messages, task lookups (`channel.read`) and every answer; Claude Code and framework hand-offs and shared stores (`pv wrap --store`) are channels; the Helm chart locks agents down to the gateways; `pv channels coverage` matches every delivery to its decision; Python and TypeScript SDKs | accepted | `tests/test_a2a.py::test_a_message_around_the_gateway_is_refused_at_the_peer` |
| [0066](0066-envelope-key-custody.md) | Ed25519 and ML-DSA-65 seeds can be wrapped at rest (local scrypt file, AWS KMS data key, or Vault Transit); rotation keeps old public keys so old records still verify | proposed | `tests/test_envelope_custody.py::test_rotation_keeps_old_records_verifiable` |
| [0067](0067-the-chain-root-approves.md) | Under a delegation chain, an approval rule with `root_must_approve` needs one approval from someone the approval policy names for the chain's root, besides everything the rule asks of other people; the flag only adds; a held decide names who may approve (`approval_needed`) | proposed | `tests/multi_agent_security/test_root_approval.py::test_role_holders_alone_cannot_approve_for_the_chain` |
| [0068](0068-decoys-on-the-agents-path.md) | Decoys on the agent's path: values the bank owns, drawn like its real records, planted unique to each place and kept as keyed hashes in a sealed registry; on `/v1/decide`, before the engine, a planted value in any field of a use (or a read by an agent with no reason to read that store) refuses the action before it runs and suspends the agent in the same request, with the reply any suspended agent gets; uses elsewhere are recorded from sightings, not blocked; a report draft for review, not a finding | proposed | `tests/test_decoys_api.py::test_a_decoy_suspends_the_agent_with_an_ordinary_reply` |
| [0069](0069-pv-wrap-decides-on-the-server.md) | `pv wrap --server` decides every call on the PrivateVault server first, as the agent it knows, so its suspensions and planted-value check apply; the server's signed record is the call's one evidence trail (outcomes reported there); this machine's decision can only refuse and seals nothing; an unreachable server refuses unless `--if-server-unreachable local` is set, which the startup line names | accepted | `tests/test_wrap_server.py::test_an_agent_suspended_through_the_api_is_refused_through_pv_wrap` |
| [0070](0070-multi-org-policy-intersection.md) | Multi-organisation policy intersection and trust store | proposed | `tests/test_multi_org_policy.py::test_intersection_allows_and_narrows_bounds` |
| [0071](0071-cross-org-swarm-architecture.md) | Cross-organisation admission and swarm containment architecture | accepted | `tests/test_cross_org_swarm_e2e.py::test_full_cross_org_and_swarm_lifecycle` |
| [0072](0072-checkpoint-exchange-is-pairwise.md) | Checkpoint exchange is between two organisations with pinned log keys; a split view is kept as two signed checkpoints anyone can check; automatic peer gossip is a non-goal | accepted | `tests/test_cross_org_exchange.py::test_a_log_restarted_with_another_history_is_caught` |
| [0073](0073-the-cluster-checks-the-permit.md) | The cluster checks the permit, and work ends with it | accepted | `tests/workload/test_admission.py::test_one_permit_starts_one_job_under_a_race` |
| [0074](0074-a-workload-has-no-network-of-its-own.md) | A workload has no network but what its permit names | accepted | `tests/workload/test_network.py::test_only_the_approved_address_is_opened_and_for_these_pods_only` |
| [0075](0075-the-node-ends-work-too.md) | The node ends work too, and an end is what the node confirms | accepted | `tests/workload/test_cut_off_node.py::test_a_pod_that_disappears_from_a_silent_node_is_not_called_stopped` |
| [0076](0076-the-gate-notices-when-it-is-bypassed.md) | The gate notices when it is no longer obeyed | accepted | `tests/workload/test_enforcement.py::test_a_changed_webhook_is_noticed_and_stops_new_work` |
| [0077](0077-money-has-one-meaning.md) | Money has one meaning, declared per operation | accepted | `tests/test_money_attacks.py::test_a_cap_means_the_same_in_rupees_and_paise` |
| [0078](0078-a-guard-can-only-tighten.md) | A guard reports, and its report can only make an answer stricter | accepted | `tests/test_guard_attacks.py::test_reports_only_tighten` |
| [0079](0079-a-memory-entry-has-one-owner.md) | A memory entry has one owner, and a change is approved word by word | accepted | `tests/test_memory_attacks.py::test_nobody_writes_into_another_agents_entry` |
| [0080](0080-data-goes-out-by-name.md) | Data goes out by name, and what has gone is counted | accepted | `tests/test_data_attacks.py::test_only_what_was_named_goes_out` |
| [0081](0081-a-result-has-three-answers.md) | A result has three answers: delivered, admitted, done | accepted | `tests/test_results.py::test_the_result_and_what_the_agent_runner_shows` |
| [0082](0082-one-bill-is-paid-once.md) | One bill is paid once, whichever way it is asked for (steps 1 and 2: the server and the receiver) | accepted | `tests/test_bills.py::test_two_agents_at_the_same_moment_get_one_permit` |
| [0083](0083-production-use-is-paid.md) | Production use is paid, and the code stays visible | accepted | `tests/test_licence.py::test_every_place_names_the_same_licence` |
| [0084](0084-a-payment-company-says-later-how-it-ended.md) | A payment company says later how it ended (step 1: the gate waits) | accepted | `tests/receiver/test_ends_later.py::test_no_status_ends_what_ends_later` |
| [0085](0085-several-agents-have-to-add-up.md) | Several agents, and several companies, have to add up (a team stops together, one total for one order, each role says how much, also another company) | accepted | `tests/test_team_stop.py::test_one_runs_away_and_its_team_stops` |
| [0086](0086-nothing-signed-before-a-restore-counts-after-it.md) | Nothing signed before a restore counts after it | accepted | `tests/test_restore_point.py::test_an_approval_from_before_a_restore_is_not_used` |
| [0087](0087-the-company-where-it-happens-has-the-last-word.md) | The company where it happens has the last word (step 1: what each guest may order) | accepted | `tests/receiver/test_guests.py::test_a_hacked_vendor_gets_in_with_nothing_that_was_not_agreed` |

0001–0014 are the enforcement-spine decisions. 0015 is the earlier
loop-discovery placement record, renumbered so the spine could own
0001. 0016 is the mint-claim ledger that makes one ALLOW mint at most
one live stored permit. 0017 closes the first-mint action≠wire gap
by binding expected wire bytes to a named serialization of the sealed
action.
0019 moves permit verification and single-use consumption to the
system of record, so an agent that calls a gated API directly is refused
by the API's own front door. 0018 is the separately proposed swarm-controls
plan. 0020 lets a verified, single-use human approval turn a policy or
authorization REQUIRE_APPROVAL into an ALLOW bound to the same action, with
separation of duties, so the permit names the approval that produced it.
0021 moves maker != checker from a caller-chosen execution id to lineage the
server records itself, so splitting, flooding or evicting a correlation window
no longer lets one agent approve its own initiate.
0022 binds a permit to the TLS client key that may present it and has the
receiver gate check that key over mTLS, so a stolen permit and its bytes are
refused from any other process.
0023 lets every signing key live in AWS KMS or Google Cloud KMS, with
signatures identical to local signing and each one verified before use.
0024 ends minting when the approval, grant or decision window behind an
ALLOW ends, and caps every permit's expiry at that end.
0025 makes the operator declare the exact operations each capability
covers; anything else is a sealed BLOCK at decide and refused at mint.
0026 seals the policy bundle and grant behind each decision and signs those
into the permit, not the caller's digests.
0027 makes the receiver kit's defaults the hardened deployment: mutual TLS,
presenters required, and a refreshed revocation list it fails closed on.
0028 makes the secure profile require a presenter bundle and provisions one
client certificate per agent, so every permit names who may present it.
0029 answers routine reads with indexed, paginated queries instead of
loading the whole ledger, and seal-checks every record it serves.
0030 has the receiver claim a declared business key (an invoice number)
once, so a new permit for the same invoice is refused, and holds uncertain
outcomes until an operator reconciles them.
0031 lets an operator policy require N distinct approvers per capability,
by role, claimed all or none, with the permit naming the set.
0032 runs an MCP server behind the gateway (`pv wrap`) with its credentials
in an owner-only file the gateway hands only to the server, deciding each
call as `mcp.<server>.<tool>` against the same policy and grants as the hook.
0033 closes the 2026-10-23 red team of the Claude Code integration: paths
carry a zone and URLs a host class, PrivateVault's state and cloud metadata
are blocked, configuration that can run code asks, and an emptied or swapped
policy cannot switch the destructive-command block off.
0034 has `pv claude` start Claude Code with its OS sandbox around Bash,
denying PrivateVault's state and credential files in the kernel.
0035 has `pv up` sign every decision and the hook accept an allow only when
it is signed by the pinned key and names that exact call.
0036 adds `pv approve`: a person signs a single-use approval for one wrapped
call, with those arguments, which the gateway's engine verifies and claims.
0037 refuses an approval Claude Code would not show to a person (auto,
bypass and accept-edits modes) instead of letting it run unseen.
0038 makes the decision-key pin required and binds each decision to the
whole tool input, so an allow for one file content covers no other.
0039 accepts that no change inside a database stops someone who can write
it from deleting single-use rows, and has the receiver's own ledger refuse a
second permit for any decision or approval it has already admitted.
