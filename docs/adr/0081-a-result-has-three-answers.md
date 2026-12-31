# 0081: A result has three answers: delivered, admitted, done

Status:     accepted
Date:       2026-12-29
Pinned by:  tests/test_results.py::test_the_result_and_what_the_agent_runner_shows;
            tests/test_results.py::test_what_the_demos_count_and_tell_the_model;
            tests/test_results.py::test_the_operators_list;
            tests/test_results.py::test_a_refusal_that_nobody_signed;
            tests/test_results.py::test_a_receipt_that_is_not_about_this;
            tests/test_results.py::test_the_bank_cannot_speak_for_the_receiver;
            tests/test_results.py::test_late_repeated_and_swapped_reports;
            tests/test_results.py::test_reports_about_something_that_was_not_let_in;
            tests/test_results.py::test_an_old_signed_record_verifies_and_confirms_nothing;
            tests/demos/test_live_checkout_attacks.py::test_a_payments_api_that_does_not_say_paid

## What forces the decision
The sidecar says `EXECUTED` when the bytes arrived. Whoever reads it has to find out by
itself whether the receiver let them in, and whether the payment was made. The refund demo,
the treasury demo and the agent runner did it with one rule: 400 or more means "the receiver
refused, nothing was done", less means "paid".

Tried on `49a5121` with the refund demo. The gate let each refund through, and the payments
API behind it answered in six ways:

| The payments API | The demo told the agent | True |
|---|---|---|
| 201, paid | Refund paid | yes |
| died with the refund in its hands | NOT paid. Nothing was paid | nobody knows |
| 500 | NOT paid. Nothing was paid | nobody knows |
| 409, a duplicate | NOT paid. Nothing was paid | probably paid before |
| 202, queued | Refund paid | not yet |
| 200, `failed` | Refund paid | no |

"Nothing was paid" is the dangerous one. It invites a second payment.

## Decision
A result keeps three words apart, and says who the last one is from
(`agent_dna/results.py`, `pv-result/0.1`).

- **Delivery**, from the sidecar: `NOT_SENT`, `DELIVERED`, `UNKNOWN`.
- **Admission**, from the receiver: `ADMITTED`, `REFUSED`, `UNKNOWN`. Only a receipt counts,
  signed with the receiver's key, for this permit and these bytes. A status code does not: a
  bank says 409 too. The receiver's own ledger counts where it is read on the receiver.
- **Effect**, from the system of record:

| | |
|---|---|
| `NO_SUBMISSION_FROM_THIS_ATTEMPT` | not sent, or refused with a receipt. It says nothing about an earlier attempt |
| `UNCONFIRMED` | 2xx, and nobody has said what the answer's words mean |
| `PENDING` | 202, or a declared word for "taken, not done" |
| `CONFIRMED`, `FAILED`, `REVERSED` | a declared word, or an operator who looked. `FAILED` also for the statuses that ADR 0030 takes for "not acted on", with a receipt that it was let in |
| `UNKNOWN` | no answer, 5xx, any other status, a word that nobody declared |
| `CONFLICT` | failed and confirmed; or done, although by our records this attempt was not let in |

Reports may come late, twice or in the wrong order. Only which ones there are counts, so the
order cannot change the result. Each result has one next step and one sentence, the same for
a person and a model. None of them is "send it again".

The gate now puts the whole signed receipt on its answers, refusals included, in
`X-PV-Receiver-Signed-Receipt` (about 1,250 characters). Before, a refusal was words that
nobody had signed. It takes that header and its two older ones off what comes from behind it.
The data gate (ADR 0080) sends no receipt, because a receipt names the reason.

No signed format changes. A witness still says `EXECUTED`, and still means "arrived".
`spec/result-v01/old-records.json` holds two records signed by the code before this change:
both verify, and neither confirms anything. `spec/result-v01/cases.json` holds the golden
cases. Every interface that shows a result is tested against them.

## What this does not do
- It does not look anything up. `UNKNOWN` stays until somebody asks the system of record.
- It does not verify what a provider says. `CONFIRMED` means that the answer on an
  authenticated connection had a word declared to mean that.
- It keeps no history. Several reports about one attempt can be given to `project()`, and
  nothing stores them yet.
- The receiver still holds a transaction key for good after a 2xx other than 202 (ADR 0030).
  If the answer said `failed`, no command frees it, unless the operation is declared to end
  later ([ADR 0084](0084-a-payment-company-says-later-how-it-ended.md)).
- An operator's word is not signed.
- Behind a gate from before this change a refusal reads `UNKNOWN`.

## Rejected
- **Changing `EXECUTED` to `DELIVERED` in the witness.** It is signed, and old records would
  read differently from new ones.
- **Trusting `admitted: false` in the answer's body.** Anything behind the gate can write it.
- **Taking an unknown word for `PENDING`.** A new word may mean "returned".
