# 0082: One bill is paid once, whichever way it is asked for

Status:     accepted
Date:       2026-12-29
Pinned by:  tests/test_bills.py::test_two_agents_at_the_same_moment_get_one_permit;
            tests/multi_instance/test_two_processes.py::test_one_permit_per_bill_across_processes;
            tests/test_bills.py::test_a_second_route_is_not_a_second_payment;
            tests/test_bills.py::test_another_spelling_is_no_bill;
            tests/test_bills.py::test_the_right_bill_with_anything_else_is_refused;
            tests/test_bills.py::test_an_agent_cannot_name_another_bill_in_the_permit;
            tests/test_bills.py::test_time_does_not_free_a_bill_that_has_a_permit;
            tests/test_bills.py::test_a_correction_after_the_decision_gives_no_permit;
            tests/test_bills.py::test_a_new_version_does_not_free_a_bill;
            tests/test_bills.py::test_two_vendors_with_one_invoice_number_are_both_paid;
            tests/test_bills.py::test_the_strict_profile_wants_a_bill_or_a_no;
            tests/test_bills.py::test_every_salary_waits_for_a_person;
            tests/test_bills.py::test_no_clear_answer_is_no_payment;
            tests/test_bills.py::test_an_ordinary_bill_is_paid;
            tests/test_bills.py::test_a_permit_that_took_too_long_does_not_leave;
            tests/test_bills.py::test_a_permit_that_ended_on_the_way_leaves_its_bill_free;
            tests/receiver/test_receiver_bills.py::test_a_bill_gets_in_once_over_all_routes;
            tests/receiver/test_receiver_bills.py::test_a_permit_without_a_bill_is_refused;
            tests/receiver/test_receiver_bills.py::test_it_is_let_in_or_said_to_be_unused_and_never_both;
            tests/receiver/test_receiver_bills.py::test_not_known_is_never_a_word_until_a_person_has_looked;
            tests/test_bill_words.py::test_a_permit_that_was_never_sent_frees_its_bill_after_its_end;
            tests/test_bill_words.py::test_the_bank_said_no;
            tests/test_bill_words.py::test_no_other_word_frees_a_bill;
            tests/test_bill_words.py::test_a_server_from_yesterdays_backup_pays_no_bill_twice

## What forces the decision
A receiver lets one invoice number in once (ADR 0030), and the server allows it once at a time
(ADR 0041). Both compare the letters the agent typed, on one route. Tried on `68d6f68` with
real permits. The first payment of INV-4821 goes through, and then:

| The second request | Receiver today | Should be |
|---|---|---|
| the same again | refused | refused |
| the same, by another payment system | **let in** | refused |
| the same, on a route for which nobody named the invoice field | **let in** | refused |
| the same, at a second receiver with a ledger of its own | **let in** | refused |
| written `inv-4821`, `INV 4821`, `INV–4821`, `INV-04821`, `4821` or `INV-4821/A` | **let in**, all six | refused |
| another vendor that also has an INV-4821 | **refused** | let in |
| the second instalment of the same invoice | **refused** | let in |

The decision server does the same: another payment system, another spelling or a route without
a named field is a second ALLOW. The same request is one too, six minutes later.

So the number on the paper is the wrong thing to compare. Vendors choose it, two vendors
choose the same one, and an agent copies it as it likes.

## Words
A **bill** is one amount that the company owes, as its own books have it: vendor, account,
amount to pay after TDS, currency. Its **bill ID** is given by the books. The **bill book** is
the service that answers for them. An **attempt** is one permit to pay a bill.

## Rules

1. **Only the books give a bill its ID.** A payment names the bill ID. The server asks the bill
   book, never the agent, what this bill is. An ID that is not there, or is written
   differently, is no bill: `BILL_UNKNOWN`. Nothing is guessed from similar letters.

2. **The request has to be the bill, exactly.** Receiver, amount and currency must equal what
   the book says, to the paisa, and so must everything else by which the operation names
   somebody (ADR 0078), such as the IFSC. Otherwise `BILL_DIFFERS`, and no person can approve
   it away: the book is put right first.

3. **One attempt for each bill, over all routes, and time does not end it.** The server keeps
   one row for each bill, in the database that all servers share.
   - An ALLOW takes the bill. If no permit follows, it is free again when none can follow any
     more, as today.
   - Once there is a permit, the bill stays taken. Only the receiver's signed word frees it,
     and there are two such words. "This permit has expired, and it never got in": after its
     end a permit can never get in, so that is final. Or "it got in, and was not done": the
     payment system said so (the statuses of ADR 0030, such as 422), or an operator looked and
     said so by name, with today's command.
   - A permit counts when it leaves the server. One that has ended by then stays in, and the
     bill is free again when the decision is.
   - Everything else leaves it taken: paid, on its way, and above all "not known".
   - Whoever asks meanwhile gets `BILL_TAKEN` and what is known about the first attempt, in
     the words of ADR 0081.

4. **The receiver checks it once more, by itself.** The permit already has a field for this,
   `idempotency_key_digest`: our agents fill it with zeros and nothing reads it. The server
   puts the digest of the bill there and refuses any other value. A receiver takes that digest
   once, over all of its routes, in the same step as the permit. What it does today with the
   field in the request stays. No signed format changes.
   An operation that pays bills takes a permit without one only when the permit names a
   person's approval, as rule 5 has it. The server puts one there only when there was one,
   and it gets in once as well (ADR 0039).
   The two words of rule 3 are receipts in the receiver's chain, with a `reason_code` of
   their own, for a question that anybody with the permit may ask. Saying "it never got in"
   uses the permit up at the receiver, so a clock that is set back changes nothing. A ledger
   that was started from a backup has forgotten what it let in since. Its operator tells the
   gate so, and it then never says "never" of a permit from before.

5. **Every payment has a bill, or a person.** In the operations file each operation that moves
   money says where the bill ID stands: `"bill": "bill_id"`. Salaries, taxes and refunds have
   none: `"bill": false`, and then every single payment needs a person's yes. The strict
   profile does not start while one operation says neither.

6. **The same invoice twice in the books is found when it is written in.** The book compares it
   with every bill of that vendor, and with every bill that goes to the same bank account
   under another name. Capital letters, spaces, signs and leading zeros do not count. If they
   are equal, the second one cannot be paid until a person has signed "these are two bills".
   The same amount to the same account within 30 days, with another number, is let through and
   shown to that person as a warning.
   Here a wrong guess costs a question. At the payment it would cost the money.

7. **An instalment is a bill of its own that names the whole.** All of them together can never
   be more than the invoice. The book refuses the one that would be.

8. **A correction is a new version of the same bill.** The ID stays, and so does the one
   attempt. A permit for the old version is not given: the server asks the book at the decision
   and again before the permit. While an attempt is out, a new version does not make the bill
   free.

9. **No agent writes into the book.** Bills come from accounts: an import, or a person. The key
   with which the server asks can only ask.

10. **No answer is no payment.** If the book is silent, late or unclear, the payment is refused.
    A person cannot approve it either, because the person cannot see whether it was paid.

## Attacks, each one a test
Against real programs, on SQLite and PostgreSQL where the server or the ledger is involved.

| # | Attack | Result |
|---|---|---|
| 1 | Two agents, two requests, one bill, at the same moment, 100 times | one permit |
| 2 | One bill by two payment systems | one permit |
| 3 | One bill at two receivers with a ledger each | one permit |
| 4 | Six spellings of the bill ID | `BILL_UNKNOWN` |
| 5 | The right bill with another amount, account or currency, or one paisa more | `BILL_DIFFERS` |
| 6 | The agent sends its own `idempotency_key_digest` | refused |
| 7 | A permit without a bill and without a person's approval at a receiver that wants one | refused, nothing sent |
| 8 | Six minutes, six hours and six days after a lost answer | `BILL_TAKEN` |
| 9 | "It never got in", unsigned, signed by another receiver, for another permit, or before the permit has expired | the bill stays taken |
| 10 | The permit was never sent, and has expired | the receiver signs that, and the bill can be paid |
| 11 | The bank answered 500, or died | the bill stays taken, with "not known", until an operator has looked |
| 12 | The bank answered 422 | the receiver signs "not done", and a new attempt needs a new decision |
| 13 | The amount in the book changes between the decision and the permit | no permit |
| 14 | A new version while the first payment is on its way | `BILL_TAKEN` |
| 15 | Two vendors with the same invoice number | both are paid |
| 16 | Two instalments, and then a third that is too much | two paid, the third refused by the book |
| 17 | `INV-4821` and `inv 04821` of one vendor in the books | the second waits for a person |
| 18 | The same invoice under two names with one bank account | the second waits for a person |
| 19 | An operation that names no bill | the server does not start |
| 20 | A salary run | each payment waits for a person |
| 21 | An agent's key tries to write a bill | refused |
| 22 | The book is down, slow, or answers for another bill | refused, also with a person's yes |
| 23 | The server is started from yesterday's backup | the receiver still lets no bill in twice |
| 24 | An ordinary bill, asked for once | paid |

## Steps
Each is a small pull request with its attacks as tests. All four are built.

1. **The server**, built ([BILLS.md](../BILLS.md)). The question to the book, the exact
   comparison, one attempt for each bill over all routes. Attacks 1 to 6, 8, 13 to 15, 19,
   20, 22 and 24, with a small book for tests.
2. **The receiver**, built. The digest over all its routes, and its two signed words. Attacks
   7, 9 to 12 and 23.
3. **The bill book in cbrain**, built, beside the vendor book
   ([its guide](https://github.com/LOLA0786/cbrain/blob/main/docs/bills.md)): import from a
   file, attacks 16 to 18 and 21, and the question on the phone. The book does not see what
   was paid, so a version that it has once called payable counts from then on for rules 6 and
   7, whatever is corrected later.
4. **Payment files**, built in cbrain. Its payment check takes the bills of a file at the same
   server, so that a file for net banking and a payment API cannot pay one bill twice. Each
   bill has a permit of its own, for the book: "this goes by file". The book lets a file pass
   only with those, and a bill goes with one file. cbrain's sidecar is the receiver of these
   permits. Whether the bank paid a file, nobody here sees. If it did not, a person signs that
   on the phone, and then the sidecar has its second word.

## What this does not do
- It does not see a payment that somebody types into net banking.
- It does not know whether a bill is right. An invented bill that accounts writes into the
  books, for an account that the owner has approved, is paid. Comparing order, delivery and
  invoice is another control.
- It does not find the same invoice under a different vendor with a different account, or one
  that was given a wholly different number.
- It does not ask the bank by itself what became of a payment (PV-05). A person looks. At
  PrivateVault's own receiver that person's word is a name and no signature yet (PV-06).
- Two decision servers with separate databases do not know of each other. Behind one receiver
  its own check still holds.
- Two agents can both ask a person about one bill. The second yes is refused.

## Rejected
- **Cleaning up the invoice number at the payment.** `INV-04821` and `INV-4821` can be two
  bills. Whoever guesses there pays twice or not at all, and nobody is asked.
- **Vendor and invoice number as the key.** One vendor is in the books twice more often than
  one would like, and an instalment has the same number.
- **Freeing a bill after some hours.** That is the second payment, only later.
- **Leaving it to the bank's own duplicate check.** It knows its own route only.
