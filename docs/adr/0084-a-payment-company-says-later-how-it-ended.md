# 0084: A payment company says later how it ended

Status:     accepted (step 1 is built)
Date:       2026-12-30
Pinned by:  tests/receiver/test_ends_later.py::test_received_is_not_done;
            tests/receiver/test_ends_later.py::test_no_status_ends_what_ends_later;
            tests/receiver/test_ends_later.py::test_a_double_send_on_the_way_is_no_second_payment;
            tests/receiver/test_ends_later.py::test_the_answer_says_that_it_is_not_the_end;
            tests/receiver/test_ends_later.py::test_an_old_202_is_not_a_persons_word;
            tests/test_results.py::test_a_no_that_is_not_the_end_frees_nothing

## What forces the decision
A payment company answers "received" at once and says hours later whether the money arrived.
Our gate decides from the first answer. Tried on `ed24893`, with real permits for one bill:

| The company answers | The gate notes | Then | Should be |
|---|---|---|---|
| 200 or 202, "received", and "failed" an hour later | done | "failed" cannot be recorded, not even by a person. The vendor is never paid | open until the end is known |
| 400, "this transfer ID exists already", because something between us sent it twice | not done | **the bill can be paid a second time** | open, then look it up |
| nothing | not known | the bill stays taken | the same |

Two more things do not fit. Our reference has 69 characters and a dash. Cashfree takes at most
40, letters, digits and `_`. And it wants rupees with decimals, which a permit cannot carry: a
request that a permit covers has no decimal numbers in it.

## Words
The **adapter** is a small service behind the gate. It alone talks to the payment company. A
**payout ID** is the ID that the adapter gives one attempt. The **fake company** is ours, for
tests: it answers in the same shape and can lose, repeat and swap its answers on order.

## Rules

1. **Only a final word ends a payment.** 202 leaves the bill taken. A route can also be
   declared to "end later". Then no HTTP status, 400 included, finishes or frees its bill, and
   the answer carries `X-PV-Receiver-Ends-Later: 1`, so that no agent is told that nothing was
   paid.

2. **Only the adapter holds the company's key.** Agents, the sidecar and PrivateVault have
   none. The address of the company is fixed in the code: the fake one, or its test system.
   This version has no setting for the live address.

3. **First prepared, then approved.** The adapter makes the payout ID (`PV` and 32 hex digits)
   and the exact bytes for the company, keeps both, and returns the ID and the digest of the
   bytes. The payment request carries them beside the bill, so the permit covers them. Before
   it sends, the adapter builds the bytes again from the request. One difference and nothing is
   sent. A payout ID that it did not make, or that was used, is refused. Preparing moves
   nothing, and lapses after a day.

4. **Paise until the last step.** Whole paise everywhere. The adapter writes `125050` as
   `1250.50` with whole-number arithmetic, never through a float.

5. **The account itself, not a saved name.** The request to the company carries the account
   number and the IFSC of the bill. A beneficiary saved at the company can be changed there
   while its ID stays the same.

6. **Sent once.** "I am sending this" is stored before the first byte leaves. There is no second
   send, no retry, no redirect. After a lost answer, a 5xx or anything unclear the adapter asks
   for the status of the same payout ID, with growing pauses. "Not found" is not "not paid".
   After a day without an end it is a person's case.

7. **Everything heard is kept, in order.** Each answer, status and webhook is one row that is
   never changed: where from, the company's time, our time, the digest of the raw bytes. The
   result comes from all rows together (ADR 0081), so late, repeated and swapped ones change
   nothing. Another amount or ID than ours is a `CONFLICT`. A code that nobody declared is
   `UNKNOWN`.

8. **A webhook is only a knock on the door.** Its signature is checked over the raw bytes and
   the time. Even then it ends nothing: the adapter reads the status itself, and that counts.

9. **Nothing is paid again by itself.** "Failed" and "reversed" leave the bill taken until a
   person has looked and said so. A new payment then needs a new decision and a new permit.

10. **No secret in the evidence.** No key, no login header, and of an account the last four
    digits.

## What the company's words mean

| Status and code | Our word | The bill |
|---|---|---|
| `RECEIVED` | `PENDING` | taken |
| `SUCCESS` / `SENT_TO_BENEFICIARY` | `PENDING` | taken |
| `SUCCESS` / `COMPLETED` | `CONFIRMED` | paid |
| failed | `FAILED` | taken, a person looks |
| reversed | `REVERSED` | taken, a person looks |
| anything else | `UNKNOWN` | taken, a person looks |

The first three are from the gateway blueprint of 29 December. I could not open Cashfree's own
pages from here. The exact words for failed and reversed, the version of the API, the smallest
amount, whether rule 5 is possible, and how a webhook is signed get checked against those pages
before step 2. Each stands in one file, with the date it was checked.

## Attacks that must fail, each a test
1. "Received", then "failed": the bill is not shown as paid.
2. 400 "exists already" after a double send on the way: no second payment.
3. The answer is lost after the company took it: held, looked up, found, one transfer.
4. The status says "not found" once: still held.
5. The adapter stops before, during and after sending: none or one transfer, never two.
6. The agent makes up a payout ID, uses one twice, or takes that of another bill.
7. The agent changes amount, account, IFSC or name after preparing.
8. The stored bytes are changed between approval and sending.
9. 1 paisa, 113 paise and the largest amount arrive exactly.
10. The company reports another amount, or the ID of another payment.
11. A webhook with a false signature, an old time, or changed by one byte.
12. A real webhook says "completed" and the status does not: not paid.
13. A webhook a hundred times, and "completed" before "received".
14. "Completed", then "reversed": not paid again without a person.
15. A code that nobody has seen before.
16. A redirect to another address.
17. The live address in the settings: the adapter does not start.
18. The company's key in a log, an error, a receipt or an export.
19. Two agents, one bill, one by the API and one by a file for net banking: one payment.
20. A second, honest bill still goes through while the first one is not known.

## Steps, one pull request each
1. **The gate waits**, built. Rule 1, attacks 1 and 2. It closes the gap in the first table and
   needs nothing else.
2. **The adapter and the fake company.** Rules 2 to 7 and 10, attacks 3 to 10, 15 to 18.
3. **Webhooks, reversals and the person's word.** Rules 8 and 9, attacks 11 to 14.
4. **Agent C pays through it** (cbrain), and one demo: two agents, two ways to pay, one bill, a
   lost answer found again. Attacks 19 and 20.

After that, Cashfree's test system: only with a test account of ours, and its results are kept
apart from those of the fake company.

## What this does not do
- It moves no real money and has not been tried with Cashfree. Until it has, we say "built to
  Cashfree's published format", not "works with Cashfree".
- It does not check the company's word against a bank statement. That is PV-06.
- A signature on a webhook proves it to us. It proves nothing to a third party, because we have
  the same secret.
- A payment typed in by hand at the company's own website does not pass here.

## Rejected
- **Freeing the bill by itself after "failed".** Faster, but then our table of codes decides
  about a second payment, and nobody who runs payments has signed it off. It can become a list
  of codes later, empty at first.
- **Taking 400 for "nobody knows" on every route.** A system that answers for good would then
  need a person for each typing mistake.
- **Letting the gate read the company's answer.** It would then have to know the words of every
  company. That is the adapter's work.
