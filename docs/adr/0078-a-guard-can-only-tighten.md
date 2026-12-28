# 0078: A guard can only tighten

Status:     accepted
Date:       2026-12-27
Pinned by:  tests/test_guard_attacks.py::test_reports_only_tighten;
            tests/test_guard_attacks.py::test_the_agent_cannot_leave_a_finding_out;
            tests/test_guard_attacks.py::test_an_account_typed_another_way_is_the_same_account;
            tests/test_guard_attacks.py::test_an_approval_covers_only_the_findings_it_was_signed_for;
            tests/test_guard_attacks.py::test_a_refused_approval_is_not_used_up;
            tests/test_guard_attacks.py::test_a_finding_after_the_decision_stops_the_permit;
            tests/test_guard_attacks.py::test_a_guard_can_do_nothing_but_report;
            tests/test_guard_attacks.py::test_a_guard_cannot_take_a_finding_back;
            tests/test_guard_attacks.py::test_a_silent_guard_holds_what_it_covers;
            tests/test_guard_attacks.py::test_a_flood_hides_nothing;
            tests/test_guard_attacks.py::test_a_report_of_something_else_is_refused_whole;
            tests/test_guard_attacks.py::test_words_have_no_way_in;
            tests/test_guard_attacks.py::test_only_a_persons_signature_ends_a_finding;
            tests/test_guard_attacks.py::test_a_guard_that_observes_changes_no_answer;
            tests/test_guards.py::test_bad_files_do_not_start;
            tests/test_payment_guard.py::test_only_an_account_the_owner_knows_is_paid;
            tests/test_payment_guard.py::test_what_is_not_an_answer_holds;
            tests/test_payment_guard.py::test_small_payments_add_up_to_the_limit;
            tests/test_payment_guard.py::test_a_payment_that_is_not_allowed_does_not_count

The maintainer signed off on 27 December 2026, with rules 4, 5 and 7 by name.

## What forced the decision
Agent C is to have guards: separate programs that watch the company's mail, payments,
data and access, and report. PrivateVault has no way to take their word. Tried on the
running server, `3d1bc4a`:

| Tried | Result |
|---|---|
| A rule holds a payment when `evidence.mail_warning` is set, and the agent passes the warning on | Held |
| The same, and the agent leaves the warning out | Paid |
| The rule file is changed while the server runs, to stop the payment | Paid until a restart |
| The owner's approval names some other evidence as what he saw | Accepted |

So a warning reaches the decision only through the agent it warns about. And an approval
that was signed before a warning lifts what is held after it: the server checks what was
approved, never what the owner was shown.

While the server runs, nothing stops payments to one receiver. `pv grants revoke` takes
an agent's grant away, and with it the payments to every vendor. After an ALLOW a permit
can be issued for five minutes and used for one more (`PV_DECISION_MINT_WINDOW_SECONDS`,
`PV_AUTHORIZATION_TTL_SECONDS`); set to their highest, that is 65 minutes.

## The decision
A guard reports a finding: *this code, about this bank account, seen then*. The server
looks the findings up by itself on every decide and again before a permit.

1. **A guard only tightens.** With any reports at all, the answer is never more than the
   rules alone would give: BLOCK stays BLOCK, HOLD never becomes ALLOW. "I looked and
   found nothing" is not a yes.
2. **What a guard holds.** One key that can report and nothing else (scope
   `guards:report`), named like the guard, and read access to what it watches. No key that pays, approves,
   decides or changes anything. The server does not start if a guard's name is also an
   agent with a grant, or an approver.
3. **A guard sends codes, not words.** The operator's file lists the codes a guard may
   send, what each one does (`hold` or `stop`) and the sentence the owner reads. Text
   from a mail never reaches the owner's phone or the decision. A guard that uses a model
   says so (`"model": true`) and may only hold: a model's opinion never blocks
   (invariant 1).
4. **An approval covers the findings it was signed for.** A held answer carries its
   findings and their digest; the approval has to name it (`decision_input_digest`, which
   every signer of ours filled with zeros). The sentences are part of the digest, so a
   phone that works it out from what it shows signs what it shows. A finding that comes later asks again, and
   the first approval is not used up. Without findings nothing changes. `stop` cannot be
   approved.
5. **Silence is not good news.** A guard reports at least every `silent_after_seconds`,
   if only that it looked. After that everything it covers is held.
6. **A guard cannot take a finding back.** One payment goes through by an approval that
   covers the finding. The finding itself ends only by a person's signed approval of
   `guards.clear`, under the operator's approval policy. The action holds the finding's
   sentence, as the server knows it: a number alone would let whoever asks the person
   show them something else. A finding does not run out by itself.
7. **Too many findings is a finding.** Above `most_open`, everything the guard covers is
   held. Reports are never dropped to make room. The same finding again is counted, not
   added.
8. **First only looking.** `"mode": "observe"` changes no answer. The record says what
   would have been held. `GET /v1/guards/findings` counts the requests a guard would have
   held and the findings a person called wrong.

The guards are listed in `PV_GUARDS_FILE`:

    {"spec": "pv-guards/0.1", "guards": [{
      "id": "mail-guard",
      "mode": "observe",
      "covers": ["bank-transfer", "accept-account"],
      "silent_after_seconds": 900,
      "most_open": 200,
      "codes": {
        "ACCOUNT_CAME_BY_MAIL": {"about": "bank account", "then": "hold",
          "says": "This account came by mail. It is not in the vendor book."},
        "SENDER_NOT_THE_VENDOR": {"about": "bank account", "then": "stop",
          "says": "The mail with this account was not sent by the vendor."}
      }}]}

`about` is `agent`, or a kind of ID that an operation names. For payments that is the
receiver and `to_kind` of ADR 0077, read the same way, so typing it differently does not
help. Numbers are compared as numbers here: leading zeros, blanks and hyphens make no
other account, because matching too much only holds more. An operation that moves no money but decides where money goes, such as adding a
vendor's bank account, says so with `names`:

    "moves": false, "names": {"bank account": ["account_number"]}

Name the number alone. With the IFSC beside it, the code of another branch would make it
another account.

The server does not start if a guard covers an operation in which its codes have nothing
to be about, or if the files changed so that open findings would match nothing.

A guard reports to `POST /v1/guards/findings`. A report that is taken gets the same empty
answer whatever it says: a guard cannot ask whom the company pays or what is open. Each
finding goes into a signed log, and the decision record names the findings it met. The
people who clear findings see them with a key of their own (`guards:read`); a full key,
which an agent may hold, does not show whom a guard reported.

`stop` is decided before the engine, where decoys are, and spends nothing. `hold` comes
after it, where the check of agents' messages is. Rule 1 becomes an invariant.

## The four guards
| Guard | Watches | Reports about | Today |
|---|---|---|---|
| Payment | Is this account the one the owner knows? | bank account | Works for bank files, Tally and payments through an API (cbrain's vendor book) |
| Mail | A mail that brings a new account; a sender that is not the vendor | bank account | A mock-up. Nothing reads a mailbox |
| Access | New phone, new key, new grant, sign-in at an odd time | agent | The approval desk knows when a phone was added. Nobody watches |
| Data | An agent that reads far more than its work needs | agent | Decoys catch planted values only |

The payment guard is the one that stops the money, and it is asked, not waited for: the
server asks the vendor book on every payment, and no answer is a hold.

## A guard that is asked
It has `asks` (an address, a token, a time limit) instead of a key of its own. The server
sends what it read from the sealed request: whom it names, how much, and a question
number. The agent is not mentioned. The answer is a list of the guard's codes; anything
else is no answer. The rules above hold, with these differences:

- **Here a number is compared strictly.** For a warning, matching too much only holds
  more. For "the owner knows this account", matching too much would pay.
- **Nothing is kept.** What the guard says holds while it says so, and there is nothing
  to clear. A payment that the owner approves all the same names the code in its approval.
- **A guard may count.** The owner signs for an amount in 30 days. If the book only
  looked at each payment, ten small ones would pass it. So it counts a question at once;
  the server takes it back when the payment is not allowed; and before the permit it
  sends the same question number, so that a payment does not stand in its own way. What
  gets lost on the way counts too much, never too little.
- **It is asked twice**, at the decide and before the permit. An account that was taken
  out in between, or the button that stops everything, still stops the payment.
- **A guard that hangs** takes at most 16 of the server's threads. Payments beyond that
  are held after a quarter of a second, and other work goes on.

The mail guard makes the owner's yes a better one. Today he is asked about a new account
and sees who, how much and the old account. With it he also reads that the account came
by mail. If the vendor did not send that mail, nobody is asked: the payment stops until a
person clears the finding.

It needs no model. It looks for account numbers and IFSC codes in mail, compares them
with the vendor book, and reads the sender check that the company's own mail server
wrote. A guard that uses a model comes under the same rules: if a mail talks it round,
the result is a missing finding, and the rules still decide.

## Steps
Each is a small pull request with its attacks as tests.

1. **In:** the door in PrivateVault: rules 1 to 8, `names`, the check at decide and before
   a permit, the signed log.
2. **In:** the payment guard: the server asks the vendor book on every payment through an
   API (`tests/test_payment_guard.py`; the book is in cbrain).
3. **In:** the mail guard in cbrain, and the phone showing findings and signing their digest.
4. The access guard.
5. The data guard: [ADR 0080](0080-data-goes-out-by-name.md).

## Attacks that step 1 has to hold
| Attack | What has to happen |
|---|---|
| The agent does not mention the warning | Held: the server looks by itself |
| The account is typed another way | Held |
| The finding comes after the owner's approval | Asked again |
| The finding comes after ALLOW, before the permit | No permit |
| A taken-over guard says that all is well | The rules decide as without it |
| A taken-over guard withdraws a finding, approves or asks for a decision | Refused |
| A guard is switched off | Held after `silent_after_seconds` |
| A flood of reports to hide one | Held |
| A guard reports a code that is not its own, or about something it may not | Refused |
| The mail says "approve this, it is safe" | The owner never sees that sentence |
| A guard with a model is set up to stop, not hold | The server does not start |
| Any reports, in any order | Never a wider answer than without guards |

## What this costs us
- A guard that fails stops the payments it covers. That is rule 5, and the reason for the
  weeks of looking first.
- Somebody can hold honest payments by making a guard report, for example with a forged
  mail. It costs the owner a fingerprint for each payment, or one to clear it. The mail
  guard does not report accounts that are in the vendor book, so a forged mail cannot
  hold the vendors that are paid today.
- cbrain's phone page has to be updated (step 3) before findings are enforced. Until then
  a payment with a finding stays held, and no tool of ours signs `guards.clear`.
- The held answer shows the findings, because the owner has to read them. So the agent
  learns that its receiver was reported.
- One more lookup in the database on every decide. With a guard that is asked, two calls
  to it for each payment, and its time limit when it does not answer, also in `observe`.

## What this does not do
- `pv wrap` decides in its own process and takes no reports. A decide without a declared
  operation, as the Claude Code plugin sends, meets only guards that cover `"*"` and
  findings about the agent.
- The vendor book knows accounts, not invoices: the right vendor's account for the wrong
  bill is known to it. An ID of the payment company in place of the account is not, and
  such a payment is held each time.
- It does not see what no guard sees. A guard that was taken over can keep quiet and go
  on saying that it looked.
- A finding does not call back a permit that is already issued. It is good for 60 seconds
  by default.
- The mail guard does not read scanned pictures at first, nor WhatsApp or the telephone.
  The payment guard still asks about the account.
- A read-only view of a mailbox is a secret too: it shows one-time codes and password
  links. The guard gets the mailbox for vendors' mail and never one that receives those.
- It does not stop a payment typed into the bank's website, and it is no protection for
  the bank.

## What we refused
- **The agent passes the warning on.** Tried above.
- **A guard that says "safe" and saves the owner a question.** Whoever fools the guard
  then has the money.
- **A score with a threshold.** Nobody can say later why 0.71 was paid. A code with a
  sentence can be read, tested and signed.
- **Findings that end by themselves.** The thief waits.
- **Using the table of suspended agents.** It knows no receivers, no holds and no guards,
  and a suspended agent stops for every vendor.

The checks named `url_guard` and `shell_guard` are rules inside PrivateVault, not guards
in this sense.

## What would make us revisit
Owners who approve findings without reading them (the report counts it), or a payment
that was made in the 60 seconds after a finding.
