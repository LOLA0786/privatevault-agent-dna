# Pilot: one payment route, four weeks

A template. Fill in every blank, and both sides sign it before week 1. A blank that stays
empty is not agreed.

The question it answers:

> A payout times out. A second agent tries again. Can finance tell whether the vendor was
> paid, without sending another payment?

No real money moves. The payment system is a test system of yours or of your provider, or a
mock. The report says which, for every result.

## 1. What is in it

| | |
|---|---|
| The route: method and path, and what it pays | ______ |
| Who owns that API and can make it refuse | ______ |
| The field that names one payment, such as an invoice number | ______ |
| Agents and people that may ask | ______ |
| Other ways to make the same payment: consoles, files, jobs, other keys | ______ |
| Who takes the payment key away from the agents, and by when | ______ |
| Who can hand over the complete statement of the test system | ______ |
| The person who checks the evidence, and works for neither team | ______ |

If nobody can take away the other ways to pay, the pilot watches and compares. It does not
prevent, and the report must not say that it does.

## 2. What runs where

Everything runs in your environment. The receiver stands in front of the payment API and
holds its key. It takes mutual TLS, keeps its ledger in a file, and runs on **one host**: if
that host is down, no payment goes through. The decision server runs beside it, alone or
several on PostgreSQL ([deployment](architecture/DEPLOYMENT.md)).

Raw arguments never leave your environment. Decision records store a digest of them. A minted
permit stores the action's parameters in the ledger. `PV_REPLAY_FIELDS` keeps the fields it
names, and the optional approval desk keeps the action it shows to a checker.

## 3. The four weeks

1. **Scope and a baseline.** Section 1 is filled in. We time how long your people take today
   to find out what became of a payment whose answer was lost.
2. **Yes and no.** Approved requests go through, and the refusals of section 4 are refused.
3. **Twice, and not known.** Two agents ask for one invoice. An answer gets lost.
4. **Your reviewer.** The evidence goes to the person from section 1, who checks it on a
   machine of their own. Then the report: what it cost to connect, wrong refusals, open
   cases, and your decision.

## 4. What is tried, and what you should see

Each of these works in this repository today, against mock systems. The pilot shows whether
it works with yours.

| We do this | You should see | Its test here |
|---|---|---|
| An approved payment | One payment and one signed receipt | `tests/receiver/test_receiver_gate.py::test_valid_permit_admitted_once` |
| No permit | Refused, and nothing reaches the payment API | `tests/receiver/test_receiver_gate.py::test_direct_call_without_permit_is_refused` |
| Another amount, or another payee | Refused | `tests/receiver/test_receiver_gate.py::test_amount_swap_refused`, `::test_payee_swap_refused` |
| Another agent shows the permit | Refused | `tests/receiver/test_presenter_mtls.py::test_only_the_bound_presenter_gets_through` |
| The permit was withdrawn, or the list of withdrawn ones is too old | Refused | `tests/receiver/test_receiver_revocation.py::test_listed_permit_is_refused_and_not_consumed`, `::test_expired_list_fails_closed` |
| A second approval for the same invoice, on the same route | Refused | `tests/receiver/test_receiver_transactions.py::test_second_permit_for_the_same_invoice_is_refused` |
| The payment API dies with the payment in its hands | "Not known", the invoice stays held, and nobody is told that nothing was paid | `tests/receiver/test_receiver_transactions.py::test_uncertain_answers_block_until_reconciled`, `tests/demos/test_live_checkout_attacks.py::test_a_payments_api_that_does_not_say_paid` |
| One byte of the evidence is changed | The check fails | `tests/receiver/test_receiver_independent_verifier.py::test_cli_detects_tamper` |

**It succeeds** if no payment in these cases is made without approval or twice, the approved
ones go through, and every "not known" has an owner. We also report what was refused and
should not have been.

**Not built yet**, so not in a pilot that starts now: asking the provider by itself what
became of a payment, holding one invoice across two routes, comparing a whole statement with
the approvals, a second receiver host, and an adapter for a provider's API.

## 5. What it is not

- No unattended payments with real money.
- No uptime, no speed and no recovery time is promised. We measure in your environment and
  report the numbers.
- No SOC 2, no ISO 27001 and no penetration test exists
  ([status](ENTERPRISE-READINESS.md)).
- [Everything else we do not claim](WHAT-WE-DO-NOT-CLAIM.md).

## 6. Data, and who answers

| | |
|---|---|
| How long the evidence is kept, and where | ______ |
| The day on which the rest is deleted, and who confirms it | ______ |
| Our contact, and the hours | ______ |
| Your contact who can stop the agents at once | ______ |
| Who decides when we disagree, on each side | ______ |

[What is stored, and how it is deleted](../deploy/procurement/PACK-4-SUPPORT.md). Security
reports go to security@privatevault.ai ([policy](../SECURITY.md)). Outside this document no
support terms are published.

## 7. Money and licence

The pilot is paid. Fee: ______. It pays for the work above, and for using PrivateVault on
this one route until the pilot ends.

Everybody can read and test the code. Using it in production needs a paid licence
([what that means](../LICENSING.md)). The licence for the time after the pilot is agreed
separately.
The format of the records and their verifiers are open, so your evidence stays readable
without us and without a licence.

| Signed | For the customer | For PrivateVault |
|---|---|---|
| Name and date | ______ | ______ |

---
PrivateVault AI (Pentaprime Solutions, Inc.) · Mumbai · privatevault.ai
