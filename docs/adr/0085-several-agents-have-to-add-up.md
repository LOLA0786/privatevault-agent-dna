# 0085: Several agents, and several companies, have to add up

Status:     accepted (all five steps are built)
Date:       2026-12-31
Pinned by:  tests/test_team_stop.py::test_one_runs_away_and_its_team_stops;
            tests/test_team_stop.py::test_a_stopped_agent_gets_no_permit_for_what_it_was_allowed_before;
            tests/test_team_stop.py::test_only_a_person_starts_them_again;
            tests/test_team_stop.py::test_another_server_and_a_restart;
            tests/test_team_stop.py::test_who_joins_a_stopped_team_is_stopped;
            tests/test_decoys_api.py::test_a_decoy_stops_the_whole_team;
            tests/test_totals.py::test_two_agents_cannot_refund_more_than_the_order;
            tests/test_totals.py::test_another_route_takes_from_the_same_total;
            tests/test_totals.py::test_forty_agents_at_the_same_moment;
            tests/test_totals.py::test_a_refund_on_the_dashboard_counts;
            tests/test_totals.py::test_the_order_of_somebody_else;
            tests/test_totals.py::test_an_advance_and_the_balance;
            tests/test_totals.py::test_two_yeses_are_not_more_than_the_total;
            tests/test_totals.py::test_the_receivers_word_gives_a_share_back;
            tests/test_statements.py::test_nobody_else_can_stand_in_for_stores;
            tests/test_statements.py::test_eighty_of_a_hundred_pieces_are_not_paid_as_a_hundred;
            tests/test_statements.py::test_all_bills_of_an_order_together;
            tests/test_statements.py::test_what_does_not_count_is_not_kept;
            tests/test_statements.py::test_whoever_pays_cannot_say_that_the_goods_came;
            tests/test_statements.py::test_a_stopped_agent_has_said_nothing;
            tests/test_statements.py::test_what_was_said_since_the_decision;
            tests/test_statements.py::test_a_person_cannot_stand_in_for_stores;
            tests/test_team_stop.py::test_the_vote_of_a_stopped_agent_does_not_count;
            tests/test_two_companies.py::test_a_bank_and_an_nbfc_give_one_loan;
            tests/test_two_companies.py::test_the_bank_cannot_pay_around_the_nbfc;
            tests/test_two_companies.py::test_the_nbfc_takes_its_yes_back;
            tests/test_two_companies.py::test_a_hospital_and_an_insurer_settle_one_claim;
            tests/receiver/test_receiver_statements.py::test_it_is_paid_or_taken_back_in_time_and_never_both;
            tests/receiver/test_receiver_statements.py::test_one_statement_for_two_payments;
            tests/test_statement_bringing.py::test_the_wire_says_that_it_arrived

## What forces the decision
The controls for several agents ask "did enough of them say yes?" and "is one of them too fast?".
Real work goes wrong in another way: each agent does its own part correctly, and together it is
wrong. Tried on `6806a4e` (PrivateVault, a running server and the real gate) and `1a55526`
(cbrain), with synthetic data:

| Business | What happens | Today | Should be |
|---|---|---|---|
| Factory | Purchase and finance vote yes. The stores agent never said that the goods came | **allowed** | waits for stores |
| Trader | 80 of 100 pieces came. The bill in the books is for 100 | **allowed in full** | paid for 80 |
| Group of companies | One vendor invoice is booked in two companies of one owner | **both can be paid** | the second one waits |
| Payment platform | Two agents refund Rs 6,000 each on one order of Rs 10,000, before the first is booked | **both allowed** | the second one refused |
| Field team | One agent runs away and is stopped | **its team goes on** | the team stops |
| Bank and NBFC, one loan | The bank pays its 80 percent. The NBFC has signed nothing | **let in**, and the gate has no setting for it | waits for both |
| Two lenders | One invoice is financed by both | **both let it in** | see "What this does not do" |

These held:

| Business | What happens | Today |
|---|---|---|
| Field team | 60 agents pay Rs 9,999 each to one account, with a limit of Rs 1,00,000 a day | 10 allowed, 50 refused |
| Field team | the same to 60 accounts, with one limit for all | 10 allowed, 50 refused |
| Trader | Two agents, one bill, two payment systems | paid once (ADR 0082) |

A reason for the cross-company row: `multi_org_admission.py`, `multi_org_policy.py`,
`multi_org_revocation.py` and `swarm_guard.py` are a library with tests. Neither the decision
server nor the gate asks them about a payment, and `pv cross-org` says so. Only the budget ledger
of `multi_org_budget.py` is in use, by the workload gate.

Step 2 found one more. An agent that the breaker had stopped still got a permit for what it was
allowed before, and the signed list for receivers did not name it. And no command could start it
again: only a change in the database did.

## Words
A **thing** is what the payments are about: a bill, an order, a loan, a claim. Its ID comes from
the books. A **statement** is one signed sentence of one agent or company about one thing, with
the most that may be paid because of it: "order PO-77: goods for up to Rs 36,000 have come". A
**role** is who may say it: stores, purchase, the partner bank. A **total** is the most that may
go out for one thing.

## Rules

1. **By role, not by count.** An operation lists the roles whose statement it needs. Two others
   cannot stand in for stores. A role has pinned keys, and one agent has one role for a thing.
   Whoever pays cannot make a statement for that payment.

2. **A statement has a number.** All payments for the thing together may not be more than the
   smallest of them: two bills for the same goods are not paid because each of them fits. Whole
   paise and a currency, as in ADR 0077.

3. **A statement is about one thing, for a time.** It names the thing, its version, and when it
   ends. A newer one of the same role replaces it, and zero takes it back. It counts for no
   other thing and no other company. That of a stopped agent does not count. The server keeps
   what was said and looks for it by itself, so that whoever wants to pay cannot leave one out.

4. **One total for each thing, over all agents and all routes.** The server counts it in the
   database that all servers share, at the ALLOW. It is given back only when the receiver has
   signed that nothing was done, as for a bill (ADR 0082). Refunds of one order, instalments of
   one order, an advance and the balance. The total, whom it may go to, and what has gone out
   without PrivateVault come from a book that the server asks, never from the agent. Each part
   has an ID and goes once: in the permit it stands where a bill would, so a receiver needs
   nothing new. A person's yes does not make a total larger.

5. **Another company is a role.** It signs with a key of its own, and the gate that pays checks
   that signature itself. It has the same two files as the decision server and keeps the
   statements in its own ledger, so a server in the wrong hands cannot pay without the partner,
   or more than the partner has signed for. The permit names the statements in
   `obligations_digest`. That field was signed before and was all zeros, so no signed format
   changes. If one of the two companies takes its yes back before the payment, there is none:
   it brings the zero to that gate itself, and the gate signs whether it came in time. The two
   are written one after the other in one ledger, so there is no third case.

6. **A team can stop together.** A group in `PV_BREAKER_GROUPS_FILE` can be listed in
   `stop_together`. When one of it is stopped, by the breaker, a decoy or a person, all are. A
   stop counts everywhere: new decisions, permits, the dispatcher and the list for receivers.
   Only a person starts them again, first the team and then the one that caused it. What is
   stopped is in the database, not in the settings, so a restart changes nothing.

7. **One owner, one look.** The bill book compares a new bill with those of all the owner's
   companies, not only with its own. If it looks the same, a person says whether it is.

8. **It only gets stricter.** A statement never turns a no into a yes. Limits, guards, bills and
   the person's approval stay as they are. No approval takes the place of a statement: a person
   who may speak for stores does it with a key of that role.

## What each business sets up

| Business | Roles | The thing | Its total |
|---|---|---|---|
| Factory, trader | purchase, stores | order | the value of the order |
| Payment platform | the ledger | payment | what was captured |
| Bank and NBFC | the partner company | loan | the share of each |
| Hospital and insurer | the insurer | claim | what was approved |
| Transport | the branch that saw the delivery note | trip | the agreed freight |
| Group of companies | none | bill | one bill, one payment |

Each is in the tests with its attacks.

## Steps, one pull request each
1. **Group of companies** (cbrain, `tests/test_bills_process.py`), built. Rule 7.
2. **A team stops together**, built. Rule 6.
3. **Totals**, built. Rule 4, with the payment platform, transport and the bills of a purchase
   order ([TOTALS.md](../TOTALS.md)).
4. **Statements**, built. Rules 1 to 3 and 8, with factory, trader and transport
   ([STATEMENTS.md](../STATEMENTS.md)). The answer of the server has what stores said. The phone
   in cbrain shows it when cbrain takes the next version.
5. **Two companies**, built. Rule 5, with bank and NBFC, hospital and insurer: two servers, two
   gates, four databases, two sets of keys. It needed nothing of the library that nobody calls:
   that one takes its context from the caller, and has amounts without a currency. Whether it
   goes is decided on its own.

## Attacks that must fail, each a test
1. Every row of the first table but the last.
2. A statement of a role that is not listed, with another role's key, or of the payer itself.
3. A statement for another order, for an older version, after its end, or after it was taken back.
4. Rs 36,000 stated, Rs 36,000.01 asked for. Paise and rupees mixed up.
5. 100 agents take from one total at the same moment, over two servers.
6. A payment is not known, and its share of the total is asked for again.
7. The other company's statement is changed, used twice, or left out between the decision and the
   gate.
8. The other company takes its yes back after the permit and before the payment.
9. A stopped team: a member with a new permit, one that waits for a person, one on another server.
10. The same invoice in two companies, written `INV-4821` and `inv 04821`.
11. An honest payment of each business still goes through.

## What this does not do
- **Two lenders that share nothing.** Neither of them can see what the other has financed. That
  needs a register that both ask, and somebody has to run it. No design for it here.
- A statement can be false. If the stores agent is wrong or its key is stolen, up to its number is
  paid. That is why it has a number, an end and one role.
- It does not count pieces or read delivery notes. The agent or system in that role does.
- A team is who is listed. An agent that starts helpers under names that are not listed is not
  stopped with them.
- A statement is taken back for payments that have no permit yet, and not for one that is out,
  unless the gate has the statements too (rule 5).
- Two payments of two companies are not one. When one has paid, the other can still take its yes
  back.
- A receiver hears of a stop with its next list, 30 seconds by default.
- Whoever has the database can start a team. The name that they give is written down, and is no
  signature.
