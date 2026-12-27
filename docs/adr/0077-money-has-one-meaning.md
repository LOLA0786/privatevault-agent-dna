# 0077: Money has one meaning, declared per operation

Status:     accepted
Date:       2026-12-27
Pinned by:  tests/test_money_attacks.py::test_a_cap_means_the_same_in_rupees_and_paise;
            tests/test_money_attacks.py::test_dollars_are_not_rupees;
            tests/test_money_attacks.py::test_the_counted_amount_is_the_sent_amount;
            tests/test_money_attacks.py::test_a_stated_amount_counts_for_no_operation;
            tests/test_money_attacks.py::test_a_rule_on_the_amount_cannot_be_renamed_away;
            tests/test_money_attacks.py::test_a_cap_lets_a_read_through;
            tests/test_money_attacks.py::test_held_payments_use_no_cap;
            tests/test_money_attacks.py::test_a_later_refusal_gives_the_cap_back;
            tests/test_money_attacks.py::test_three_systems_share_one_limit;
            tests/test_money_attacks.py::test_one_receiver_however_it_is_typed;
            tests/test_money_attacks.py::test_a_swarm_shares_one_limit;
            tests/test_money_attacks.py::test_two_limits_count_all_or_nothing;
            tests/test_money_limits.py::test_receivers_must_be_comparable;
            tests/test_money.py::test_bad_declarations;
            tests/test_money.py::test_the_secure_profile_wants_every_operation_to_say

The maintainer signed off on 27 December 2026, with rules 6 and 8 by name.

## What forced the decision
Every money control reads the number in `arguments.amount`. Nothing says which
currency it is in, whether it counts rupees or paise, or whether it is the number the
bank will act on. Tried on the running server, v0.7.0, with a cap of Rs 20 lakh an hour,
a rule to ask a person above Rs 1 lakh, or a limit of Rs 5 lakh a day per vendor:

| Tried | Let through |
|---|---|
| The cap is written in paise for one API, another API sends rupees | Rs 20 crore |
| The amount is called `value`; the caller adds `evidence.amount: 1` | Rs 9 crore, counted as Re 1 |
| `amount: 1` stands next to `total: 90000000` | Rs 9 crore, counted as Re 1 |
| The amount is called `value`, or sits in `transfer.amount` | Rs 5 lakh, nobody asked |
| One vendor is paid through three systems | Rs 15 lakh in a day |
| One vendor is typed four ways (`V-17`, `v-17`, a space, another hyphen) | Rs 20 lakh in a day |

The cap also stopped honest work: it blocked every request without an amount, such as
a read; and payments that were only held used it up, so five of Rs 5 lakh waiting for a
person suspended the agent.

A `parameters_schema` that lists every field stops the second, third and fourth. The
secure profile also took `{"type": "object"}`, which stops none.

## The decision
Each operation in `PV_OPERATIONS_FILE` says what it moves:

    "moves": {
      "amount": "amount", "unit": "minor",
      "currency": "currency", "currencies": ["INR"],
      "to": ["fund_account.bank_account.account_number"],
      "to_kind": "bank account"
    }

or `"moves": false`. `unit` is `minor` (paise) or `major` (rupees). `currency` names a
field, or is left out when `currencies` has one entry. Without `to`, everything the
operation pays counts as one receiver. `to_kind` says in the operator's words what kind
of ID `to` is.

1. The server reads amount, currency and receiver once, from the sealed parameters,
   before the ladder. What it cannot read is a sealed BLOCK (`MONEY_UNREADABLE`): a
   missing field, a currency that is not listed, a part of a paisa, a receiver with
   characters that pass for others.
2. Every money control uses that reading. `evidence.amount` is no longer read, with or
   without a declaration.
3. An operation that moves money lists every field it takes, at every depth. A second
   amount next to the real one is then refused, not ignored.
4. A limit names its currency, `"INR 500000"`, in rupees. A bare number next to an
   operation that moves money stops start-up.
5. A limit in `PV_MONEY_LIMITS` counts a calendar day over many operations, per receiver,
   per agent or in total, whichever agents ask. Money in a currency for which no such
   limit is set is a BLOCK. A person's approval of one payment lifts the limits for it,
   as in ADR 0043; it still counts. A limit per receiver takes several operations only if
   they name one `to_kind`: a vendor number and an account number do not add up. One
   payment has one name: two operations that both cover it are a BLOCK.
6. Only money that was allowed counts toward a cap. Repeated refusals have their own
   trip, and invariant 5 already says a refused decide keeps nothing.
7. An operation with `"moves": false` is not held to a cap on money.
8. Under `PV_SECURE_PROFILE` an operation without `moves` stops start-up.

## Steps
1. **In:** `moves`, the breaker's own and group caps, `evidence.bound.money` for
   customer rules, and the end of `evidence.amount`.
2. **In:** `PV_MONEY_LIMITS` (rule 5). It closes F6 of ADR 0018, a cap per destination
   over all agents.
3. Grant budgets, daily limits, delegation and UAAL. Until then they read
   `arguments.amount` as it stands, so 4 does not hold for them. They also take paise
   for rupees at the ceiling (`PV_AMOUNT_ABSOLUTE_CEILING`, 1000000000): an operation
   whose `amount` counts paise is refused above Rs 1 crore unless the ceiling is raised.
4. `pv init`, `pv wrap`, and `GET /v1/runtime` naming what is not declared.

## What this costs us
- Rule 8 breaks a secure-profile set-up at the upgrade until each operation has its
  line. The message names the operations.
- Somebody has to know, for each API, the unit and the receiver's fields. A wrong line
  is wrong for every control at once; the review of that file is the control.
- A delegation link carries a bare number and its format is signed, so it stays. The
  number will mean whole rupees (or dollars), and only under an operation with one
  currency.

## What this does not do
- It does not see money that takes another way.
- Two IDs of one bank account (two vendor records, or an account number with and
  without leading zeros) are two receivers. So are one number and two IFSCs, if `to`
  names both: name the number alone.
- One request that pays many receivers cannot be declared, so the secure profile
  refuses it.
- It converts no currency.
- `pv wrap`, the Claude Code plugin and audit-only decides have no operation. A cap in a
  currency blocks them (`MONEY_UNDECLARED`); a bare number reads their
  `arguments.amount`, as before.
- Payments being decided at the same moment count until each has its answer. A burst
  that a person would have been asked about can still trip the cap, and a payment that
  one limit refuses can for that moment take the room of another.
- A day is a calendar day. Rs 5 lakh before midnight and Rs 5 lakh after are two days.

## What we refused
- Guessing fields by name. One payout request can hold two `account_number` fields, the
  payer's and the receiver's.
- A list of synonyms (`amount`, `value`, `total`). The attacker picks the next one.

## What would make us revisit
A payment API whose amount cannot be named by one field, or bulk requests in use.
