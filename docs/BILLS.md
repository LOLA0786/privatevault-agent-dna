# Bills

One bill is paid once, whichever way it is asked for: by two agents, by two payment systems,
or in another spelling. The decision is
[ADR 0082](adr/0082-one-bill-is-paid-once.md), and this is its first step, the server.

**Do not switch it on for real payments yet.** Once a bill has a permit, nothing frees it
until the receiver can sign what became of that permit, which is step 2. A permit that
expires unused keeps its bill. This repository also has no bill book yet, only what the
server asks one.

## Words

- A **bill** is one amount that the company owes, as its own books have it: vendor, account,
  amount to pay after TDS, currency.
- Its **bill ID** is given by the books. The number on the vendor's paper is not one: two
  vendors use the same number, and an agent copies it as it likes.
- The **bill book** is the service that answers for them.

## Setting it up

1. **Say which field of a payment holds the bill ID**, in `PV_OPERATIONS_FILE`. It is the
   field in which the payment system takes your own reference:

       "moves": {"amount": "paise", "unit": "minor", "currencies": ["INR"],
                 "to": ["account"], "to_kind": "bank account"},
       "names": {"IFSC": ["ifsc"]},
       "bill": "reference_id"

   In `moves.to` and `names`, name every field that decides where the money goes. The bill
   book is compared with those and with the amount, and with nothing else in the request.
   A payment that has no bill, such as a salary, says `"bill": false`. Then every single one
   waits for a person. Under `PV_SECURE_PROFILE` each operation that moves money says one or
   the other, or the server does not start.
2. **Write `PV_BILL_BOOK_FILE`**:

       {"spec": "pv-bill-book/0.1",
        "asks": {"url": "https://book.internal/v1/firms/acme/bills",
                 "token_file": "/run/secrets/bills-token",
                 "ca_file": "/etc/pv/book-ca.pem", "timeout_seconds": 2}}

   `ca_file` and `timeout_seconds` (0.1 to 10) may be left out. The token has 32 characters
   or more, and at the book it should open this one question only.
3. **Copy the digest into the permit.** An allowed `/v1/decide` has
   `"bill": {"id", "version", "digest"}`. `dispatch.idempotency_key_digest` of
   `/v1/authorize` has to be that digest. For a request without a bill it is
   `sha256:` and 64 zeros. `agents/core/gate.py` does both.

## What the book is asked

    POST {url}
    {"spec": "pv-bill-question/0.1", "question": "<64 hex digits>", "bill": "BILL-1042"}

    {"spec": "pv-bill-answer/0.1", "question": "<the same>",
     "bill": {"id": "BILL-1042", "version": 1, "payable": true,
              "minor_units": 4500000, "currency": "INR",
              "to": {"bank account": ["50100012345678"], "IFSC": ["HDFC0000001"]}}}

- `"bill": null` when it has none by that name. The name is compared letter for letter.
- `to` has an entry for each kind that an operation names somebody by, in `moves.to_kind` and
  in `names`, with the values in the order of its fields. A kind that is missing is
  `BILL_DIFFERS`.
- `version` goes up with every correction. The ID stays.
- `"payable": false` comes with `"why"`, such as that it looks like another bill.

It is asked at the decision and again before the permit. A bill ID has letters, digits and
`. _ : / -`, begins with a letter or a digit, and is at most 128 characters long.

## What a payment meets

| The request | Answer |
|---|---|
| names a bill that the book has, exactly | goes on to policy, limits and guards |
| names none, or one that the book does not have | `BILL_UNKNOWN` |
| has another receiver, amount or currency than the book, or one paisa more | `BILL_DIFFERS`; it says which, and not what the book has |
| pays a bill that the book holds back | `BILL_NOT_PAYABLE`, with the book's reason |
| pays a bill that another decision has | `BILL_TAKEN`; `bill.first_attempt` says which decision, and whether it has a permit |
| meets a book that is down, slow or unclear | `BILL_BOOK_SILENT` |
| belongs to an operation with `"bill": false` | held for a person, `NO_BILL` |

All but the last are a BLOCK (403), and no approval lifts them. `/v1/authorize` looks again
and refuses with `AUTHORIZE_BILL_REFUSED`. Its detail begins with one of these codes:
`BILL_DIFFERS` also when the digest is not the bill's, `BILL_CHANGED` when the bill was
corrected since the decision, and `BILL_PERMIT_ENDED` when making the permit took longer than
the permit lives.

## One attempt

An ALLOW takes the bill, in the database that all servers share. Without a permit it is free
again when none can follow any more: after the decision window, 300 seconds by default, and
5 more. With a permit it stays taken, however long ago that was, and also when the book
corrects the bill. A permit that ended before it could leave the server is not handed out and
does not count.

A payment that needs a person takes nothing while it waits. If two agents ask about one bill,
the second yes is refused.

## Limits

- An agent that may pay a bill can also take it and not pay it.
- An operation that says nothing about `bill` is judged as before.
- Two servers with separate databases do not know of each other.
- `PV_DECIDE_TRANSACTION_KEYS` and a receiver's transaction key compare the field in the
  request, so a second instalment under one number is still refused there. Name the field
  with the bill ID.
- The server believes the book. What the design does not see at all stands in
  [ADR 0082](adr/0082-one-bill-is-paid-once.md#what-this-does-not-do).
