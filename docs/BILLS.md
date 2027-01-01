# Bills

One bill is paid once, whichever way it is asked for: by two agents, by two payment systems,
or in another spelling. The decision is
[ADR 0082](adr/0082-one-bill-is-paid-once.md). The server and the receiver are here. The bill
book is in cbrain ([its guide](https://github.com/LOLA0786/cbrain/blob/main/docs/bills.md)),
and any other service that answers the question below will do.

**Not for real payments yet.** No bank and no payment company was connected so far, and
nothing asks one by itself what became of a payment.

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
   waits for a person. A refund, an advance or another part of something says which
   [total](TOTALS.md) it belongs to. Under `PV_SECURE_PROFILE` each operation that moves money
   says one of these, or the server does not start.
2. **Write `PV_BILL_BOOK_FILE`**:

       {"spec": "pv-bill-book/0.1",
        "asks": {"url": "https://book.internal/v1/firms/acme/bills",
                 "token_file": "/run/secrets/bills-token",
                 "ca_file": "/etc/pv/book-ca.pem", "timeout_seconds": 2},
        "receivers": {"bank-gate": {"gate-key-1": "<public key, base64>"}}}

   `ca_file` and `timeout_seconds` (0.1 to 10) may be left out. The token has 32 characters
   or more, and at the book it should open this one question only. `receivers` has the
   receipt keys of each receiver, as its operator gave them. Without them nothing frees a
   bill whose permit was given.
3. **Copy the digest into the permit.** An allowed `/v1/decide` has
   `"bill": {"id", "version", "digest"}`. `dispatch.idempotency_key_digest` of
   `/v1/authorize` has to be that digest. For a request without a bill it is
   `sha256:` and 64 zeros, and that is every other permit of this server, also one that moves
   no money. `agents/core/gate.py` does both.
4. **Name the operations that pay bills at the receiver**, in the receiver kit with
   `PV_RECEIVER_BILL_OPERATIONS="POST /v1/transfers; POST /v1/payouts"`. They take a permit
   only when it names a bill or a person's approval. Each bill gets in once, over all
   operations of that gate, listed or not.
5. **Name those whose answer is not the end of it**, such as the ones of a payment company, with
   `PV_RECEIVER_ENDS_LATER="POST /v1/payouts"`. It says "received" now and hours later how it
   ended, and a 400 can mean that it has the payment already. Then no answer finishes or frees
   the bill. A person looks there and says how it ended, as below. If you leave this out, a 400
   frees the bill.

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

## What frees a bill that has a permit

Its receiver's signed word, and nothing else. Whoever has the permit asks the gate:

    POST /.well-known/privatevault/permit-outcome
    X-PV-Execution-Authorization: <the permit>

| What the gate knows | `word`, with a signed `receipt` | `state` |
|---|---|---|
| the permit has ended and never got in | `RECEIVER_NEVER_ADMITTED` | |
| it got in, and the system behind said that it did nothing (such as 422), or an operator looked and says so | `RECEIVER_NOT_EXECUTED` | |
| it can still get in | none | `NOT_ADMITTED_YET` |
| it was done | none | `EXECUTED` |
| on its way, or no clear answer (a 500, a timeout, a crash) | none | `CLAIMED`, `INDETERMINATE` |
| nothing, but its ledger was started from a backup after the permit was made | none | `LEDGER_RESTORED` |

A word is final. After the first one that permit can never get in, also when a clock is set
back, and asking again brings the same receipt. It is a link in the receiver's chain, so
`tools/verify_receiver_receipts.py` checks it like any other.

`POST /v1/bills/free` with `{"receipt": {...}}` brings it to the server. Any agent's key may:
what counts is that the receiver of that permit has signed it, for that permit, after its
end. The bill is then free for a new decision, and the receipt is kept in `bill_words`.

The operator of the server asks about all open permits of one receiver at once:

    pv bills list --db pv.db
    pv bills ask --db pv.db --receiver bank-gate --url https://gate.bank.internal:8443 \
        --book-file bill-book.json --ca gate-ca.pem --cert client.pem --key client.key

It ends with 0 when each bill is free or was paid, and with 1 when one is still open, so it
can run every few minutes.

When nobody knows, a person looks at the bank and tells the receiver, with the command of
[ADR 0030](adr/0030-one-business-transaction-one-effect.md). `list --open` shows the bill by
its digest, and with it the permit:

    python tools/receiver_transactions.py --ledger receiver.db list --open
    python tools/receiver_transactions.py --ledger receiver.db resolve --org acme.example \
        --operation bill --key sha256:... --as not-executed \
        --by "ops: a.kumar" --note "no payment in the bank statement"

cbrain's sidecar is such a receiver too, for all of its targets with one ledger. There a
person signs on the phone that something was not paid, and no command is needed.

## While a payment waits

A payment that needs a person takes nothing while it waits. If two agents ask about one bill,
the second yes is refused.

## Limits

- An agent that may pay a bill can also take it and not pay it. It is free again when the
  permit has ended and somebody has asked the receiver.
- A receiver speaks for its own ledger. Two gates with one receiver ID and a ledger each could
  say "never" of a permit that the other one let in. Give them one ledger (ADR 0049) or two
  IDs.
- A receiver's ledger that is started from a backup has forgotten what it let in since, and
  would sign that it never did. Set `PV_RECEIVER_LEDGER_RESTORED_AT` to that moment before
  the gate starts again. It then lets no older permit in. Nothing notices when you forget
  it. The bills of older permits then
  stay taken. Compare each one of `pv bills list` with the bank, and take the setting out
  only when none of them was paid.
- The word of an operator who uses the command is a name, and no signature. Behind cbrain's
  sidecar it is a signature.
- After the signer of a permit has left the receiver's trust bundle, the receiver answers
  nothing about that permit.
- An operation that says nothing about `bill` is judged as before.
- Two servers with separate databases do not know of each other.
- `PV_DECIDE_TRANSACTION_KEYS` and a receiver's transaction key compare the field in the
  request, so a second instalment under one number is still refused there. Name the field
  with the bill ID.
- The server believes the book. What the design does not see at all stands in
  [ADR 0082](adr/0082-one-bill-is-paid-once.md#what-this-does-not-do).
