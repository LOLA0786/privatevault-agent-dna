# Totals

All refunds of one order together are never more than the order. All payments for one trip are
never more than the agreed freight. That holds over all agents, all payment systems and all
servers of one database, also when they ask at the same moment.
The decision is [ADR 0085](adr/0085-several-agents-have-to-add-up.md), rule 4.

**Not for real payments yet.** No bank, no payment company and no real ledger was connected so
far.

## Words

- A **thing** is what the payments are about: an order, a trip, a loan, a claim, a purchase
  order. Its ID comes from the books.
- A **part** is one payment for it, with an ID of its own: a refund, an advance, a balance.
- The **total book** is the service that says what all parts together may come to.

## Setting it up

1. **Say what a payment is a part of**, in `PV_OPERATIONS_FILE`:

   ```json
   "moves": {"amount": "paise", "unit": "minor", "currencies": ["INR"],
             "to": ["upi"], "to_kind": "upi"},
   "total": {"of": "order", "id": "order_id", "part": "refund_id"}
   ```

   `id` and `part` name fields of the request. Use the same `of` in each operation that pays
   for the same kind of thing. If one says `order` and another `payment`, they are counted
   apart. An operation with a [bill](BILLS.md) leaves out `part`: the bill is the part.

2. **Write `PV_TOTAL_BOOK_FILE`**:

   ```json
   {"spec": "pv-total-book/0.1",
    "asks": {"url": "https://ledger.internal/v1/totals",
             "token_file": "/run/secrets/totals-token", "ca_file": "/etc/pv/ledger-ca.pem"},
    "receivers": {"refund-gate": {"gate-key-1": "<public key, base64>"}}}
   ```

   `receivers` has the receipt keys of the gates that let these payments through, as for bills.

3. **Let the ledger answer.** The server sends

   ```json
   {"spec": "pv-total-question/0.1", "question": "<64 hex digits>",
    "of": "order", "id": "ORD-77"}
   ```

   and wants

   ```json
   {"spec": "pv-total-answer/0.1", "question": "<the same>",
    "total": {"id": "ORD-77", "version": 1, "payable": true,
              "minor_units": 1000000, "currency": "INR", "to": {"upi": ["asha@upi"]},
              "out": [{"part": "RF-3", "minor_units": 200000}]}}
   ```

   `minor_units` is the most that all parts may come to: for refunds, what was captured. `to` is
   who may get it. `out` has everything that the ledger knows has gone out, also what somebody
   typed into a dashboard. Leave out what is only planned. `"payable": false` comes with `why`.
   `"total": null` means that there is none by that name.

4. **At the receiver**, list the operations in `PV_RECEIVER_BILL_OPERATIONS`. Each part then gets
   in once, and the gate can sign that one was not done. If a payment company is behind it, add
   `PV_RECEIVER_ENDS_LATER`.

`dispatch.idempotency_key_digest` of the permit has to be the `digest` in `total` of the answer.
Our agents in `agents/core` do that by themselves.

## What counts, and until when

| | Counts |
|---|---|
| An ALLOW | for as long as a permit can follow from it |
| A permit | for good. Only its receiver's signed word that nothing was done gives the share back ([how](BILLS.md#what-frees-a-bill-that-has-a-permit)) |
| What is in `out` | as long as the book says so |
| The same part here and in `out` | once, with the larger amount |

`pv bills list` and `pv bills ask` show and free the parts too, as `RF-1 of order ORD-77`.

## What an agent hears

| Code | |
|---|---|
| `TOTAL_EXCEEDED` | it does not fit. The answer says how much is taken |
| `TOTAL_PART_OUT` | the book has this part as gone out already |
| `BILL_TAKEN` | another decision has this part |
| `TOTAL_DIFFERS` | the money would go to somebody else than the book says, or in another currency |
| `TOTAL_CLOSED` | the book holds it, and says why |
| `TOTAL_UNKNOWN` | the book has none by that name, or it is not written like an ID |
| `TOTAL_BOOK_SILENT` | no answer, or none that is clear |

Each is a BLOCK. No person can lift it. If more is right, the book has to say so.
`POST /v1/authorize` asks the book again and refuses with `AUTHORIZE_BILL_REFUSED` and one of
these codes.

To let a payment wait until stores has said that the goods came, see
[STATEMENTS.md](STATEMENTS.md).

## Limits

- It is as right as the book. A ledger that lies or lags is believed.
- One payment is a part of one thing. A payment for five orders at once does not fit.
- A payment that is made on an ALLOW without a permit stops counting when the ALLOW ends. Put a
  receiver in front of the payment system.
- A server that is started from a backup has forgotten the permits of the time since. What the
  ledger has in `out` still counts, and a receiver lets no part in twice. Another part can get
  through. Bring `out` up to date before you start it.
- Something typed into a dashboard after the permit was given is not seen.
