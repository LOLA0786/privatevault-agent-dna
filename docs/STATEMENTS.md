# Statements

A payment waits until each role that it needs has signed how much may be paid. Stores signs
"goods for up to Rs 36,000 came", and then no more than Rs 36,000 goes out for that order, in one
payment or in many, whoever asks and whoever else said yes.
The decision is [ADR 0085](adr/0085-several-agents-have-to-add-up.md), rules 1 to 3.

**Not for real payments yet.** No real stores system and no real books were connected so far.

## What it is for

| Business | The thing | Who says it | What they say |
|---|---|---|---|
| Factory, trader | purchase order | purchase, stores | the order is right; goods for so much came |
| Transport | trip | the branch | the delivery note is back, less what is broken |
| Without orders | bill | stores | goods for so much of this bill came |
| Bank and NBFC | one loan | the other lender | we give our part, and you may pay yours |
| Hospital and insurer | claim | the other one | discharged, the final bill is so much; so much is covered |

Two votes cannot do this. Purchase and finance can agree, and nobody has seen the goods.

## Setting it up

1. **Say whose word a payment needs**, in `PV_OPERATIONS_FILE`:

   ```json
   "bill": "bill_id",
   "total": {"of": "purchase-order", "id": "po"},
   "statements": ["purchase", "stores"]
   ```

   The statements are about the [total](TOTALS.md) of the operation. If it has none, they are
   about its [bill](BILLS.md).

2. **Say who is in each role**, in `PV_STATEMENTS_FILE`:

   ```json
   {"spec": "pv-roles/0.1",
    "roles": {"stores": {"stores-agent": {"key-1": "<public key, base64>"},
                         "r.kulkarni":   {"key-1": "<public key, base64>"}},
              "purchase": {"purchase-agent": {"key-1": "<public key, base64>"}}}}
   ```

   An agent or a person has one role, and a key has one owner. This makes a key and prints the
   lines for the file:

   ```bash
   pv statements key --role stores --agent r.kulkarni --key-file stores.key
   ```

   The private key stays with stores. The server gets only the public one.

3. **Let stores say it**, when the goods are counted:

   ```bash
   pv statements say --key-file stores.key --organisation acme --role stores \
     --agent r.kulkarni --of purchase-order --id PO-77 --version 1 \
     --amount "INR 36000" --says "80 of 100 pieces came" > said.json
   curl -sS https://pv.internal/v1/statements -H "X-API-Key: $PV_API_KEY" \
     -H "Content-Type: application/json" --data @said.json
   ```

   An agent does the same with `agent_dna.bills.statements.make_statement`. Anybody with a key
   of the server may bring it: what counts is who signed it. `--version` is the version that
   the books give the order.

`pv statements list --db pv.db` shows the operator everything that was said.

## Another company

Two companies pay for one thing, and neither of them should pay before the other has agreed:
the two lenders of one loan, a hospital and an insurer. The other company is a role. It signs
with a key of its own, for your `organisation_id`, and it needs no account with you.

Your decision server already waits for that role. Let the gate that pays look too. Then your
server's signing key alone is not enough to pay around the partner:

1. **Give the gate the same two files**: `PV_OPERATIONS_FILE` and `PV_STATEMENTS_FILE`, in the
   [receiver kit](../network/receiver_kit/QUICKSTART.md#settings-reference). It then lets in only
   what the operations file has for it, and wants the signature of every role in `statements`
   itself, your own stores too. Each of those operations is in `PV_RECEIVER_BILL_OPERATIONS`.
2. **Bring each statement to both**: to `POST /v1/statements` of the server, and to
   `POST /.well-known/privatevault/statement` of the gate. The body is the same. Anybody of yours
   may bring it, so the partner needs no API key. What counts is the signature.
3. **Give the partner** a client certificate for the gate, and the public key that the gate signs
   its receipts with. The certificate only opens the door: a permit names the one of your own
   agent, so nobody else can use it there.

A partner that knows the account says it: `--to 50100011112222` with `pv statements say`. Then
the money goes there or nowhere.

The partner takes its yes back at the gate itself. This works until the payment, also when you
have a permit already:

```bash
pv statements say --key-file ours.key --organisation bank.example --role nbfc \
  --agent credit-desk --of loan --id LN-88 --version 1 --amount "INR 0" > no.json
pv statements bring --file no.json --gate https://pay.bank.example:8443 \
  --receiver pay.bank.example --receiver-key "gate-key-1=<public key, base64>" \
  --ca bank-ca.pem --cert ours.pem --key ours-tls.key --receipt answer.json
```

| The gate has signed | Exit | |
|---|---|---|
| `RECEIVER_STATEMENT_KEPT` | 0 | it counts, and this gate has paid nothing for that loan |
| `RECEIVER_STATEMENT_LATE` | 1 | it counts for what comes, and a payment had been let in before |
| `RECEIVER_STATEMENT_OLD` | 1 | the role has signed a newer one already, and that one counts. If a clock there was ahead, sign again a minute later |
| anything else, or no answer | 2 | nothing is known. The yes is not taken back |

Payments and statements are written one after the other in one ledger, so it is always one of
the two: no payment, or `LATE`. `answer.json` is the gate's signed receipt. The partner can keep
it, and checks it without asking you.

The gate refuses with the codes below and `RECEIVER_` in front. `RECEIVER_STATEMENT_CHANGED`
there means that the permit was not made for what is signed now, and
`RECEIVER_OPERATION_NOT_DECLARED` that the operations file has no such request.

## What counts

- **The newest statement of a role is its word.** More goods came: sign a new one with the new
  sum of all that came. Of two that were made in the same second, the smaller one counts.
- **`INR 0` takes it back.**
- **The number is for all payments of the thing together**, with those that do not wait for the
  role, such as an advance, and with what the book has as gone out. `GET /v1/runtime` lists the
  operations that take from the same total and do not wait, under `same_total_without_waiting`.
- **The smallest number of all roles counts**, and never more than the book allows.
- With `--to` it counts for that receiver only, written as `moves.to` in the operations file has
  it: `"50100011112222|HDFC0000001"` for an account number and its IFSC.
- It counts for its order only, for the version of it that the book has now, and until it ends:
  30 days, or what `--days` says, 366 at most.
- **Whoever pays cannot be the one who said it.** A colleague in the same role can.
- While an agent is stopped ([how](MULTI-AGENT-SECURITY.md#a-team-stops-together)), what it said
  last does not count, and neither does its vote in `PV_CONSENSUS_FILE`.
- A key that is taken out of the file takes its statements with it at the next start.

Before the permit everything is looked up again. If a role has said something new since the
decision, the agent has to ask again.

## What an agent hears

| Code | |
|---|---|
| `STATEMENT_MISSING` | the role has said nothing about it yet, or nothing that counts |
| `STATEMENT_EXCEEDED` | it is more than the role said. The answer says how much is taken |
| `STATEMENT_DIFFERS` | the role spoke of another version, in another currency, or of another receiver |
| `STATEMENT_ENDED` | it is too old |
| `STATEMENT_BY_PAYER` | the one who pays said it |
| `STATEMENT_BY_STOPPED` | the agent that said it is stopped |
| `STATEMENT_BEFORE_RESTORE` | the database was restored from a backup since. The role says it again ([why](adr/0086-nothing-signed-before-a-restore-counts-after-it.md)) |
| `STATEMENT_CHANGED` | the role said something new after the decision: ask again |

Each is a BLOCK. No approval lifts it: if the stores agent is broken, a person in that role signs
with a key of their own. A statement is never a yes either. Limits, guards, the books and the
person who approves stay as they are, and that person sees in `statements` what each role said.

## Limits

- **A statement can be false.** If stores is wrong, or its key is stolen, up to its number is
  paid.
- It does not count pieces or read delivery notes. Whoever is in the role does.
- It is taken back for payments that have no permit yet. A permit that is out lasts until it
  ends (`PV_AUTHORIZATION_TTL_SECONDS`). To stop that one too, stop the agent that pays.
- Two names for one program are two agents here. Who runs them is for you to know.
- Whoever can write into the database cannot make or change a statement, and can delete one. Then
  an older one of the same role counts again.
- **Two payments of two companies are not one.** Each waits for the other's signature. When one
  has paid, the other can still take its yes back or fail to pay. What happens then is for your
  contract.
- **Without `--to` a statement says how much, and not to whom.** The decision server compares the
  receiver with the books. The gate has no books, so a server in the wrong hands could then send
  the money of this loan to another account, up to the number.
- A gate counts what it let in itself. Two gates with a ledger each could both let in up to the
  number. The decision server counts both.
- The gate does not know the version of an order, and takes that from the statement that the
  permit names.
- Two lenders that do not know of each other are not found out: each can finance the same invoice.
- Tried with two companies as processes on one machine, synthetic data and a stand-in bank
  (`tests/test_two_companies.py`).
