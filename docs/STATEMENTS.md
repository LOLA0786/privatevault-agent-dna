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

## What counts

- **The newest statement of a role is its word.** More goods came: sign a new one with the new
  sum of all that came. Of two that were made in the same second, the smaller one counts.
- **`INR 0` takes it back.**
- **The number is for all payments of the thing together**, with those that do not wait for the
  role, such as an advance, and with what the book has as gone out. `GET /v1/runtime` lists the
  operations that take from the same total and do not wait, under `same_total_without_waiting`.
- **The smallest number of all roles counts**, and never more than the book allows.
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
| `STATEMENT_DIFFERS` | the role spoke of another version, or in another currency |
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
- All of one company. A partner company signs with step 5 of ADR 0085, which is not built.
