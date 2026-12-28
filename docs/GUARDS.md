# Guards

A guard is a separate program that watches something, such as the mailbox for vendors'
mail, and reports. PrivateVault looks up its findings on every decide and again before a
permit. They can hold or stop a payment and never let one through.
The decision is [ADR 0078](adr/0078-a-guard-can-only-tighten.md).

There are two kinds. One **reports** what it happens to see. The other **is asked** about
each payment, such as a vendor book: does the owner know this account?

This repository has the door for both, and no guard of its own. cbrain's vendor book
answers as a payment guard; its set-up is in cbrain's `docs/payment-check.md`. Any program
that speaks JSON over HTTPS can be a guard.

## Setting up one that reports

1. **Say whom each operation is about**, in `PV_OPERATIONS_FILE`. For a payment that is
   `moves.to` and `moves.to_kind`. Adding a bank account to a vendor moves no money and
   needs `names`:

       "moves": false, "names": {"bank account": ["account_number"]}

   Name the account number alone. With the IFSC beside it, the code of another branch
   would make it another account.
2. **Write `PV_GUARDS_FILE`** and start with `"mode": "observe"`:

       {"spec": "pv-guards/0.1", "guards": [{
         "id": "mail-guard",
         "mode": "observe",
         "covers": ["bank-transfer", "add-account"],
         "silent_after_seconds": 900,
         "most_open": 200,
         "codes": {
           "ACCOUNT_CAME_BY_MAIL": {"about": "bank account", "then": "hold",
             "says": "This account came by mail. It is not in the vendor book."}
         }}]}

3. **Make its key**: an entry `{"name": "mail-guard", "scope": "guards:report"}` in
   `PV_API_KEYS_FILE`. The name is the guard's id. A second key with that name, a grant for
   it, or an approver called so stops start-up.
4. **Let it report**, at least once in `silent_after_seconds`, also when it found nothing:

       POST /v1/guards/findings
       {"findings": [{"code": "ACCOUNT_CAME_BY_MAIL", "about": ["50100012345678"]}]}
       {"findings": []}

   `about` has the values of one ID, in the order the operation names its fields. The answer
   is `202` with what this guard's word does here: its `mode`, what it `covers`, and what
   each code does. It is the same whatever the report says. A report with a mistake in it is
   refused whole (422), and does not count as a sign of life.
5. **Look at the results** with a `guards:read` key at `GET /v1/guards/findings`: for each
   guard its last report, how many findings a person cleared as `wrong`, and how many
   requests met one. Set `"mode": "enforce"` when the false alarms are few enough for the
   people who will be asked.

## A guard for whatever an agent writes

`"covers": "text"` is for a finding about an agent, such as "it has read personal data"
([ADR 0080](adr/0080-data-goes-out-by-name.md)). It covers every request that can carry words
of the agent's own:

- an operation whose `parameters_schema` leaves a field open for more than 20 characters. A
  field is closed by `enum`, `const`, a number or yes-no type, or a `maxLength` of 20 or less.
  A `pattern` alone does not close it. Neither does an object without
  `"additionalProperties": false`;
- a message to another agent and a memory entry. Reading them is not covered;
- a request that no operation describes, such as an audit-only decide.

So an agent that has read an address can still pay a bill, and its next mail waits for a
person. An operation that is added later is covered without a change here.

A number, or a field of 20 characters, can still carry a few characters on purpose. So can the
query of a read from a shared store. This stops writing, not smuggling.

## Setting up one that is asked

In place of `silent_after_seconds` and `most_open` it has `asks`, and it has no API key:

    {"id": "payment-guard", "mode": "observe", "covers": ["bank-transfer"],
     "asks": {"url": "https://vendor-book:8460/v1/firms/acme/payments",
              "token_file": "/run/secrets/book-ask-token",
              "ca_file": "/etc/pv/book-ca.pem", "timeout_seconds": 2},
     "codes": {
       "ACCOUNT_NOT_KNOWN": {"about": "bank account", "then": "hold",
         "says": "The owner has not accepted this account."}}}

The server sends each covered request, at the decide and again before the permit:

    POST {url}        Authorization: Bearer <token>
    {"spec": "pv-guard-question/0.1", "question": "<64 hex digits>", "count": true,
     "operations": ["bank-transfer"],
     "about": {"bank account": ["50100012345678"], "IFSC": ["HDFC0000001"]},
     "money": {"minor_units": 500000, "currency": "INR"}}

    {"spec": "pv-guard-answer/0.1", "question": "<the same>", "codes": []}

`about` has everything the operation names; give the guard what it needs with `names`, for
example `"IFSC": ["ifsc"]`. `money` is null when none moves.

A guard that keeps a limit counts a question with `"count": true`, leaves that same
question out when it comes again with `false`, and forgets it on `DELETE {url}/{question}`,
which the server sends when the payment is not allowed.

Any other status or answer, a redirect, and more than `timeout_seconds` are no answer. The
server's log says why.

## What a request meets

| The guard | Result |
|---|---|
| reported a code with `"then": "hold"` | held for a person (202) |
| reported a code with `"then": "stop"` | blocked (403); no approval lifts it |
| has not reported for `silent_after_seconds` | everything it covers is held |
| has more than `most_open` open findings | everything it covers is held |
| was asked and named a code | held or blocked, as the code says |
| was asked and gave no answer | held |
| only observes | nothing changes; the record says what it would have met |

After an ALLOW, `/v1/authorize` looks again and refuses with `AUTHORIZE_GUARD_FINDING`. A
permit that is already issued is not called back; it is good for 60 seconds by default.

## Approving, and ending a finding

A held answer has `guard_findings`: the list a person has to read, and its `digest`. The
approval names that digest as its `decision_input_digest`. One that was signed before the
finding, or for another list, is refused (`APPROVAL_FINDINGS_MISMATCH`) and not used up. A
program that shows the list works out the digest itself, with
`agent_dna.guards.gate.findings_digest`, so nobody on the way can change a sentence.

Such an approval is for one payment. The finding stays until a person signs an approval of
this action, sent with a `guards:read` key to `POST /v1/guards/clear`:

    {"subject_principal": "<key name>@<organisation>", "subject_key_id": "<key name>",
     "action": "guards.clear", "resource": "guard:mail-guard",
     "parameters": {"because": "wrong",
                    "gf-...": "bank account ...8901: <the sentence of its code>"}}

`because` is `wrong` or `settled`. The server puts its own sentences there before it looks
at the signature, so whoever asks the person cannot show them another one.
`agent_dna.guards.gate.clearing` makes the action from what `GET /v1/guards/findings` lists.
With an approval policy, `guards.clear` needs a rule of its own. No tool in this repository
signs this; cbrain's `cbrain-guards clear` does.

What a guard that is asked says is not kept, so there is nothing to clear: it ends when the
guard says something else.

## Limits

- Counts that get lost on the way (the server stops, the guard does not hear the `DELETE`)
  count too much. A payment that was allowed and never made counts too.
- The Helm chart does not mount a `token_file` yet, so on Kubernetes a guard that is asked
  needs a manifest of your own.
- In `observe`, a guard that is asked still costs its time: up to `timeout_seconds`, twice.
- A guard that was taken over can keep quiet and go on saying that it looked.
- Read access can be a secret too. A mailbox shows one-time codes and password links: give
  the guard the one for vendors' mail and never one that receives those.
- `pv wrap` decides in its own process and takes no reports. A request without a declared
  operation meets only guards that cover `"*"`.
- Two servers on one database see the same findings. Each reads `PV_GUARDS_FILE` once, at
  start-up.
- A finding keeps a hash of the account and its last four digits, in the decision
  database. A hash of an account number can be guessed by trying all of them.
