# The data gate

A gate beside a customer database ([ADR 0080](adr/0080-data-goes-out-by-name.md)). An agent
shows a permit that names one person and the fields it needs. The gate reads the record, hands
out those fields and drops the rest, counts what each receiver knows about that person, and
writes it into a signed log. A no has no reason in it.

It is the [receiver kit](../network/receiver_kit/QUICKSTART.md) with `PV_DATA_FILE`, on the
only network path to the database.

## The file

```json
{"spec": "pv-data/0.1",
 "answer_after_ms": 1000,
 "kinds": {"customer": {
   "operation": "POST /v1/customer",
   "read": "https://crm.internal/customers/{id}",
   "id": {"name": "customer_id", "pattern": "C-[0-9]{1,9}"},
   "fields": {
     "name": {"is": "text", "most": 80},
     "address": {"is": "text", "most": 200, "at": "contact.address"},
     "phone": {"is": "digits", "most": 15},
     "date_of_birth": {"is": "date", "ask": "always"},
     "is_adult": {"is": "at_least_years", "years": 18, "of": "date_of_birth",
                  "text_may_follow": true},
     "pan": {"is": "text", "most": 10, "pattern": "[A-Z]{5}[0-9]{4}[A-Z]", "ask": "always"}},
   "same_person_by": ["pan"],
   "never_together": [["date_of_birth", "pan"], ["name", "phone", "pan"]],
   "outside": {"most_fields": 4, "never_together": [["date_of_birth", "phone"]]}}},
 "receivers": {
   "swift-couriers": {"company": "other", "agents": ["swift-1", "swift-2"],
     "presenters": ["sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"],
     "may_have": {"customer": {"fields": ["name", "address"], "most_fields": 2,
       "most_people_a_day": 200, "most_people_a_year": 20000}}},
   "support": {"company": "ours", "model": "the provider of its AI model",
     "agents": ["support-agent"],
     "presenters": ["sha256:1f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"],
     "may_have": {"customer": {"fields": ["name", "is_adult"], "most_fields": 2,
       "most_people_a_day": 500, "most_people_a_year": 50000}}}}}
```

| Key | Meaning |
|---|---|
| `operation` | The one in the permits. The parameters are the ID and `fields`, and nothing else |
| `read` | Where one record is: `GET`, JSON. `token_file` and `ca_file` if it needs them |
| `id` | The name of the ID in the request, and what it looks like. `at` if the record calls it something else. The record has to have the same one in it |
| `is` | `text` (with `most`, perhaps `pattern`), `digits`, `date` (2026-12-27), `yes_no`, or `at_least_years` of a date, which is a yes or no |
| `most`, `pattern` | How long a text is, and what it looks like. Do not list notes or remarks as a field: nobody can say what is in them |
| `ask` | `always`: each request for this field needs a person's signature |
| `text_may_follow` | An agent of ours that has read only this may write without a person |
| `same_person_by` | Two records with the same value there are one person. Take something that nobody shares: a family's phone number would join the family |
| `never_together` | Two or more fields that one receiver never has of one person |
| `outside` | What everybody outside may have of one person together |
| `company`, `model` | `other`, or `ours` with whoever runs its AI model, or `null`. With one, what it reads counts as outside |
| `presenters` | The certificates it shows ([ADR 0022](adr/0022-presenter-identity.md)). A permit of one company in another one's hands gives nothing |
| `was` | Earlier names of a receiver. What it had under them still counts |
| `answer_after_ms` | When every answer leaves, 200 to 30,000. Slower than your database, or it is a no |

A limit that is not there stops the start. `pv data check <file>` says in words who may have
what.

## Starting it

```bash
pv data key person.key        # once; keep a copy, and never change it
```

The settings are those of the receiver kit, without `PV_UPSTREAM` and the transaction keys,
and:

| Setting | |
|---|---|
| `PV_DATA_FILE` | The file above |
| `PV_DATA_PERSON_KEY_FILE` | The key that people's numbers in the log are made with |
| `PV_DATA_GUARD_URL` | PrivateVault, if an agent of ours reads something without `text_may_follow` |
| `PV_DATA_GUARD_KEY_FILE` | The gate's API key there, with the scope `guards:report` |
| `PV_DATA_GUARD_CA_FILE` | If PrivateVault has a certificate of your own CA |

In `PV_OPERATIONS_FILE` give the ID a `maxLength` of at most 20 and the fields an `enum`.
Otherwise the request itself counts as text, and is held after the first read.

In PrivateVault's policy, requests of other companies and for fields with `ask` need a rule with
`require_approval`. Without one PrivateVault issues a permit that no person has signed for, and
this gate says no.

## Our own agents' words

An agent that has read an address can write it to anybody. So the gate is a guard at
PrivateVault ([GUARDS.md](GUARDS.md)), under the name of its API key:

```json
{"spec": "pv-guards/0.1", "guards": [{
  "id": "data-gate", "mode": "enforce", "covers": "text",
  "silent_after_seconds": 900, "most_open": 200,
  "codes": {"HAS_READ_DATA": {"about": "agent", "then": "hold",
    "says": "This agent has read personal data. Read its text before it leaves."}}}]}
```

The gate also reports once a minute that it is there. When it is silent for longer than
`silent_after_seconds`, everybody's text is held, as with any guard.

Before an agent gets a field, the gate reports it, and PrivateVault answers what it does with
that. If it does not hold every text, or does not answer, the agent gets nothing. From then on
each request of all agents of that receiver that can carry text waits for a person, until a
person ends the finding. Do that when the agent has forgotten what it read, for example at the
end of its conversation.

## Asking

    POST /v1/customer        X-PV-Execution-Authorization: <the permit>
    {"customer_id": "C-7", "fields": ["address"]}

    200 {"answer": "yes", "fields": {"address": "12 MG Road, Pune"}, "ref": "5be1..."}
    403 {"answer": "no", "ref": "90ac..."}

Every no is this one, and leaves at the same moment as a yes. The owner finds the reason with
the reference:

```bash
pv data log --ref 90ac... --ledger receiver.db --public-key <the gate's receipt public key>
pv data who customer C-7 --person-key person.key --ledger receiver.db --public-key <key>
pv data same customer C-7 C-99 --by Asha --receipt-key receipt.key --person-key person.key ...
```

`who` lists what each receiver has of one person, under all of that person's numbers, and what
is outside in all. `same` says that two numbers are one person; it cannot be taken back.

## Limits

- **This is a record of who got what. It is not compliance with the DPDP Act**, and it does not
  know whether somebody agreed. A lawyer has to say what is allowed.
- What went around the gate is not in it: exports, direct logins, the phone.
- Two companies that talk secretly look like two companies. `outside` limits the sum.
- **Do not give another company a key for PrivateVault yet.** Its answers to a decide give
  reasons. Let a service of yours ask for the permit and pass it on; the permit is bound to the
  company's certificate. That changes with step 2.
- A new number is noticed only when the record has a value in `same_person_by`.
- Every answer leaves at the same moment as far as this program can say. A machine that is out
  of processors answers late, and then the delay can show something.
- Raising a limit means changing the file and starting again. The log says which file was in
  force. Who can write the file can raise the limits.
- Somebody who can write to the database **while no gate runs** can cut the newest events off
  the log. What is left is a valid older one, with a lower count. `pv data log` prints the
  head: keep it elsewhere. A running gate notices.
- The receiver's receipts lie next to the log, with a digest of each whole request. Whoever has
  the database can find a customer's number by trying all of them. No value is in either.
- The log has the approval's digest, not the name of the person who signed. PrivateVault's
  record of the decision has it.
- A gate reads the whole log when it starts: about 7 seconds for 100,000 events on two
  processors.
- The receiver kit keeps its log in a SQLite file: one gate for each database.
