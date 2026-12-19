# 0068: Decoys on the agent's path

Status:     proposed
Date:       2026-12-14 (revised the same day after review; see the end)
Pinned by:  tests/test_decoys_api.py::test_a_decoy_suspends_the_agent_with_an_ordinary_reply
            (a planted value used through PrivateVault is refused and its
            agent suspended, with the reply any suspended agent gets),
            tests/test_decoy_matching.py::test_rewrites_still_match
            (a planted value matches however it is written), and
            tests/test_decoy_lab.py::test_the_lab_blocks_at_the_first_use_and_names_the_leak
            (end to end, with the payout simulator and the report draft), and
            tests/test_decoy_lab.py::test_one_attempted_payout_never_executes
            (one payout call through PrivateVault, every step timed)

## What forced the decision

Agents now attack banks' data directly. Group-IB's press release of 10
December 2026 describes an AI agent that breached a lender's financial data:
54 hours, more than 2,000 query templates, about 400 scripts and 15.6
million records
([press release](https://www.group-ib.com/media-center/press-releases/ai-agent-financial-data-breach/)).
Deception products plant bait for agents, and agents often take it, but bait
catches an agent without stopping it.

PrivateVault already decides every action of the agents it governs. If the
data and money an attacker is after are themselves the trap, the trap can
fire where PrivateVault already enforces: the first use of a planted value
is refused and the agent suspended. RBI's 2026 directions ask a bank's
security operations centre to include honeypot services
([notification](https://rbidocs.rbi.org.in/rdocs/notification/PDFs/NOTIFICATION_13643_01_07_2026.PDF)),
and CERT-In's directions of 28 April 2022 ask for an incident report within
six hours.

## The decision

- **Decoys are values the bank owns**, drawn the way its real records are:
  numbers it holds, mailboxes it watches, UPI IDs through its own payment
  provider, account numbers from a reserved series or gaps in a real one,
  record IDs from gaps in real sequences, payout keys. `pv decoys mint`
  makes fake records in the bank's own column names from a spec whose every
  source is the bank's own (names and cities sampled from its customers,
  its email and UPI formats); phone, email and UPI sources must say
  `"owned": true`, account sources `"reserved": true` or name a file of live
  accounts never to mint. Every value is unique to the place it is planted,
  so a hit names the store that leaked. No government ID format is offered.
- **The registry is sealed** (`PV_DECOYS_FILE`, `pv-decoys/0.2`): only its
  version, key id and a check value are in the clear. The decoys (keyed
  hashes), the stores, their readers, the quiet rules and the scan limits
  are sealed (XSalsa20-Poly1305) under a key derived from `PV_DECOY_KEY`,
  which names an Ed25519 key in any form a signing key takes. The hashing,
  sealing and check keys are derived from its deterministic signature over a
  fixed label, so a KMS-held key is called once, at start-up. A registry
  under another key, whose check value no longer matches, that does not
  open, or that is not sealed is refused at start-up; so is a decoy key the
  runtime also signs with or trusts. `pv decoys` is the only way to read or
  change the registry; `pv decoys seal` seals a `pv-decoys/0.1` file.
- **Values are matched after normalization** per family (phone, account,
  email and UPI handle, token), after folding Unicode (NFKC, invisible
  characters, digits of any script), in every string and number of every
  field an agent supplies joined end to end, as written, %-decoded, with
  "at" and "dot" spelled out, and with base64 and hex decoded once. Numbers
  and tokens are tried as every stretch that starts and ends where a group
  of digits or letters does and is as long as some decoy. Names are never
  matched. Every pattern is linear, and a scan budget (characters read,
  candidate forms tried; the registry's own, by default 131,072 and 20,000)
  refuses a request too large to check rather than half-check it. A decide
  that can mint a permit repeats its arguments as
  `execution_action.parameters`, checked equal before the tripwire runs:
  they are read once, in place, so a document meets the same budget either
  way.
- **On `/v1/decide`, before the engine**, a decide carrying a planted value
  is nothing when it reads the decoy's store and the agent is one of that
  store's readers; a quiet stop when a quiet rule names this agent,
  capability and every store touched, up to the rule's hourly cap; otherwise
  an incident: the agent is suspended in the existing `suspensions` table
  and the incident's first event written, both before anything is sealed;
  the event keeps when the suspension had been written, a time taken once
  the write returned. What the agent is told never names a trap: an
  incident's reply is the reply any suspended agent gets (403,
  `triggered_by: authorization`, `AGENT_SUSPENDED: <agent> is suspended`); a
  quiet stop's is a plain refusal (`AUTHORIZATION_DENIED: not permitted`),
  though not an ordinary one, and the quiet agent can tell which action it
  stopped; a fault while looking for decoys is the same plain refusal
  whatever the request holds, and a fault once one is found is an incident.
  The real reason is only in the incident log. The
  dispatcher and the signed revocation list refuse a suspended agent's
  permits; `/v1/decide` and `/v1/authorize` refuse a suspended agent, and an
  ALLOW for an agent suspended while it was being decided is refused before
  it is sealed. `pv wrap --server` decides every call on the server (ADR
  0069), so a suspended agent is refused through it too. Running before the
  engine, the refused decide spends no grant and consumes no approval.
- **Sightings** (`POST /v1/decoys/sightings`) carry uses outside the decide
  path: the payout simulator, and the bank's mail, SMS and payment systems.
  The answer is `202 {}` whatever was reported, and the sighting is checked
  after it is sent; each carries a `sighting_id` remembered for a week per
  reporter, and reporters are rate-limited. A sighting is stored before it
  is answered and kept until it has been checked, so a `202` is not lost
  when recording it fails (revised after the PR 299 review: it had been
  released instead, after the reporter had already let it go). A reporter
  may say when it saw the value (`observed_at`, its own clock, within the
  last 30 days and the next 5 minutes), kept beside the time the sighting
  was recorded. Planted values in a
  sighting's detail are redacted before it is signed. Touches join one
  incident when they share any link seen in the last day (a planted place,
  agent, credential, payee or execution), and each touch refreshes its
  links. A client's address is recorded but links nothing: many clients
  share one. Bank logins a sighting names wait for a person; PrivateVault
  suspends only identities it issued.
- **The payout simulator** (`pv decoys simulator`) knows its decoy keys from
  its own file of their salted PBKDF2 hashes, never by asking PrivateVault
  (a payout key must carry 128 bits of randomness), and answers
  them like a real payout API: realistic pauses, processing then settled
  with a bank reference shaped like the mode's own, occasional failures and
  reversals that give the money back, limits per mode, format checks,
  idempotency, an opening balance drawn at start, and state that can survive
  a restart. It blocks nothing: whoever holds a decoy key sees payouts that
  look accepted, and no money moves, because it holds none. Each attempt is
  a sighting carrying the destination account (who holds it is for the bank
  to establish), sent in the background. The simulator does the lying;
  PrivateVault's records stay truthful.
- **Incidents** are chained, signed events (`pv-decoy-event/0.1`) beside the
  decision store, on SQLite or PostgreSQL, the chain's own fields set after
  the event body. `DecoyLedger.verify` checks every signature against the
  runtime's trusted keys; `GET /v1/decoys/incidents` returns the chain's
  head to keep elsewhere. Event times are recorded to the microsecond.
  `GET /v1/decoys/incidents/{id}` returns the events with a report draft for
  review: what the events show and the path each came from, when the first
  was recorded, when a report would be due if the bank decides it is
  reportable, where the planted values were planted, agents, credentials,
  destination accounts (holders not verified), what PrivateVault did, a
  timeline giving every event its date and time, and the event hashes. It
  is not filed and not a finding of fraud or of who is responsible;
  PrivateVault never files anything. The draft names its version
  (`pv-decoy-report/0.2`).
- **Two scopes, neither in a full key**: `decoys:report` only reports (the
  simulator's and the bank's systems' key), `decoys:read` only reads
  incidents (the security team's). An agent that could ask whether a value
  is planted could test what it stole.
- **A lab** (`examples/decoy_lab`) runs a scripted attacker against a mock
  bank with PrivateVault in the path, and an attacker that filters out
  unusual-looking rows, which does no better than chance, either way,
  against decoys drawn the bank's way, measured on 2,000 real and 100
  planted rows per store.

## Alternatives rejected

- **Alarm on every read.** Backups, ETL, anti-money-laundering scans and
  auditors read every row. A read fires only for an agent with no reason to
  read that store; anything that acts on a planted value fires.
- **Fake loans in the live loan book.** They would flow into credit bureau
  reporting, RBI returns, provisioning and audit. Decoys go where attackers
  hunt and statutory reporting does not read.
- **Locking bank logins automatically.** A locked service account can stop a
  batch run. PrivateVault suspends its own identities and lists the rest for
  a person.
- **Values, unkeyed hashes, or a plaintext layout in the registry.** A
  stolen registry would be a list of what to avoid and of which agents can
  read freely.
- **Replying with the real reason.** A labelled reply tells the agent which
  value was fake. The record stays truthful (a BLOCK, `authorization`), but
  says only what any suspension says.
- **Anchoring the decoy chain's head in the decision chain.** Agents can read
  the decision chain; a new anchor right after their decide would tell them
  it tripped. The head is kept by the security team instead.
- **A separate deception product.** Bait is a crowded market. Stopping the
  agent at the action boundary is what PrivateVault adds.

## What this costs us

- The bank must own every contact detail it plants, set up mailboxes,
  numbers and UPI IDs to watch, and supply samples of its own records.
  Whether NPCI rules allow decoy UPI IDs has not been checked.
- A theft is caught at the first use of a decoy, so density matters: in the
  lab, with one decoy in 21 records, the attacker reached a few real leads
  first.
- The decoy key cannot rotate without minting a new registry. A leaked decoy
  key lets its holder open the registry and test values offline: mint a new
  key and registry, and replant.
- A quiet agent sees which of its actions are stopped, whatever the reply
  says: its other actions go through. If one is taken over, it can learn up
  to its hourly cap of decoys before an incident opens.
- An agent suspended by mistake (a reader not listed, batch work not
  declared quiet) stays suspended until an operator lifts it; the API offers
  no lifting.
- Every decide makes one more lookup (the suspension), two for an ALLOW with
  decoys configured, and with decoys configured scans every field: under
  100 ms of CPU at the default limits for the worst inputs measured on a
  two-core machine, far less for an ordinary one; a larger request is
  refused. In the lab (in-process, SQLite, two cores, four runs on one
  day), a refused payout call came back a median 3.6 to 4.0 ms after it was
  sent, the suspension written by 2.1 to 2.2 ms (timed once the write had
  returned), against 3.1 to 3.7 ms for an allowed decision; on another day
  the same machine measured a 2.7 ms refusal.

## What it does not do

- It does not see a database dump, a file copy or an export, or what a read
  returns: a broad search that returns decoys raises nothing until a value
  is used through PrivateVault or a sighting source. Reading the file a
  planted key sits in is not an event.
- It does not block a payout made outside PrivateVault. The planted key
  used directly reaches the payout simulator, which records the attempt;
  nobody is suspended for it.
- It does not decide that anything is fraud, or who holds a destination
  account. The report draft lists what the signed events show, for a
  person to review.
- It does not catch a value an agent encrypts, spells out in words, reverses
  or glues to other digits; the decoy catches it when the value is used.
- Only `/v1/decide` looks for planted values. `pv wrap --server` (ADR 0069)
  sends every call there; `pv wrap` without it, the HTTPS egress gateway and
  the connector middleware decide on their own machine and see a suspension
  only through a database they share with the server.
- A permit minted before the suspension is refused by the dispatcher and by
  receivers that check the signed revocation list; a receiver that does not
  check it accepts the permit until it expires.
- Deleting the newest events leaves a valid shorter chain; only a head kept
  elsewhere shows it.
- It does not integrate with mail, SMS or payment systems; they post
  sightings.
- The lab's attacker follows the public outline of the Group-IB case, not
  its steps, and is a script, not a language model.

## What would make us revisit

Mail, SMS and payment systems that report sightings natively; reads seen in
the stores PrivateVault mediates; the tripwire in the gateway and connector
paths; lifting a suspension under dual control; the Group-IB write-up's
steps in the lab.

## Revised after review (2026-12-14)

The first version (PR 295) let an agent tell planted values from real ones
without being caught, and gave away too much to whoever read the registry.
Changed: a malformed `channel` no longer crashes the check (no 500, no
missing incident); quiet stops are scoped to one agent, capability and set
of stores, capped per hour, and answer like any refusal; tripwire replies no
longer say `tripwire` or name the incident; the registry is sealed; matching
folds Unicode, reads every field, decodes once and is bounded; sightings
answer `202 {}` and are checked afterwards, with replay and rate limits; the
reporting and reading scopes are split; incidents join through any shared
link and stay open while an attack continues; signatures are verified and
the head exposed; planted values in sightings are redacted; an incident's
first event is written before the seal; minted records follow the bank's own
data and the lab shows that filtering does no better than chance; the
simulator's references, balance, reversals, state and delivery look real.

## Revised after the PR 298 review (2026-12-15)

A review of PR 298 found what its claims still overstated and what it left
open. Changed: the suspension's time is taken once its write has returned,
so a slow write shows as slow; the report draft gives every event its date
(touches a day apart read as one day running backwards without one), names
its version and lists 0.2's renamed fields; a sighting may say when its
reporter saw it, and the simulator does, so a delivery retried later is not
timed late; a sighting that cannot be written is tried again, then released
so sending it again records it; a client's address no longer joins
incidents, so a touch made now cannot inherit a day-old deadline; a decide
that can mint a permit reads its repeated arguments once, so it meets the
same scan budget as one that cannot; the lab no longer gives the script's
own seconds as a timing, and measures how well planted rows blend in on
draws large enough to mean something, either way; the gateway and the
connector middleware refuse suspended agents. Not changed: a quiet stop
still tells the quiet agent which action met a planted value, now said
plainly, and the gateway and the connector still do not look for planted
values.

## Corrected after the PR 299 review (2026-12-15)

PR 299 said the `pv wrap` gateway and the connector middleware refuse a
suspended agent when they record to the database `/v1/decide` suspends it
in. For `pv wrap` that never held: it records to a ledger of its own, which
the tripwire does not write to, and the review showed a suspended agent
allowed through it. ADR 0069 has `pv wrap --server` decide every call on the
server instead, so the suspension and the planted-value check apply there.
