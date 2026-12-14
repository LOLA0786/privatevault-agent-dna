# 0068: Decoys on the agent's path

Status:     proposed
Date:       2026-12-14
Pinned by:  tests/test_decoys_api.py::test_a_decide_carrying_a_decoy_is_blocked_and_the_agent_suspended
            (a planted value used through PrivateVault is blocked and its
            agent suspended) and
            tests/test_decoy_lab.py::test_the_lab_blocks_at_the_first_use_and_names_the_leak
            (end to end, with the payout simulator and the report draft)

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

- **Decoys are values the bank owns**: numbers from a range it holds,
  mailboxes it watches, UPI IDs through its own payment provider, account
  numbers from a reserved series, record IDs and payout keys.
  `pv decoys mint` makes fake records in the bank's own column names from a
  spec; `pv decoys key` makes payout keys. Every value is unique to the
  place it is planted, so a hit names the store that leaked. Pools are used
  once, randomness comes from the operating system, and no government ID
  format is offered.
- **The registry holds keyed hashes only** (`PV_DECOYS_FILE`,
  `pv-decoys/0.1`). `PV_DECOY_KEY` names an Ed25519 key in any form a
  signing key takes; the hashing key is derived from its deterministic
  signature over a fixed label, so a KMS-held key is called once, at
  start-up. The registry records which key minted it, and a registry minted
  under another key is refused rather than silently matching nothing.
- **Values are matched after normalization** per family (phone, account,
  email and UPI handle, token), and pulled out of free text and nested JSON,
  so a reformatted number, a changed case or one quoted field still match.
  Names are never matched.
- **On `/v1/decide`, before the engine**, a decide whose arguments or bound
  action carry a planted value is nothing when it reads the decoy's store
  and the agent is one of that store's readers; a quiet stop (a sealed
  BLOCK, no incident) for a declared quiet agent's use; otherwise an
  incident: a sealed BLOCK (`triggered_by: tripwire`) naming the incident,
  not the value, and the agent suspended in the existing `suspensions`
  table. The dispatcher and the signed revocation list already refused a
  suspended agent's permits; `/v1/decide` and `/v1/authorize` now refuse a
  suspended agent too. Running before the engine, the blocked decide spends
  no grant and consumes no approval.
- **Sightings** (`POST /v1/decoys/sightings`) carry uses outside the decide
  path: the payout simulator, and the bank's mail, SMS and payment systems.
  Touches of one planted place within a day join one incident. Bank logins a
  sighting names wait for a person; PrivateVault suspends only identities it
  issued.
- **The payout simulator** (`pv decoys simulator`) answers a decoy key like a
  real payout API: realistic pauses, processing then settled with a bank
  reference, occasional failures and reversals with real reasons, limits per
  mode, format checks, idempotency, a balance. Each attempt is a sighting
  carrying the beneficiary: the mule account. The simulator does the lying;
  PrivateVault's records stay truthful.
- **Incidents** are chained, signed events (`pv-decoy-event/0.1`) beside the
  decision store, on SQLite or PostgreSQL. `GET /v1/decoys/incidents/{id}`
  returns them with a report draft: detection time, the six-hour deadline,
  stores that leaked, agents, credentials, payees, actions and the event
  hashes. PrivateVault never files it.
- **Only a `decoys`-scope key** reports sightings or reads incidents. An
  agent that could ask whether a value is planted could test what it stole.
- **A lab** (`examples/decoy_lab`) runs a scripted attacker against a mock
  bank with PrivateVault in the path.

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
- **Values, or unkeyed hashes, in the registry.** A stolen registry would be
  a list of what to avoid.
- **A separate deception product.** Bait is a crowded market. Stopping the
  agent at the action boundary is what PrivateVault adds.

## What this costs us

- The bank must own every contact detail it plants, and set up mailboxes,
  number ranges and UPI IDs to watch. Whether NPCI rules allow decoy UPI IDs
  has not been checked.
- A theft is caught at the first use of a decoy, so density matters: in the
  lab, with one decoy in 21 records, the attacker reached about 20 real
  leads first.
- The decoy key cannot rotate without minting a new registry.
- An agent suspended by mistake (a reader not listed, batch work not
  declared quiet) stays suspended until an operator lifts it; the API offers
  no lifting.
- Every decide makes one more lookup (the suspension), and with decoys
  configured scans its arguments.

## What it does not do

- It does not see a database dump, a file copy or an export: only use
  through PrivateVault or a sighting source.
- Only `/v1/decide` runs the tripwire. The `pv wrap` gateway and the
  connector middleware decide in-process and do not yet.
- A permit minted before the suspension is refused by the dispatcher and by
  receivers that check the signed revocation list; a receiver that does not
  check it accepts the permit until it expires.
- It does not integrate with mail, SMS or payment systems; they post
  sightings.
- The lab's attacker follows the public outline of the Group-IB case, not
  its steps, and is a script, not a language model.

## What would make us revisit

Mail, SMS and payment systems that report sightings natively; reads seen in
the stores PrivateVault mediates; the tripwire in the gateway and connector
paths; lifting a suspension under dual control; the Group-IB write-up's
steps in the lab.
