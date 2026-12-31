# Decoys on the agent's path

The bank plants fake records, contact details and payout keys where agents
look. When an agent asks PrivateVault to decide an action (`POST
/v1/decide`) that carries a planted value, PrivateVault refuses the action
before it runs and suspends the agent, in the same request. Other uses of a
planted value are separate events with their own responses, set out below.
The decision is [ADR 0068](adr/0068-decoys-on-the-agents-path.md).

## Separate events, separate responses

| What happens | What PrivateVault does |
|---|---|
| An agent reads data directly: dumps a database, copies a file, opens the config file a planted payout key sits in | Nothing. It does not see a read it does not decide. |
| An agent asks PrivateVault to decide an action carrying a planted value: a payout call authorised with the planted key, a text to a planted number | Refuses the action before it runs and suspends the agent, in the same request, and records signed incident events. |
| An agent asks PrivateVault to decide a read of a store (one of its `read_capabilities`, or `channel.read` of its channels) naming a planted value, without being one of the store's readers | The same: refused, suspended, recorded. One of the store's readers reading it: nothing. |
| One of the bank's batch agents, under a quiet rule, meets a planted value in its normal work | Refuses that one action without an incident, up to the rule's hourly cap. The agent can tell which of its actions was refused. |
| The planted payout key is used directly against the payout API, outside PrivateVault | Nothing at the time. The payout simulator answers, not PrivateVault: it behaves like a payout API, moves no money (it holds none) and reports a sighting, which PrivateVault records as a signed incident event naming the destination account. Nothing is blocked and no one is suspended: the simulator cannot tell which identity, if any, made the call. |
| The bank's mail, SMS or payment systems see a planted contact detail in use and report it | Records the sighting. Nothing is blocked. |

## Which paths enforce it

Planted values are looked for on `POST /v1/decide` only, and that is where
an agent carrying one is refused and suspended. `pv wrap --server` (ADR
0069) decides every call there, so a planted value in a call through it
trips the tripwire and a suspended agent is refused through it. Once an
agent is suspended, its next decide is refused, minting a permit for one of
its earlier ALLOWs is refused (`/v1/authorize`, `AUTHORIZE_AGENT_SUSPENDED`),
the dispatcher refuses its permits, and the signed revocation list names it
for receivers that check it. Not covered:

- `pv wrap` without `--server`, the HTTPS egress gateway and the connector
  middleware, which decide on their own machine: a planted value used
  through them is neither refused nor recorded, and a suspension made on the
  server reaches them only if they record to the database it is written in
  (a PostgreSQL they share);
- receivers that do not check the revocation list, which accept a permit
  minted before the suspension until it expires;
- anything an agent does outside PrivateVault: its own credentials, direct
  database, file or HTTP access.

## How quickly

Measured with `python examples/decoy_lab/payout_demo.py --measure 50` on a
two-core machine, PrivateVault in the same process on SQLite, 50 agents
each attempting one payout through PrivateVault, four runs on one day:

- the suspension had been written a median 2.1 to 2.2 ms after the payout
  call was sent (95th percentile at most 3.9 ms), timed once the write had
  returned;
- the refusal reached the agent's runtime a median 3.6 to 4.0 ms after the
  call (95th percentile at most 6.0 ms), a little longer than an allowed
  decision took there (median 3.1 to 3.7 ms).

Both happen in the one request: the suspension is written before the
refusal is returned. The figures move with the machine's load: on another
day the same machine measured a median refusal of 2.7 ms. A network adds
its round trip and PostgreSQL its own; none of this has been measured on a
bank's systems. A sighting is checked
after its reporter has had its answer, so when it shows depends on the
reporter. `python examples/decoy_lab/payout_demo.py` prints the time of
every step of one attempt.

## What counts on `/v1/decide`

A value counts when it appears anywhere in what an agent sends to
`/v1/decide` (its arguments, context, evidence, request and execution ids,
bound action and dispatch context, approval and lineage), written any way
an agent might write it:

- reformatted: `+91 98990-10017`, `0091 9899010017`, `9 8 9 9 0 1 0 0 1 7`,
  a changed case, a `mailto:` or a `+tag`, an ID with dots or spaces;
- in other characters: full-width or Devanagari digits, zero-width or
  non-breaking spaces;
- encoded once: `%40` for `@`, `[at]` and `(dot)`, base64, hex;
- inside a sentence, split across two fields, or used as a key.

Names are never matched, because a real person can share one. A value an
agent encrypts, spells out in words, reverses or glues to other digits is
not caught at the decide; the decoy catches it when it is used.

| The decide is | By | Result |
|---|---|---|
| a read of the decoy's store (`read_capabilities`, or `channel.read` of one of its `channels`) | one of the store's `readers` | nothing: agents that work with a store read what is planted in it |
| a read of the decoy's store | any other agent | incident |
| the capability of a quiet rule, touching only the rule's stores | the rule's agent, within its hourly cap | quiet stop: refused, no incident, no suspension |
| anything else | anyone, quiet agents included | incident |

An incident suspends the agent and records the incident's first event
before anything is sealed. The check runs before the engine, so the refused
decide spends no grant and consumes no approval.

**What an agent is told never names a trap.** An incident's reply is
exactly what any suspended agent is told: `403`, `triggered_by:
authorization`, `AGENT_SUSPENDED: <agent> is suspended`. A quiet stop is a
plain refusal (`403`, `AUTHORIZATION_DENIED: not permitted`), but not an
ordinary one: nothing else the engine answers looks like it (an action with
no grant, for one, gets `202` and `no grant exists for ...`), and the quiet
agent's other actions go through, so it can tell which of its actions met a
planted value (see [Limits](#limits)). A fault while looking for decoys gets
that same plain refusal whatever the request holds; a fault once a decoy is found is an incident. A request too
large to check (see [Limits on the check](#limits-on-the-check)) is refused
as `AUTHORIZATION_DENIED: the request is too large to check`. The sealed
record is a BLOCK with that reason; why is only in the incident log.

A suspended agent's next decide is refused, its sealed ALLOWs no longer
mint (`AUTHORIZE_AGENT_SUSPENDED`), the dispatcher refuses its permits, and
the signed revocation list names it for receivers. An ALLOW decided while
the agent was being suspended is refused before it is sealed. The
suspension's reason is `security incident <id>`. If the agent is in a team that
stops together, the team stops too. The API cannot lift a suspension. The
operator can, with `pv swarm start`
([a team stops together](MULTI-AGENT-SECURITY.md#a-team-stops-together)).

Uses that happen outside PrivateVault are reported as sightings:

- the payout simulator, when a planted payout key is used;
- the bank's mail, SMS or payment systems, when a planted contact detail is
  written to, called or paid.

Touches join one incident when they share anything seen in the last day: a
planted place, an agent, a credential, a destination account or an
execution. Each touch counts as seen again, so an attack that goes on for
days is one incident with a timeline. A client's address is recorded but
joins nothing: many clients share one (a NAT, a proxy, a reporter's own
gateway), and joining on it put unrelated touches into one incident, the
newest inheriting a detection time, and a report deadline, from a day
before.

## Setting it up

1. **A decoy key.** `pv decoys keygen --out /run/keys/decoy.key`, then
   `PV_DECOY_KEY=/run/keys/decoy.key`. It takes the same forms as the signing
   keys: a 64-hex seed, a seed file, `custody:<name>`, `awskms:` or
   `gcpkms:`, but it must be a key of its own: start-up refuses a decoy key
   the runtime signs with or trusts. Do not rotate it: the registry is
   sealed under it.
2. **Stores.** One per place decoys will live, with the agents that have a
   reason to read it and the capabilities that read it:

   ```
   pv decoys store --registry decoys.json crm-leads \
       --readers collections-agent --read-capabilities crm.read_lead,crm.search_leads
   pv decoys store --registry decoys.json config-repo
   ```

3. **Quiet rules.** The bank's batch work that acts on every record of a
   store (statements, reminders) would otherwise be suspended the first time
   it meets a decoy. A rule names one agent, one capability, the stores it
   reads, and how many quiet stops an hour it may have before an incident
   opens; set the cap near the batch's real rate:

   ```
   pv decoys quiet --registry decoys.json --agent reminder-batch \
       --capability sms.send --stores crm-leads --max-per-hour 200
   ```

4. **Records.** A mint spec names the store's own columns and where every
   value comes from ([format](../agent_dna/decoys/mint.py)):

   ```
   pv decoys mint --registry decoys.json --spec crm-leads.json --count 200 \
       --out crm-leads.decoys.jsonl
   ```

   The output file is the list of what is fake: owner-only, kept with
   whoever plants the records, not beside the agents. Each row carries
   `_placement`, the name an incident will report; strip it before loading.
5. **Payout keys.** One per place it will sit, so a hit names that place,
   added to the simulator's key file:

   ```
   pv decoys key --registry decoys.json --store config-repo \
       --placement payments/.env --simulator-keys simulator-keys.txt
   ```

   Put it there beside the simulator's address. A key's pattern must carry
   at least 128 bits of randomness (the default, `live_{lower:32}`, carries
   165). The key file holds each key as a salted PBKDF2-HMAC-SHA256 hash
   (600,000 iterations), never the key itself; the simulator derives a
   presented key once and remembers it, and runs at most two derivations
   at a time, so keys made up to probe it cannot take every core.
6. **PrivateVault.** `PV_DECOYS_FILE=decoys.json` and `PV_DECOY_KEY`. The
   file is reloaded when it changes; one that does not load keeps the last
   registry that did, and `/v1/runtime` says so. `/v1/runtime`, which agents
   can read, says only that a sealed registry is attached.
7. **The simulator.** `PV_URL=... PV_DECOYS_API_KEY=... pv decoys simulator
   --keys simulator-keys.txt --state simulator-state.json --bank-code ABCD
   --port 8090`, with a `decoys:report` key. `--bank-code` is the four
   letters of the bank's IFSC that its references begin with.
8. **The bank's own systems.** They post sightings with a `decoys:report`
   key:

   ```
   POST /v1/decoys/sightings
   {"sighting_id": "<unique per reporter>", "values": ["<what was seen>"],
    "where": "mail-gateway", "detail": {...},
    "lockouts": ["<bank login seen using it>"],
    "observed_at": "2026-12-15T10:37:36.945+05:30"}
   ```

   The answer is `202 {}` whatever was sent; the sighting is checked after
   the answer goes. A `sighting_id` sent again within a week is not
   recorded twice, and a reporter may send 600 a minute. Logins listed in
   `lockouts` are put in the incident for a person to lock: PrivateVault
   suspends only identities it issued. `observed_at`, optional, is when the
   reporter saw it, by its own clock (RFC 3339 with an offset, or seconds
   since the epoch): it is kept beside the time PrivateVault recorded the
   sighting and shown as the reporter's, so a sighting delivered late is not
   timed as if it happened late. It must carry an offset and fall within
   the last 30 days and the next 5 minutes of PrivateVault's clock;
   otherwise the sighting is refused (`422`) before anything is stored, so
   a corrected one can be sent again under the same `sighting_id`. A
   sighting is stored before it is answered: `202` means it is kept until
   it has been checked, and `503` that nothing could be stored, so the
   reporter sends it again. One whose check fails stays stored, with what
   the reporter sent, and is checked again after the next sighting, when
   incidents are read, or at start-up, and recorded once. The payout
   simulator drops a sighting PrivateVault refuses for good (`400`, `413`,
   `422`), logged, rather than let it hold up those behind it.

Two key scopes, neither included in a full key, and each good for nothing
else: `decoys:report` reports sightings and learns nothing back;
`decoys:read` reads incidents, for the security team. An agent that could
ask whether a value is planted could test what it stole before using it.
(PR 295's single `decoys` scope is refused: issue one key of each.)

`pv decoys show --registry decoys.json` prints the stores, quiet rules and
limits, and `--placements` every planted place; `pv decoys check` says
whether a value is planted and where. The registry is sealed, so these are
the only way to read it. A `pv-decoys/0.1` registry from PR 295 is refused
at start-up until `pv decoys seal --registry decoys.json` seals it; its
`quiet_agents` are dropped, so add quiet rules again.

## Planting well

A decoy gives itself away when it differs from the real records around it,
and an attacker can filter. The lab's filtering attacker ranks rows by how
unusual their formats, prefixes and neighbours are; against decoys drawn the
bank's way it does no better than a coin flip (AUC 0.51 for each store,
averaged over three draws of 2,000 real and 100 planted rows, where chance
alone lands between 0.47 and 0.53), and against decoys drawn carelessly it
picks out nearly every one (0.99 to 1.00). Well below 0.5 would give decoys
away too, as rows that look too ordinary. One run of the lab steals only
ten planted leads, too few for an AUC to say anything, so the lab measures
it on these larger draws.

- **Draw from the bank's own data.** Names and cities sampled from its
  customers, its customers' email and UPI formats, IDs from gaps in its real
  sequences (a random ID beside sequential ones stands out), and dates whose
  year matches any year in the ID.
- **Own every contact detail.** Numbers the bank holds, mailboxes it created
  and watches on the providers its customers use, UPI IDs registered through
  its own payment provider (whether NPCI rules allow decoy UPI IDs has not
  been checked: ask the provider). A made-up number or address can be a real
  person's; the mint refuses a source that does not say `"owned": true`.
- **Scatter the numbers.** Numbers from one block share their first digits
  and stand out as a cluster. Prefer numbers bought one at a time, or many
  ranges with few decoys from each.
- **Never collide with a live account.** An account source says
  `"reserved": true` (the series is never issued) or names an
  `exclude_file` of live account numbers, none of which is minted.
- **Keep decoys out of the live loan book.** A fake loan would flow into
  credit bureau reporting, RBI returns, provisioning and audit. Plant them
  where attackers hunt and statutory reporting does not read: applications
  never sanctioned, CRM leads, data-lake and reporting copies, exports,
  backups, and the stores AI agents read.
- **Density decides how early a theft is caught.** In the lab, with one decoy
  in 21 records, the attacker reached a few real leads before the first
  decoy.

## Limits on the check

The check reads at most 131,072 characters and tries at most 20,000
candidate forms per decide; past either it refuses the decide rather than
check part of it. On a two-core machine the worst inputs we measured at
these limits took under 100 ms of CPU, an ordinary decide a fraction of a
millisecond. A decide that can mint a permit repeats its arguments as
`execution_action.parameters`, which must equal them; they are read once,
in place, so a document fits the same limits whether or not the decide can
mint. Change them with
`pv decoys scan --registry decoys.json --max-chars N --max-forms N`.

## Incidents and the report draft

`GET /v1/decoys/incidents` (a `decoys:read` key) lists incidents, newest
first, and the event chain's `head`: keep it somewhere the runtime cannot
write (the SIEM), because deleting the newest events leaves a valid shorter
chain that only an older head shows. `GET /v1/decoys/incidents/{incident_id}`
returns the incident's signed events, timed to the microsecond, and a
report draft, which names its version (`spec`, `pv-decoy-report/0.2`). Version
0.2 renamed four fields of PR 297's unversioned draft: `suggested_types` is
`observations`, `stores_that_leaked` is `planted_in`, `attempted_payees` is
`destination_accounts` and `blocked_decisions` is `refused_actions`.

The draft is for a person to review. It is not filed, and it is not a
finding of fraud or of who is responsible: it lists what the signed events
show, each with the path it came from (a decide refused, a sighting
reported), when the first event was recorded, when a report would be due if
the bank decides the incident is reportable (six hours: CERT-In, 28 April
2022 directions), where the planted values used were planted, the agents
and credentials, where calls came from, the destination accounts of
attempted payouts (who holds them is not verified), what PrivateVault did,
a timeline in the order PrivateVault recorded the events, each with its
date and time to the millisecond in UTC and IST (with the time the
suspension had been written, and when a reporter says it saw a sighting),
and the event hashes, verifiable with the runtime's public key. Whether anything is fraud, who holds an account and
whether and what to report are the bank's decisions; PrivateVault never
files anything. Planted values in a sighting's detail are replaced by
`[planted value]` before it is signed.

## If the decoy key leaks

Whoever holds the decoy key can open the registry and test stolen values
against it offline. Mint a new key (`pv decoys keygen`), a new registry and
new records, replace every planted record and payout key, and point
`PV_DECOY_KEY` and `PV_DECOYS_FILE` at the new ones. The old decoys are
known to whoever has the key: take them out of the stores.

## Trying it

```
python examples/decoy_lab/payout_demo.py
```

One attempted payout through PrivateVault: an agent reads the planted key
(no event), asks PrivateVault to make the payout call with it (refused
before the call is made: the payout API receives nothing), is suspended in
the same request, and has its next call refused; then the incident's two
signed events are verified and the report draft printed. Every step is
shown with its time, and `--measure N` times the same attempt by N agents.

```
python examples/decoy_lab/run_lab.py
```

The longer story: a scripted attacker dumps the mock bank's database (no
event), finds the payout key (no event), drops the rows that look unusual,
texts the rest through an agent's tool (refused and suspended at the first
planted number), and sends payouts straight to the payout API with the key
(not blocked; the simulator moves no money and records the destination
account). The seconds it prints count from the start of the script, its
pauses included (`--fast` leaves them out): they time the script, not
PrivateVault; the times in milliseconds are measured. It ends with how well
planted rows blend in (see [Planting well](#planting-well)). Everything is
made up and stays on the machine.

## Limits

- A database dump, a file copy or an export is invisible until something is
  used. The tripwire does not see what a read returns: a broad search that
  returns decoys raises nothing until one is used. Decoys catch use through
  PrivateVault or a sighting source.
- Only `/v1/decide` looks for planted values. `pv wrap --server` sends every
  call there; `pv wrap` without it, the HTTPS egress gateway and the
  connector middleware decide on their own machine and see a suspension
  only through a database they share with the server.
- Permits minted before a suspension are refused by the dispatcher and by
  receivers that check the signed revocation list; a receiver that does not
  check it accepts them until they expire.
- A quiet agent sees which of its actions are stopped, whatever the reply
  says: its other actions go through. Taken over, it can learn up to its
  hourly cap of decoys before an incident opens. Keep quiet rules few and
  narrow, and caps near the real batch rate.
- The lab's attacker is a script that follows the public outline of the
  Group-IB case, not that case's steps and not a language model.
