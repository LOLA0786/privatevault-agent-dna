# Decoys on the agent's path

The data and money an attacking agent is after are themselves the trap. The
bank plants fake records, contact details and payout keys where agents look.
PrivateVault decides every action of the agents it governs. The first time an
agent uses a planted value through PrivateVault, the action is refused and
the agent is suspended: caught and stopped, not only caught. The decision is
[ADR 0068](adr/0068-decoys-on-the-agents-path.md).

## What happens when a planted value turns up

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

**What the agent is told never depends on whether a value was planted.** An
incident's reply is exactly what any suspended agent is told: `403`,
`triggered_by: authorization`, `AGENT_SUSPENDED: <agent> is suspended`. A
quiet stop is an ordinary refusal (`AUTHORIZATION_DENIED: not permitted`).
A fault while looking for decoys gets that same plain refusal whatever the
request holds; a fault once a decoy is found is an incident. A request too
large to check (see [Limits on the check](#limits-on-the-check)) is refused
as `AUTHORIZATION_DENIED: the request is too large to check`. The sealed
record is a BLOCK with that reason; why is only in the incident log.

A suspended agent's next decide is refused, its sealed ALLOWs no longer
mint (`AUTHORIZE_AGENT_SUSPENDED`), the dispatcher refuses its permits, and
the signed revocation list names it for receivers. An ALLOW decided while
the agent was being suspended is refused before it is sealed. The
suspension's reason is `security incident <id>`. Lifting a suspension is not
offered by the API.

Uses that happen outside PrivateVault are reported as sightings:

- the payout simulator, when a planted payout key is used;
- the bank's mail, SMS or payment systems, when a planted contact detail is
  written to, called or paid.

Touches join one incident when they share anything seen in the last day: a
planted place, an agent, a credential, a client address, a payee or an
execution. Each touch counts as seen again, so an attack that goes on for
days is one incident with a timeline.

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
    "lockouts": ["<bank login seen using it>"]}
   ```

   The answer is `202 {}` whatever was sent; the sighting is checked after
   the answer goes. A `sighting_id` sent again within a week is not
   recorded twice, and a reporter may send 600 a minute. Logins listed in
   `lockouts` are put in the incident for a person to lock: PrivateVault
   suspends only identities it issued.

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
bank's way it does no better than a coin flip (AUC about 0.5 over 2,100
rows), and against decoys drawn carelessly it picks out nearly every one.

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
millisecond. Change them with
`pv decoys scan --registry decoys.json --max-chars N --max-forms N`.

## Incidents and the report draft

`GET /v1/decoys/incidents` (a `decoys:read` key) lists incidents, newest
first, and the event chain's `head`: keep it somewhere the runtime cannot
write (the SIEM), because deleting the newest events leaves a valid shorter
chain that only an older head shows. `GET /v1/decoys/incidents/{incident_id}`
returns the incident's signed events and a report draft: when it was
detected, the six-hour deadline (CERT-In, 28 April 2022 directions), which
stores leaked, the agents and credentials involved, where it was seen from,
the payees the attacker tried to pay, what was done, and the event hashes as
evidence. PrivateVault never files it. A person checks it against the
reporting form in force, and the bank's other duties. Planted values in a
sighting's detail are replaced by `[planted value]` before it is signed.

## If the decoy key leaks

Whoever holds the decoy key can open the registry and test stolen values
against it offline. Mint a new key (`pv decoys keygen`), a new registry and
new records, replace every planted record and payout key, and point
`PV_DECOY_KEY` and `PV_DECOYS_FILE` at the new ones. The old decoys are
known to whoever has the key: take them out of the stores.

## Trying it

```
python examples/decoy_lab/run_lab.py
```

A mock bank with decoys in its stores, PrivateVault on the agents' path, and
a scripted attacker that dumps the database, finds the payout key, drops the
rows that look unusual, phishes the rest through an agent's own tool and
tries to pay a mule account. Everything is made up and stays on the
machine.

## Limits

- A database dump, a file copy or an export is invisible until something is
  used. The tripwire does not see what a read returns: a broad search that
  returns decoys raises nothing until one is used. Decoys catch use through
  PrivateVault or a sighting source.
- Only `/v1/decide` runs the tripwire. The `pv wrap` gateway and the
  connector middleware decide in-process and do not yet.
- Permits minted before a suspension are refused by the dispatcher and by
  receivers that check the signed revocation list; a receiver that does not
  check it accepts them until they expire.
- A quiet agent sees which of its actions are stopped: taken over, it can
  learn up to its hourly cap of decoys before an incident opens. Keep quiet
  rules few and narrow, and caps near the real batch rate.
- The lab's attacker is a script that follows the public outline of the
  Group-IB case, not that case's steps and not a language model.
