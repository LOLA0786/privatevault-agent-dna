# Decoys on the agent's path

The data and money an attacking agent is after are themselves the trap. The
bank plants fake records, contact details and payout keys where agents look.
PrivateVault decides every action of the agents it governs. The first time an
agent uses a planted value through PrivateVault, the action is blocked and
the agent is suspended: caught and stopped, not only caught. The decision is
[ADR 0068](adr/0068-decoys-on-the-agents-path.md).

## What happens when a planted value turns up

A value counts when it appears anywhere in a decide's arguments, or in the
bound action's resource and parameters, after normalization: a reformatted
phone number, an email address in capitals, one field of a record quoted in
a sentence. Names are never matched, because a real person can share one.

| The decide is | By | Result |
|---|---|---|
| a read of the decoy's store (`read_capabilities`, or `channel.read` of its `channels`) | one of the store's `readers` | nothing: agents that work with a store read what is planted in it |
| a read of the decoy's store | any other agent | incident |
| anything else (a use) | one of `quiet_agents` | quiet stop: a sealed BLOCK, `TRIPWIRE_SKIP`, no incident, no suspension |
| anything else (a use) | any other agent | incident |

An incident is a sealed BLOCK (`triggered_by: tripwire`) whose reason names
the incident, never the planted value, and the agent's suspension. The check
runs before the engine, so the blocked decide spends no grant and consumes no
approval. A suspended agent's next decide is a BLOCK, its sealed ALLOWs no
longer mint (`AUTHORIZE_AGENT_SUSPENDED`), the dispatcher refuses its permits,
and the signed revocation list names it for receivers. Lifting a suspension
is not offered by the API.

Uses that happen outside PrivateVault are reported as sightings:

- the payout simulator, when a planted payout key is used;
- the bank's mail, SMS or payment systems, when a planted contact detail is
  written to, called or paid.

Touches of one planted place within a day join one incident, so a leak used
by several credentials is one incident with a timeline.

## Setting it up

1. **A decoy key.** `pv decoys keygen --out /run/keys/decoy.key`, then
   `PV_DECOY_KEY=/run/keys/decoy.key`. It takes the same forms as the signing
   keys: a 64-hex seed, a seed file, `custody:<name>`, `awskms:` or
   `gcpkms:`. Do not rotate it: the registry is bound to it, and a registry
   minted under another key is refused at start-up.
2. **Stores.** One per place decoys will live, with the agents that have a
   reason to read it and the capabilities that read it:

   ```
   pv decoys store --registry decoys.json crm-leads \
       --readers collections-agent --read-capabilities crm.read_lead,crm.search_leads
   pv decoys store --registry decoys.json config-repo
   pv decoys store --registry decoys.json crm-leads --quiet-agents reminder-batch
   ```

3. **Records.** A mint spec names the store's own columns and where the
   decoy values come from ([format](../agent_dna/decoys/mint.py)):

   ```
   pv decoys mint --registry decoys.json --spec crm-leads.json --count 200 \
       --out crm-leads.decoys.jsonl
   ```

   The output file is the list of what is fake: owner-only, kept with
   whoever plants the records, not beside the agents. Each row carries
   `_placement`, the name an incident will report; strip it before loading.
4. **Payout keys.** One per place it will sit, so a hit names that place:

   ```
   pv decoys key --registry decoys.json --store config-repo --placement payments/.env
   ```

   Put it there beside the simulator's address.
5. **PrivateVault.** `PV_DECOYS_FILE=decoys.json` and `PV_DECOY_KEY`. The
   file is reloaded when it changes; an edit that does not load keeps the
   last registry that did, and `/v1/runtime` says so.
6. **The simulator.** `PV_URL=... PV_DECOYS_API_KEY=... pv decoys simulator
   --port 8090`, with a key of scope `decoys`.
7. **The bank's own systems.** They post sightings with a `decoys` key:

   ```
   POST /v1/decoys/sightings
   {"values": ["<what was seen>"], "where": "mail-gateway",
    "detail": {...}, "lockouts": ["<bank login seen using it>"]}
   ```

   Logins listed in `lockouts` are put in the incident for a person to lock.
   PrivateVault suspends only identities it issued.

Only a key whose scope is exactly `decoys` can report sightings or read
incidents. An agent that could ask whether a value is planted could test
what it stole before using it.

## Planting well

- Every contact detail must be one the bank owns: numbers from a range it
  holds, mailboxes it created and watches, UPI IDs registered through its own
  payment provider (whether NPCI rules allow decoy UPI IDs has not been
  checked: ask the provider). A random number can belong to a real person.
- A domain or handle that looks fake gives the decoys away. Real borrowers
  use ordinary mail providers; so should the decoys.
- Keep decoys out of the live loan book: a fake loan would flow into credit
  bureau reporting, RBI returns, provisioning and audit. Plant them where
  attackers hunt and statutory reporting does not read: applications never
  sanctioned, CRM leads, data-lake and reporting copies, exports, backups, and
  the stores AI agents read.
- Density decides how early a theft is caught. In the lab, with one decoy in
  21 records, the attacker reached about 20 real leads before the first decoy.
- Declare as quiet agents the bank's batch work that acts on every record
  (statements, reminders), or it will be suspended the first time it does.

## Incidents and the report draft

`GET /v1/decoys/incidents` lists incidents, newest first.
`GET /v1/decoys/incidents/{incident_id}` returns the incident's signed
events and a report draft: when it was detected, the six-hour deadline
(CERT-In, 28 April 2022 directions), which stores leaked, the agents and
credentials involved, where it was seen from, the payees the attacker tried
to pay, what was done, and the event hashes as evidence. PrivateVault never
files it. A person checks it against the reporting form in force, and the
bank's other duties.

## Trying it

```
python examples/decoy_lab/run_lab.py
```

A mock bank with decoys in its stores, PrivateVault on the agents' path, and
a scripted attacker that dumps the database, finds the payout key, phishes
the stolen leads through an agent's own tool and tries to pay a mule account.
Everything is made up and stays on the machine.

## Limits

- A database dump, a file copy or an export is invisible until something is
  used. Decoys catch use through PrivateVault or a sighting source.
- Only `/v1/decide` runs the tripwire. The `pv wrap` gateway and the
  connector middleware decide in-process and do not yet.
- Permits minted before a suspension are refused by the dispatcher and by
  receivers that check the signed revocation list; a receiver that does not
  check it accepts them until they expire.
- The lab's attacker is a script that follows the public outline of the
  Group-IB case, not that case's steps and not a language model.
