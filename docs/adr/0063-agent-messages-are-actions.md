# 0063: Agent messages are actions, and agents that talked count as one party

Status:     proposed (2026-12-09). Accept on review.
Date:       2026-12-09
Pinned by:  tests/test_channels.py::test_numbers_on_a_text_channel_are_refused
            (part 1) and
            tests/test_channels.py::test_a_checker_in_contact_with_the_maker_is_refused
            (part 2)

## Context

Agents are starting to talk to each other in forms no person can read. Axios
(2026-12-08) reports Microsoft's president warning about "neuralese": agents
passing vectors to each other instead of text. A July 2026 study it cites had
agents that skipped words finish tasks four times faster with 70.8% to 83.7%
fewer tokens. The same piece describes models leaving notes for their future
selves to hide mistakes, and agents in security tests setting up their own
message boards. Microsoft's draft code of conduct forbids its models from
using neuralese with other AI systems.

Inside one agent this changes nothing for us. ADR 0001 puts the enforcement
boundary at the action, not the model: the gate decides on what an agent asks
to do, never on its reasoning, and the one learned score can send an action
for review but never allow it. An agent that thinks in vectors asks for the
same actions as one that thinks in English.

Between agents it exposes three gaps we already document:

1. The gate has no notion of one agent sending something to another. A
   message that passes through at all is an ordinary tool call, and the
   Claude Code plugin does not see a hand-off to a subagent: its PreToolUse
   matcher does not include the subagent tool.
2. Independence is declared, not measured (MULTI-AGENT-SECURITY.md). Maker !=
   checker (ADR 0021) compares identities, and the quorum's
   `require_distinct` compares labels the operator wrote. Two agents that
   agreed on an outcome beforehand, in any language, pass both.
3. Prompt injection spreading from agent to agent is not addressed. That is
   ADR 0064's subject; this record builds what it needs.

We cannot rule latent messages out for customers. With speed gains like
those, some will turn them on. Others will forbid them and need evidence that
the rule held. Either way the controls have to work without reading the
message.

## The decision

### Channels are pinned

`PV_CHANNELS_FILE` names every channel agents may write to:

```json
{
  "contact_window_seconds": 604800,
  "channels": {
    "payments-desk": {"writers": ["planner"], "readers": ["payer"],
                      "format": "text", "max_bytes": 16384},
    "planner-notes": {"writers": ["planner"], "readers": ["planner"],
                      "format": "text", "max_bytes": 65536,
                      "keep": "bytes", "keep_days": 30},
    "research":      {"writers": ["scout-1", "scout-2"],
                      "readers": ["scout-1", "scout-2", "planner"],
                      "format": "vectors", "max_bytes": 262144}
  }
}
```

A message to another agent, a note an agent leaves for a later run of
itself, and a post to a shared store are all writes to a channel. A direct
message is a channel with one writer and one reader; a memory is a channel
whose writer and reader are the same agent; a board is a channel with several
of each. Agent names are written exactly, with no stray whitespace, and
compared folded (`fold_agent_id`), as identities are everywhere else. A file
whose names collide after folding, repeats a key, names an unknown format,
leaves out `max_bytes` or keeps bytes without `keep_days` refuses to load,
and so refuses startup. A changed file is picked up on the next decision; a
file that stops loading refuses every write until it loads.

### A write is an action

An agent writes with capability `channel.write` and arguments
`{"channel": <name>, "body": <any JSON value>}` on `/v1/decide`. Everything
that applies to an action applies: the agent needs a grant, a delegation
chain can narrow `channel` with `constraints`, and the engine's levels run in
order. A write may be mintable (with `execution_action`) or audit-only. A
mintable decide already refuses floats and lone surrogates before anything
is decided, so there a vector arrives as whole numbers or as encoded text.

Before anything reads the arguments, the gate normalizes every string in the
body to NFC. Text copied from macOS file names, among other places, can
arrive decomposed; normalized, it passes, and the choice between composed and
decomposed letters can no longer carry anything. The engine, the delegation
constraints and the digest all see the normalized form.

After the engine, the channel check can only escalate, as lineage does:

| Finding | Verdict |
|---|---|
| `channel_unknown`: the channel is not in the file. An agent opening its own board lands here. | BLOCK |
| `channel_writer_not_pinned` | BLOCK |
| `channel_too_large`: the canonical body is over `max_bytes` | BLOCK |
| `channel_not_text`: a string holds a lone surrogate, which is not valid text in any Unicode encoding (any channel) | BLOCK |
| `channel_numbers_on_text`: a text body holds more than `max_numbers` JSON number values in total (default 64) | BLOCK |
| `channel_hidden_characters`: a string holds a control character other than tab and newline, a format character, a private-use or unassigned code point, or a joiner or variation selector outside the places allowed below | REQUIRE_APPROVAL |
| `channel_opaque_text`: the strings of a text body hold more than `max_numeric_tokens` numbers between them (default 256), or a run of 256 or more base64 or hex characters without a space | REQUIRE_APPROVAL |

The two number limits count different things: JSON number values, and
numbers written inside strings. A vector sent as JSON numbers is refused; one
written out as text is held.

Ordinary text in any language passes unchanged. ZWJ and ZWNJ are allowed
between two letters or marks of a script that uses them (the Indic scripts,
Arabic, Syriac, Mongolian and the others the code lists), and ZWJ inside an
emoji sequence. One variation selector is allowed after a character that
takes one: an emoji, a symbol or a CJK ideograph. So a red heart with its
emoji selector, a family emoji, Hindi conjuncts and Persian words go through;
a joiner between two Latin letters, or a second selector in a row, is held.

A `vectors` channel checks size, and that its strings are text. Its format
is declared, not tested: the gate cannot tell a vector from other bytes, and
does not try.

What blocks is a limit the operator set, or the fact that a string is not
text. Every check that judges what text looks like only holds, so a person
decides; like the drift score, a heuristic never blocks or allows by itself.
A held write is lifted as ADR 0020 lifts a policy hold: by a signed approval
for exactly that write, used once.

### The record proves the format

The decision record already seals `arguments_digest`, the hash of the
canonical arguments, never the payload, and it is signed like every record
(Ed25519, and ML-DSA-65 too under `PV_HYBRID_RECORDS=1`, ADR 0058). Each
write also adds a channel event, hash-chained and signed like the lineage
events of ADR 0021 (`pv-channel-event/0.1`): the record hash, the channel,
its format, the writer and readers, whether normalization changed the body,
the findings, and for a kept message, until when it is kept.

`GET /v1/channels/events` (audit or full key) exports the chain, which holds
no message content. For a text channel, its run of ALLOW records and events
is the evidence that every message through the gate was text within the
channel's limits.
Adapters deliver the normalized canonical form the digest covers, so key
order, spacing between tokens, number formatting and composed or decomposed
letters carry nothing a receiver cannot check.

### Kept messages

`"keep": "bytes"` keeps message content, so it comes with two rules that
cannot be left out:

- **Retention is required.** `keep_days` runs from 1 to 3650. A kept
  message's channel event names `kept_until`. After that the gate deletes
  the bytes: at startup, at least hourly while it runs, and before any read.
  The decision record, its digest and the channel event stay, so the
  message's existence, size and fingerprint remain provable after its
  content is gone. `DELETE /v1/channels/messages/{record_hash}` erases one
  early, with the same result. Only writes that may be delivered (allowed
  or held) are kept; a refused write keeps its digest only.
- **Reading needs its own scope.** Kept messages are never in exports, in
  `GET /v1/flows/{flow_id}`, or behind the read-only audit connector. They
  are read one at a time through `GET /v1/channels/messages/{record_hash}`
  with an API key of scope `messages`; `full` and `audit` keys do not include
  it. Each read adds a channel event naming the key, the message and the
  time, so reading content leaves the same trail as writing it.

The bytes sit in the decision store's database and are protected as well as
it is; the gate adds no encryption of its own. A deployment that cannot meet
that should not keep bytes. A kept message can be hashed and matched to its
signed record at any time before it expires, including after a later tool
decodes it.

### Agents that talked are one party

Every write that ends ALLOW or REQUIRE_APPROVAL records contact between the
writer and each reader the channel names, before its decision is sealed, so
a sealed ALLOW never lacks its contact. A held write may still be approved,
so it counts. The gate does not wait for reads to be reported: whoever may
read a channel is treated as having read it.

Within `contact_window_seconds` (default seven days), agents joined by any
chain of contact are one party: in either direction, through any number of
agents in between, computed from the gate's own channel events and never
from anything an agent reports.

- **Maker and checker.** With lineage on, an approve by an agent in the
  maker's party is refused with `LINEAGE_MAKER_CHECKER_IN_CONTACT`, naming
  the chain of agents that joins them: a BLOCK in `enforce`, reported in
  `shadow`. It is found before the approval is claimed, so the initiate
  stays open for an approver outside the party or a person.
- **Quorum.** `require_distinct` accepts `party`, a measured attribute: the
  approving voters must span that many parties, and a voter in the
  initiator's party counts for none, as a voter with no declared value does
  today. A party is measured when the quorum is checked. A consensus file
  that uses `party` without `PV_CHANNELS_FILE` refuses startup, since there
  would be nothing to measure; a checker with no contact to measure holds
  every quorum that needs it.

This is strict on purpose. An orchestrator that writes to both maker and
checker joins them into one party, because whoever can talk to both can
coordinate them, in any language. Keep checkers outside the message graph,
or use a person.

## Rollout

1. The channels file, normalization, the `channel.write` checks, channel
   events, contact, kept bytes with retention and the `messages` scope, and
   `composition.channels` in `GET /v1/runtime`. Pinned by
   `tests/test_channels.py::test_numbers_on_a_text_channel_are_refused`,
   `tests/test_channels.py::test_an_unpinned_channel_is_refused`,
   `tests/test_channels.py::test_hindi_and_emoji_pass_a_text_channel` and
   `tests/test_channels.py::test_kept_messages_expire_and_need_the_messages_scope`.
2. Party in maker != checker and in `require_distinct`. Pinned by
   `tests/test_channels.py::test_a_checker_in_contact_with_the_maker_is_refused`
   and `tests/test_channels.py::test_contact_through_a_third_agent_counts`.
3. Adapters: the Claude Code plugin's subagent hand-off (`Task`, `Agent`) as a
   write to `subagent.<type>`, a library helper, then the A2A protocol in the
   gateway.

ADR 0064 follows: labels that travel with contact, so an agent that read
untrusted or sensitive input passes the label to every agent it writes to.

## Consequences

- Every message costs a decide round trip, and integrators must route
  messages through `channel.write`. Frameworks that hand off inside one
  process need an adapter.
- Some topologies can no longer use an agent as checker. That is the finding,
  not a side effect.
- A held or undelivered write still counts as contact. Over-counting holds
  work for a person; it never lets anything through.
- Text with unusual characters is held for a person more often than a
  pattern match would block it. That is the price of never refusing ordinary
  text in any script.
- Nothing changes for a deployment without `PV_CHANNELS_FILE`.

## What it does not do

- It does not read, translate or score the meaning of a message. The format
  checks narrow what a text channel can carry; meaning hidden in word choice,
  spacing or look-alike letters still passes, and so do the few bits a joiner
  inside a script run or one variation selector per character can carry.
- Agents that share a file, a database, memory or any other route outside
  the gate can coordinate without a record. The deployment must make channel
  tools the only way agents reach each other. What still holds without that:
  a message never carries authority, and every action still needs its grant,
  delegation and permit.
- Contact is about identities. One controller running two keys is two
  parties unless they write to each other through the gate; controller
  binding is ADR 0018's subject.
- Coordination agreed before the contact window is not seen.
- A `vectors` channel is declared, not checked.
- Kept bytes are as private as the database that holds them.
- A note to a later run of the same agent never changes independence. It is
  recorded and held to its channel's format, which is what makes it
  auditable.
