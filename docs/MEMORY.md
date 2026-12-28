# Memory

What an agent remembers decides what it does next. With [ADR
0079](adr/0079-a-memory-entry-has-one-owner.md) PrivateVault keeps those texts itself: each
under a name, each with one owner. A write says which text it replaces, and a text is given
out only when it is the one that was written.

## The file

A memory is a channel ([ADR 0063](adr/0063-agent-messages-are-actions.md)) with `entries`, in
`PV_CHANNELS_FILE`:

```json
{"channels": {"store.memory": {
  "writers": ["planner", "scout"],
  "readers": ["planner", "scout", "payer"],
  "format": "text", "max_bytes": 16384,
  "entries": {
    "planner/*": {"owner": "planner", "ask": "never"},
    "scout/*":   {"owner": "scout",   "ask": "never", "most": 200, "keep_days": 90},
    "company/*": {"owner": "planner", "ask": "always"}}}}}
```

| Key | Meaning |
|---|---|
| the name | One entry, or all that begin with the part before `/*`. The most exact line counts. An entry that no line names cannot be written |
| `owner` | The one agent that may write, change and delete. It has to be a writer of the channel |
| `ask` | When a person has to approve: `never`, `changes` (all but the very first write) or `always` |
| `most` | How many entries this line may have at once. 1,000 unless said, at most 10,000 |
| `keep_days` | After that nobody can read the text, and it is deleted within the hour. Without it, texts stay |

Names are small letters, digits and `. _ -`, in parts joined by `/`. So no two names look
the same. A person's approval costs attention: use `always` for few entries, such as bank
accounts, limits, and who may approve.

The agents need grants for `channel.write` and `channel.read`, and both belong in
`PV_BASELINE_CAPABILITIES`. For signed writes the secure profile also wants `channel.write` in
`PV_OPERATIONS_FILE`, with `"moves": false`, and a rule for it in the approval policy.

## An agent's side

As MCP tools (`recall`, `remember`, `forget`, `list_entries`):

```bash
pip install 'privatevault[memory]'
PV_ENFORCE_URL=https://privatevault.internal PV_AGENT_ID=planner PV_API_KEY=... \
  pv memory serve --channel store.memory
```

In Python:

```python
from agent_dna.memory.client import Memory

memory = Memory.from_env("store.memory")
memory.recall("planner/today")
memory.remember("planner/today", "call Gupta Traders")
```

Both remember what they have read, and write over exactly that. If something else is there
by now, the write is refused: read, then write again.

On the wire a write is `/v1/decide` with `channel.write` and the arguments

    {"channel": "store.memory",
     "body": {"entry": "company/gupta-account", "text": "WXYZ 9120", "was": "HDFC 5010"}}

`text` is `null` to delete, and `was` is `null` when nothing is there. A read is
`channel.read` with `"query": {"entry": ...}` or `{"list": "company/"}`. The answer has the
text in `memory`.

## A person's approval

A write that needs one is held (202). The action to sign has the name, the old and the new
text in it, and PrivateVault looks at the old text before it looks at the signature: nobody
can be shown another one. The signature is good once, for that place and those words
([ADR 0020](adr/0020-approval-bridge.md)). If the entry has changed since, it is refused.

Nothing in this repository shows the person both texts. cbrain does: its phone page has the
old and the new text, and `cbrain-memory` is an agent's side that asks there and writes after
the signature (its
[`docs/memory.md`](https://github.com/LOLA0786/cbrain/blob/main/docs/memory.md)). `pv memory
serve` asks nobody. It only tells the agent that the write is held.

## Who wrote what

```bash
pv memory history company/gupta-account --channel store.memory \
  --url https://privatevault.internal --api-key <audit key> --trusted-key <public key>
```

It takes the whole log, checks it event by event, and prints who wrote, deleted or approved.
The log has names and digests of the texts, no texts. Each read is an event of the channel
log, with the version that was given out.

`DELETE /v1/memory/{channel}/{entry}` with a `messages` key ends an entry without its owner:
for a request to delete personal data, or for a text that was changed in the database.

## What is refused

| Code | Why |
|---|---|
| `memory_not_the_owner`, `memory_no_owner` | The entry belongs to another agent, or to nobody |
| `memory_changed` | `was` is not what is there, or another write came first |
| `memory_same_text`, `memory_full`, `memory_malformed` | Nothing changes, the line has its `most` entries, or the request is not in the form above |
| `memory_needs_a_person` | Held for an approval |
| `memory_tampered` | The text or the log is not what PrivateVault wrote. The text is not given out |

## Limits

- **It does not know what is true.** An owner can write something wrong, and a person can
  approve it. It says who wrote what, when, and in whose place.
- It sees only what goes through it. What a framework keeps in its own process, a model
  provider's memory, and files such as `CLAUDE.md` are not covered.
- `pv wrap --store` cannot use a channel with entries yet. Other stores stay plain channels,
  as in [ADR 0065](adr/0065-the-only-path-between-agents.md): any writer can overwrite.
- Every reader of the channel can read every entry.
- Somebody who can write to the database **while no server runs** can cut the newest events
  off the log, and with them the newest texts. What is left is a valid older memory. Keep
  the last event's number and hash elsewhere to see that. A running server notices.
- Without `PV_RECEIPT_SIGNING_KEY` nothing is signed, and whoever can write to the database
  can write a new log. After a change of keys the old public key has to stay in
  `PV_TRUSTED_PUBLIC_KEYS`, or the memory is refused.
- Texts lie in the decision store's database, without further encryption. The digest of a
  short text can be guessed by trying.
- A write that was allowed, and then not written because the server stopped, is in the
  decision log and not in the memory's. The old text stays.
- A server reads the whole log when it starts.
