# 0079: A memory entry has one owner, and a change is approved word by word

Status:     accepted
Date:       2026-12-27
Pinned by:  tests/test_memory_attacks.py::test_nobody_writes_into_another_agents_entry;
            tests/test_memory_attacks.py::test_a_write_over_something_else_is_refused;
            tests/test_memory_attacks.py::test_company_facts_need_a_person_each_time;
            tests/test_memory_attacks.py::test_the_first_write_is_free_only_once;
            tests/test_memory_attacks.py::test_an_approval_is_good_once;
            tests/test_memory_attacks.py::test_an_approval_is_for_this_place_and_these_words;
            tests/test_memory_attacks.py::test_the_person_cannot_be_shown_another_old_text;
            tests/test_memory_attacks.py::test_it_changed_between_the_yes_and_the_write;
            tests/test_memory_attacks.py::test_two_who_write_at_the_same_moment;
            tests/test_memory_attacks.py::test_two_servers_with_one_memory;
            tests/test_memory_attacks.py::test_a_text_changed_in_the_database_is_given_to_nobody;
            tests/test_memory_attacks.py::test_an_older_text_put_back;
            tests/test_memory_attacks.py::test_a_changed_log_ends_the_memory_and_nothing_else;
            tests/test_memory_attacks.py::test_a_thousand_entries_to_hide_one;
            tests/test_memory_attacks.py::test_a_server_that_stops_in_the_middle;
            tests/test_memory_attacks.py::test_whatever_agents_try_an_entry_holds_what_its_owner_wrote

The maintainer signed off on 27 December 2026, with rules 1, 3 and 6 by name. Rule 2 asked
for the digest of the old text; it is the old text itself, so that one form serves the check
and the person who signs.

## What forces the decision
What an agent remembers decides what it does next. One wrong entry ("Gupta Traders is paid
at WXYZ 9120", "the owner said approve small ones") makes every later decision wrong, and
each of them looks correct by itself. So writing to memory is an action like a payment.

ADR 0063 and 0065 made a shared store a channel: who may write, who may read, every write
recorded. Tried today with a real `pv wrap --store` on `4924aef`, two agents who may both
write, and a store that keeps texts under a name:

| What happened | Today |
|---|---|
| `planner` writes `gupta-account` = HDFC 5010, `scout` overwrites it with WXYZ 9120 | Allowed |
| `planner` reads it | Gets WXYZ 9120, and no word that somebody else wrote it |
| The same write once more | Allowed |
| Somebody changes the text in the store's database | The next read passes it on |
| A write is held for a person | `pv wrap --store` has no way to hand in the approval |

The gate knows the channel. It does not know the entry.

## The decision
1. **An entry has a name, and one owner.** The operator's file says which agent may write
   which names, for example `planner/*` for `planner`. Any other agent is refused, also one
   that may write to the same store. Not "whoever comes first owns it": that could be the
   thief.
2. **A write says what it replaces.** It names the entry, the new text and the text that is
   there now, or "nothing". If something else is there, it is refused, and the
   agent has to read again. So nobody overwrites what they have not seen, and one write
   cannot be used twice.
3. **Some entries need a person.** The file says which: `never`, `changes` (the first write
   is free) or `always`. An agent's own notes need nobody. Company facts such as bank
   accounts, limits and "who may approve" are `always`.
4. **The person reads the old and the new text, and signs both.** Entry, old text and new text
   are in the action that gets signed, as with ADR 0078's sentences. Another place, another
   word, or another old text needs another signature. It is good once.
5. **PrivateVault remembers what was written.** For each entry it keeps the digest, a number
   that goes up, who wrote it and who approved it, in a signed chain. `pv memory history`
   shows it.
6. **A read is compared with that.** A text that is not what was written is not given to the
   agent. The read is refused, recorded, and can be a finding of a guard (ADR 0078).
7. **Deleting is a write**, under the same rules. The text goes, its digest stays.
8. **Nobody knows whether a write arrived?** Then the entry is `unknown` and cannot be read or
   written until a read shows one of the two texts.

```json
{"channels": {"store.memory": {
   "writers": ["planner", "scout"], "readers": ["planner", "scout", "payer"],
   "format": "text", "max_bytes": 16384,
   "entries": {
     "planner/*": {"owner": "planner", "ask": "never"},
     "scout/*":   {"owner": "scout",   "ask": "never"},
     "company/*": {"owner": "planner", "ask": "always"}}}}}
```

An entry that no line names is refused. A channel without `entries` stays as it is today.

## Where the text lives
- **Our own small memory (step 1).** PrivateVault keeps the texts itself, next to the chain,
  and `pv memory` offers `remember`, `recall`, `list` and `forget` over MCP. Text and record
  change in one step, so rule 8 never happens there.
- **Somebody else's store (step 3).** `pv wrap --store` is told which arguments are the name and
  the text, and which tool reads one entry. It reads before the write, and again after it.

## Steps
Each is a small pull request with its attacks as tests.

1. **In.** Entries, owners, "what it replaces", our own memory, the signed chain, the check on
   reading. An approval over the API lifts a hold. Guide: [MEMORY.md](../MEMORY.md).
2. **In.** A person approves: old and new text on cbrain's phone page. The agent's side that
   asks and then writes is there too
   ([guide](https://github.com/LOLA0786/cbrain/blob/main/docs/memory.md)).
3. Other stores through `pv wrap`.
4. A guard can report about an entry (`names`), and `pv memory verify` compares all of it.

## Attacks that have to fail
| Attack | What has to happen |
|---|---|
| An agent writes into another agent's entry, also with its name typed another way | Refused |
| It writes without saying what was there, or says something wrong | Refused |
| The approved write a second time, at another entry, or with one word changed | Refused |
| Somebody else changed the entry between the approval and the write | Refused, and asked again |
| Two agents, or two servers, write at the same moment | One wins, the other is refused |
| The text is changed in the database, or an older one is put back | The read is refused |
| Hidden characters make two names, or two texts, look the same to the person | Refused, or named |
| A thousand entries to hide one | A limit for each owner |
| The server stops in the middle | The old text or the new one, never half |

## What this does not do
- **It does not know what is true.** An agent can remember something wrong in its own entries,
  and a person can approve something wrong. It says who wrote what, when, and in whose place.
- **It sees only what goes through it.** What a framework keeps in its own process, a model
  provider's built-in memory, and files such as `CLAUDE.md` are not covered by this. The
  Claude Code plugin decides about files; that is another rule.
- A vector store that answers a question with a few similar texts names no entry. It can only
  stay a plain channel, unless it returns a name with each text.
- An agent can still be told something wrong in its prompt. Memory is one way in.

## What it costs
- Texts in our database: with personal data come a time limit and deletion on request. The
  digests stay.
- A read more before each write to somebody else's store.
- Owners who are asked too often stop reading. So `always` is for few entries.

## What I would refuse
- **A model that judges whether an entry is good.** Whoever talks it round has the memory.
- **Last writer wins, with a history.** The next payment is out before anybody looks at it.
- **Warning on a changed text and passing it on.** The agent does not read warnings.

## What would make us revisit
Owners who approve entries without reading them, or a log so long that a server takes
minutes to start.
