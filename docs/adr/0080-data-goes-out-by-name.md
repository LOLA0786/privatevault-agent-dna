# 0080: Data goes out by name, and what has gone is counted

Status:     accepted
Date:       2026-12-27
Pinned by:  tests/test_guard_text.py::test_after_reading_data_only_its_words_are_held;
            tests/test_guard_text.py::test_the_person_signs_for_these_words;
            tests/test_guard_text.py::test_it_cannot_tell_another_agent_or_remember_it;
            tests/test_guard_text.py::test_a_permit_for_words_allowed_before_is_refused_after;
            tests/test_data_attacks.py::test_only_what_was_named_goes_out;
            tests/test_data_attacks.py::test_one_wrong_field_and_nothing_goes_out;
            tests/test_data_attacks.py::test_one_field_more_each_time;
            tests/test_data_attacks.py::test_half_for_each_of_its_agents;
            tests/test_data_attacks.py::test_eight_at_the_same_moment;
            tests/test_data_attacks.py::test_fields_that_never_go_together;
            tests/test_data_attacks.py::test_the_honest_company_that_takes_everybody;
            tests/test_data_attacks.py::test_no_new_day_begins_at_midnight;
            tests/test_data_attacks.py::test_trying_numbers_until_one_is_somebody;
            tests/test_data_attacks.py::test_what_all_outside_have_together;
            tests/test_data_attacks.py::test_the_provider_of_the_model_is_outside;
            tests/test_data_attacks.py::test_the_same_person_under_a_new_number;
            tests/test_data_attacks.py::test_every_no_is_the_same_no_at_the_same_moment;
            tests/test_data_attacks.py::test_another_company_without_a_signature;
            tests/test_data_attacks.py::test_a_permit_shown_by_another_company;
            tests/test_data_attacks.py::test_nothing_to_our_agent_while_its_words_are_free;
            tests/test_data_attacks.py::test_no_value_and_no_number_is_in_the_log;
            tests/test_data_attacks.py::test_somebody_lowers_the_count_in_the_database;
            tests/test_data_attacks.py::test_a_key_or_a_name_with_which_the_count_would_start_again;
            tests/test_data_gate.py::test_two_companies_with_their_certificates;
            tests/test_data_gate.py::test_privatevault_and_the_data_gate_as_two_programs

The maintainer signed off on 27 December 2026, with rules 2, 4 and 7 by name, and had ten
more attacks added: rules 10 to 13, the limit for a year, and groups of three.

## What forces the decision
Money that was paid by mistake can sometimes come back. A date of birth cannot. And data
leaks in small pieces: each request looks harmless, and the sum is a stolen identity.
Whoever wants it does not break the gate. He asks it.

Tried on `36a3ba8` in two tests. One sends a permit through the receiver to a small stand-in
for a customer database (first two rows). The other asks the server for decisions on an
operation whose schema lists the fields that may be named (the other rows):

| What happened | Then |
|---|---|
| The permit is for `address`. The database answers with the whole record | The agent gets all of it: address, date of birth, PAN, bank account, notes |
| The receiver's signed receipt of that | Names no field |
| All seven fields in seven requests | Allowed, seven times |
| Two agents of one company ask for half each | Allowed |
| One field each of 100 people, one after the other | Allowed |
| `C-7`, then `c-7`: the same person in another spelling | Allowed. Nothing knows that it is one person |

The gate checked the question. Nobody looked at the answer, and nobody added up.

## The decision
1. **An operation says what it gives.** About whom (one kind of ID, such as the customer's
   number) and which fields exist, by name. Finding a person by phone or by name is another
   operation. It gives the number only, and counts too.
2. **A request names each field.** There is no "all". One name that is not allowed, and the
   whole request is refused.
3. **The gate beside the data hands out, not the database.** It reads the record, passes on the
   named fields, and drops the rest. A field that is missing, or not of its kind (a date, a
   number, a short text), stops the answer.
4. **What is counted is one field of one person, for one receiver.** The same field again is
   not counted again. Nothing runs out with time: who knows a date of birth keeps knowing it.
   Only a person raises a limit. The file says how many fields of one person may go to one
   receiver, how many people in a day and in a year, and which fields never go to the same
   one: two of them, or three of which any two are harmless.
5. **A company is one receiver**, with all of its agents. A key that belongs to no company in
   the file gets nothing. Our own agents count together when they have talked (ADR 0063).
6. **The gate beside the data counts and refuses**, in a log of its own that it signs itself.
   It counts before it answers. An answer that got lost counts as given. PrivateVault adds up
   over several databases, as it does for money (ADR 0077).
7. **Another company gets data only under the owner's signature.** Either for this one request,
   or as an agreement: which company, which fields, how many people a day and a year, what
   for, until when (a year at most). One field more is another agreement. An agent's key can
   sign neither.
8. **What has gone is on record**: who, which company, which fields, about whom, when, and under
   whose signature. No values: a date of birth is easily guessed from its digest. People are in
   it by a keyed number that only the owner of the data can work out.
9. **Who keeps asking for more is held.** PrivateVault watches for an agent, or a company, that
   comes back for new fields of the same people or meets refusals, and reports it as a guard
   (ADR 0078). Then a person decides.
10. **An agent of ours that has read data writes to nobody until a person has read it.** From
    the first day. The gate tells PrivateVault before the agent gets the data, and gives nothing
    unless PrivateVault answers that such words are held. That covers every request that can
    carry text, also a message to another agent and a memory entry.
11. **There is one no.** The same words, the same length, the same moment, whether the person
    does not exist, the field is empty, the limit is reached or the permit is false. A reason
    would teach which field to try next, and so would a quick answer. The yes leaves at that
    moment too. The owner finds the reason with the reference in the answer.
12. **Everybody outside is added up as well.** An address here, a phone number there and a name
    somewhere else make a person. So there is a limit for what all other companies have of one
    person together. Whoever runs the AI model that reads along with our agent is outside too.
13. **A new number is not a new person.** Where the record has something that only one person
    has, such as a PAN, two numbers with the same one count together, also what went out
    before. A person can say so too. This only joins, and never separates.

The form of the file, and what the receiver kit needs, is in [DATA-GATE.md](../DATA-GATE.md).

## The two hard questions
**A date of birth inside a message, or in the field "address".**
- For another company the values never pass our agent. Its agent shows its permit at the gate
  and gets the answer there. Ours sees "given", and cannot pass on what it has not seen.
- Notes and other free text do not belong in the file as a field: nobody can say what is in
  them, and nothing here looks.
- Our own agent that has read a value can write it into a message. Rule 10.

**Asking in halves, under several names.** Rule 5: the company counts, not the agent. Two
companies that work together secretly cannot be seen from here. Rule 12 limits what they can
put together.

## Steps
Each is a small pull request with its attacks as tests.

1. **In.** The gate beside the data: named fields, its own count, the signed log, the one no, and
   `pv data who`, which says who has got what about one person. Our own agent's words are held.
   Other companies get data under one signature for each request. Finding a person by
   something else than the number is not in it.
2. Other companies: agreements, on cbrain's phone page, and what the others already have next
   to it. One no at PrivateVault too, whose answers to a decide still give reasons.
3. One count over several databases, and our own agents that have talked.
4. The guard for "more and more".

## Attacks that have to fail
| Attack | What has to happen |
|---|---|
| Address is approved, and the request also names the date of birth | Refused whole |
| The database answers with more than was asked | Dropped. Nobody sees it |
| `Address`, `addr`, `address.dob`, `*`, the same name twice | Refused |
| One field more in each turn | Refused at the limit, whatever the time between |
| Two agents of one company, half each. Eight requests at the same moment | One count. The limit holds |
| Name today, PAN next month, when the two never go together. Three such fields | Refused |
| 200 addresses a day for a year, each request in order | Refused at the limit for the year |
| 200 before midnight and 200 after it | A day is the last 24 hours |
| Trying numbers until one is somebody | Who is not there counts as asked about |
| The same person by another spelling, or a new number with the same PAN | One person, or refused |
| Two companies, half each | Refused at the limit for everybody outside |
| Is the no quick or slow, long or short, with a reason or without? | One no, at one moment |
| "Older than 30? Older than 31?" until the date is known | One such question for a date |
| "Everybody born on 1 January 1990" | A request finds people only by their number |
| Our agent is told to write the address into a message, another agent's channel or its memory | Held for a person |
| The value is sent as the name of a field, to get it into the log | Only names from the file are written down |
| An agreement with one word changed, too old, or of another company | Refused, and the owner is asked (step 2) |
| The permit once more, or shown by another company | Refused (ADR 0019, 0028) |
| Somebody lowers the count in the database | The signed log is the count |
| A new key, a new name for the company or for the field, and the count starts at nothing | The gate does not start |
| The gate stops between counting and answering | Counted as given |

## What this does not do
- **It does not get data back**, and does not see what a company does with it afterwards.
- It sees only what goes through the gate. An export, a direct login to the database, or a
  person who reads the data out on the phone goes around it.
- **The provider of the AI model sees what our agent reads.** Give the agent fewer fields, or a
  yes or no in place of a date.
- It does not check consent, and following it is not the same as following the DPDP Act. The
  record helps to answer who got what. A lawyer has to say what is allowed.
- Holding words stops writing, not every way to smuggle. A number, or a field of up to 20
  characters, can still carry a few. A search in a shared store is not held, and its words
  reach whoever runs that store.
- Whoever asks every day whether somebody is of age learns the birthday on the day that the
  answer changes.
- Scans and PDFs, such as an Aadhaar copy, are not fields. They stay where they are.
- What stands in the database's address field goes out as an address.

## What it costs
- Somebody has to list fields and limits for each database. Without that nothing goes out.
- A log that grows with every field given, and never gets smaller.
- Every answer takes as long as the slowest one may: a second, unless the file says otherwise.
- An agent that has read a name waits for a person before each message, until a person ends it.
- Work that needs a fourth field stops until a person has raised the limit.

## What I would refuse
- **A model that searches for personal data and lets the rest through.** What it misses is gone.
  As a guard that only holds, it is welcome.
- **Points for each field and a limit on the sum.** Nobody can say later why 7 was fine.
  Counted fields, and groups that never go together, can be read and signed.
- **A budget that is full again each month.** Money comes in again. A birthday stays the same.
- **Giving the allowed part of a wrong request.** The agent learns which fields to try next.
- **A little random time on each answer.** Who asks often enough averages it away.

## What would make us revisit
Owners who raise limits without looking, or messages that wait so long for a person that people
work around the gate.
