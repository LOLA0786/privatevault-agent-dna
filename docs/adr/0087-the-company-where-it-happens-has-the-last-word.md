# 0087: The company where it happens has the last word

Status:     accepted
Date:       2027-01-02
Pinned by:  tests/receiver/test_guests.py::test_a_hacked_vendor_gets_in_with_nothing_that_was_not_agreed;
            tests/receiver/test_guests.py::test_no_company_speaks_for_another;
            tests/receiver/test_guests.py::test_a_container_goes_out_once_whoever_asks;
            tests/receiver/test_guests.py::test_a_forwarder_cannot_free_what_the_other_one_holds;
            tests/receiver/test_guests.py::test_an_agreement_has_an_end;
            tests/receiver/test_guests.py::test_what_a_guest_says_about_itself_goes_no_further;
            tests/receiver/test_guests.py::test_a_guest_cannot_have_its_body_read_as_something_else;
            tests/test_operation_path.py::test_the_name_and_the_address_are_of_one_thing;
            tests/network/test_guests_kit.py::test_a_hacked_list_server_stops_only_its_own_company;
            tests/network/test_guests_kit.py::test_a_list_server_sends_the_gate_nowhere_else;
            tests/test_visitors.py::test_somebody_has_the_key_of_one_forwarder

## What forces the decision
Agents of one company act at another. A security company's agent cuts a computer off at a bank, a
forwarder's agent releases a container at a terminal, a supplier's agent moves a delivery at a
factory. Tried with a real server and a real gate of `87ac20c`, each a process of its own, after
somebody had taken over the security company's server:

| Order | The bank's gate |
|---|---|
| nobody at the bank has signed it | let in |
| the permit names a signature that does not exist | let in |
| it is for the payment server, which was never agreed | let in |
| 200 orders in 1.3 seconds | all let in |

The gate checked that the permit was real, and it was. A permit says what the other company's
server has allowed, and the bank had nothing of its own to compare it with. A gate also took the
permits of one company only. Two honest forwarders with a gate each released one container twice,
and 5,000 computers needed 5,000 entries.

## Rules
1. **The company where it happens, the house, has a file of its own at its gate**:
   `PV_GUESTS_FILE`. For each company whose agents may come, a guest, it says with which keys,
   until when, and what they may order. What is not there does not get in, whoever has signed
   the permit. Nothing is taken from the guest's server, also not a limit or a name. Its other
   headers stop at the gate, which tells the system behind who comes (`X-PV-Guest`) and that the
   body is JSON. A first try passed on what the guest called it, and
   `{"truck": "x&container=CMAU0000001"}` named as a form was read as another container.
2. **One entry gives the address and the name.** `POST /api/machines/{computer}/isolate` and
   `machine:{computer}` stand together, and one action of a guest has one address. A person signs
   for the name, and the system acts on the address. A first try compared them one by one, and a
   yes for laptop 7 cut laptop 8 off. What varies is an ID without a percent sign, a slash or a
   space. What is left out is left out in any spelling: `PAY-01`, `pay1`, `pay-01.`.
3. **What may happen once happens once in the house**, whoever asks. Each entry says what that
   is, such as `release of container {container}`, or `false`.
4. **A guest can harm itself only.** Keys, the list of stopped agents and the end are its own. It
   can order only for an agent of its own, `name@company`. No permit ID of one guest touches
   what another one holds. Its list server cannot hold up the gate, fill it, or send it to
   another address.
5. **The house's own server is no exception.** It can stand in the file like a guest.
6. **The guest hears that an order was not agreed**, and not why. `pv guests try` says why, to
   whoever has the file.

## Steps
| | | |
|---|---|---|
| 1 | Several companies at one gate, each with its own orders, end and list | this change |
| 2 | The gate checks the signature of a person of the house, or one of each company | next |
| 3 | A limit and a stop for each guest, at the gate | planned |
| 4 | An order waits for the word of a third company, without money: customs has cleared it | planned |
| 5 | Both companies get proof of what happened that they can show and compare | planned |

## What this does not do
- **A guest in the wrong hands can still do what was agreed**, for every computer that the entry
  covers and as often as it likes, unless the entry says `once`. Steps 2 and 3 are for that.
- A guest can keep the gate busy, and then the others wait. That is for step 3 as well.
- Whoever has the gate, or can write its file, decides what gets in.
- It does not know whether an order makes sense.
- Payments are not for this file. Limits, bills and totals of a payment are at the decision
  server of the company that pays.
- A change of the file counts after a restart of the gate.
- One gate host, because its ledger is SQLite. Two gates of one house do not know what happened
  once at the other one.
- What reaches the system around the gate is not seen.
