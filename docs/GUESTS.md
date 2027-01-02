# Guests

Agents of other companies order something at yours: cut this computer off, release that
container, move this delivery. Your gate has the last word. It lets in what stands in a file of
yours, and nothing else, also when the other company's server is in the wrong hands.
The decision is [ADR 0087](adr/0087-the-company-where-it-happens-has-the-last-word.md).

**Not for payments, and not used by anybody yet.** It was tried with three companies as
processes on one machine.

## What it is for

| Your company | Who comes | What was agreed |
|---|---|---|
| Bank | a security company | cut off any laptop, and no server |
| Container terminal | two forwarders | release a container of this line, each once |
| Factory | its suppliers | move the date of their own orders |
| Hospital | an insurer | ask for the final bill of a claim, and for no other paper |

They ask their own PrivateVault server first, and bring its permit. The permit says what they
allow. The file says what you allow.

## Setting it up

1. **Get from each company** its trust bundle (`PV_TRUST_BUNDLE` of its server), the CA that
   signs its agents' client certificates, and an API key for its list of stopped agents:

   ```bash
   python tools/generate_api_key.py terminal-gate api_keys.json revocations:read
   ```

   That key opens `GET /v1/revocations` and nothing else. Compare the public key in the bundle
   on the phone.

2. **Write what was agreed**, [like this](../examples/config/guests.example.json):

   ```json
   {
     "spec": "pv-guests/0.1",
     "house": "terminal.example",
     "guests": {
       "forwarder-a.example": {
         "trust_bundle": "forwarder-a.json",
         "until": "2027-06-30T18:30:00Z",
         "revocations": {"url": "https://pv.forwarder-a.example/v1/revocations",
                         "api_key_file": "forwarder-a.key"},
         "may": [
           {
             "action": "container.release",
             "operation": "POST /api/containers/{container}/release",
             "where": {"container": {"pattern": "MSKU[0-9]{7}", "not": ["MSKU4719999"]}},
             "resource": "container:{container}",
             "parameters_schema": {
               "type": "object",
               "properties": {"truck": {"type": "string", "maxLength": 12}},
               "required": ["truck"],
               "additionalProperties": false
             },
             "once": "release of container {container}"
           }
         ]
       }
     }
   }
   ```

   Files are looked for next to it.

3. **Try it** before anybody comes:

   ```bash
   pv guests show guests.json
   pv guests try guests.json --company forwarder-a.example \
     --operation "POST /api/containers/MSKU4711001/release" --body order.json
   ```

4. **Start the gate** with `PV_GUESTS_FILE=guests.json`. It is the
   [receiver kit](../network/receiver_kit/QUICKSTART.md#several-companies-at-one-gate), without
   the settings for one company. `PV_RECEIVER_CLIENT_CA` takes the CAs of all guests in one file,
   one after the other. The gate prints what `pv guests show` prints. Compare the digest.

5. **Close the other ways to the system.** Only the gate reaches it.

The other company writes the same `operation`, `where` and `resource` into its own
`PV_OPERATIONS_FILE`. One entry there is enough for all containers too.

Your system gets the order as `application/json`, whatever the guest called it, and with
`X-PV-Guest: forwarder-a.example` from the gate. A guest cannot set either.

## What an entry says

- **`operation` and `where`**: the address, and what may stand in the braces. That is a regular
  expression that the whole ID has to fit, with `not` for the ones left out, or `one_of` with a
  list. `not` compares letters and digits only, without upper and lower case and zeros in front
  of a number: `PAY-01` leaves out `pay1` and `pay-01.` too. An ID has letters, digits and
  `. _ ~ @ : -`. Anything else does not match, so that `%2D` is not read as `-` behind the gate.
- **`resource`**: the name of the thing, made from the same braces. The permit has to name exactly
  that, because it is what people sign for.
- **`action`**: what it is called. One action of a guest has one address. The permit names the
  agent too, and that is `something@forwarder-a.example`, so that no guest can send what was
  meant for the agent of another one.
- **`parameters_schema`**: the body, with every field named.
- **`once`**: what may happen only once at your company, whoever asks. `{container}` is from the
  address, and `{body.order_id}` a field of the body, in ASCII. Upper and lower case, spaces and
  zeros in front of a number do not count. Where your system finds one order under two IDs, give
  the ID a `pattern` that takes one of them. If the system answers that it did not do it (400,
  401, 403, 404, 405, 415 or 422), it can be asked for again. After a timeout or a 5xx a person
  looks, and says how it ended with
  [`tools/receiver_transactions.py`](../tools/receiver_transactions.py) `--org house
  --operation once`. `false`: as often as they like. Another text is another thing: if you
  change the text, what happened before does not count.
- **`headers`**: names of headers that the guest may send on to your system, such as `If-Match`.
  Left out: none. `Accept`, `Accept-Encoding`, `Accept-Language` and `User-Agent` always go on.
  Your system trusts what comes from the gate, and `X-User: admin` was never agreed.
- **`until`**: when the agreement ends. Your own company can stand in the file too, for your own
  agents, and then needs no end.

## What a guest hears

| Code | HTTP | |
|---|---|---|
| `RECEIVER_ORDER_NOT_AGREED` | 403 | no entry covers it. `pv guests try guests.json --permit permit.json` says what differs |
| `RECEIVER_ORDER_AMBIGUOUS` | 403 | two entries cover it: change the file |
| `RECEIVER_GUEST_ENDED` | 403 | the agreement is over |
| `RECEIVER_DUPLICATE_TRANSACTION` | 409 | it has happened, or nobody knows yet whether it did |
| `RECEIVER_ORGANISATION_MISMATCH` | 403 | the company is not in the file |
| `RECEIVER_REVOCATION_LIST_STALE` | 503 | its own server has not said lately which agents are stopped. The other guests go on |

Each answer is in the gate's signed receipts, with the company that came.

## Limits

- **A guest in the wrong hands can still do what was agreed**, for every thing that an entry
  covers. Keep `where` small, and use `once`. That a person of yours has to sign, and a limit for
  each guest, are the next steps.
- It can keep the gate busy, and then the others wait.
- Who can write the file, or has the gate, decides what gets in.
- A change of the file counts after a restart of the gate.
- `once` is kept in the ledger of one gate. Two gates do not know of each other.
- The list of stopped agents comes from the guest. It is for the guest to use, and protects you
  only while its server is in its own hands. To shut a guest out, take it out of the file.
- A client certificate of a guest opens the door for every path that `PV_UNPROTECTED_OPERATIONS`
  names.
