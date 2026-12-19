# privatevault-messages

Agent messages through PrivateVault, for TypeScript (ADR 0065). The
Python side is `agent_dna/messages.py` and `agent_dna/message_permits.py`;
both speak the same permits and keep the same receipt chain.

## Send

```ts
import { Messages } from "privatevault-messages";

const pv = new Messages({ url: "https://pv.internal", apiKey: process.env.PV_API_KEY!, agentId: "planner" });
const sent = await pv.send("payments-desk", { text: "refund order 1182" });
await fetch(receiverUrl, { method: "POST", body: sent.serialize() });
```

`send` asks PrivateVault to decide a `channel.write`. A hold throws
`MessageHeldError`, a refusal `MessageBlockedError`, and a PrivateVault
that cannot be asked `PrivateVaultUnavailableError`: nothing is sent
unchecked. Strings are normalized to NFC first, as PrivateVault decides
them. Deliver `sent.serialize()` as it is: it carries the decision record
exactly as PrivateVault signed it, and `JSON.parse` followed by
`JSON.stringify` would rewrite `0.0` as `0` and break the record's hash.

## Receive

```ts
import { FileLedger, MessageReceiver } from "privatevault-messages";

const receiver = new MessageReceiver({
  receiverId: "payments",
  acceptChannels: ["payments-desk"],
  trustedKeys: [process.env.PV_PUBLIC_KEY!], // PrivateVault's Ed25519 key
  receiptKey: process.env.PV_RECEIVER_KEY!,  // this receiver's own seed
  ledger: new FileLedger("/var/lib/payments/messages.jsonl"),
});
const accepted = receiver.receive(requestBodyText); // MessageRefusedError, or JsonError for text that is not JSON
```

`receive` takes the message as the text it arrived as. It accepts it only
when the permit is a PrivateVault ALLOW of `channel.write`, signed by a key
you pin, for exactly this channel and body, decided in the last five
minutes, and not accepted before. Every message, accepted or refused, is a
receipt in one hash chain signed with the receiver's own key;
`receiver.export()` is what `pv channels coverage` reads.

## What it does not do

It verifies Ed25519 decision signatures only: a hybrid Ed25519 + ML-DSA-65
envelope (ADR 0058) is refused here; use the Python receiver for those.
Integers past 2^53 lose precision in `accepted.body`; read them from
`accepted.bodyText`. A2A traffic goes through the Python A2A gateway.

## Tested

`npm test` builds and runs the tests against real PrivateVault permits in
`test/vectors.json` (written by `test/make_vectors.py`); the Python suite
checks those vectors, and that the receipt chain this package writes
(`test/ts-receipts.json`) verifies in Python.
