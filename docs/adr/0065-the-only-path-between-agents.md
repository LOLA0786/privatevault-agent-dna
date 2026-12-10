# 0065: The only path between agents

Status:     proposed (2026-12-10). Accept on review.
Date:       2026-12-10
Pinned by:  tests/test_a2a.py::test_a_message_around_the_gateway_is_refused_at_the_peer
            (the receiver refuses what did not come through) and
            tests/test_coverage.py::test_every_delivery_is_matched_to_its_decision
            (every delivery is matched to its decision)

## Context

ADR 0063 made a message an action: a write to a pinned channel, decided on
`/v1/decide`, recorded as a signed event, with the agents that talked counted
as one party. That holds for every message that is sent through it. It says
nothing about a message that is not: an agent that calls another agent's A2A
endpoint directly, hands work to a subagent inside one framework, or leaves a
note in a memory store the other agent reads. Each of those is a message the
gate never sees, and each is the normal way agents talk today.

Checking the messages we see is a feature. Being the only path between agents
is a position: if PrivateVault is the one way an agent's words reach another
agent, then the party graph is complete, maker != checker is measured rather
than hoped for, and an operator can show a reviewer that nothing went around.
That takes four things together, because each alone has a way around it:

1. **Every path goes through a decision:** the protocols agents actually use
   (A2A, framework hand-offs, Claude Code subagents, shared memory) are routed
   through `channel.write` and `channel.read`.
2. **The receiver refuses anything that did not:** a message carries its
   decision, and the receiving agent checks it before reading a byte.
3. **The network has no other route:** agents can reach PrivateVault and the
   gateways, and nothing else of each other.
4. **It can be shown:** the receivers' signed receipts are matched against the
   gate's signed decisions, and the report says how many went around.

## The decision

### 1. A message carries its decision (the permit)

An ALLOW of `channel.write` comes back with its decision record and the
record's signature (ADR 0035). That pair is the message's permit
(`pv-message-permit/0.1`): no new format, no new key. The record names the
writer and, through `arguments_digest`, the channel and every byte of the
body. A receiver (`agent_dna/message_permits.py::MessageReceiver`, or the
TypeScript `MessageReceiver`) accepts a message only when:

- the record hashes to its own `record_hash` and is signed by a PrivateVault
  key the receiver pins (Ed25519, or a bound Ed25519 + ML-DSA-65 envelope);
- it is an ALLOW of `channel.write`, for a channel this receiver reads;
- the channel and body hash, together, to the record's `arguments_digest`;
- it was decided less than five minutes ago (`max_age_s`), and no more than
  30 seconds ahead of the receiver's clock;
- the receiver has not accepted that record before (a durable single-use
  ledger, one per receiver).

A request to read from a receiver (an A2A task lookup) carries an allowed
`channel.read` the same way, for a channel the receiver answers on, with the
query in place of the body.

Every request a receiver is handed, accepted or refused, becomes a
`pv-message-receipt/0.1` in one hash chain, signed with the receiver's own
Ed25519 key, which may not be a key it trusts for decisions: receipts are the
receiver's word, not PrivateVault's. A receiver ledger belongs to one receiver
and one receipt key; another key refuses to open it.

`channel.read` is new on `/v1/decide`, with arguments exactly
`{"channel": <name>, "query": <any JSON value>}`. Only a reader the channel
names may read (`channel_reader_not_pinned` otherwise); the query is held to
the channel's size limit and must be text. Every read is a `channel_read`
event in the channel chain. A read adds no contact: every reader a channel
names is already in contact with its writers from the moment each write may
be delivered (ADR 0063).

### 2. A2A goes through a gateway

Agents speak A2A to a gateway (`agent_dna/a2a/gateway.py`, `python -m
agent_dna.a2a gateway`), never to each other. Each peer is reached at
`/a2a/<peer>`. A caller says who it is with its own PrivateVault key and
agent id, and the gateway decides with that key, so a caller can only ever
speak as itself; it holds the peers' credentials, and each peer's own
PrivateVault key for its answers.

- `message/send` and `message/stream` are decided as `channel.write` on the
  peer's channel, with the params, in NFC and without an empty `metadata`, as
  the body. An ALLOW is forwarded with its permit in
  `params.metadata.privatevault`, which a caller may not set itself. A hold or
  a refusal never reaches the peer, and the caller gets the record hash and
  the findings.
- `tasks/get`, `tasks/cancel`, `tasks/resubscribe` and
  `agent/getAuthenticatedExtendedCard` are decided as `channel.read` of the
  peer's answer channel, and only the task id (and `historyLength`) goes on.
- Every answer the peer gives, each streamed event, and its agent card, is
  decided as a `channel.write` by the peer on its answer channel before the
  caller sees it. A refused answer is replaced by an error, and a stream ends
  there.
- Push notification settings are refused: they would have the peer call a URL
  of the caller's choosing, outside the gateway. Unknown methods and batches
  are refused. The gateway replaces the JSON-RPC id with its own and sends no
  caller header on.

The peer wraps its A2A server in `A2AReceiver` (ASGI middleware). Every
JSON-RPC request must carry its permit; the receiver checks it, claims it,
strips it, and passes the params on exactly as decided, with who sent them in
`request.state.privatevault`. Push settings, unknown methods, batches and any
POST that is not to the JSON-RPC endpoint are refused before the server reads
them.

### 3. Hand-offs inside one process are decided messages

Not every hand-off crosses a network. Inside one process there is no separate
receiver to show a permit to, so the hand-off is decided, recorded and
counted as contact, and stopped if it is not allowed:

- **Claude Code** (plugin 0.9.0): `Task`, `Agent` and `SendMessage` are
  `channel.write` to `subagent.<type>` or `subagent.messages`; the subagent's
  answer is checked on its way back by a PostToolUse hook.
- **Frameworks** (`agent_dna/handoffs.py`): an `input_filter` for OpenAI Agents
  SDK hand-offs, a LangGraph node wrapper, a CrewAI task guardrail and a Google
  ADK `before_agent_callback`. None imports its framework.

### 4. A shared store is a channel

A memory server or vector store several agents write to and read from is a way
for them to talk. `pv wrap --store <channel>` makes it one: each call to a
tool in `--store-writes` is decided as `channel.write`, each call to one in
`--store-reads` (and every `resources/read` and `prompts/get`) as
`channel.read`, on the agent's own PrivateVault, before the local decision.
A tool named in neither is refused, because an unknown tool could be a write.
The store's credentials stay with `pv wrap`; agents never hold them.

### 5. The network has no other route

The Helm chart runs the A2A gateway (`a2aGateway.enabled`) and puts a
NetworkPolicy on the agent pods (`agentLockdown.enabled`): they reach the API,
the gateways and DNS, and only the gateways reach them, plus whatever
`extraEgress` names (such as the model's API through an egress proxy). The
chart refuses a lock-down with no agent selector or no gateway to reach.

### 6. It can be shown: coverage

`pv channels coverage` verifies the channel chain (hashes, order, signatures
against pinned PrivateVault keys) and each receiver's receipt chain (against
pinned receiver keys), then matches every admitted delivery to an allowed
decision for the same channel, agent and bytes:

    3 delivered, 3 decided, 0 went around; 2 refused at the door

"Went around" should be zero; anything else names the receipt. "Refused at
the door" counts the attempts the receivers stopped, by reason. Allowed writes
with no receipt yet are counted separately. JSON and a one-page HTML report;
the command exits non-zero unless both chains verify and nothing went around.
`pv channels receipts` exports a receiver ledger read-only.

### 7. SDKs

Python: `agent_dna/messages.py` (`Messages.send`, `Messages.read`) and
`MessageReceiver`. TypeScript: `sdk/typescript` (`privatevault-messages`, no
runtime dependencies). A decision record seals Python's canonical JSON, so the
TypeScript SDK parses JSON keeping every number as written and writes it back
as Python's `json.dumps` does; both sides are tested against the same real
PrivateVault permits, and each verifies the other's receipts.

## Rollout

1. Claude Code subagent hand-offs. Pinned by
   `tests/test_claude_code_plugin.py::test_a_hand_off_to_a_subagent_is_a_checked_message`.
2. Permits, receivers, `channel.read`, the A2A gateway. Pinned by
   `tests/test_a2a.py::test_a_message_goes_through_the_gateway`,
   `tests/test_a2a.py::test_a_message_around_the_gateway_is_refused_at_the_peer`
   and `tests/test_message_permits.py::test_a_permit_for_other_bytes_is_refused`.
3. Helm: the gateway and the agent lock-down, rendered and schema-checked in
   CI (`deploy/helm/privatevault/ci/only-path-values.yaml`) with the refusals
   in `ci/check-refusals.sh`.
4. Stores. Pinned by `tests/test_stores.py::test_a_store_is_a_channel_end_to_end`.
5. Coverage. Pinned by
   `tests/test_coverage.py::test_every_delivery_is_matched_to_its_decision`.
6. SDKs and framework hand-offs. Pinned by
   `tests/test_sdk_vectors.py::test_typescript_receipts_verify_in_python` and
   `tests/test_handoffs.py::test_an_openai_handoff_is_decided`.

## Alternatives rejected

- **A new permit format with its own key.** The signed decision record already
  binds the writer, the capability and the exact bytes, and receivers already
  pin the decision key. A second format would be a second thing to verify,
  rotate and get wrong.
- **Checking messages only at the gateway.** A gateway that is the only check
  is the only thing an agent has to avoid. The receiver's permit check is what
  makes going around useless, and the network policy what makes it hard.
- **Trusting replies because the request was checked.** An answer is a message
  from the peer to the caller; it is decided as the peer's own write.
- **Receipts signed with PrivateVault's key.** Then the gate would vouch for
  its own coverage. The receiver signs what it accepted.

## Consequences

- Every message and every answer costs a decide round trip, and a gateway hop.
- A2A peers must run a receiver; one that does not is not covered, and the
  coverage report says which receivers it covers.
- The JSON-RPC binding of A2A is the one supported; gRPC and REST bindings are
  dropped from the agent card the gateway serves.
- A store whose tools are not declared as writes or reads cannot be used
  through `pv wrap --store` at all.
- Nothing changes for a deployment that does not opt in.

## What it does not do

- It cannot stop two agents that share a process, a filesystem, a database
  credential or a network route the operator left open. The network policy
  closes the routes between pods it selects, if the cluster's network plugin
  enforces NetworkPolicy; everything else is the operator's to close.
- In-process framework hand-offs are checks and records, not permits: code in
  the same process can always hand an object to another agent directly.
- The coverage report covers receivers that keep receipts. A message to an
  agent with no receiver, or one whose operator deleted the receiver's whole
  ledger, does not appear in it.
- The TypeScript receiver verifies Ed25519 decision signatures only; a hybrid
  envelope is refused there.
- A held message or answer is not delivered later by itself; the sender sends
  it again once a person approves.
- It reads no message's meaning (ADR 0063).
