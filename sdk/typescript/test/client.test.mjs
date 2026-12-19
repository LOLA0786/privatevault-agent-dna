// send() decides on PrivateVault, and what it returns is accepted at the
// other end; nothing is sent unchecked.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  MessageBlockedError,
  MessageHeldError,
  MessageReceiver,
  Messages,
  PrivateVaultUnavailableError,
  normalize,
} from "../dist/index.js";

const vectors = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));

function answering(status, text) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    return new Response(text, { status });
  };
  return { calls, pv: new Messages({ url: "http://127.0.0.1:8000", apiKey: "key-1", agentId: "planner", fetch }) };
}

test("a sent message is decided, and accepted by the receiver", async () => {
  const { calls, pv } = answering(vectors.decide.status, vectors.decide.text);
  const sent = await pv.send("payments-desk", { text: "refund order 1182" });
  assert.equal(calls[0].url, "http://127.0.0.1:8000/v1/decide");
  assert.equal(calls[0].init.headers["X-API-Key"], "key-1");
  const request = JSON.parse(calls[0].init.body);
  assert.equal(request.capability, "channel.write");
  assert.deepEqual(request.arguments, { channel: "payments-desk", body: { text: "refund order 1182" } });
  const receiver = new MessageReceiver({
    receiverId: "payments",
    acceptChannels: ["payments-desk"],
    trustedKeys: [vectors.public_key],
    receiptKey: "33".repeat(32),
  });
  const accepted = receiver.receive(sent.serialize(), { now: vectors.now });
  assert.equal(accepted.recordHash, sent.recordHash);
});

test("held, refused and unanswered messages throw", async () => {
  const held = answering(202, '{"decision":"require_approval","reason":"held for a person","record":{"record_hash":"ab"}}');
  await assert.rejects(held.pv.send("payments-desk", { text: "x" }), (e) => e instanceof MessageHeldError && e.recordHash === "ab");
  const blocked = answering(403, '{"decision":"block","reason":"channel_writer_not_pinned"}');
  await assert.rejects(blocked.pv.send("payments-desk", { text: "x" }), MessageBlockedError);
  const impostor = answering(403, '{"detail":"API key does not own agent_id"}');
  await assert.rejects(impostor.pv.send("payments-desk", { text: "x" }), PrivateVaultUnavailableError);
  const unsigned = answering(200, '{"decision":"allow","record":{"record_hash":"ab"}}');
  await assert.rejects(unsigned.pv.send("payments-desk", { text: "x" }), PrivateVaultUnavailableError);
  const down = new Messages({
    apiKey: "k",
    agentId: "a",
    fetch: async () => {
      throw new Error("connection refused");
    },
  });
  await assert.rejects(down.send("payments-desk", { text: "x" }), PrivateVaultUnavailableError);
});

test("plain http to another machine is refused, and strings are normalized", () => {
  assert.throws(() => new Messages({ url: "http://pv.example.com", apiKey: "k", agentId: "a" }), /plain http/);
  assert.equal(new Messages({ url: "https://pv.example.com///", apiKey: "k", agentId: "a" }).url, "https://pv.example.com");
  const started = Date.now();
  const slashes = new Messages({ url: `https://pv.example.com/${"/".repeat(200000)}x`, apiKey: "k", agentId: "a" });
  assert.ok(slashes.url.endsWith("/x"));
  assert.ok(Date.now() - started < 1000, "a URL full of slashes is read in one pass");
  assert.deepEqual(normalize({ "café": ["é", 1] }), { "café": ["é", 1] });
  assert.throws(() => normalize({ "é": 1, "é": 2 }), MessageBlockedError);
});
