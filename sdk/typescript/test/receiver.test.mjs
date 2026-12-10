// A message is accepted only with a PrivateVault permit for exactly its
// bytes, once; the receipts are the chain the Python receiver keeps.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  BODY_CHANGED,
  CHANNEL_NOT_ACCEPTED,
  FileLedger,
  MessageReceiver,
  NO_PERMIT,
  PERMIT_STALE,
  PERMIT_TAMPERED,
  PERMIT_UNTRUSTED,
  REPLAYED,
  verifyMessageReceipts,
} from "../dist/index.js";

const vectors = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));
const now = vectors.now;
const SEED = "11".repeat(32);
const OTHER = "a".repeat(64);

function receiver(options = {}) {
  return new MessageReceiver({
    receiverId: "payments",
    acceptChannels: ["payments-desk"],
    trustedKeys: [vectors.public_key],
    receiptKey: SEED,
    ...options,
  });
}

function refusedWith(code) {
  return (error) => error.code === code && error.receipt?.receipt.outcome === "REFUSED";
}

test("every permit PrivateVault signed is accepted, once", () => {
  const r = receiver();
  for (const message of vectors.messages) {
    const accepted = r.receive(message, { now });
    assert.equal(accepted.channel, "payments-desk");
    assert.equal(accepted.writer, "planner");
    assert.equal(accepted.receipt.receipt.outcome, "ADMITTED");
  }
  assert.throws(() => r.receive(vectors.messages[0], { now }), refusedWith(REPLAYED));
  assert.deepEqual(verifyMessageReceipts(r.receipts(), r.publicKey), []);
});

test("numbers keep their meaning, and big integers their digits", () => {
  const accepted = receiver().receive(vectors.messages[1], { now });
  assert.equal(accepted.body.ratio, 0);
  assert.equal(accepted.body.amount, 12.5);
  assert.match(accepted.bodyText, /"big":12345678901234567890/);
  assert.match(accepted.body.text, /नमस्ते \u{1F600}/u);
});

test("a permit for other bytes, another channel, key or time is refused", () => {
  const [first] = vectors.messages;
  const r = receiver();
  assert.throws(() => r.receive(first.replace("refund order 1182", "refund order 1183"), { now }), refusedWith(BODY_CHANGED));
  assert.throws(
    () => receiver({ acceptChannels: ["payments-desk", "other-desk"] }).receive(first.replace('"payments-desk"', '"other-desk"'), { now }),
    refusedWith(BODY_CHANGED),
  );
  assert.throws(() => r.receive(first.replace('"payments-desk"', '"other-desk"'), { now }), refusedWith(CHANNEL_NOT_ACCEPTED));
  assert.throws(
    () => r.receive('{"spec":"pv-message/0.1","channel":"payments-desk","body":{"text":"around"}}', { now }),
    refusedWith(NO_PERMIT),
  );
  assert.throws(() => r.receive(first.replace('"agent_id": "planner"', '"agent_id": "payments"'), { now }), refusedWith(PERMIT_TAMPERED));
  assert.throws(() => receiver({ trustedKeys: [OTHER] }).receive(first, { now }), refusedWith(PERMIT_UNTRUSTED));
  assert.throws(() => r.receive(first, { now: now + 400 }), refusedWith(PERMIT_STALE));
  // JSON.parse forgets that 0.0 was written 0.0: the record no longer hashes.
  assert.throws(() => r.receive(JSON.stringify(JSON.parse(first)), { now }), refusedWith(PERMIT_TAMPERED));
  r.receive(first, { now }); // every refusal left the permit unused
  assert.deepEqual(verifyMessageReceipts(r.receipts(), r.publicKey), []);
});

test("Python's receipts verify here", () => {
  const exported = vectors.python_receipts;
  assert.deepEqual(verifyMessageReceipts(exported.receipts, exported.public_key), []);
  const edited = structuredClone(exported.receipts);
  edited[0].receipt.outcome = "REFUSED";
  assert.notDeepEqual(verifyMessageReceipts(edited, exported.public_key), []);
  assert.notDeepEqual(verifyMessageReceipts(exported.receipts, OTHER), []);
});

test("the receipts are the chain Python verifies (ts-receipts.json)", () => {
  const r = receiver({ receiverId: "ts-payments" });
  r.receive(vectors.messages[0], { now });
  assert.throws(() => r.receive(vectors.messages[0], { now }));
  assert.throws(() => r.receive('{"spec":"pv-message/0.1","channel":"payments-desk","body":{"text":"around"}}', { now }));
  const exported = r.export();
  const fixture = new URL("./ts-receipts.json", import.meta.url);
  if (process.env.UPDATE_FIXTURES === "1") writeFileSync(fixture, `${JSON.stringify(exported, null, 2)}\n`);
  assert.deepEqual(JSON.parse(readFileSync(fixture, "utf8")), exported);
});

test("a file ledger keeps its claims across restarts and belongs to one key", () => {
  const path = join(mkdtempSync(join(tmpdir(), "pv-ledger-")), "payments.jsonl");
  receiver({ ledger: new FileLedger(path) }).receive(vectors.messages[0], { now });
  const restarted = receiver({ ledger: new FileLedger(path) });
  assert.throws(() => restarted.receive(vectors.messages[0], { now }), refusedWith(REPLAYED));
  restarted.receive(vectors.messages[1], { now });
  assert.deepEqual(verifyMessageReceipts(restarted.receipts(), restarted.publicKey), []);
  assert.equal(restarted.receipts().length, 3);
  assert.throws(() => receiver({ ledger: new FileLedger(path), receiptKey: "22".repeat(32) }), /belongs to receiver/);
  assert.throws(() => receiver({ trustedKeys: [receiver().publicKey] }), /receiver's own word/);
});
