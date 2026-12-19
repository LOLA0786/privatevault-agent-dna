// The receiving end (ADR 0065): a message is accepted only with a permit,
// the signed PrivateVault decision that allowed exactly these bytes on this
// channel, recently, and only once. Every message handed over, accepted or
// refused, becomes a signed receipt in one hash chain, in the receiver's own
// key: the same pv-message-receipt/0.1 chain the Python receiver keeps, so
// `pv channels coverage` reads either.

import { closeSync, existsSync, fsyncSync, openSync, readFileSync, writeSync } from "node:fs";
import { ed25519FromSeed, ed25519Verify, isHex64, sha256Hex, type Ed25519Key } from "./crypto.js";
import { canonical, field, fromValue, objectOf, parse, serialize, text, toValue, type Node } from "./json.js";

export const MESSAGE_SPEC = "pv-message/0.1";
export const PERMIT_SPEC = "pv-message-permit/0.1";
export const RECEIPT_SPEC = "pv-message-receipt/0.1";
export const RECEIPTS_EXPORT_SPEC = "pv-message-receipts/0.1";
const RECEIPT_DOMAIN = "pv-message-receipt/0.1\n";
const GENESIS = "0".repeat(64);
const MAX_FUTURE_SKEW_S = 30;

export const NO_PERMIT = "message_no_permit";
export const PERMIT_TAMPERED = "message_permit_tampered";
export const PERMIT_UNTRUSTED = "message_permit_untrusted";
export const NOT_ALLOWED = "message_not_allowed";
export const CHANNEL_NOT_ACCEPTED = "message_channel_not_accepted";
export const BODY_CHANGED = "message_body_changed";
export const PERMIT_STALE = "message_permit_stale";
export const REPLAYED = "message_replayed";

export interface Receipt {
  spec: string;
  seq: number;
  prev_receipt_hash: string;
  receiver: string;
  operation: "write";
  outcome: "ADMITTED" | "REFUSED";
  code: string | null;
  record_hash: string | null;
  writer: string | null;
  channel: string | null;
  message_digest: string;
  received_at: string;
}

export interface ReceiptItem {
  receipt: Receipt;
  receipt_hash: string;
  signature: string;
}

export class MessageRefusedError extends Error {
  receipt?: ReceiptItem;
  constructor(
    readonly code: string,
    readonly detail: string,
  ) {
    super(`${code}: ${detail}`);
  }
}

export interface Accepted {
  recordHash: string;
  writer: string;
  channel: string;
  decidedAt: number;
  /** The body as a JavaScript value. */
  body: unknown;
  /** The body as decided, every number as written: parse it yourself for
   * integers past 2^53. */
  bodyText: string;
  receipt: ReceiptItem;
}

/** Where a receiver keeps its receipts and the records it has accepted. */
export interface ReceiverLedger {
  /** A ledger belongs to one receiver and one receipt key. */
  bind(receiver: string, publicKey: string): void;
  claimed(recordHash: string): boolean;
  /** Keep one receipt and, for an accepted message, claim its record. */
  append(item: ReceiptItem, claim?: string): void;
  last(): ReceiptItem | undefined;
  all(): ReceiptItem[];
}

export class MemoryLedger implements ReceiverLedger {
  protected items: ReceiptItem[] = [];
  protected claims = new Set<string>();
  protected owner?: { receiver: string; public_key: string };

  bind(receiver: string, publicKey: string): void {
    if (this.owner === undefined) {
      this.owner = { receiver, public_key: publicKey };
      return;
    }
    if (this.owner.receiver !== receiver || this.owner.public_key !== publicKey) {
      throw new Error(
        `this ledger belongs to receiver ${this.owner.receiver} and receipt key ${this.owner.public_key}`,
      );
    }
  }

  claimed(recordHash: string): boolean {
    return this.claims.has(recordHash);
  }

  append(item: ReceiptItem, claim?: string): void {
    this.items.push(item);
    if (claim !== undefined) this.claims.add(claim);
  }

  last(): ReceiptItem | undefined {
    return this.items[this.items.length - 1];
  }

  all(): ReceiptItem[] {
    return [...this.items];
  }
}

/** A ledger in one JSON-lines file, written through with fsync, so a
 * restart forgets no claim. One receiver process per file. */
export class FileLedger extends MemoryLedger {
  constructor(private readonly path: string) {
    super();
    if (!existsSync(path)) return;
    const lines = readFileSync(path, "utf8").split("\n").filter((l) => l.trim());
    for (const [index, line] of lines.entries()) {
      const entry = JSON.parse(line);
      if (index === 0) {
        this.owner = entry;
        continue;
      }
      this.items.push(entry.item);
      if (typeof entry.claim === "string") this.claims.add(entry.claim);
    }
  }

  private write(entry: unknown): void {
    const fd = openSync(this.path, "a", 0o600);
    try {
      writeSync(fd, `${JSON.stringify(entry)}\n`);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  }

  bind(receiver: string, publicKey: string): void {
    const fresh = this.owner === undefined;
    super.bind(receiver, publicKey);
    if (fresh) this.write({ receiver, public_key: publicKey });
  }

  append(item: ReceiptItem, claim?: string): void {
    this.write({ item, claim: claim ?? null });
    super.append(item, claim);
  }
}

export interface ReceiverOptions {
  receiverId: string;
  /** The channels this receiver reads. */
  acceptChannels: Iterable<string>;
  /** Hex Ed25519 public keys of the PrivateVault that signs decisions. */
  trustedKeys: Iterable<string>;
  /** This receiver's own Ed25519 seed (hex) for its receipts. */
  receiptKey: string;
  ledger?: ReceiverLedger;
  maxAgeSeconds?: number;
}

export function receiptHash(receipt: Receipt): string {
  return sha256Hex(RECEIPT_DOMAIN + canonical(fromValue(receipt)));
}

function safe(value: string): string {
  // Python's backslashreplace for a lone surrogate, then 128 code points.
  const escaped = Array.from(value)
    .map((ch) => {
      const code = ch.codePointAt(0) ?? 0;
      return code >= 0xd800 && code <= 0xdfff ? `\\u${code.toString(16)}` : ch;
    })
    .join("");
  return Array.from(escaped).slice(0, 128).join("");
}

function rfc3339(seconds: number): string {
  return new Date(Math.floor(seconds) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function messageDigest(channel: Node, body: Node): string {
  return sha256Hex(canonical(objectOf([["channel", channel], ["body", body]])));
}

function finite(node: Node): boolean {
  switch (node.kind) {
    case "number":
      return /^-?\d+$/.test(node.text) || Number.isFinite(Number(node.text));
    case "array":
      return node.items.every(finite);
    case "object":
      return [...node.entries.values()].every(finite);
    default:
      return true;
  }
}

function recordHashOf(record: Node): string | undefined {
  // Python hashes a record with allow_nan=False: one holding a number past
  // the float range was never hashed by PrivateVault.
  if (record.kind !== "object" || !finite(record)) return undefined;
  const payload = new Map(record.entries);
  payload.delete("record_hash");
  return sha256Hex(canonical({ kind: "object", entries: payload }));
}

export class MessageReceiver {
  readonly receiverId: string;
  readonly publicKey: string;
  private readonly accept: ReadonlySet<string>;
  private readonly trusted: ReadonlySet<string>;
  private readonly key: Ed25519Key;
  private readonly ledger: ReceiverLedger;
  private readonly maxAge: number;

  constructor(options: ReceiverOptions) {
    this.receiverId = options.receiverId;
    this.accept = new Set(options.acceptChannels);
    this.trusted = new Set([...options.trustedKeys].map((k) => k.toLowerCase()));
    this.key = ed25519FromSeed(options.receiptKey);
    this.publicKey = this.key.publicKeyHex;
    this.maxAge = options.maxAgeSeconds ?? 300;
    if (this.trusted.size === 0) throw new Error("a receiver must pin at least one PrivateVault key");
    if (this.trusted.has(this.publicKey)) {
      throw new Error("the receipt key is a key this receiver trusts for decisions; receipts must be the receiver's own word");
    }
    this.ledger = options.ledger ?? new MemoryLedger();
    this.ledger.bind(this.receiverId, this.publicKey);
  }

  /** Accept a pv-message/0.1 object, given as the JSON text it arrived as. */
  receive(message: string, options: { now?: number } = {}): Accepted {
    const node = parse(message);
    const channel = field(node, "channel") ?? { kind: "null" };
    const body = field(node, "body") ?? { kind: "null" };
    return this.acceptNode(channel, body, field(node, "permit"), options.now ?? Date.now() / 1000);
  }

  private acceptNode(channel: Node, body: Node, permit: Node | undefined, now: number): Accepted {
    let record: Node;
    try {
      record = this.check(channel, body, permit, now);
    } catch (error) {
      if (error instanceof MessageRefusedError) {
        error.receipt = this.keep("REFUSED", error.code, field(permit, "record"), channel, body, now);
      }
      throw error;
    }
    const recordHash = text(field(record, "record_hash")) as string;
    if (this.ledger.claimed(recordHash)) {
      const replayed = new MessageRefusedError(REPLAYED, "this receiver has already accepted that request");
      replayed.receipt = this.keep("REFUSED", REPLAYED, record, channel, body, now);
      throw replayed;
    }
    const receipt = this.keep("ADMITTED", null, record, channel, body, now, recordHash);
    return {
      recordHash,
      writer: text(field(record, "agent_id")) ?? "",
      channel: text(channel) as string,
      decidedAt: Number((field(record, "timestamp") as { text: string }).text),
      body: toValue(body),
      bodyText: serialize(body),
      receipt,
    };
  }

  private check(channel: Node, body: Node, permit: Node | undefined, now: number): Node {
    const record = field(permit, "record");
    const envelope = field(permit, "envelope");
    if (record?.kind !== "object" || envelope?.kind !== "object") {
      throw new MessageRefusedError(NO_PERMIT, "the request carries no permit");
    }
    const recordHash = text(field(record, "record_hash"));
    if (recordHash === undefined || recordHashOf(record) !== recordHash) {
      throw new MessageRefusedError(PERMIT_TAMPERED, "the decision record does not match its hash");
    }
    const publicKey = (text(field(envelope, "public_key")) ?? "").toLowerCase();
    const trusted =
      text(field(envelope, "algorithm")) === "Ed25519" &&
      text(field(envelope, "signed_hash")) === recordHash &&
      this.trusted.has(publicKey) &&
      ed25519Verify(publicKey, recordHash, text(field(envelope, "signature")) ?? "");
    if (!trusted) {
      throw new MessageRefusedError(
        PERMIT_UNTRUSTED,
        "the decision is not signed by a PrivateVault Ed25519 key this receiver pins",
      );
    }
    const capability = text(field(record, "capability"));
    const decision = text(field(record, "decision"));
    if (capability !== "channel.write" || decision !== "allow") {
      throw new MessageRefusedError(NOT_ALLOWED, `the decision is ${decision} of ${capability}, not an allowed channel.write`);
    }
    const name = text(channel);
    if (name === undefined || !this.accept.has(name)) {
      throw new MessageRefusedError(CHANNEL_NOT_ACCEPTED, `this receiver does not read channel ${JSON.stringify(name ?? null)}`);
    }
    if (text(field(record, "arguments_digest")) !== messageDigest(channel, body)) {
      throw new MessageRefusedError(
        BODY_CHANGED,
        "the request is not the one PrivateVault decided: its channel or body differs from what the record seals",
      );
    }
    const stamp = field(record, "timestamp");
    const decided = stamp?.kind === "number" ? Number(stamp.text) : NaN;
    if (!(now - decided <= this.maxAge) || decided - now > MAX_FUTURE_SKEW_S) {
      throw new MessageRefusedError(PERMIT_STALE, `the decision is not from the last ${this.maxAge} s`);
    }
    return record;
  }

  private keep(
    outcome: "ADMITTED" | "REFUSED",
    code: string | null,
    record: Node | undefined,
    channel: Node,
    body: Node,
    now: number,
    claim?: string,
  ): ReceiptItem {
    const previous = this.ledger.last();
    const claimed = text(field(record, "record_hash"));
    const writer = text(field(record, "agent_id"));
    const named = text(channel);
    const receipt: Receipt = {
      spec: RECEIPT_SPEC,
      seq: (previous?.receipt.seq ?? 0) + 1,
      prev_receipt_hash: previous?.receipt_hash ?? GENESIS,
      receiver: this.receiverId,
      operation: "write",
      outcome,
      code,
      record_hash: isHex64(claimed) ? claimed : null,
      writer: writer === undefined ? null : safe(writer),
      channel: named ? safe(named) : null,
      message_digest: messageDigest(named === undefined ? { kind: "null" } : channel, body),
      received_at: rfc3339(now),
    };
    const digest = receiptHash(receipt);
    const item = { receipt, receipt_hash: digest, signature: this.key.sign(digest) };
    this.ledger.append(item, claim);
    return item;
  }

  receipts(): ReceiptItem[] {
    return this.ledger.all();
  }

  /** The receipts for `pv channels coverage`. */
  export(): { spec: string; receiver: string; public_key: string; receipts: ReceiptItem[] } {
    return { spec: RECEIPTS_EXPORT_SPEC, receiver: this.receiverId, public_key: this.publicKey, receipts: this.receipts() };
  }
}

/** Problems with one receiver's receipts, or [] when the chain is whole and
 * every receipt is signed by `publicKey`. */
export function verifyMessageReceipts(items: ReceiptItem[], publicKey: string): string[] {
  const problems: string[] = [];
  let previous = GENESIS;
  for (const [index, item] of items.entries()) {
    const seq = index + 1;
    const receipt = item?.receipt;
    if (receipt === undefined || receipt.seq !== seq) {
      problems.push(`receipt ${seq}: missing or out of order`);
      break;
    }
    const digest = receiptHash(receipt);
    if (digest !== item.receipt_hash) problems.push(`receipt ${seq}: hash does not match its contents`);
    if (receipt.prev_receipt_hash !== previous) problems.push(`receipt ${seq}: does not name the receipt before it`);
    if (!ed25519Verify(publicKey, digest, String(item.signature))) problems.push(`receipt ${seq}: signature does not verify`);
    previous = digest;
  }
  return problems;
}
