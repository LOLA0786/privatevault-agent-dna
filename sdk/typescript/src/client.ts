// Sending (ADR 0065): ask PrivateVault to decide a write to a channel, and
// deliver the message with its permit. Nothing is sent unchecked: a hold or
// a refusal throws, and so does a PrivateVault that cannot be asked.

import { randomUUID } from "node:crypto";
import { field, fromValue, parse, serialize, text, type Node } from "./json.js";
import { MESSAGE_SPEC, PERMIT_SPEC } from "./receiver.js";

export class MessageError extends Error {
  constructor(
    readonly detail: string,
    readonly status?: number,
    readonly recordHash?: string,
  ) {
    super(detail);
  }
}
/** PrivateVault refused the message. */
export class MessageBlockedError extends MessageError {}
/** PrivateVault held the message for a person to approve. */
export class MessageHeldError extends MessageError {}
/** PrivateVault could not be asked, or its answer cannot be checked. */
export class PrivateVaultUnavailableError extends MessageError {}

export interface SentMessage {
  channel: string;
  /** The body as PrivateVault decided it (every string in NFC). */
  body: unknown;
  recordHash: string;
  /** The pv-message/0.1 JSON text to deliver. The permit is kept exactly as
   * PrivateVault signed it: do not parse and re-serialize this text with
   * JSON.parse, which would rewrite 0.0 as 0 and break the record's hash. */
  serialize(): string;
}

export interface MessagesOptions {
  url?: string;
  apiKey: string;
  agentId: string;
  fetch?: typeof fetch;
  /** Allow plain http to another machine. A forged answer could allow anything. */
  allowInsecureUrl?: boolean;
}

const LOCAL = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/** `text` without any run of `ch` at its end, in one pass (no regex). */
export function withoutTrailing(text: string, ch: string): string {
  let end = text.length;
  while (end > 0 && text[end - 1] === ch) end -= 1;
  return text.slice(0, end);
}

export function urlIsTrustworthy(url: string): boolean {
  const parsed = new URL(url);
  if (parsed.protocol === "https:") return true;
  return parsed.protocol === "http:" && LOCAL.has(parsed.hostname);
}

/** Every string, keys included, in NFC; two keys that become one are refused. */
export function normalize(value: unknown): unknown {
  if (typeof value === "string") return value.normalize("NFC");
  if (Array.isArray(value)) return value.map(normalize);
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) {
      const name = key.normalize("NFC");
      if (Object.prototype.hasOwnProperty.call(out, name)) {
        throw new MessageBlockedError(`two keys are the same text once normalized: ${name}`);
      }
      Object.defineProperty(out, name, { value: normalize(item), enumerable: true, writable: true, configurable: true });
    }
    return out;
  }
  return value;
}

function reason(body: Node | undefined, fallback: string): string {
  const detail = field(body, "detail");
  if (detail?.kind === "string") return detail.value;
  if (detail?.kind === "object") return text(field(detail, "detail")) ?? text(field(detail, "reason_code")) ?? serialize(detail);
  return text(field(body, "reason")) ?? fallback;
}

export class Messages {
  readonly url: string;
  readonly agentId: string;
  private readonly apiKey: string;
  private readonly fetcher: typeof fetch;

  constructor(options: MessagesOptions) {
    this.url = withoutTrailing(options.url ?? "http://127.0.0.1:8000", "/");
    if (!options.allowInsecureUrl && !urlIsTrustworthy(this.url)) {
      throw new Error(`${this.url} is plain http to another machine; a forged answer could allow anything. Use https.`);
    }
    this.apiKey = options.apiKey;
    this.agentId = options.agentId;
    this.fetcher = options.fetch ?? fetch;
  }

  private async decide(capability: string, args: Record<string, unknown>, what: string): Promise<Node> {
    const payload = {
      agent_id: this.agentId,
      capability,
      timestamp: Date.now() / 1000,
      arguments: args,
      request_id: `msg-${randomUUID().replace(/-/g, "")}`,
      context: { transport: "sdk-typescript" },
    };
    let status: number;
    let answer: Node | undefined;
    try {
      const response = await this.fetcher(`${this.url}/v1/decide`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-Key": this.apiKey },
        body: JSON.stringify(payload),
      });
      status = response.status;
      const body = await response.text();
      try {
        answer = parse(body);
      } catch {
        answer = undefined;
      }
    } catch (error) {
      throw new PrivateVaultUnavailableError(`PrivateVault could not be asked about ${what}: ${String(error)}`);
    }
    const recordHash = text(field(field(answer, "record"), "record_hash"));
    const decision = text(field(answer, "decision"));
    if (status === 200 && decision === "allow") return answer as Node;
    const why = reason(answer, "no reason given");
    if (status === 202) throw new MessageHeldError(`PrivateVault held ${what} for a person: ${why}`, status, recordHash);
    if (status === 403 && decision !== undefined) {
      throw new MessageBlockedError(`PrivateVault refused ${what}: ${why}`, status, recordHash);
    }
    throw new PrivateVaultUnavailableError(`PrivateVault answered ${status} about ${what}: ${why}`, status, recordHash);
  }

  private sent(channel: string, body: unknown, answer: Node): SentMessage {
    const record = field(answer, "record");
    const envelope = field(answer, "envelope");
    if (record?.kind !== "object" || envelope?.kind !== "object") {
      throw new PrivateVaultUnavailableError(
        "PrivateVault allowed the message but did not sign the decision; a receiver could not check it",
      );
    }
    const permit = `{"spec":${JSON.stringify(PERMIT_SPEC)},"record":${serialize(record)},"envelope":${serialize(envelope)}}`;
    const bodyText = serialize(fromValue(body));
    return {
      channel,
      body,
      recordHash: text(field(record, "record_hash")) ?? "",
      serialize: () =>
        `{"spec":${JSON.stringify(MESSAGE_SPEC)},"channel":${JSON.stringify(channel)},"body":${bodyText},"permit":${permit}}`,
    };
  }

  /** Ask PrivateVault to decide this write; the message to deliver. */
  async send(channel: string, body: unknown): Promise<SentMessage> {
    const decided = normalize(body);
    const answer = await this.decide("channel.write", { channel, body: decided }, `the message on ${channel}`);
    return this.sent(channel, decided, answer);
  }

  /** Ask before reading a shared channel, such as a memory store. */
  async read(channel: string, query: unknown): Promise<SentMessage> {
    const decided = normalize(query);
    const answer = await this.decide("channel.read", { channel, query: decided }, `reading ${channel}`);
    return this.sent(channel, decided, answer);
  }
}
