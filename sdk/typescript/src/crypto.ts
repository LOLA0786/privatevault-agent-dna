import { createHash, createPrivateKey, createPublicKey, sign, verify, type KeyObject } from "node:crypto";

// DER prefixes that wrap a raw 32-byte Ed25519 key for node:crypto.
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");
const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
const HEX64 = /^[0-9a-f]{64}$/;

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function isHex64(value: unknown): value is string {
  return typeof value === "string" && HEX64.test(value);
}

function publicKey(hex: string): KeyObject {
  return createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(hex, "hex")]), format: "der", type: "spki" });
}

/** True only when `signatureHex` is a valid Ed25519 signature by `publicKeyHex`. */
export function ed25519Verify(publicKeyHex: string, message: string, signatureHex: string): boolean {
  if (!isHex64(publicKeyHex.toLowerCase()) || !/^[0-9a-fA-F]{128}$/.test(signatureHex)) return false;
  try {
    return verify(null, Buffer.from(message, "utf8"), publicKey(publicKeyHex), Buffer.from(signatureHex, "hex"));
  } catch {
    return false;
  }
}

export interface Ed25519Key {
  publicKeyHex: string;
  sign(message: string): string;
}

/** An Ed25519 key from its 32-byte seed in hex, as PV_RECEIVER_KEY holds it. */
export function ed25519FromSeed(seedHex: string): Ed25519Key {
  if (!isHex64(seedHex.toLowerCase())) throw new Error("an Ed25519 seed is 64 hex characters");
  const key = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519, Buffer.from(seedHex, "hex")]),
    format: "der",
    type: "pkcs8",
  });
  const spki = createPublicKey(key).export({ format: "der", type: "spki" });
  return {
    publicKeyHex: Buffer.from(spki.subarray(spki.length - 32)).toString("hex"),
    sign: (message: string) => sign(null, Buffer.from(message, "utf8"), key).toString("hex"),
  };
}
