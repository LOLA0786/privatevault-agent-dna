// The cryptography of the report check page (ADR 0062), as PVCrypto.
//
// Each check answers as the Python verifier's library does, so the page and
// tools/verify_records.py give one verdict:
//  - sha256: hashlib.sha256.
//  - ed25519Verify: libsodium's crypto_sign_verify_detached, which PyNaCl
//    calls: S below the group order, neither the key nor R of small order,
//    the key canonically encoded, and the cofactorless equation compared as
//    bytes, R == encode([S]B - [k]A). (noble's own verify checks the
//    cofactored equation, which accepts some signatures libsodium refuses.)
//  - mldsa65Verify: ML-DSA-65 (FIPS 204) with a context string, as
//    cryptography's MLDSA65PublicKey.verify.
import "./compat.js"; // first: the libraries below need it as they load
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToNumberLE, equalBytes } from "@noble/curves/utils.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { concatBytes } from "@noble/hashes/utils.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const Point = ed25519.Point;
const ORDER = Point.Fn.ORDER;

function ed25519Verify(signature, message, publicKey) {
  if (signature.length !== 64 || publicKey.length !== 32) return false;
  const r = signature.subarray(0, 32);
  const s = bytesToNumberLE(signature.subarray(32, 64));
  if (s >= ORDER) return false;
  let A;
  let R;
  try {
    A = Point.fromBytes(publicKey, false);
    R = Point.fromBytes(r, false);
  } catch {
    return false; // not a point, or not its canonical encoding
  }
  if (A.isSmallOrder() || R.isSmallOrder()) return false;
  const k = bytesToNumberLE(sha512(concatBytes(r, publicKey, message))) % ORDER;
  const check = Point.BASE.multiplyUnsafe(s).subtract(A.multiplyUnsafe(k));
  return equalBytes(check.toBytes(), r);
}

function mldsa65Verify(signature, message, publicKey, context) {
  try {
    return ml_dsa65.verify(signature, message, publicKey, {
      context: context || new Uint8Array(0),
    });
  } catch {
    return false;
  }
}

globalThis.PVCrypto = Object.freeze({
  sha256: (bytes) => sha256(bytes),
  ed25519Verify,
  mldsa65Verify,
});
