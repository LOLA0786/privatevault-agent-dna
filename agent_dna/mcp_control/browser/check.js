/*
 * PrivateVault report check (ADR 0062): the checks behind a `pv mcp report`
 * folder, run in a browser, with nothing to install and nothing sent
 * anywhere.
 *
 *  - verifyLedger: tools/verify_records.py checks 1-11 (a records file, its
 *    envelopes and a trusted key, as the report runs it), with the same
 *    verdict and the same output, line for line. It reads files as that
 *    script does (UTF-8, universal newlines, Python's whitespace, json.loads
 *    with its hooks, word-for-word error messages), hashes records as
 *    json.dumps(sort_keys=True, separators=(",", ":")) does, and treats
 *    values as Python does (true, 1 and 1.0 are one dict key; a list where
 *    a key is needed stops the script, so it stops here too).
 *  - checkAllowlist: agent_dna.mcp_control.allowlist.check, field rules,
 *    signature (agent_dna.checkpoint.envelope_problem) and dates.
 *  - checkFolder: a whole report folder: every ledger, the allowlists, and
 *    launches.csv and report.json against what the signed records hold.
 *
 * tests/test_browser_check.py runs this and the Python on the same inputs.
 * Cryptography comes from PVCrypto (crypto.js).
 */
(function (root) {
  "use strict";

  const crypto = () => {
    if (!root.PVCrypto) throw new Error("PVCrypto (crypto.js) is not loaded");
    return root.PVCrypto;
  };

  // Where the Python would stop with a traceback (a non-zero exit): FAIL.
  class Stop extends Error {}
  // json.loads refused the text; the message is Python's, word for word.
  class JSONError extends Error {}

  // ---- text as Python reads it ---------------------------------------------

  // str.isspace(): what str.strip() removes. All in the BMP.
  const PY_SPACE = new Set([
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x85, 0xa0,
    0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007,
    0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000,
  ]);

  function pyStrip(s) {
    let start = 0;
    let end = s.length;
    while (start < end && PY_SPACE.has(s.charCodeAt(start))) start++;
    while (end > start && PY_SPACE.has(s.charCodeAt(end - 1))) end--;
    return s.slice(start, end);
  }

  // open(path, encoding="utf-8"): strict, and a byte-order mark stays.
  function text(input) {
    if (typeof input === "string") return input;
    try {
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(input);
    } catch (exc) {
      throw new Stop("the file is not UTF-8 (UnicodeDecodeError)");
    }
  }

  // Lines as universal newlines split them: \r\n, \r and \n end a line.
  const lines = (input) => text(input).split(/\r\n|\r|\n/);

  // A surrogate with no partner: Python's strict UTF-8 output cannot write it.
  function loneSurrogate(s) {
    for (let k = 0; k < s.length; k++) {
      const c = s.charCodeAt(k);
      if (c >= 0xd800 && c <= 0xdbff) {
        const d = s.charCodeAt(k + 1);
        if (!(d >= 0xdc00 && d <= 0xdfff)) return true;
        k++;
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        return true;
      }
    }
    return false;
  }

  const cpLen = (s) => {
    let n = 0;
    for (const _ of s) n++;
    return n;
  };

  // ---- json.loads, with tools/verify_records.py's hooks ---------------------

  // Python's own limit is its recursion limit, which depends on its version
  // and build (about 1,000 levels before 3.12, about 8,000 in 3.12). This
  // page reads at most MAX_DEPTH levels and refuses deeper lines.
  const MAX_DEPTH = 900;
  const MAX_INT_DIGITS = 4300; // sys.int_info.default_max_str_digits
  const ESCAPES = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
  const HEX4 = /^[0-9a-fA-F]{4}$/;

  function cpIndex(s, i) {
    let n = 0;
    for (let k = 0; k < i; k++) {
      const c = s.charCodeAt(k);
      if (c >= 0xd800 && c <= 0xdbff && k + 1 < i) {
        const d = s.charCodeAt(k + 1);
        if (d >= 0xdc00 && d <= 0xdfff) k++;
      }
      n++;
    }
    return n;
  }

  function decodeError(msg, s, i) {
    // json.JSONDecodeError's message
    const pos = cpIndex(s, i);
    const before = s.slice(0, i);
    const lineno = before.split("\n").length;
    const last = before.lastIndexOf("\n");
    const colno = last < 0 ? pos + 1 : pos - cpIndex(s, last);
    return new JSONError(`${msg}: line ${lineno} column ${colno} (char ${pos})`);
  }

  const nonFinite = (token) => new JSONError(`non-finite number ${pyStrRepr(token)} is not valid JSON`);

  // json.loads(s) with parse_constant and parse_float refusing NaN and
  // infinities, and object_pairs_hook refusing a repeated key, as the C
  // scanner reads: same values, same errors at the same characters.
  function parseJSON(s) {
    const len = s.length;
    let depth = 0;
    const space = (i) => {
      for (;;) {
        const c = s.charCodeAt(i);
        if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
        else return i;
      }
    };
    const digit = (k) => {
      const c = s.charCodeAt(k);
      return c >= 0x30 && c <= 0x39;
    };

    function number(start) {
      let i = start;
      if (s[i] === "-") {
        i++;
        if (i >= len) throw decodeError("Expecting value", s, start);
      }
      if (s[i] >= "1" && s[i] <= "9") {
        i++;
        while (i < len && digit(i)) i++;
      } else if (s[i] === "0") {
        i++;
      } else {
        throw decodeError("Expecting value", s, start);
      }
      let isFloat = false;
      if (i < len - 1 && s[i] === "." && digit(i + 1)) {
        isFloat = true;
        i += 2;
        while (i < len && digit(i)) i++;
      }
      if (i < len - 1 && (s[i] === "e" || s[i] === "E")) {
        const mark = i;
        i++;
        if (i < len - 1 && (s[i] === "-" || s[i] === "+")) i++;
        while (i < len && digit(i)) i++;
        if (digit(i - 1)) isFloat = true;
        else i = mark;
      }
      const token = s.slice(start, i);
      if (isFloat) {
        const value = Number(token);
        if (!Number.isFinite(value)) throw nonFinite(token);
        return [value, i];
      }
      const digits = token.length - (token[0] === "-" ? 1 : 0);
      if (digits > MAX_INT_DIGITS) {
        throw new JSONError(
          `Exceeds the limit (${MAX_INT_DIGITS} digits) for integer string conversion: ` +
            `value has ${digits} digits; use sys.set_int_max_str_digits() to increase the limit`,
        );
      }
      return [BigInt(token), i];
    }

    function string(i) {
      const begin = i - 1;
      let out = "";
      let end = i;
      for (;;) {
        let next = end;
        let c = 0;
        for (; next < len; next++) {
          c = s.charCodeAt(next);
          if (c === 0x22 || c === 0x5c) break;
          if (c <= 0x1f) throw decodeError("Invalid control character at", s, next);
        }
        if (next >= len) throw decodeError("Unterminated string starting at", s, begin);
        out += s.slice(end, next);
        next++;
        if (c === 0x22) return [out, next];
        if (next === len) throw decodeError("Unterminated string starting at", s, begin);
        if (s[next] !== "u") {
          end = next + 1;
          const simple = ESCAPES[s[next]];
          if (simple === undefined) throw decodeError("Invalid \\escape", s, end - 2);
          out += simple;
          continue;
        }
        next++;
        end = next + 4;
        if (end >= len) throw decodeError("Invalid \\uXXXX escape", s, next - 1);
        const hex = s.slice(next, end);
        if (!HEX4.test(hex)) throw decodeError("Invalid \\uXXXX escape", s, end - 5);
        const u = parseInt(hex, 16);
        if (u >= 0xd800 && u <= 0xdbff && end + 6 < len && s[end] === "\\" && s[end + 1] === "u") {
          const low = s.slice(end + 2, end + 6);
          if (!HEX4.test(low)) throw decodeError("Invalid \\uXXXX escape", s, end + 1);
          const v = parseInt(low, 16);
          if (v >= 0xdc00 && v <= 0xdfff) {
            out += String.fromCharCode(u, v);
            end += 6;
            continue;
          }
        }
        out += String.fromCharCode(u);
      }
    }

    function enter(i) {
      if (++depth > MAX_DEPTH) {
        throw new JSONError(`nested more than ${MAX_DEPTH} levels deep at char ${cpIndex(s, i)} (this page's limit)`);
      }
    }

    function object(i) {
      enter(i - 1);
      const pairs = [];
      i = space(i);
      if (i >= len || s[i] !== "}") {
        for (;;) {
          if (i >= len || s[i] !== '"') {
            throw decodeError("Expecting property name enclosed in double quotes", s, i);
          }
          const [key, afterKey] = string(i + 1);
          i = space(afterKey);
          if (i >= len || s[i] !== ":") throw decodeError("Expecting ':' delimiter", s, i);
          const [value, afterValue] = scan(space(i + 1));
          pairs.push([key, value]);
          i = space(afterValue);
          if (i < len && s[i] === "}") break;
          if (i >= len || s[i] !== ",") throw decodeError("Expecting ',' delimiter", s, i);
          i = space(i + 1);
        }
      }
      depth--;
      const out = new Map();
      for (const [key, value] of pairs) {
        if (out.has(key)) throw new JSONError(`duplicate key ${pyStrRepr(key)}`);
        out.set(key, value);
      }
      return [out, i + 1];
    }

    function array(i) {
      enter(i - 1);
      const out = [];
      i = space(i);
      if (i >= len || s[i] !== "]") {
        for (;;) {
          const [value, after] = scan(i);
          out.push(value);
          i = space(after);
          if (i < len && s[i] === "]") break;
          if (i >= len || s[i] !== ",") throw decodeError("Expecting ',' delimiter", s, i);
          i = space(i + 1);
        }
      }
      depth--;
      return [out, i + 1];
    }

    function scan(i) {
      if (i >= len) throw decodeError("Expecting value", s, i);
      switch (s[i]) {
        case '"':
          return string(i + 1);
        case "{":
          return object(i + 1);
        case "[":
          return array(i + 1);
        case "n":
          if (s.startsWith("null", i)) return [null, i + 4];
          break;
        case "t":
          if (s.startsWith("true", i)) return [true, i + 4];
          break;
        case "f":
          if (s.startsWith("false", i)) return [false, i + 5];
          break;
        case "N":
          if (s.startsWith("NaN", i)) throw nonFinite("NaN");
          break;
        case "I":
          if (s.startsWith("Infinity", i)) throw nonFinite("Infinity");
          break;
        case "-":
          if (s.startsWith("-Infinity", i)) throw nonFinite("-Infinity");
          break;
      }
      return number(i);
    }

    if (s.charCodeAt(0) === 0xfeff) {
      throw decodeError("Unexpected UTF-8 BOM (decode using utf-8-sig)", s, 0);
    }
    const [value, end] = scan(space(0));
    const rest = space(end);
    if (rest !== len) throw decodeError("Extra data", s, rest);
    return value;
  }

  // ---- values as Python prints, compares and hashes them -------------------

  function pyFloatRepr(x) {
    if (x === 0) return Object.is(x, -0) ? "-0.0" : "0.0";
    const [mantissa, exponent] = String(Math.abs(x)).split("e");
    const [whole, fraction = ""] = mantissa.split(".");
    let digits = whole + fraction;
    let point = whole.length + (exponent ? parseInt(exponent, 10) : 0);
    while (digits.length > 1 && digits[0] === "0") {
      digits = digits.slice(1);
      point--;
    }
    digits = digits.replace(/0+$/, "") || "0";
    let out;
    if (point <= -4 || point > 16) {
      const e = point - 1;
      out = digits[0] + (digits.length > 1 ? "." + digits.slice(1) : "") +
        "e" + (e < 0 ? "-" : "+") + String(Math.abs(e)).padStart(2, "0");
    } else if (point <= 0) {
      out = "0." + "0".repeat(-point) + digits;
    } else if (point >= digits.length) {
      out = digits + "0".repeat(point - digits.length) + ".0";
    } else {
      out = digits.slice(0, point) + "." + digits.slice(point);
    }
    return (x < 0 ? "-" : "") + out;
  }

  const HEX = "0123456789abcdef";
  const hex2 = (c) => HEX[(c >> 4) & 15] + HEX[c & 15];
  const hex4 = (c) => hex2(c >> 8) + hex2(c & 255);
  const JSON_SHORT = { 0x22: '\\"', 0x5c: "\\\\", 0x08: "\\b", 0x0c: "\\f", 0x0a: "\\n", 0x0d: "\\r", 0x09: "\\t" };

  function pyJSONString(s) {
    // json.dumps (ensure_ascii): printable ASCII as it is, the rest escaped
    let out = '"';
    for (let k = 0; k < s.length; k++) {
      const c = s.charCodeAt(k);
      if (c >= 0x20 && c <= 0x7e && c !== 0x22 && c !== 0x5c) out += s[k];
      else out += JSON_SHORT[c] !== undefined ? JSON_SHORT[c] : "\\u" + hex4(c);
    }
    return out + '"';
  }

  function byCodePoint(a, b) {
    // how Python orders str: by code point (UTF-16 order differs past U+FFFF)
    const x = Array.from(a);
    const y = Array.from(b);
    for (let k = 0; k < Math.min(x.length, y.length); k++) {
      const d = x[k].codePointAt(0) - y[k].codePointAt(0);
      if (d !== 0) return d;
    }
    return x.length - y.length;
  }

  function dumps(v) {
    if (v === null) return "null";
    if (v === true) return "true";
    if (v === false) return "false";
    if (typeof v === "bigint") return v.toString();
    if (typeof v === "number") return pyFloatRepr(v);
    if (typeof v === "string") return pyJSONString(v);
    if (Array.isArray(v)) return "[" + v.map(dumps).join(",") + "]";
    const keys = Array.from(v.keys()).sort(byCodePoint);
    return "{" + keys.map((k) => pyJSONString(k) + ":" + dumps(v.get(k))).join(",") + "}";
  }

  // str.isprintable() is false for these categories (and true for " ").
  const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}]/u;

  function pyStrRepr(s) {
    const quote = s.includes("'") && !s.includes('"') ? '"' : "'";
    let out = quote;
    for (const ch of s) {
      const c = ch.codePointAt(0);
      if (ch === quote || ch === "\\") out += "\\" + ch;
      else if (ch === "\t") out += "\\t";
      else if (ch === "\n") out += "\\n";
      else if (ch === "\r") out += "\\r";
      else if (c < 0x20 || c === 0x7f) out += "\\x" + hex2(c);
      else if (c < 0x7f || ch === " " || !UNPRINTABLE.test(ch)) out += ch;
      else if (c <= 0xff) out += "\\x" + hex2(c);
      else if (c <= 0xffff) out += "\\u" + hex4(c);
      else out += "\\U" + hex4(c >> 16) + hex4(c & 0xffff);
    }
    return out + quote;
  }

  function pyRepr(v) {
    if (v === null) return "None";
    if (v === true) return "True";
    if (v === false) return "False";
    if (typeof v === "string") return pyStrRepr(v);
    if (typeof v === "bigint") return v.toString();
    if (typeof v === "number") return pyFloatRepr(v);
    if (Array.isArray(v)) return "[" + v.map(pyRepr).join(", ") + "]";
    return "{" + Array.from(v.entries(), ([k, x]) => pyRepr(k) + ": " + pyRepr(x)).join(", ") + "}";
  }

  const pyStr = (v) => (typeof v === "string" ? v : pyRepr(v)); // str(v)

  // A value as a dict key or set member. Hashing a list or a dict raises
  // TypeError in Python, and the script stops.
  function pyKey(v) {
    if (v === null) return "N";
    if (typeof v === "string") return "s" + v;
    if (typeof v === "boolean") return v ? "n1" : "n0";
    if (typeof v === "bigint") return "n" + v.toString();
    if (typeof v === "number") return Number.isInteger(v) ? "n" + BigInt(v).toString() : "f" + pyFloatRepr(v);
    throw new Stop(`unhashable type: '${Array.isArray(v) ? "list" : "dict"}'`);
  }

  const isNumeric = (v) => typeof v === "bigint" || typeof v === "number" || typeof v === "boolean";

  function pyEq(a, b) {
    if (isNumeric(a) || isNumeric(b)) return isNumeric(a) && isNumeric(b) && pyKey(a) === pyKey(b);
    if (a === null || b === null) return a === b;
    if (typeof a === "string" || typeof b === "string") return a === b;
    if (Array.isArray(a) || Array.isArray(b)) {
      return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, k) => pyEq(x, b[k]));
    }
    if (a.size !== b.size) return false;
    for (const [k, x] of a) if (!b.has(k) || !pyEq(x, b.get(k))) return false;
    return true;
  }

  function pyType(v) {
    if (v === null) return "NoneType";
    if (typeof v === "boolean") return "bool";
    if (typeof v === "bigint") return "int";
    if (typeof v === "number") return "float";
    if (typeof v === "string") return "str";
    return Array.isArray(v) ? "list" : "dict";
  }

  function pyIter(v) {
    if (Array.isArray(v)) return v;
    if (typeof v === "string") return Array.from(v);
    if (v instanceof Map) return Array.from(v.keys());
    throw new Stop(`'${pyType(v)}' object is not iterable`);
  }

  // A dict (or set) keyed as Python keys it, keeping the first key seen.
  class PyDict {
    constructor() {
      this.m = new Map();
    }
    has(k) {
      return this.m.has(pyKey(k));
    }
    get(k) {
      const e = this.m.get(pyKey(k));
      return e === undefined ? undefined : e[1];
    }
    set(k, v) {
      const key = pyKey(k);
      const e = this.m.get(key);
      this.m.set(key, [e ? e[0] : k, v]);
    }
    add(k) {
      this.set(k, true);
    }
    get size() {
      return this.m.size;
    }
    keys() {
      return Array.from(this.m.values(), (e) => e[0]);
    }
  }

  const get = (map, key, fallback = null) => (map.has(key) ? map.get(key) : fallback);
  const isStr = (v) => typeof v === "string";
  const keySet = (map) => new Set(map.keys());
  const sameSet = (a, b) => a.size === b.size && [...a].every((x) => b.has(x));
  const minus = (a, b) => [...a].filter((x) => !b.has(x)).sort(byCodePoint); // sorted(a - b)

  // ---- bytes ---------------------------------------------------------------

  function hexBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let k = 0; k < out.length; k++) out[k] = parseInt(hex.substr(k * 2, 2), 16);
    return out;
  }

  // bytes.fromhex: pairs of hex digits, ASCII whitespace allowed between
  // pairs; null where Python raises (TypeError or ValueError).
  function pyFromHex(v) {
    if (!isStr(v)) return null;
    const out = [];
    for (let k = 0; k < v.length; ) {
      if (" \t\n\x0b\x0c\r".includes(v[k])) {
        k++;
        continue;
      }
      if (!/^[0-9a-fA-F]{2}$/.test(v.substr(k, 2))) return null;
      out.push(parseInt(v.substr(k, 2), 16));
      k += 2;
    }
    return Uint8Array.from(out);
  }

  const bytesHex = (bytes) => Array.from(bytes, hex2).join("");
  const ascii = (s) => new TextEncoder().encode(s);
  const sha256Hex = (bytes) => bytesHex(crypto().sha256(bytes));
  const concat = (...parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) {
      out.set(p, at);
      at += p.length;
    }
    return out;
  };

  // ---- signatures ------------------------------------------------------------

  const HEX64 = /^[0-9a-f]{64}$/;
  const HEX128 = /^[0-9a-f]{128}$/;
  const PQ_PUBLIC_KEY_HEX = /^[0-9a-f]{3904}$/;
  const PQ_SIGNATURE_HEX = /^[0-9a-f]{6618}$/;
  const SHA256_DIGEST = /^sha256:[0-9a-f]{64}$/;
  const HYBRID_ALGORITHM = "Ed25519+ML-DSA-65";
  const BOUND_BINDING = "pv-hybrid-envelope/2";
  const PQ_CONTEXT = ascii("pv-hybrid-envelope/1");
  const EMPTY = new Uint8Array(0);
  const ENVELOPE_FIELDS = new Set(["envelope_id", "algorithm", "signed_hash", "signature", "public_key", "key_id"]);
  const HYBRID_ENVELOPE_FIELDS = new Set([...ENVELOPE_FIELDS, "pq_public_key", "pq_key_id", "pq_signature"]);
  const BOUND_ENVELOPE_FIELDS = new Set([...HYBRID_ENVELOPE_FIELDS, "binding"]);

  // Ed25519 as PyNaCl (libsodium) checks it; ML-DSA-65 as cryptography does.
  const ed25519 = (signature, message, publicKey) =>
    signature.length === 64 && publicKey.length === 32 && crypto().ed25519Verify(signature, message, publicKey);
  const mldsa65 = (signature, message, publicKey, context) =>
    crypto().mldsa65Verify(signature, message, publicKey, context);

  const isBound = (env) => pyEq(get(env, "algorithm"), HYBRID_ALGORITHM) && env.has("binding");
  const boundMessage = (signedHash, publicKey, pqKeyId) =>
    concat(ascii(BOUND_BINDING + "\0"), hexBytes(signedHash), hexBytes(publicKey), hexBytes(pqKeyId));

  // The shape of a hybrid envelope (pq_signing.pq_shape_problem, and
  // verify_records._pq_half_problem with no pins).
  function pqShapeProblem(env) {
    if (!pyEq(get(env, "algorithm"), HYBRID_ALGORITHM)) return "is not a hybrid signature";
    if (env.has("binding")) {
      if (!pyEq(env.get("binding"), BOUND_BINDING)) {
        return `hybrid signature has an unknown binding ${pyRepr(env.get("binding"))}`;
      }
      if (!sameSet(keySet(env), BOUND_ENVELOPE_FIELDS)) return "hybrid signature has unexpected or missing fields";
    } else if (!sameSet(keySet(env), HYBRID_ENVELOPE_FIELDS)) {
      return "hybrid signature has unexpected or missing fields";
    }
    const publicKey = env.get("pq_public_key");
    if (!isStr(publicKey) || !PQ_PUBLIC_KEY_HEX.test(publicKey)) {
      return "pq_public_key is not an ML-DSA-65 public key (3,904 lowercase hex)";
    }
    const signature = env.get("pq_signature");
    if (!isStr(signature) || !PQ_SIGNATURE_HEX.test(signature)) {
      return "pq_signature is not an ML-DSA-65 signature (6,618 lowercase hex)";
    }
    if (!pyEq(env.get("pq_key_id"), sha256Hex(hexBytes(publicKey)))) {
      return "pq_key_id is not the sha256 of pq_public_key";
    }
    return null;
  }

  // ---- tools/verify_records.py, checks 1-11 ----------------------------------

  const GENESIS_HASH = "0".repeat(64);
  const DECISION_FIELDS_V01 = new Set([
    "kind", "protocol_version", "decision_id", "parent_decision", "agent_id",
    "capability", "decision", "triggered_by", "reason", "severity",
    "drift_score", "evidence", "evidence_strength", "arguments_digest",
    "outcome", "request_id", "goal", "intent", "policy_id", "approval_ref",
    "receipt_ref", "edges", "timestamp", "prev_hash", "record_hash",
  ]);
  const DECISION_FIELDS_V02 = new Set([...DECISION_FIELDS_V01, "action_digest", "dispatch_context_digest"]);
  const EXECUTION_FIELDS = new Set([
    "kind", "protocol_version", "event_id", "agent_id", "decision_ref",
    "status", "detail", "edges", "timestamp", "prev_hash", "record_hash",
  ]);
  const EXECUTION_OPTIONAL_FIELDS = new Set(["response_digest"]);
  const DECISION_ENUM = ["allow", "block", "require_approval"]; // sorted
  const STATUS_ENUM = ["error", "indeterminate", "ok", "refused"]; // sorted

  function computeHash(record) {
    const payload = new Map([...record].filter(([k]) => k !== "record_hash"));
    return sha256Hex(ascii(dumps(payload)));
  }

  function checkRecord(state, rec, lineno) {
    const { failures } = state;
    const pv = get(rec, "protocol_version");
    const kind = get(rec, "kind", "decision");
    let expected;
    if (pyEq(kind, "decision")) {
      if (pyEq(pv, "drp/0.1")) expected = DECISION_FIELDS_V01;
      else if (pyEq(pv, "drp/0.2")) expected = DECISION_FIELDS_V02;
      else {
        failures.push(`line ${lineno}: protocol_version ${pyRepr(pv)} is not drp/0.1 or drp/0.2`);
        expected = DECISION_FIELDS_V01;
      }
    } else if (pyEq(kind, "execution")) {
      const fields = keySet(rec);
      const unknown = minus(fields, EXECUTION_FIELDS).filter((f) => !EXECUTION_OPTIONAL_FIELDS.has(f));
      const missing = minus(EXECUTION_FIELDS, fields);
      if (!pyEq(pv, "drp/0.1")) failures.push(`line ${lineno}: protocol_version ${pyRepr(pv)} is not drp/0.1`);
      if (unknown.length) failures.push(`line ${lineno}: unknown field(s) ${pyRepr(unknown)}`);
      if (missing.length) {
        failures.push(`line ${lineno}: missing field(s) ${pyRepr(missing)}`);
        return;
      }
      const digest = get(rec, "response_digest");
      if (digest !== null && !SHA256_DIGEST.test(pyStr(digest))) {
        failures.push(`line ${lineno}: response_digest is not sha256:<64 hex>`);
      }
      expected = fields;
    } else {
      failures.push(`line ${lineno}: unknown kind ${pyRepr(kind)}`);
      return;
    }

    const fields = keySet(rec);
    const unknown = minus(fields, expected);
    const missing = minus(expected, fields);
    if (unknown.length) failures.push(`line ${lineno}: unknown field(s) ${pyRepr(unknown)}`);
    if (missing.length) {
      failures.push(`line ${lineno}: missing field(s) ${pyRepr(missing)}`);
      return;
    }
    const isDecision = pyEq(kind, "decision");
    if (isDecision && pyEq(pv, "drp/0.2")) {
      for (const label of ["action_digest", "dispatch_context_digest"]) {
        const digest = get(rec, label);
        if (!isStr(digest) || !SHA256_DIGEST.test(digest)) failures.push(`line ${lineno}: ${label} must be sha256:<64 hex>`);
      }
    }
    const stored = get(rec, "record_hash", "");
    const prev = get(rec, "prev_hash", "");
    for (const [label, value] of [["record_hash", stored], ["prev_hash", prev]]) {
      if (!isStr(value) || !HEX64.test(value)) failures.push(`line ${lineno}: ${label} is not 64 lowercase hex`);
    }
    const computed = computeHash(rec);
    if (!pyEq(stored, computed)) {
      // stored[:12]: a str or a list slices; anything else stops the script
      let head;
      if (isStr(stored)) head = Array.from(stored).slice(0, 12).join("");
      else if (Array.isArray(stored)) head = pyRepr(stored.slice(0, 12));
      else throw new Stop(`'${pyType(stored)}' object is not subscriptable`);
      failures.push(`line ${lineno}: record_hash mismatch (stored ${head}.., computed ${computed.slice(0, 12)}..)`);
    }
    if (isDecision) decision(state, rec, lineno, stored, prev);
    else execution(state, rec, lineno, stored, prev);
  }

  function decision(state, rec, lineno, stored, prev) {
    const { failures, decisions, chains, anchored } = state;
    if (isStr(stored) && HEX64.test(stored)) state.decisionHashes.add(stored);
    const rid = get(rec, "decision_id", `<line ${lineno}>`);
    const agent = get(rec, "agent_id", "<missing>");
    const verdict = get(rec, "decision");
    pyKey(verdict); // `not in DECISION_ENUM` hashes it
    if (!(isStr(verdict) && DECISION_ENUM.includes(verdict))) {
      failures.push(`line ${lineno} [${pyStr(rid)}]: decision ${pyRepr(verdict)} not in ${pyRepr(DECISION_ENUM)}`);
    }
    if (decisions.has(rid)) {
      failures.push(`line ${lineno} [${pyStr(rid)}]: duplicate decision_id (references bind to the first occurrence)`);
      return;
    }
    if (chains.has(agent)) {
      if (!pyEq(prev, chains.get(agent))) failures.push(`line ${lineno} [${pyStr(rid)}]: chain break for agent ${pyRepr(agent)}`);
    } else if (!pyEq(prev, GENESIS_HASH)) {
      anchored.set(agent, prev); // drp/0.1 anchor rule
    }
    chains.set(agent, stored);

    const parent = get(rec, "parent_decision");
    const follows = pyIter(get(rec, "edges", [])).filter(
      (e) => e instanceof Map && pyEq(get(e, "type"), "follows"),
    );
    if (parent === null) {
      if (follows.length) failures.push(`line ${lineno} [${pyStr(rid)}]: follows edge present but parent_decision is null`);
    } else {
      const info = decisions.get(parent);
      if (info === undefined) {
        failures.push(`line ${lineno} [${pyStr(rid)}]: parent_decision ${pyRepr(parent)} does not reference an earlier decision`);
      } else {
        if (!pyEq(info.agent, agent)) {
          failures.push(
            `line ${lineno} [${pyStr(rid)}]: parent_decision ${pyRepr(parent)} belongs to agent ${pyRepr(info.agent)}, not ${pyRepr(agent)}`,
          );
        }
        if (!pyEq(info.hash, prev)) {
          failures.push(`line ${lineno} [${pyStr(rid)}]: parent is not the immediate prior decision (prev_hash != parent record_hash)`);
        }
      }
      if (follows.length !== 1 || !pyEq(get(follows[0], "target"), parent)) {
        failures.push(`line ${lineno} [${pyStr(rid)}]: exactly one follows edge targeting parent_decision is required`);
      }
    }
    decisions.set(rid, { hash: stored, decision: verdict, agent });
  }

  function execution(state, rec, lineno, stored, prev) {
    const { failures, decisions, eventIds, executed } = state;
    if (isStr(stored) && HEX64.test(stored)) state.executionHashes.add(stored);
    const eid = get(rec, "event_id", `<line ${lineno}>`);
    const dref = get(rec, "decision_ref");
    if (eventIds.has(eid)) failures.push(`line ${lineno} [${pyStr(eid)}]: duplicate event_id`);
    eventIds.add(eid);
    const status = get(rec, "status");
    pyKey(status); // `not in STATUS_ENUM` hashes it
    if (!(isStr(status) && STATUS_ENUM.includes(status))) {
      failures.push(`line ${lineno} [${pyStr(eid)}]: status ${pyRepr(status)} not in ${pyRepr(STATUS_ENUM)}`);
    }
    if (!decisions.has(dref)) {
      failures.push(`line ${lineno} [${pyStr(eid)}]: execution references unknown/later decision ${pyStr(dref)}`);
    } else {
      const info = decisions.get(dref);
      if (!pyEq(prev, info.hash)) failures.push(`line ${lineno} [${pyStr(eid)}]: anchor mismatch \u2014 prev_hash != decision record_hash`);
      if (!pyEq(get(rec, "agent_id"), info.agent)) {
        failures.push(
          `line ${lineno} [${pyStr(eid)}]: execution agent_id ${pyRepr(get(rec, "agent_id"))} != decision agent ${pyRepr(info.agent)}`,
        );
      }
      if (executed.has(dref)) failures.push(`line ${lineno} [${pyStr(eid)}]: duplicate execution event for decision ${pyStr(dref)}`);
      executed.add(dref);
      if (pyEq(info.decision, "block") && pyEq(status, "ok")) {
        failures.push(
          `line ${lineno} [${pyStr(eid)}]: ENFORCEMENT DIVERGENCE \u2014 decision ${pyStr(dref)} was BLOCK but execution status is ok`,
        );
      }
    }
    for (const edge of pyIter(get(rec, "edges", []))) {
      if (edge instanceof Map && pyEq(get(edge, "type"), "resulted_in") && !pyEq(get(edge, "target"), dref)) {
        failures.push(`line ${lineno} [${pyStr(eid)}]: resulted_in edge target != decision_ref`);
      }
    }
  }

  // verify_records._bound_signature: both halves over one bound message.
  function boundSignature(env, coveredHash, trusted, pins) {
    const shape = pqShapeProblem(env);
    if (shape) return shape;
    const signedHash = get(env, "signed_hash");
    if (!pyEq(signedHash, coveredHash) || !HEX64.test(pyStr(signedHash))) return "signature covers a different hash";
    const publicKey = get(env, "public_key");
    const signature = get(env, "signature");
    if (!isStr(publicKey) || !HEX64.test(publicKey)) return "signature public_key is not 64 lowercase hex";
    if (!isStr(signature) || !HEX128.test(signature)) return "signature is not 128 lowercase hex";
    if (!trusted.has(publicKey)) return `is signed by untrusted key ${publicKey}`;
    const keyId = env.get("pq_key_id");
    if (pins.size && !pins.has(keyId)) return `is co-signed by untrusted ML-DSA key ${keyId}`;
    const message = boundMessage(signedHash, publicKey, keyId);
    if (!ed25519(hexBytes(signature), message, hexBytes(publicKey))) {
      return "has an invalid Ed25519 signature over the bound message";
    }
    if (!mldsa65(hexBytes(env.get("pq_signature")), message, hexBytes(env.get("pq_public_key")), EMPTY)) {
      return "has an invalid ML-DSA-65 signature over the bound message";
    }
    return null;
  }

  function verifyEnvelopes(input, trusted, decisionHashes, executionHashes, requireExecutions) {
    const failures = [];
    const stats = { checked: 0, valid: 0, hybrid: 0, missing: 0, invalid: 0, untrusted: 0, unexpected: 0 };
    const seen = new Set();
    const ids = new Set();
    const known = new Set([...decisionHashes, ...executionHashes]);
    lines(input).forEach((raw, index) => {
      const lineno = index + 1;
      const line = pyStrip(raw);
      if (!line) return;
      stats.checked++;
      const fail = (why, counter = "invalid") => {
        failures.push(`envelopes line ${lineno}: ${why}`);
        stats[counter]++;
      };
      let env;
      try {
        env = parseJSON(line);
      } catch (exc) {
        if (!(exc instanceof JSONError)) throw exc;
        fail(`invalid JSON (${exc.message})`);
        return;
      }
      if (!(env instanceof Map)) {
        fail("expected a JSON object");
        return;
      }
      const hybrid = isBound(env);
      const fields = hybrid ? BOUND_ENVELOPE_FIELDS : ENVELOPE_FIELDS;
      const unknown = minus(keySet(env), fields);
      const missing = minus(fields, keySet(env));
      if (unknown.length) failures.push(`envelopes line ${lineno}: unknown field(s) ${pyRepr(unknown)}`);
      if (missing.length) {
        fail(`missing field(s) ${pyRepr(missing)}`);
        return;
      }
      const id = env.get("envelope_id");
      if (!isStr(id) || !id) fail("invalid envelope_id");
      else if (ids.has(id)) fail(`duplicate envelope_id ${pyRepr(id)}`);
      else ids.add(id);
      if (!pyEq(env.get("algorithm"), "Ed25519") && !hybrid) {
        fail(`unsupported algorithm ${pyRepr(env.get("algorithm"))}`);
        return;
      }
      const signedHash = env.get("signed_hash");
      if (!isStr(signedHash) || !HEX64.test(signedHash)) {
        fail("signed_hash is not 64 lowercase hex");
        return;
      }
      if (seen.has(signedHash)) {
        fail(`duplicate envelope for decision hash ${signedHash}`);
        return;
      }
      seen.add(signedHash);
      if (!known.has(signedHash)) {
        fail(`envelope references unknown decision hash ${signedHash}`, "unexpected");
        return;
      }
      const publicKey = env.get("public_key");
      const signature = env.get("signature");
      if (!isStr(publicKey) || !HEX64.test(publicKey)) {
        fail("public_key is not 64 lowercase hex");
        return;
      }
      if (!isStr(signature) || !HEX128.test(signature)) {
        fail("signature is not 128 lowercase hex");
        return;
      }
      const keyId = env.get("key_id");
      if (keyId !== null && !isStr(keyId)) {
        fail("key_id must be a string or null");
        return;
      }
      if (!trusted.has(publicKey)) {
        fail(`untrusted public key ${publicKey}`, "untrusted");
        return;
      }
      if (hybrid) {
        const problem = boundSignature(env, signedHash, trusted, new Set());
        if (problem) fail(problem);
        else {
          stats.valid++;
          stats.hybrid++;
        }
        return;
      }
      if (ed25519(hexBytes(signature), ascii(signedHash), hexBytes(publicKey))) stats.valid++;
      else fail("invalid Ed25519 signature");
    });
    const missingDecisions = [...decisionHashes].filter((h) => !seen.has(h)).sort();
    const missingExecutions = requireExecutions ? [...executionHashes].filter((h) => !seen.has(h)).sort() : [];
    stats.missing = missingDecisions.length + missingExecutions.length;
    for (const h of missingDecisions) failures.push(`missing envelope for decision hash ${h}`);
    for (const h of missingExecutions) failures.push(`missing envelope for execution hash ${h}`);
    return { failures, stats };
  }

  // A records file, its envelopes and trusted keys, as
  //   verify_records.py RECORDS --envelopes ENVELOPES --trusted-key KEY ...
  // checks them. `output` is what the script prints, `stopped` why it would
  // stop with a traceback (verdict FAIL), or null.
  function verifyLedger({ records, envelopes = null, trustedKeys = [], allowUnsignedExecutions = false }) {
    const printed = [];
    try {
      return ledger(records, envelopes, trustedKeys, allowUnsignedExecutions, printed);
    } catch (exc) {
      const why = exc instanceof Stop ? exc.message : `this page could not check it: ${exc.message}`;
      return {
        verdict: "FAIL",
        stopped: why,
        failures: [],
        counts: null,
        output: printed.map((l) => l + "\n").join(""),
      };
    }
  }

  function ledger(records, envelopes, trustedKeys, allowUnsignedExecutions, printed) {
    for (const key of trustedKeys) {
      if (!isStr(key) || !HEX64.test(key)) throw new Stop("trusted keys must be 64 lowercase hexadecimal characters");
    }
    const state = {
      failures: [],
      chains: new PyDict(),
      anchored: new PyDict(),
      decisions: new PyDict(),
      decisionHashes: new Set(),
      executionHashes: new Set(),
      eventIds: new PyDict(),
      executed: new PyDict(),
    };
    let total = 0;
    lines(records).forEach((raw, index) => {
      const lineno = index + 1;
      const line = pyStrip(raw);
      if (!line) return;
      total++;
      let rec;
      try {
        rec = parseJSON(line);
      } catch (exc) {
        if (!(exc instanceof JSONError)) throw exc;
        state.failures.push(`line ${lineno}: invalid JSON (${exc.message})`);
        return;
      }
      if (!(rec instanceof Map)) {
        state.failures.push(`line ${lineno}: expected a JSON object`);
        return;
      }
      checkRecord(state, rec, lineno);
    });

    let stats = null;
    const trusted = new Set(trustedKeys);
    if (envelopes !== null) {
      if (!trusted.size) state.failures.push("signature verification requires at least one trusted key");
      else {
        const checked = verifyEnvelopes(envelopes, trusted, state.decisionHashes, state.executionHashes, !allowUnsignedExecutions);
        state.failures.push(...checked.failures);
        stats = checked.stats;
      }
    }
    if (total === 0) state.failures.push("export contains no records");

    const { failures } = state;
    const verdict = failures.length ? "FAIL" : "PASS";
    const counts = {
      records: total,
      agents: state.chains.size,
      anchored: state.anchored.keys(),
      decisions: state.decisions.size,
      executions: state.executed.size,
      envelopes: stats,
      trusted_keys: trusted.size,
    };
    // print() line by line: a line Python cannot encode stops the script
    const print = (line) => {
      if (loneSurrogate(line)) {
        throw new Stop("UnicodeEncodeError: the output holds a lone surrogate, which UTF-8 cannot encode");
      }
      printed.push(line);
    };
    print(`records checked : ${total}`);
    print(`agents          : ${counts.agents}`);
    if (counts.anchored.length && !counts.anchored.every(isStr)) {
      throw new Stop("TypeError: an anchored agent_id is not a string, and sorted()/join() stop on it");
    }
    counts.anchored.sort(byCodePoint);
    print(`anchored agents : ${counts.anchored.length}` + (counts.anchored.length ? ` (${counts.anchored.join(", ")})` : ""));
    print(`decisions       : ${counts.decisions}`);
    print(`executions      : ${counts.executions}`);
    if (stats) {
      print(`envelopes checked: ${stats.checked}`);
      print(`trusted keys    : ${trusted.size}`);
      print(`valid envelopes : ${stats.valid}`);
      print(`hybrid envelopes: ${stats.hybrid}`);
      print(`missing envelopes: ${stats.missing}`);
      print(`invalid envelopes: ${stats.invalid}`);
      print(`untrusted keys  : ${stats.untrusted}`);
      print(`unexpected envs : ${stats.unexpected}`);
      print(
        "origin          : verified against trusted key(s)" +
          (stats.hybrid
            ? `; ${stats.hybrid} of ${stats.checked} record envelopes ${HYBRID_ALGORITHM} bound, both halves verified, ` +
              "ML-DSA key NOT PINNED (supply --trusted-pq-key-id)"
            : "; record envelopes Ed25519 only"),
      );
    } else {
      print("origin          : NOT VERIFIED -- no envelopes and trusted key supplied; a history rewritten and rehashed end to end passes");
    }
    print(
      "completeness    : NOT VERIFIED -- no --checkpoint supplied; records removed from the end of a chain, " +
        "whole agents and execution events can be missing",
    );
    print(`failures        : ${failures.length}`);
    for (const f of failures) print(`  FAIL ${f}`);
    print(`VERDICT: ${verdict}`);
    return { verdict, stopped: null, failures, counts, output: printed.map((l) => l + "\n").join("") };
  }

  // ---- signatures as agent_dna.checkpoint.envelope_problem checks them -------

  function boundProblem(env, signedHash, trustedKeys, pins) {
    // agent_dna.pq_signing.bound_problem
    const shape = pqShapeProblem(env);
    if (shape) return shape;
    if (!pyEq(get(env, "signed_hash"), signedHash)) return "signature covers a different hash";
    const publicKey = env.get("public_key");
    if (!isStr(publicKey) || !HEX64.test(publicKey)) return "public_key is not an Ed25519 public key (64 lowercase hex)";
    if (!trustedKeys.has(publicKey)) return `is signed by untrusted key ${publicKey}`;
    const keyId = env.get("pq_key_id");
    if (pins.size && !pins.has(keyId)) return `is co-signed by untrusted ML-DSA key ${keyId}`;
    const message = boundMessage(signedHash, publicKey, keyId);
    const classical = pyFromHex(env.get("signature"));
    if (classical === null) return "has an invalid Ed25519 signature";
    if (!ed25519(classical, message, hexBytes(publicKey))) return "has an invalid Ed25519 signature over the bound message";
    if (!mldsa65(hexBytes(env.get("pq_signature")), message, hexBytes(env.get("pq_public_key")), EMPTY)) {
      return "has an invalid ML-DSA-65 signature over the bound message";
    }
    return null;
  }

  function ed25519HalfProblem(env, signedHash, trustedKeys) {
    // agent_dna.checkpoint._ed25519_half_problem
    if (!pyEq(get(env, "signed_hash"), signedHash)) return "signature covers a different hash";
    const publicKey = get(env, "public_key");
    const signature = get(env, "signature");
    if (!isStr(publicKey) || !isStr(signature)) return "signature is malformed";
    if (!trustedKeys.has(publicKey)) return `is signed by untrusted key ${publicKey}`;
    const raw = pyFromHex(signature);
    if (raw === null || !ed25519(raw, ascii(signedHash), hexBytes(publicKey))) return "has an invalid Ed25519 signature";
    return null;
  }

  function pqHalfProblem(env, signedHash, pins) {
    // agent_dna.pq_signing.pq_half_problem (a parallel envelope)
    if (isBound(env)) return "is a bound hybrid signature; check it with bound_problem";
    const shape = pqShapeProblem(env);
    if (shape) return shape;
    const keyId = env.get("pq_key_id");
    if (!pins.has(keyId)) return `is co-signed by untrusted ML-DSA key ${keyId}`;
    const valid = mldsa65(hexBytes(env.get("pq_signature")), ascii(signedHash), hexBytes(env.get("pq_public_key")), PQ_CONTEXT);
    return valid ? null : "has an invalid ML-DSA-65 signature";
  }

  function envelopeProblem(env, signedHash, trustedKeys, pins) {
    if (!(env instanceof Map)) return "is unsigned";
    if (isBound(env)) return boundProblem(env, signedHash, trustedKeys, pins);
    const algorithm = get(env, "algorithm");
    if (pyEq(algorithm, "Ed25519")) {
      if (pins.size) {
        return `is signed with Ed25519 only; a pinned ML-DSA key requires a hybrid ${HYBRID_ALGORITHM} signature`;
      }
    } else if (pyEq(algorithm, HYBRID_ALGORITHM)) {
      const shape = pqShapeProblem(env);
      if (shape) return shape;
    } else {
      return "has an unsupported signature algorithm";
    }
    const problem = ed25519HalfProblem(env, signedHash, trustedKeys);
    if (problem !== null || !pyEq(algorithm, HYBRID_ALGORITHM) || !pins.size) return problem;
    return pqHalfProblem(env, env.get("signed_hash"), pins);
  }

  // ---- allowlists (agent_dna.mcp_control.allowlist) ---------------------------

  const SPEC = "pv-mcp-allowlist/0.1";
  const TRUST_SPEC = "pv-mcp-trust/0.1";
  const FIELDS = new Set(["spec", "allowlist_id", "revision", "issuer", "issued_at", "expires_at", "servers", "signature"]);
  const SERVER_FIELDS = new Set(["name", "version", "artifact", "digest", "entries", "command", "approved_by", "approved_at"]);
  const ARTIFACT_TOKEN = "{artifact}";
  const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,39}$/;
  const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,99}$/;
  const MAX_SERVERS = 500;
  const MAX_ARGS = 64;
  const CLOCK_SKEW = 300;

  const pyText = (v, limit = 200) => isStr(v) && cpLen(v) > 0 && cpLen(v) <= limit && !v.includes("\0");

  const ND = /\p{Nd}/u;
  function digitValue(ch) {
    // int() of one Unicode decimal digit; Nd runs are 0-9, ten at a time
    let c = ch.codePointAt(0);
    if (c < 128) return c - 48;
    let start = c;
    while (ND.test(String.fromCodePoint(start - 1))) start--;
    return (c - start) % 10;
  }
  const digits = (text) => Array.from(text.trim()).reduce((n, ch) => n * 10 + digitValue(ch), 0);

  function daysFromCivil(y, m, d) {
    y -= m <= 2 ? 1 : 0;
    const era = Math.floor(y / 400);
    const yoe = y - era * 400;
    const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
    return era * 146097 + yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy - 719468;
  }

  function civilFromDays(z) {
    z += 719468;
    const era = Math.floor(z / 146097);
    const doe = z - era * 146097;
    const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
    const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
    const mp = Math.floor((5 * doy + 2) / 153);
    const m = mp < 10 ? mp + 3 : mp - 9;
    return [yoe + era * 400 + (m <= 2 ? 1 : 0), m, doy - Math.floor((153 * mp + 2) / 5) + 1];
  }

  const leap = (y) => (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const MONTH_DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

  // datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ") as UTC seconds, or null
  // where parse_time gives None. \d there is any Unicode digit, the match
  // ignores case, and day " 7" (a space, then a digit) is a day.
  const STRPTIME = new RegExp(
    "^(\\p{Nd}{4})-(1[0-2]|0[1-9]|[1-9])-(3[01]|[12]\\p{Nd}|0[1-9]|[1-9]| [1-9])[Tt]" +
      "(2[0-3]|[01]\\p{Nd}|\\p{Nd}):([0-5]\\p{Nd}|\\p{Nd}):(6[01]|[0-5]\\p{Nd}|\\p{Nd})[Zz]$",
    "u",
  );
  function parseTime(value) {
    if (!isStr(value)) return null;
    const match = STRPTIME.exec(value);
    if (!match) return null;
    const [y, m, d, H, M, S] = match.slice(1).map(digits);
    const last = m === 2 && leap(y) ? 29 : MONTH_DAYS[m - 1];
    if (y < 1 || d > last || S > 59) return null;
    return daysFromCivil(y, m, d) * 86400 + H * 3600 + M * 60 + S;
  }

  function utcText(seconds) {
    const days = Math.floor(seconds / 86400);
    const rest = seconds - days * 86400;
    const [y, m, d] = civilFromDays(days);
    const two = (n) => String(n).padStart(2, "0");
    const year = String(y).padStart(4, "0");
    return `${year}-${two(m)}-${two(d)}T${two(Math.floor(rest / 3600))}:${two(Math.floor(rest / 60) % 60)}:${two(rest % 60)}Z`;
  }

  // Two times as strftime("%Y-...") writes them on two platforms: years
  // before 1000 are "1" in glibc's %Y and "0001" in macOS's (and in Pythons
  // that pad it themselves), so the year's leading zeros do not count.
  const sameWhen = (a, b) => isStr(a) && isStr(b) && a.replace(/^0+(?=\d+-)/, "") === b.replace(/^0+(?=\d+-)/, "");

  function normpath(path) {
    // posixpath.normpath
    if (path === "") return ".";
    const initial = path.startsWith("/") ? (path.startsWith("//") && !path.startsWith("///") ? "//" : "/") : "";
    const comps = [];
    for (const comp of path.split("/")) {
      if (comp === "" || comp === ".") continue;
      if (comp !== ".." || (!initial && !comps.length) || (comps.length && comps[comps.length - 1] === "..")) comps.push(comp);
      else if (comps.length) comps.pop();
    }
    return initial + comps.join("/") || ".";
  }

  function artifactProblem(artifact) {
    if (!pyText(artifact, 4096) || !artifact.startsWith("/")) return "artifact must be an absolute path";
    if (normpath(artifact) !== artifact.replace(/\/+$/, "") || `${artifact}/`.includes("/../")) {
      return "artifact must be a plain absolute path (no '..' or '.')";
    }
    return null;
  }

  function commandProblem(command) {
    if (!Array.isArray(command) || !(command.length > 0 && command.length <= MAX_ARGS)) {
      return `command must be a list of 1 to ${MAX_ARGS} strings`;
    }
    if (!command.every((arg) => pyText(arg, 4096))) return "every command argument must be a non-empty string";
    if (!command.some((arg) => arg.includes(ARTIFACT_TOKEN))) return `the command must run something from ${ARTIFACT_TOKEN}`;
    const program = command[0];
    if (!(program.startsWith(`${ARTIFACT_TOKEN}/`) || program.startsWith("/"))) {
      return (
        `the command's program ${pyRepr(program)} must be a full path (in ${ARTIFACT_TOKEN} or e.g. ` +
        "/usr/bin/python3): a bare name would be looked up on the developer's PATH"
      );
    }
    return null;
  }

  function serverProblem(entry) {
    if (!(entry instanceof Map)) return "a server entry must be an object";
    if (!sameSet(keySet(entry), SERVER_FIELDS)) {
      const unknown = minus(keySet(entry), SERVER_FIELDS);
      const missing = minus(SERVER_FIELDS, keySet(entry));
      return `server entry fields: unknown ${pyRepr(unknown)}, missing ${pyRepr(missing)}`;
    }
    const name = entry.get("name");
    if (!isStr(name) || !NAME_RE.test(name)) return `server name ${pyRepr(name)} is not a pv wrap name`;
    if (!pyText(entry.get("version"), 100)) return `${name}: version must be a short string`;
    const artifact = artifactProblem(entry.get("artifact"));
    if (artifact) return `${name}: ${artifact}`;
    const digest = entry.get("digest");
    if (!isStr(digest) || !SHA256_DIGEST.test(digest)) return `${name}: digest must be sha256:<64 hex>`;
    const entries = entry.get("entries");
    if (typeof entries !== "bigint" || entries < 1n) return `${name}: entries must be a positive integer`;
    const command = commandProblem(entry.get("command"));
    if (command) return `${name}: ${command}`;
    if (!pyText(entry.get("approved_by"))) return `${name}: approved_by must name who approved it`;
    if (parseTime(entry.get("approved_at")) === null) {
      return `${name}: approved_at must be a UTC time like 2026-12-07T10:00:00Z`;
    }
    return null;
  }

  function allowlistProblem(doc) {
    if (!(doc instanceof Map)) return "an allowlist must be a JSON object";
    const unknown = minus(keySet(doc), FIELDS);
    const missing = minus(FIELDS, keySet(doc));
    if (unknown.length || missing.length) return `allowlist fields: unknown ${pyRepr(unknown)}, missing ${pyRepr(missing)}`;
    if (!pyEq(doc.get("spec"), SPEC)) return `spec must be ${SPEC}`;
    const id = doc.get("allowlist_id");
    if (!isStr(id) || !ID_RE.test(id)) return "allowlist_id must be 1-100 of A-Z a-z 0-9 . _ : / @ -";
    const revision = doc.get("revision");
    if (typeof revision !== "bigint" || revision < 0n) return "revision must be a non-negative integer";
    if (!pyText(doc.get("issuer"))) return "issuer must name who signs the list";
    const servers = doc.get("servers");
    if (!Array.isArray(servers) || servers.length > MAX_SERVERS) return `servers must be a list of at most ${MAX_SERVERS}`;
    const names = new Set();
    for (const entry of servers) {
      const problem = serverProblem(entry);
      if (problem) return problem;
      if (names.has(entry.get("name"))) return `server ${entry.get("name")} is listed twice`;
      names.add(entry.get("name"));
    }
    const issued = parseTime(doc.get("issued_at"));
    const expires = parseTime(doc.get("expires_at"));
    if (issued === null || expires === null) return "issued_at and expires_at must be UTC times like 2026-12-07T10:00:00Z";
    if (expires <= issued) return "expires_at must be after issued_at";
    return null;
  }

  const contentHash = (doc) => sha256Hex(ascii(dumps(new Map([...doc].filter(([k]) => k !== "signature")))));

  // A whole JSON file as json.loads(bytes) reads it, but strictly: no
  // repeated keys and no NaN (Python's plain json.loads takes both).
  function readJSON(input) {
    let s = text(input);
    if (s.charCodeAt(0) === 0xfeff) s = s.slice(1); // utf-8-sig
    return parseJSON(s);
  }

  function parseTrust(doc) {
    if (!(doc instanceof Map) || !sameSet(keySet(doc), new Set(["spec", "issuers"]))) {
      throw new Error('a trust file is {"spec": ..., "issuers": [...]}');
    }
    if (!pyEq(doc.get("spec"), TRUST_SPEC)) throw new Error(`trust file spec must be ${TRUST_SPEC}`);
    const issuers = doc.get("issuers");
    if (!Array.isArray(issuers) || !issuers.length) throw new Error("a trust file names at least one issuer");
    return issuers.map((item) => {
      if (
        !(item instanceof Map) || !item.has("issuer") || !item.has("public_key") ||
        [...item.keys()].some((k) => !["issuer", "public_key", "pq_key_id"].includes(k))
      ) {
        throw new Error("each issuer has issuer, public_key and pq_key_id");
      }
      const key = item.get("public_key");
      if (!pyText(item.get("issuer")) || !isStr(key) || !HEX64.test(key)) {
        throw new Error("an issuer's public_key is 64 lowercase hex");
      }
      let pq = get(item, "pq_key_id");
      if (pq !== null) {
        if (!isStr(pq) || !/^[0-9a-fA-F]{64}$/.test(pq)) throw new Error("an issuer's pq_key_id is 64 hex characters");
        pq = pq.toLowerCase();
      }
      return { issuer: item.get("issuer"), public_key: key, pq_key_id: pq };
    });
  }

  // allowlist.check(doc, trust, now=moment): {ok, code, problem, content_hash}
  function checkAllowlist(doc, trust, moment) {
    const result = (ok, code, problem, digest = null) => ({ ok, code, problem, content_hash: digest });
    const invalid = allowlistProblem(doc);
    if (invalid) return result(false, "MCP_ALLOWLIST_INVALID", invalid);
    const digest = contentHash(doc);
    const envelope = doc.get("signature");
    const byKey = new Map(trust.map((issuer) => [issuer.public_key, issuer])); // the last one wins
    const signerKey = envelope instanceof Map ? get(envelope, "public_key") : null;
    const issuer = isStr(signerKey) ? byKey.get(signerKey) : undefined;
    if (!issuer) return result(false, "MCP_ALLOWLIST_SIGNATURE", "not signed by a trusted issuer", digest);
    const pins = new Set(issuer.pq_key_id ? [issuer.pq_key_id] : []);
    const problem = envelopeProblem(envelope, digest, new Set([issuer.public_key]), pins);
    if (problem !== null) return result(false, "MCP_ALLOWLIST_SIGNATURE", problem, digest);
    if (doc.get("issuer") !== issuer.issuer) {
      return result(false, "MCP_ALLOWLIST_SIGNATURE", `names ${doc.get("issuer")} as issuer but is signed by ${issuer.issuer}'s key`, digest);
    }
    const issued = parseTime(doc.get("issued_at"));
    const expires = parseTime(doc.get("expires_at"));
    if (issued > moment + CLOCK_SKEW) {
      return result(false, "MCP_ALLOWLIST_NOT_YET_VALID", `issued in the future (${doc.get("issued_at")})`, digest);
    }
    if (moment >= expires) return result(false, "MCP_ALLOWLIST_EXPIRED", `expired at ${doc.get("expires_at")}`, digest);
    return result(true, "MCP_ALLOWLIST_OK", "", digest);
  }

  // ---- launches, as pv mcp report reads them from a ledger ------------------

  const LAUNCH_PREFIX = "mcp-launch.";
  const TOOL_PREFIX = "mcp.";
  // \S and . as Python's re reads them in a str pattern
  const NOT_SPACE = "[^\\t\\n\\x0b\\x0c\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]";
  const LIST_FACT = new RegExp(
    `^(${NOT_SPACE}+) revision (${NOT_SPACE}+) sha256:([0-9a-f]{64}) by ([^\\n]*), expires (${NOT_SPACE}+)$`,
    "u",
  );
  const CSV_COLUMNS = [
    ["when_utc", "at"], ["server", "server"], ["decision", "decision"], ["code", "code"],
    ["ledger_file", "ledger_file"], ["ledger_line", "ledger_line"], ["record_hash", "record_hash"],
    ["decision_id", "decision_id"], ["allowlist_hash", "allowlist_hash"], ["allowlist_file", "allowlist_file"],
    ["approved_digest", "approved_digest"], ["found_digest", "found_digest"], ["device", "device"],
  ];

  function recordKind(record) {
    if (pyEq(get(record, "kind"), "execution")) return "execution";
    const capability = get(record, "capability");
    if (!pyEq(get(record, "kind", "decision"), "decision") || !isStr(capability)) return "other";
    if (capability.startsWith(LAUNCH_PREFIX)) return "launch";
    return capability.startsWith(TOOL_PREFIX) ? "tool" : "other";
  }

  function toolName(record) {
    const parts = pyStr(get(record, "capability")).split(".");
    return parts.length >= 3 ? parts.slice(2).join(".") : parts[parts.length - 1];
  }

  const truthy = (v) =>
    !(v === null || v === false || v === 0n || v === 0 || v === "" ||
      (Array.isArray(v) && !v.length) || (v instanceof Map && !v.size));

  function evidenceFacts(record) {
    // {item["name"]: item["summary"] for item in record.get("evidence") or []
    //  if isinstance(item, dict) and isinstance(item.get("summary"), str)}
    const items = get(record, "evidence");
    const facts = new PyDict();
    for (const item of truthy(items) ? pyIter(items) : []) {
      if (!(item instanceof Map) || !isStr(get(item, "summary"))) continue;
      if (!item.has("name")) throw new Stop("KeyError: an evidence item has a summary but no name");
      facts.set(item.get("name"), item.get("summary"));
    }
    return { get: (name) => (facts.has(name) ? facts.get(name) : null) };
  }

  function pyFloatFromString(value) {
    // float(str): Unicode digits and spaces first become ASCII, ASCII
    // whitespace is stripped, "_" may only sit between digits
    let t = "";
    for (const ch of value) {
      const c = ch.codePointAt(0);
      if (c < 128) t += ch;
      else if (PY_SPACE.has(c)) t += " ";
      else if (ND.test(ch)) t += String(digitValue(ch));
      else return null;
    }
    t = t.replace(/^[ \t\n\x0b\x0c\r]+|[ \t\n\x0b\x0c\r]+$/g, "");
    if (t.includes("_")) {
      if (/(^|[^0-9])_|_($|[^0-9])/.test(t)) return null;
      t = t.replace(/_/g, "");
    }
    const special = /^([+-]?)(inf|infinity|nan)$/i.exec(t);
    if (special) return special[2].toLowerCase() === "nan" ? NaN : special[1] === "-" ? -Infinity : Infinity;
    if (!/^[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][+-]?[0-9]+)?$/.test(t)) return null;
    return Number(t);
  }

  function pyFloat(v) {
    // float(v), or null where it raises
    if (typeof v === "boolean") return v ? 1 : 0;
    if (typeof v === "number") return v;
    if (typeof v === "bigint") {
      const n = Number(v);
      return Number.isFinite(n) ? n : null;
    }
    return isStr(v) ? pyFloatFromString(v) : null;
  }

  function roundHalfEven(x) {
    const f = Math.floor(x);
    const diff = x - f;
    if (diff !== 0.5) return diff > 0.5 ? f + 1 : f;
    return f % 2 === 0 ? f : f + 1;
  }

  function wholeSeconds(v) {
    // the seconds datetime.fromtimestamp(v, UTC) keeps, microseconds rounded half to even
    let whole = Math.trunc(v);
    const micro = roundHalfEven((v - whole) * 1e6);
    if (micro >= 1e6) whole += 1;
    else if (micro < 0) whole -= 1;
    return whole;
  }

  const FIRST_SECOND = -62135596800; // 0001-01-01T00:00:00Z
  const LAST_SECOND = 253402300799; // 9999-12-31T23:59:59Z

  function launchSeconds(timestamp) {
    // report._seconds: the float, if datetime can show it
    const v = pyFloat(timestamp);
    if (v === null || !Number.isFinite(v)) return null;
    const whole = wholeSeconds(v);
    return whole < FIRST_SECOND || whole > LAST_SECOND ? null : v;
  }

  function launchWhen(timestamp) {
    // report._when: "%Y-%m-%d %H:%M:%S" in UTC, or "?"
    const v = launchSeconds(timestamp);
    if (v === null) return "?";
    return utcText(wholeSeconds(v)).replace("T", " ").replace("Z", "");
  }

  function launchesIn(records, server, ledgerFile) {
    // report.launches_in over (line, record) pairs
    const out = [];
    for (const [line, record] of records) {
      if (recordKind(record) !== "launch") continue;
      const capability = record.get("capability");
      const facts = evidenceFacts(record);
      const listed = isStr(facts.get("allowlist")) ? LIST_FACT.exec(facts.get("allowlist")) : null;
      const reason = pyStr(get(record, "reason", ""));
      const cut = reason.indexOf(": ");
      out.push({
        at: launchWhen(get(record, "timestamp")),
        server: capability.slice(LAUNCH_PREFIX.length) || server,
        decision: pyStr(get(record, "decision")),
        code: cut < 0 ? reason : reason.slice(0, cut),
        message: cut < 0 ? "" : reason.slice(cut + 2),
        found_digest: facts.get("found_digest"),
        approved_digest: facts.get("approved_digest"),
        allowlist: get(record, "policy_id"),
        device: facts.get("device"),
        record_hash: pyStr(get(record, "record_hash")),
        decision_id: get(record, "decision_id"),
        ledger_file: ledgerFile,
        ledger_line: line,
        allowlist_hash: listed ? listed[3] : null,
        allowlist_revision: listed ? listed[2] : null,
        allowlist_expires: listed ? listed[5] : null,
        allowlist_file: null,
        same_allowlist: false,
        timestamp: launchSeconds(get(record, "timestamp")),
      });
    }
    return out;
  }

  function inTimeOrder(launches) {
    return [...launches].sort((a, b) => {
      if ((a.timestamp === null) !== (b.timestamp === null)) return a.timestamp === null ? 1 : -1;
      const t = (a.timestamp || 0) - (b.timestamp || 0);
      if (t !== 0) return t;
      const f = byCodePoint(a.ledger_file, b.ledger_file);
      return f !== 0 ? f : a.ledger_line - b.ledger_line;
    });
  }

  function cell(value) {
    // report._cell: a spreadsheet cell that cannot start a formula
    const s = value === null ? "" : pyStr(value);
    return s !== "" && "=+-@\t\r".includes(s[0]) ? "'" + s : s;
  }

  function csvRows(input) {
    const s = text(input);
    const rows = [];
    let row = [];
    let field = "";
    let quoted = false;
    let any = false;
    for (let k = 0; k < s.length; k++) {
      const c = s[k];
      any = true;
      if (quoted) {
        if (c === '"' && s[k + 1] === '"') {
          field += '"';
          k++;
        } else if (c === '"') quoted = false;
        else field += c;
      } else if (c === '"') quoted = true;
      else if (c === ",") {
        row.push(field);
        field = "";
      } else if (c === "\n" || c === "\r") {
        if (c === "\r" && s[k + 1] === "\n") k++;
        row.push(field);
        rows.push(row);
        row = [];
        field = "";
        any = false;
      } else field += c;
    }
    if (any) {
      row.push(field);
      rows.push(row);
    }
    return rows;
  }

  // ---- a report folder -------------------------------------------------------

  // A ledger as report._read_ledger reads it: (line, record) for each line
  // that is not blank. null when a line is not a JSON object (the ledger
  // then fails verification, and the report's own reading would stop).
  function readLedger(input) {
    const out = [];
    const all = text(input).replace(/\r\n?/g, "\n").split("\n");
    for (let k = 0; k < all.length; k++) {
      if (!pyStrip(all[k])) continue;
      let record;
      try {
        record = parseJSON(all[k]);
      } catch (exc) {
        return null;
      }
      if (!(record instanceof Map)) return null;
      out.push([k + 1, record]);
    }
    return out;
  }

  const SHORT = (h) => (isStr(h) ? h.slice(0, 12) : String(h));

  // Everything checkFolder can find in the folder, by its path in it.
  function checkFolder(files, options = {}) {
    const result = {
      ok: false,
      problems: [],
      key: null,
      ledgers: [],
      allowlist: null,
      others: [],
      launches: [],
      csv: { checked: false, problems: [] },
      reportJSON: { checked: false, problems: [] },
      trust: null,
      generatedAt: null,
      fatal: null,
    };
    const problem = (where, what) => result.problems.push({ where, what });
    const paths = [...files.keys()];
    const reportPath = paths.filter((p) => p === "report.json" || p.endsWith("/report.json")).sort((a, b) => a.length - b.length)[0];
    if (!reportPath) {
      result.fatal = "This is not a report folder: there is no report.json in it. Choose the folder pv mcp report wrote.";
      return result;
    }
    const base = reportPath.slice(0, -"report.json".length);
    const file = (name) => files.get(base + name);
    const has = (name) => files.has(base + name);
    let report;
    try {
      report = readJSON(file("report.json"));
      if (!(report instanceof Map)) throw new Error("not a JSON object");
    } catch (exc) {
      result.fatal = `report.json cannot be read: ${exc.message}`;
      return result;
    }
    const reported = (name, fallback = null) => get(report, name, fallback);
    const moment = parseTime(reported("generated_at"));
    result.generatedAt = isStr(reported("generated_at")) ? reported("generated_at") : null;
    const now = options.now === undefined ? Math.floor(Date.now() / 1000) : options.now;

    // The decision key: the one the reviewer gave, or the folder's own.
    const shipped = has("evidence/decision-key.pub") ? pyStrip(text(file("evidence/decision-key.pub"))) : null;
    const given = options.decisionKey ? options.decisionKey.trim().toLowerCase() : "";
    result.key = { value: given || shipped, given: Boolean(given), shipped };
    if (given && shipped && given !== shipped) {
      problem("evidence/decision-key.pub", "is not the decision key you entered; the ledgers were checked against yours");
    }
    if ((reported("decision_key") || null) !== shipped) problem("report.json", "decision_key is not evidence/decision-key.pub");

    // The allowlists, checked when the report was made and now.
    let trust = null;
    try {
      trust = parseTrust(readJSON(file("evidence/trust.json")));
      if (options.issuerKey) {
        const key = options.issuerKey.trim().toLowerCase();
        const known = trust.filter((issuer) => issuer.public_key === key);
        if (!known.length) problem("evidence/trust.json", "does not hold the issuer key you entered; no issuer was trusted");
        trust = known;
      }
    } catch (exc) {
      problem("evidence/trust.json", has("evidence/trust.json") ? `cannot be used: ${exc.message}` : "is missing");
    }
    result.trust = trust;
    const listCheck = (name) => {
      if (!has(name)) return { file: name, missing: true };
      let doc;
      try {
        doc = readJSON(file(name));
      } catch (exc) {
        return { file: name, unreadable: exc.message };
      }
      const at = (when) => (trust && when !== null ? checkAllowlist(doc, trust, when) : null);
      return { file: name, doc, atReport: at(moment), today: at(now) };
    };
    const main = listCheck("evidence/allowlist.json");
    result.allowlist = main;
    const listed = reported("allowlist");
    if (main.missing || main.unreadable) problem(main.file, main.missing ? "is missing" : `cannot be read: ${main.unreadable}`);
    else if (main.atReport && listed instanceof Map) {
      for (const [field, value] of [
        ["check", main.atReport.code], ["problem", main.atReport.problem], ["content_hash", main.atReport.content_hash],
      ]) {
        if (!pyEq(get(listed, field), value)) {
          problem("report.json", `says the allowlist's ${field} is ${pyRepr(get(listed, field))}; this check finds ${pyRepr(value)}`);
        }
      }
      const doc = main.doc instanceof Map ? main.doc : new Map();
      for (const field of ["allowlist_id", "revision", "issuer", "issued_at", "expires_at"]) {
        if (!pyEq(get(listed, field), get(doc, field))) problem("report.json", `allowlist ${field} is not the one in evidence/allowlist.json`);
      }
      const signature = get(doc, "signature");
      const algorithm = signature instanceof Map ? get(signature, "algorithm") : null;
      if (!pyEq(get(listed, "signature"), algorithm)) problem("report.json", "allowlist signature algorithm is not the list's own");
      if (dumps(get(report, "servers", [])) !== dumps(get(doc, "servers", []))) {
        problem("report.json", "servers are not the servers of evidence/allowlist.json");
      }
    }
    const known = new Map();
    if (main.atReport && main.atReport.content_hash) known.set(main.atReport.content_hash, main.file);
    const otherEntries = reported("other_allowlists", []);
    for (const entry of Array.isArray(otherEntries) ? otherEntries : []) {
      const name = entry instanceof Map ? get(entry, "file") : null;
      if (!isStr(name)) continue;
      const other = listCheck(name);
      other.reported = entry;
      result.others.push(other);
      if (other.missing || other.unreadable) {
        problem(name, other.missing ? "is named in report.json but missing" : `cannot be read: ${other.unreadable}`);
        continue;
      }
      if (other.atReport) {
        if (other.atReport.content_hash && !known.has(other.atReport.content_hash)) known.set(other.atReport.content_hash, name);
        for (const [field, value] of [
          ["check", other.atReport.code], ["problem", other.atReport.problem], ["content_hash", other.atReport.content_hash],
        ]) {
          if (!pyEq(get(entry, field), value)) problem("report.json", `says ${name}'s ${field} is ${pyRepr(get(entry, field))}; this check finds ${pyRepr(value)}`);
        }
      }
    }

    // Every ledger: verified, then read for its launches.
    // evidence/<server>.records.jsonl; "._" files are macOS metadata, not ledgers
    const ledgerFiles = paths
      .filter((p) => p.startsWith(base + "evidence/") && p.endsWith(".records.jsonl"))
      .filter((p) => !p.slice(base.length + 9).includes("/") && !p.slice(base.length + 9).startsWith("._"))
      .map((p) => p.slice(base.length))
      .sort(byCodePoint);
    const reportedLedgers = reported("ledgers", []);
    const ledgerEntries = new Map();
    for (const entry of Array.isArray(reportedLedgers) ? reportedLedgers : []) {
      if (entry instanceof Map && isStr(get(entry, "records_file"))) ledgerEntries.set(entry.get("records_file"), entry);
    }
    let launches = [];
    let launchesComplete = true;
    for (const name of ledgerFiles) {
      const server = name.slice("evidence/".length, -".records.jsonl".length);
      const envelopesName = `evidence/${server}.envelopes.jsonl`;
      const one = { server, file: name, envelopesFile: envelopesName, reported: ledgerEntries.get(name) || null };
      result.ledgers.push(one);
      if (!result.key.value) {
        one.verdict = null;
        one.notRun = "no decision key to check its signatures against";
      } else if (!has(envelopesName)) {
        one.verdict = "FAIL";
        one.stopped = `${envelopesName} is missing`;
      } else {
        Object.assign(one, verifyLedger({ records: file(name), envelopes: file(envelopesName), trustedKeys: [result.key.value] }));
      }
      const passedThere = one.reported ? get(one.reported, "passed") : null;
      if (!one.reported) problem("report.json", `does not list ${name}`);
      const said = passedThere === true ? "; the report says it passed" : "";
      if (one.verdict === "FAIL") {
        const failures = one.failures.length === 1 ? "1 failure" : `${one.failures.length} failures`;
        problem(name, `does not verify here: ${one.stopped || failures}${said}`);
      } else if (one.verdict === "PASS" && passedThere === false) {
        problem(name, "verifies here; the report says it failed");
      }

      let records = null;
      try {
        records = readLedger(file(name));
      } catch (exc) {
        records = null;
      }
      if (records === null) {
        launchesComplete = false;
        continue;
      }
      let found;
      try {
        found = launchesIn(records, server, name);
      } catch (exc) {
        launchesComplete = false;
        problem(name, `pv mcp report could not have read it: ${exc.message}`);
        continue;
      }
      launches = launches.concat(found);
      if (one.reported) {
        const kinds = records.map(([, record]) => recordKind(record));
        const count = (kind) => kinds.filter((k) => k === kind).length;
        const tools = [...new Set(records.filter(([, r]) => recordKind(r) === "tool").map(([, r]) => toolName(r)))].sort(byCodePoint);
        const expected = new Map([
          ["records", BigInt(records.length)], ["launches", BigInt(found.length)],
          ["tool_decisions", BigInt(count("tool"))], ["executions", BigInt(count("execution"))],
          ["other", BigInt(count("other"))], ["tools", tools], ["server", server],
        ]);
        for (const [field, value] of expected) {
          if (!pyEq(get(one.reported, field), value)) problem("report.json", `${name}: ${field} is ${pyRepr(get(one.reported, field))}; the ledger holds ${pyRepr(value)}`);
        }
      }
    }
    for (const name of ledgerEntries.keys()) {
      if (!ledgerFiles.includes(name)) problem("report.json", `lists ${name}, which is not in the folder`);
    }

    // The launches as the records hold them, and the two files that list them.
    launches = inTimeOrder(
      launches.map((launch) => ({
        ...launch,
        allowlist_file: known.get(launch.allowlist_hash || "") || null,
        same_allowlist: Boolean(launch.allowlist_hash) && Boolean(main.atReport) && launch.allowlist_hash === main.atReport.content_hash,
      })),
    );
    result.launches = launches;
    result.launchesComplete = launchesComplete;
    if (launchesComplete) {
      compareCSV(result, has("launches.csv") ? file("launches.csv") : null, launches);
      compareLaunches(result, reported("launches"), launches);
    }
    for (const p of result.csv.problems) problem("launches.csv", p);
    for (const p of result.reportJSON.problems) problem("report.json", p);
    if (!result.key.value && ledgerFiles.length) {
      problem("evidence/decision-key.pub", "is missing and no key was entered, so no ledger's signatures were checked");
    }
    result.ok = !result.problems.length && result.ledgers.every((l) => l.verdict === "PASS");
    return result;
  }

  // Rows matched to launches by the record they name: a row for each
  // launch, field for field, nothing else, in the records' time order.
  function compareRows(problems, rows, launches, keyOf, check) {
    const byKey = new Map();
    rows.forEach((row, k) => {
      const key = keyOf(row);
      if (byKey.has(key)) problems.push(`entries ${byKey.get(key).at + 1} and ${k + 1} name the same record`);
      else byKey.set(key, { row, at: k });
    });
    const order = [];
    for (const launch of launches) {
      const key = `${launch.ledger_file}\0${launch.ledger_line}`;
      const found = byKey.get(key);
      if (!found) {
        problems.push(`has no entry for the launch recorded at ${launch.ledger_file}:${launch.ledger_line}`);
        continue;
      }
      byKey.delete(key);
      order.push(found.at);
      check(found.row, launch, found.at);
    }
    for (const { at } of byKey.values()) problems.push(`entry ${at + 1} names no launch the ledgers hold`);
    if (order.some((at, k) => k > 0 && at < order[k - 1])) problems.push("lists the launches out of their records' time order");
  }

  function compareCSV(result, input, launches) {
    const csv = result.csv;
    if (input === null) {
      csv.problems.push("is missing");
      return;
    }
    csv.checked = true;
    const rows = csvRows(input);
    const header = CSV_COLUMNS.map(([column]) => column);
    if ((rows[0] || []).join(",") !== header.join(",")) csv.problems.push("does not have the report's columns");
    compareRows(
      csv.problems,
      rows.slice(1),
      launches,
      (row) => `${row[4]}\0${row[5]}`,
      (row, launch, at) => {
        CSV_COLUMNS.forEach(([column, field], c) => {
          const want = cell(field === "ledger_line" ? BigInt(launch[field]) : launch[field]);
          const have = row[c] === undefined ? null : row[c];
          const same = field === "at" ? sameWhen(have, want) : have === want;
          if (!same) csv.problems.push(`row ${at + 2}: ${column} is ${pyRepr(have)}; its record gives ${pyRepr(want)}`);
        });
      },
    );
  }

  const LAUNCH_FIELDS = [
    "at", "server", "decision", "code", "message", "found_digest", "approved_digest", "allowlist", "device",
    "record_hash", "decision_id", "ledger_file", "ledger_line", "allowlist_hash", "allowlist_revision",
    "allowlist_expires", "allowlist_file", "same_allowlist", "timestamp",
  ];

  function compareLaunches(result, reportedLaunches, launches) {
    const out = result.reportJSON;
    if (!Array.isArray(reportedLaunches)) {
      out.problems.push("has no launches list");
      return;
    }
    out.checked = true;
    const field = (entry, name) => (entry instanceof Map && entry.has(name) ? entry.get(name) : undefined);
    compareRows(
      out.problems,
      reportedLaunches,
      launches,
      (entry) => `${pyStr(field(entry, "ledger_file") ?? null)}\0${pyStr(field(entry, "ledger_line") ?? null)}`,
      (entry, launch, at) => {
        for (const name of LAUNCH_FIELDS) {
          const want = name === "ledger_line" ? BigInt(launch[name]) : launch[name];
          const have = field(entry, name);
          const same = name === "at" ? sameWhen(have, want) : have !== undefined && dumps(have) === dumps(want);
          if (!same) {
            out.problems.push(`launch ${at + 1}: ${name} is ${have === undefined ? "missing" : pyRepr(have)}; its record gives ${pyRepr(want)}`);
          }
        }
      },
    );
  }

  root.PVCheck = Object.freeze({
    verifyLedger,
    checkAllowlist,
    parseTrust,
    readJSON,
    checkFolder,
    utcText,
    SHORT,
    // for the tests that hold this to the Python
    _parseJSON: parseJSON,
    _dumps: dumps,
    _repr: pyRepr,
    _floatRepr: pyFloatRepr,
    _computeHash: computeHash,
    _parseTime: parseTime,
    _normpath: normpath,
    _launchWhen: launchWhen,
    _launchSeconds: launchSeconds,
    _sameWhen: sameWhen,
    _envelopeProblem: envelopeProblem,
    _allowlistProblem: allowlistProblem,
    _JSONError: JSONError,
  });
})(typeof window !== "undefined" ? window : globalThis);
