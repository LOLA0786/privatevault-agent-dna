// Runs the report check page's code (agent_dna/mcp_control/browser) under
// Node for tests/test_browser_check.py: a JSON list of cases on stdin, a
// JSON list of answers on stdout.
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const dir = process.argv[2];
for (const name of ["crypto.js", "check.js"]) {
  vm.runInThisContext(fs.readFileSync(path.join(dir, name), "utf8"), { filename: name });
}
const { PVCheck, PVCrypto } = globalThis;

const bytes = (b64) => (b64 === null || b64 === undefined ? null : new Uint8Array(Buffer.from(b64, "base64")));
const hex = (text) => new Uint8Array(Buffer.from(text, "hex"));
const plain = (key, value) => {
  if (typeof value === "bigint") return { int: value.toString() };
  if (value instanceof Map) return Object.fromEntries(value);
  if (value instanceof Set) return [...value];
  if (value instanceof Uint8Array) return Buffer.from(value).toString("hex");
  return value;
};

const ops = {
  ledger(c) {
    const r = PVCheck.verifyLedger({
      records: bytes(c.records),
      envelopes: bytes(c.envelopes),
      trustedKeys: c.keys,
      allowUnsignedExecutions: Boolean(c.allow_unsigned),
    });
    return { verdict: r.verdict, stopped: r.stopped, output: r.output };
  },
  json(c) {
    try {
      return { value: PVCheck._dumps(PVCheck._parseJSON(c.text)) };
    } catch (exc) {
      return exc instanceof PVCheck._JSONError ? { error: exc.message } : { stop: exc.message };
    }
  },
  repr: (c) => ({ repr: PVCheck._repr(PVCheck._parseJSON(c.text)) }),
  float: (c) => ({ repr: PVCheck._floatRepr(new DataView(hex(c.bits).buffer).getFloat64(0)) }),
  time: (c) => ({ seconds: PVCheck._parseTime(c.text) }),
  when(c) {
    const value = PVCheck._parseJSON(c.json);
    return { when: PVCheck._launchWhen(value), seconds: PVCheck._launchSeconds(value) };
  },
  normpath: (c) => ({ path: PVCheck._normpath(c.text) }),
  sameWhen: (c) => ({ same: PVCheck._sameWhen(c.a, c.b) }),
  ed25519: (c) => ({ valid: PVCrypto.ed25519Verify(hex(c.sig), hex(c.msg), hex(c.pub)) }),
  mldsa: (c) => ({ valid: PVCrypto.mldsa65Verify(hex(c.sig), hex(c.msg), hex(c.pub), hex(c.ctx)) }),
  envelope: (c) => ({
    problem: PVCheck._envelopeProblem(PVCheck._parseJSON(c.envelope), c.signed_hash, new Set(c.keys), new Set(c.pins)),
  }),
  allowlist(c) {
    const trust = PVCheck.parseTrust(PVCheck._parseJSON(c.trust));
    return PVCheck.checkAllowlist(PVCheck._parseJSON(c.doc), trust, c.moment);
  },
  folder(c) {
    const files = new Map(Object.entries(c.files).map(([name, b64]) => [name, bytes(b64)]));
    const r = PVCheck.checkFolder(files, c.options || {});
    return JSON.parse(
      JSON.stringify(
        {
          ok: r.ok,
          fatal: r.fatal,
          problems: r.problems,
          key: r.key,
          ledgers: r.ledgers.map((l) => ({ server: l.server, verdict: l.verdict, stopped: l.stopped || null, output: l.output || "" })),
          allowlist: r.allowlist && { atReport: r.allowlist.atReport, today: r.allowlist.today },
          others: r.others.map((o) => ({ file: o.file, atReport: o.atReport })),
          launches: r.launches.map((l) => ({ server: l.server, code: l.code, line: l.ledger_line, at: l.at })),
          csv: r.csv,
          reportJSON: r.reportJSON,
        },
        plain,
      ),
    );
  },
};

let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => (input += chunk));
process.stdin.on("end", () => {
  const answers = JSON.parse(input).map((c) => {
    try {
      return ops[c.op](c);
    } catch (exc) {
      return { exception: String((exc && exc.stack) || exc) };
    }
  });
  process.stdout.write(JSON.stringify(answers, plain));
});
