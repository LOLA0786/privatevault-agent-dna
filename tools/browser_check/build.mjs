// Builds agent_dna/mcp_control/browser/crypto.js (ADR 0062): `npm run build`.
//
// The banner is written from the installed packages, so it always names what
// was bundled. Its first line names every pinned version
// (tests/test_browser_check.py checks it). The rest is the noble libraries'
// MIT licence, taken from their LICENSE files, so every copy of the bundle
// carries it, including the one inlined in docs/mcp-control/verify.html.
// The build is ASCII (charset "ascii": the page's script hashes must not
// depend on an encoding), so the licence's typographic quotes become ASCII.

import { readFileSync } from "node:fs";
import { build, version as esbuildVersion } from "esbuild";

const NOBLE = ["@noble/hashes", "@noble/curves", "@noble/post-quantum"];

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const ascii = (text) => text.replace(/[\u201c\u201d]/g, '"').replace(/[\u2018\u2019]/g, "'");

const packages = NOBLE.map((name) => {
  const { version } = JSON.parse(read(`./node_modules/${name}/package.json`));
  const lines = ascii(read(`./node_modules/${name}/LICENSE`)).trimEnd().split("\n");
  const at = lines.findIndex((line) => line.startsWith("Copyright (c) "));
  if (at < 0) throw new Error(`${name}: no copyright line in LICENSE`);
  const next = lines[at + 1] === "" ? at + 2 : at + 1; // and the blank line after it
  const terms = [...lines.slice(0, at), ...lines.slice(next)].join("\n").trim();
  return { name, version, copyright: lines[at], terms };
});
const terms = packages[0].terms;
for (const p of packages) {
  if (p.terms !== terms) throw new Error(`${p.name}: licence differs from ${packages[0].name}`);
  if (!terms.startsWith("The MIT License")) throw new Error(`${p.name}: not the MIT License`);
}
const names = packages.map((p) => `${p.name} ${p.version}`);
const banner = [
  `/* PrivateVault report check cryptography (ADR 0062), bundled by esbuild ${esbuildVersion} from tools/browser_check: ${names.slice(0, -1).join(", ")} and ${names.at(-1)}, under the MIT License below.`,
  "",
  ...packages.map((p) => `${p.name} ${p.version}: ${p.copyright}`),
  "",
  terms,
  "*/",
].join("\n");
if (banner.slice(2, -2).includes("*/") || /[^\x00-\x7f]/.test(banner)) {
  throw new Error("the banner must be one ASCII comment");
}

await build({
  entryPoints: ["entry.js"],
  bundle: true,
  minify: true,
  format: "iife",
  target: "es2020",
  legalComments: "inline",
  charset: "ascii",
  banner: { js: banner },
  outfile: "../../agent_dna/mcp_control/browser/crypto.js",
});
