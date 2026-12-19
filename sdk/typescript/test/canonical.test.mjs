// The TypeScript SDK writes JSON exactly as Python's json.dumps does, so it
// hashes a PrivateVault record to the same value PrivateVault sealed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { canonical, parse, pythonFloat } from "../dist/index.js";

const vectors = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));

test("canonical JSON is Python's json.dumps(sort_keys=True), case by case", () => {
  for (const { json, python } of vectors.canonical) {
    assert.equal(canonical(parse(json)), python, json);
  }
});

test("floats are written as Python's repr writes them", () => {
  const cases = [
    [0.1, "0.1"],
    [100, "100.0"],
    [1e16, "1e+16"],
    [1e-7, "1e-07"],
    [1.5e-5, "1.5e-05"],
    [0.0001, "0.0001"],
    [123456789012345680, "1.2345678901234568e+17"],
    [-0, "-0.0"],
    [5e-324, "5e-324"],
    [1.7976931348623157e308, "1.7976931348623157e+308"],
    [1234567890123456, "1234567890123456.0"],
    [-2.5, "-2.5"],
  ];
  for (const [value, python] of cases) assert.equal(pythonFloat(value), python, String(value));
});

test("only strict JSON is read", () => {
  for (const bad of ["NaN", "Infinity", "[1,]", '{"a":1} x', '"\u0001"', "01", "[1e]", "{'a':1}", ""]) {
    assert.throws(() => parse(bad), undefined, JSON.stringify(bad));
  }
});
