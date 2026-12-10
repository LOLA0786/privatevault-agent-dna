// JSON that keeps every number exactly as it was written.
//
// A PrivateVault decision record seals Python's canonical form of its
// fields: json.dumps(sort_keys=True, separators=(",", ":")), where 0.0 stays
// "0.0" and 1e16 becomes "1e+16". JSON.parse forgets how a number was
// written (0.0 and 0 are the same number to it), so a record parsed with it
// can no longer be hashed. This parser keeps each number's text; canonical()
// writes a value the way Python writes what json.loads made of it.

export type Node =
  | { kind: "null" }
  | { kind: "bool"; value: boolean }
  | { kind: "string"; value: string }
  | { kind: "number"; text: string }
  | { kind: "array"; items: Node[] }
  | { kind: "object"; entries: Map<string, Node> };

export class JsonError extends Error {}

const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;

class Parser {
  private at = 0;
  constructor(private readonly text: string) {}

  parse(): Node {
    const node = this.value(0);
    this.space();
    if (this.at !== this.text.length) this.fail("text after the JSON value");
    return node;
  }

  private fail(what: string): never {
    throw new JsonError(`not JSON: ${what} at ${this.at}`);
  }

  private space(): void {
    while (this.at < this.text.length && " \t\n\r".includes(this.text[this.at])) {
      this.at += 1;
    }
  }

  private value(depth: number): Node {
    if (depth > 512) this.fail("nested too deep");
    this.space();
    const ch = this.text[this.at];
    if (ch === "{") return this.object(depth);
    if (ch === "[") return this.array(depth);
    if (ch === '"') return { kind: "string", value: this.string() };
    if (ch === "-" || (ch >= "0" && ch <= "9")) return this.number();
    for (const [word, node] of [
      ["true", { kind: "bool", value: true }],
      ["false", { kind: "bool", value: false }],
      ["null", { kind: "null" }],
    ] as const) {
      if (this.text.startsWith(word, this.at)) {
        this.at += word.length;
        return node;
      }
    }
    return this.fail("unexpected character");
  }

  private number(): Node {
    NUMBER.lastIndex = this.at;
    const match = NUMBER.exec(this.text);
    if (match === null) this.fail("bad number");
    this.at += match[0].length;
    return { kind: "number", text: match[0] };
  }

  private string(): string {
    this.at += 1; // the opening quote
    let out = "";
    for (;;) {
      if (this.at >= this.text.length) this.fail("unterminated string");
      const ch = this.text[this.at];
      const code = ch.charCodeAt(0);
      if (ch === '"') {
        this.at += 1;
        return out;
      }
      if (code < 0x20) this.fail("control character in a string");
      if (ch !== "\\") {
        out += ch;
        this.at += 1;
        continue;
      }
      const esc = this.text[this.at + 1];
      const simple: Record<string, string> = {
        '"': '"',
        "\\": "\\",
        "/": "/",
        b: "\b",
        f: "\f",
        n: "\n",
        r: "\r",
        t: "\t",
      };
      if (esc !== undefined && esc in simple) {
        out += simple[esc];
        this.at += 2;
      } else if (esc === "u") {
        const hex = this.text.slice(this.at + 2, this.at + 6);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) this.fail("bad \\u escape");
        out += String.fromCharCode(parseInt(hex, 16));
        this.at += 6;
      } else {
        this.fail("bad escape");
      }
    }
  }

  private array(depth: number): Node {
    this.at += 1;
    const items: Node[] = [];
    this.space();
    if (this.text[this.at] === "]") {
      this.at += 1;
      return { kind: "array", items };
    }
    for (;;) {
      items.push(this.value(depth + 1));
      this.space();
      const ch = this.text[this.at];
      this.at += 1;
      if (ch === "]") return { kind: "array", items };
      if (ch !== ",") this.fail("expected , or ]");
    }
  }

  private object(depth: number): Node {
    this.at += 1;
    const entries = new Map<string, Node>();
    this.space();
    if (this.text[this.at] === "}") {
      this.at += 1;
      return { kind: "object", entries };
    }
    for (;;) {
      this.space();
      if (this.text[this.at] !== '"') this.fail("expected a key");
      const key = this.string();
      this.space();
      if (this.text[this.at] !== ":") this.fail("expected :");
      this.at += 1;
      // A repeated key keeps its last value, as Python's json.loads does.
      entries.delete(key);
      entries.set(key, this.value(depth + 1));
      this.space();
      const ch = this.text[this.at];
      this.at += 1;
      if (ch === "}") return { kind: "object", entries };
      if (ch !== ",") this.fail("expected , or }");
    }
  }
}

/** Parse strict JSON (no NaN or Infinity), keeping each number's text. */
export function parse(text: string): Node {
  return new Parser(text).parse();
}

/** Python's repr() of a float, which json.dumps writes. */
export function pythonFloat(x: number): string {
  if (Number.isNaN(x)) return "NaN";
  if (x === Infinity) return "Infinity";
  if (x === -Infinity) return "-Infinity";
  if (x === 0) return Object.is(x, -0) ? "-0.0" : "0.0";
  const sign = x < 0 ? "-" : "";
  // The shortest digits that round-trip, as Python also uses.
  const [mantissa, exponentText] = String(Math.abs(x)).split("e");
  const dot = mantissa.indexOf(".");
  const whole = dot < 0 ? mantissa : mantissa.slice(0, dot);
  const fraction = dot < 0 ? "" : mantissa.slice(dot + 1);
  let digits = whole + fraction;
  let point = whole.length + (exponentText ? parseInt(exponentText, 10) : 0);
  let lead = 0;
  while (lead < digits.length && digits[lead] === "0") lead += 1;
  let end = digits.length;
  while (end > lead && digits[end - 1] === "0") end -= 1;
  digits = digits.slice(lead, end);
  point -= lead;
  const exponent = point - 1;
  if (exponent < -4 || exponent >= 16) {
    const head = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
    const size = String(Math.abs(exponent)).padStart(2, "0");
    return `${sign}${head}e${exponent < 0 ? "-" : "+"}${size}`;
  }
  if (point <= 0) return `${sign}0.${"0".repeat(-point)}${digits}`;
  if (point >= digits.length) return `${sign}${digits}${"0".repeat(point - digits.length)}.0`;
  return `${sign}${digits.slice(0, point)}.${digits.slice(point)}`;
}

function pythonNumber(text: string): string {
  if (/^-?\d+$/.test(text)) return BigInt(text).toString(); // an int; -0 is 0
  return pythonFloat(Number(text));
}

/** A JSON string as Python writes it with ensure_ascii. */
export function pythonString(value: string): string {
  let out = '"';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    const ch = value[i];
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (ch === "\b") out += "\\b";
    else if (ch === "\f") out += "\\f";
    else if (code < 0x20 || code > 0x7e) out += `\\u${code.toString(16).padStart(4, "0")}`;
    else out += ch;
  }
  return `${out}"`;
}

/** Python orders str keys by code point; JavaScript by UTF-16 unit. */
export function compareCodePoints(a: string, b: string): number {
  const left = Array.from(a);
  const right = Array.from(b);
  for (let i = 0; i < Math.min(left.length, right.length); i += 1) {
    const diff = (left[i].codePointAt(0) ?? 0) - (right[i].codePointAt(0) ?? 0);
    if (diff !== 0) return diff;
  }
  return left.length - right.length;
}

/** Python's json.dumps(value, sort_keys=True, separators=(",", ":")). */
export function canonical(node: Node): string {
  switch (node.kind) {
    case "null":
      return "null";
    case "bool":
      return node.value ? "true" : "false";
    case "string":
      return pythonString(node.value);
    case "number":
      return pythonNumber(node.text);
    case "array":
      return `[${node.items.map(canonical).join(",")}]`;
    case "object": {
      const keys = [...node.entries.keys()].sort(compareCodePoints);
      const parts = keys.map((k) => `${pythonString(k)}:${canonical(node.entries.get(k) as Node)}`);
      return `{${parts.join(",")}}`;
    }
  }
}

/** Compact JSON that keeps every number as it was written. */
export function serialize(node: Node): string {
  switch (node.kind) {
    case "null":
      return "null";
    case "bool":
      return node.value ? "true" : "false";
    case "string":
      return JSON.stringify(node.value);
    case "number":
      return node.text;
    case "array":
      return `[${node.items.map(serialize).join(",")}]`;
    case "object":
      return `{${[...node.entries].map(([k, v]) => `${JSON.stringify(k)}:${serialize(v)}`).join(",")}}`;
  }
}

/** A plain JavaScript value as a Node (numbers as JSON.stringify writes them). */
export function fromValue(value: unknown): Node {
  return parse(JSON.stringify(value));
}

/** A Node as a plain JavaScript value. Integers past 2^53 lose precision:
 * read those from the decided text instead. */
export function toValue(node: Node): unknown {
  return JSON.parse(serialize(node));
}

export function field(node: Node | undefined, key: string): Node | undefined {
  return node?.kind === "object" ? node.entries.get(key) : undefined;
}

export function text(node: Node | undefined): string | undefined {
  return node?.kind === "string" ? node.value : undefined;
}

export function objectOf(entries: [string, Node][]): Node {
  return { kind: "object", entries: new Map(entries) };
}
