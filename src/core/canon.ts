// SPDX-License-Identifier: Apache-2.0
// Port of sats_canon.py (frozen Bubble v1.0.0).
//
// Canonical JSON matching Python json.dumps(obj, sort_keys=True,
// ensure_ascii=True, allow_nan=False) byte for byte, plus the strict loads().
//
// JavaScript has a single number type, so a plain `number` is treated as a
// Python int when it is integral (the shape production payloads carry) and as
// a float otherwise. A JSON float token keeps its Python float identity
// through `loads()` as a `PyFloat`; callers that need float semantics for an
// integral value (`1.0`, `1e16`) pass `new PyFloat(value)`. A bare JS literal
// `1.0` is the same value as `1` at run time and cannot be told apart.

export class CanonError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CanonError";
  }
}

/** Explicit Python float (IEEE double) wrapper for canonical serialisation. */
export class PyFloat {
  readonly value: number;

  constructor(value: number) {
    if (typeof value !== "number") {
      throw new TypeError("PyFloat expects a number");
    }
    this.value = value;
  }

  valueOf(): number {
    return this.value;
  }
}

function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
        continue;
      }
      return true;
    }
    if (code >= 0xdc00 && code <= 0xdfff) return true;
  }
  return false;
}

function checkNoSurrogatesInString(value: string): void {
  if (hasLoneSurrogate(value)) {
    throw new CanonError("invalid string encoding: lone surrogate");
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function checkNoSurrogates(value: unknown, depth = 0): void {
  if (depth > 2000) throw new CanonError("JSON nesting too deep");
  if (typeof value === "string") {
    checkNoSurrogatesInString(value);
  } else if (Array.isArray(value)) {
    for (const item of value) checkNoSurrogates(item, depth + 1);
  } else if (isPlainObject(value)) {
    for (const key of Object.keys(value)) {
      checkNoSurrogatesInString(key);
      checkNoSurrogates(value[key], depth + 1);
    }
  }
}

function hex4(code: number): string {
  return code.toString(16).padStart(4, "0");
}

function encodeJsonString(value: string): string {
  let out = '"';
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    switch (code) {
      case 0x22:
        out += '\\"';
        break;
      case 0x5c:
        out += "\\\\";
        break;
      case 0x08:
        out += "\\b";
        break;
      case 0x0c:
        out += "\\f";
        break;
      case 0x0a:
        out += "\\n";
        break;
      case 0x0d:
        out += "\\r";
        break;
      case 0x09:
        out += "\\t";
        break;
      default:
        if (code < 0x20 || code >= 0x7f) out += "\\u" + hex4(code);
        else out += value[i]!;
    }
  }
  return out + '"';
}

// Python repr(float) semantics: scientific when exponent < -4 or >= 16,
// shortest round-trip digits, "e+NN"/"e-NN" with at least two exponent digits.
function pythonFloatRepr(value: number): string {
  if (!Number.isFinite(value)) {
    throw new CanonError("Out of range float values are not JSON compliant");
  }
  if (value === 0) return Object.is(value, -0) ? "-0.0" : "0.0";
  const negative = value < 0;
  const abs = Math.abs(value);
  const exponential = abs.toExponential();
  const [mantissa, expPart] = exponential.split("e") as [string, string];
  const exponent = Number.parseInt(expPart, 10);
  const digits = mantissa.replace(".", "");

  let text: string;
  if (exponent >= 16 || exponent < -4) {
    const lead = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits[0]!;
    const sign = exponent < 0 ? "-" : "+";
    const magnitude = Math.abs(exponent).toString().padStart(2, "0");
    text = `${lead}e${sign}${magnitude}`;
  } else if (exponent >= 0) {
    if (digits.length <= exponent + 1) {
      text = digits + "0".repeat(exponent + 1 - digits.length) + ".0";
    } else {
      text = `${digits.slice(0, exponent + 1)}.${digits.slice(exponent + 1)}`;
    }
  } else {
    text = "0." + "0".repeat(-exponent - 1) + digits;
  }
  return negative ? `-${text}` : text;
}

function compareCodePoints(a: string, b: string): number {
  const left = Array.from(a);
  const right = Array.from(b);
  const length = Math.min(left.length, right.length);
  for (let i = 0; i < length; i++) {
    const ca = left[i]!.codePointAt(0)!;
    const cb = right[i]!.codePointAt(0)!;
    if (ca !== cb) return ca - cb;
  }
  return left.length - right.length;
}

function serialize(value: unknown, out: string[], depth: number): void {
  if (depth > 2000) throw new CanonError("JSON nesting too deep");
  if (value === null) {
    out.push("null");
    return;
  }
  const type = typeof value;
  if (type === "boolean") {
    out.push(value ? "true" : "false");
    return;
  }
  if (type === "bigint") {
    out.push((value as bigint).toString());
    return;
  }
  if (type === "number") {
    const num = value as number;
    if (!Number.isFinite(num)) {
      throw new CanonError("Out of range float values are not JSON compliant");
    }
    if (Number.isInteger(num)) {
      if (Object.is(num, -0)) {
        out.push(pythonFloatRepr(num));
      } else {
        out.push(Number.isSafeInteger(num) ? num.toString() : BigInt(num).toString());
      }
    } else {
      out.push(pythonFloatRepr(num));
    }
    return;
  }
  if (value instanceof PyFloat) {
    out.push(pythonFloatRepr(value.value));
    return;
  }
  if (type === "string") {
    out.push(encodeJsonString(value as string));
    return;
  }
  if (Array.isArray(value)) {
    out.push("[");
    for (let i = 0; i < value.length; i++) {
      if (i > 0) out.push(", ");
      serialize(value[i], out, depth + 1);
    }
    out.push("]");
    return;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort(compareCodePoints);
    out.push("{");
    for (let i = 0; i < keys.length; i++) {
      if (i > 0) out.push(", ");
      out.push(encodeJsonString(keys[i]!));
      out.push(": ");
      serialize(value[keys[i]!], out, depth + 1);
    }
    out.push("}");
    return;
  }
  throw new CanonError(`Object of type ${type} is not JSON serializable`);
}

export function dumps(obj: unknown): string {
  checkNoSurrogates(obj);
  const out: string[] = [];
  serialize(obj, out, 0);
  return out.join("");
}

export function canonicalBytes(obj: unknown): Uint8Array {
  return new TextEncoder().encode(dumps(obj));
}

// ---------------------------------------------------------------------------
// Strict parser (sats_canon.loads)

class Parser {
  private pos = 0;

  constructor(private readonly text: string) {}

  parse(): unknown {
    this.skipWs();
    const value = this.parseValue(0);
    this.skipWs();
    if (this.pos !== this.text.length) {
      throw new CanonError("Extra data");
    }
    if (!isPlainObject(value)) {
      throw new CanonError("top level JSON value must be an object");
    }
    checkNoSurrogates(value);
    return value;
  }

  private skipWs(): void {
    while (this.pos < this.text.length) {
      const c = this.text[this.pos]!;
      if (c === " " || c === "\t" || c === "\n" || c === "\r") this.pos++;
      else break;
    }
  }

  private error(message: string): CanonError {
    return new CanonError(`${message} at position ${this.pos}`);
  }

  private parseValue(depth: number): unknown {
    if (depth > 2000) throw new CanonError("JSON nesting too deep");
    const c = this.text[this.pos];
    if (c === undefined) throw this.error("Expecting value");
    if (c === "{") return this.parseObject(depth);
    if (c === "[") return this.parseArray(depth);
    if (c === '"') return this.parseString();
    if (c === "t") return this.parseLiteral("true", true);
    if (c === "f") return this.parseLiteral("false", false);
    if (c === "n") return this.parseLiteral("null", null);
    if (c === "N" && this.text.startsWith("NaN", this.pos)) {
      throw new CanonError("invalid constant: NaN");
    }
    if (c === "I" && this.text.startsWith("Infinity", this.pos)) {
      throw new CanonError("invalid constant: Infinity");
    }
    if (c === "-" && this.text.startsWith("-Infinity", this.pos)) {
      throw new CanonError("invalid constant: -Infinity");
    }
    if (c === "-" || (c >= "0" && c <= "9")) return this.parseNumber();
    throw this.error("Expecting value");
  }

  private parseLiteral(literal: string, value: unknown): unknown {
    if (!this.text.startsWith(literal, this.pos)) throw this.error("Expecting value");
    this.pos += literal.length;
    return value;
  }

  private parseObject(depth: number): Record<string, unknown> {
    this.pos++; // {
    // Null prototype preserves Python dict semantics for keys such as
    // "__proto__" and keeps duplicate-key detection honest.
    const out: Record<string, unknown> = Object.create(null);
    this.skipWs();
    if (this.text[this.pos] === "}") {
      this.pos++;
      return out;
    }
    for (;;) {
      this.skipWs();
      if (this.text[this.pos] !== '"') throw this.error("Expecting property name enclosed in double quotes");
      const key = this.parseString();
      if (Object.prototype.hasOwnProperty.call(out, key)) {
        throw new CanonError(`duplicate key: ${key}`);
      }
      this.skipWs();
      if (this.text[this.pos] !== ":") throw this.error("Expecting ':' delimiter");
      this.pos++;
      this.skipWs();
      out[key] = this.parseValue(depth + 1);
      this.skipWs();
      const c = this.text[this.pos];
      if (c === ",") {
        this.pos++;
        continue;
      }
      if (c === "}") {
        this.pos++;
        return out;
      }
      throw this.error("Expecting ',' delimiter");
    }
  }

  private parseArray(depth: number): unknown[] {
    this.pos++; // [
    const out: unknown[] = [];
    this.skipWs();
    if (this.text[this.pos] === "]") {
      this.pos++;
      return out;
    }
    for (;;) {
      this.skipWs();
      out.push(this.parseValue(depth + 1));
      this.skipWs();
      const c = this.text[this.pos];
      if (c === ",") {
        this.pos++;
        continue;
      }
      if (c === "]") {
        this.pos++;
        return out;
      }
      throw this.error("Expecting ',' delimiter");
    }
  }

  private parseString(): string {
    this.pos++; // opening quote
    let out = "";
    for (;;) {
      const c = this.text[this.pos];
      if (c === undefined) throw this.error("Unterminated string starting at");
      const code = c.charCodeAt(0);
      if (c === '"') {
        this.pos++;
        return out;
      }
      if (c === "\\") {
        this.pos++;
        const esc = this.text[this.pos];
        if (esc === undefined) throw this.error("Invalid \\escape");
        switch (esc) {
          case '"':
            out += '"';
            break;
          case "\\":
            out += "\\";
            break;
          case "/":
            out += "/";
            break;
          case "b":
            out += "\b";
            break;
          case "f":
            out += "\f";
            break;
          case "n":
            out += "\n";
            break;
          case "r":
            out += "\r";
            break;
          case "t":
            out += "\t";
            break;
          case "u": {
            const hex = this.text.slice(this.pos + 1, this.pos + 5);
            if (hex.length !== 4 || /[^0-9a-fA-F]/.test(hex)) throw this.error("Invalid \\uXXXX escape");
            out += String.fromCharCode(Number.parseInt(hex, 16));
            this.pos += 4;
            break;
          }
          default:
            throw this.error("Invalid \\escape");
        }
        this.pos++;
        continue;
      }
      if (code < 0x20) throw this.error("Invalid control character");
      out += c;
      this.pos++;
    }
  }

  private parseNumber(): number | bigint | PyFloat {
    const start = this.pos;
    const text = this.text;
    if (text[this.pos] === "-") this.pos++;
    if (text[this.pos] === "0") {
      this.pos++;
    } else if (text[this.pos] !== undefined && text[this.pos]! >= "1" && text[this.pos]! <= "9") {
      while (text[this.pos] !== undefined && text[this.pos]! >= "0" && text[this.pos]! <= "9") this.pos++;
    } else {
      throw this.error("Expecting value");
    }
    let isFloat = false;
    if (text[this.pos] === ".") {
      isFloat = true;
      this.pos++;
      const digitsStart = this.pos;
      while (text[this.pos] !== undefined && text[this.pos]! >= "0" && text[this.pos]! <= "9") this.pos++;
      if (this.pos === digitsStart) throw this.error("Expecting value");
    }
    if (text[this.pos] === "e" || text[this.pos] === "E") {
      isFloat = true;
      this.pos++;
      if (text[this.pos] === "+" || text[this.pos] === "-") this.pos++;
      const expStart = this.pos;
      while (text[this.pos] !== undefined && text[this.pos]! >= "0" && text[this.pos]! <= "9") this.pos++;
      if (this.pos === expStart) throw this.error("Expecting value");
    }
    const literal = text.slice(start, this.pos);
    if (!isFloat) {
      const asNumber = Number(literal);
      if (Number.isSafeInteger(asNumber)) return Object.is(asNumber, -0) ? 0 : asNumber;
      return BigInt(literal);
    }
    const value = Number(literal);
    if (!Number.isFinite(value)) throw new CanonError(`non-finite number: ${literal}`);
    return new PyFloat(value);
  }
}

export function loads(text: string): Record<string, unknown> {
  if (typeof text !== "string") throw new TypeError("loads expects a string");
  return new Parser(text).parse() as Record<string, unknown>;
}

export function roundtrips(text: string): boolean {
  let obj: Record<string, unknown>;
  try {
    obj = loads(text);
  } catch (error) {
    if (error instanceof CanonError) return false;
    throw error;
  }
  try {
    return dumps(obj) === text;
  } catch (error) {
    if (error instanceof CanonError) return false;
    throw error;
  }
}
