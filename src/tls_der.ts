// SPDX-License-Identifier: Apache-2.0
// Minimal DER reader/writer used by the revocation checks and OCSP requests.
//
// The TypeScript port has no ASN.1 dependency, so this module implements only
// the definite-length DER subset the revocation layer needs: TLV walking,
// INTEGER/OID/time codecs and the BIT STRING/OCTET STRING wrappers.

export class DerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DerError";
  }
}

export interface DerNode {
  tag: number;
  start: number;
  headerLen: number;
  contentStart: number;
  contentLen: number;
  end: number;
}

export function readNode(
  buf: Uint8Array,
  offset: number,
  limit: number = buf.length,
): DerNode {
  if (offset + 2 > limit) throw new DerError("truncated DER header");
  const tag = buf[offset]!;
  if ((tag & 0x1f) === 0x1f) throw new DerError("high-tag-number DER unsupported");
  const lenByte = buf[offset + 1]!;
  let headerLen = 2;
  let contentLen: number;
  if (lenByte < 0x80) {
    contentLen = lenByte;
  } else if (lenByte === 0x80) {
    throw new DerError("indefinite DER length");
  } else {
    const count = lenByte & 0x7f;
    if (count > 4) throw new DerError("DER length too large");
    if (offset + 2 + count > limit) throw new DerError("truncated DER length");
    contentLen = 0;
    for (let i = 0; i < count; i += 1) {
      contentLen = contentLen * 256 + buf[offset + 2 + i]!;
    }
    headerLen = 2 + count;
  }
  const contentStart = offset + headerLen;
  const end = contentStart + contentLen;
  if (end > limit) throw new DerError("DER value past end of buffer");
  return { tag, start: offset, headerLen, contentStart, contentLen, end };
}

export function children(buf: Uint8Array, node: DerNode): DerNode[] {
  if ((node.tag & 0x20) === 0) throw new DerError("primitive DER node has no children");
  const result: DerNode[] = [];
  let offset = node.contentStart;
  while (offset < node.end) {
    const child = readNode(buf, offset, node.end);
    result.push(child);
    offset = child.end;
  }
  if (offset !== node.end) throw new DerError("trailing DER content");
  return result;
}

export function rawNode(buf: Uint8Array, node: DerNode): Uint8Array {
  return buf.slice(node.start, node.end);
}

export function contentOf(buf: Uint8Array, node: DerNode): Uint8Array {
  return buf.slice(node.contentStart, node.end);
}

export function encodeLength(length: number): Uint8Array {
  if (length < 0x80) return Uint8Array.of(length);
  const bytes: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining % 256);
    remaining = Math.floor(remaining / 256);
  }
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

export function encodeTlv(tag: number, contentBytes: Uint8Array): Uint8Array {
  const length = encodeLength(contentBytes.length);
  const out = new Uint8Array(1 + length.length + contentBytes.length);
  out[0] = tag;
  out.set(length, 1);
  out.set(contentBytes, 1 + length.length);
  return out;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function encodeInteger(value: bigint | number): Uint8Array {
  let v = typeof value === "number" ? BigInt(value) : value;
  if (v < 0n) throw new DerError("negative DER integer unsupported");
  if (v === 0n) return encodeTlv(0x02, Uint8Array.of(0));
  const bytes: number[] = [];
  while (v > 0n) {
    bytes.unshift(Number(v & 0xffn));
    v >>= 8n;
  }
  if ((bytes[0]! & 0x80) !== 0) bytes.unshift(0);
  return encodeTlv(0x02, Uint8Array.from(bytes));
}

export function decodeInteger(buf: Uint8Array, node: DerNode): bigint {
  if ((node.tag !== 0x02 && node.tag !== 0x0a) || node.contentLen === 0) {
    throw new DerError("bad DER integer");
  }
  if ((buf[node.contentStart]! & 0x80) !== 0) throw new DerError("negative DER integer");
  let value = 0n;
  for (let i = node.contentStart; i < node.end; i += 1) {
    value = (value << 8n) | BigInt(buf[i]!);
  }
  return value;
}

export function encodeOid(oid: string): Uint8Array {
  const parts = oid.split(".").map((part) => BigInt(part));
  if (parts.length < 2) throw new DerError("bad OID");
  const bytes: number[] = [Number(parts[0]! * 40n + parts[1]!)];
  for (const part of parts.slice(2)) {
    if (part === 0n) {
      bytes.push(0);
      continue;
    }
    const chunk: number[] = [];
    let v = part;
    while (v > 0n) {
      chunk.unshift(Number(v & 0x7fn));
      v >>= 7n;
    }
    for (let i = 0; i < chunk.length - 1; i += 1) chunk[i] = chunk[i]! | 0x80;
    bytes.push(...chunk);
  }
  return encodeTlv(0x06, Uint8Array.from(bytes));
}

export function decodeOid(buf: Uint8Array, node: DerNode): string {
  if (node.tag !== 0x06 || node.contentLen === 0) throw new DerError("bad DER OID");
  const first = buf[node.contentStart]!;
  const parts = [Math.floor(first / 40), first % 40];
  let value = 0n;
  for (let i = node.contentStart + 1; i < node.end; i += 1) {
    const byte = buf[i]!;
    value = (value << 7n) | BigInt(byte & 0x7f);
    if ((byte & 0x80) === 0) {
      parts.push(Number(value));
      value = 0n;
    }
  }
  return parts.join(".");
}

export function encodeOctetString(bytes: Uint8Array): Uint8Array {
  return encodeTlv(0x04, bytes);
}

export function encodeBitString(bytes: Uint8Array, unusedBits = 0): Uint8Array {
  const content = new Uint8Array(1 + bytes.length);
  content[0] = unusedBits;
  content.set(bytes, 1);
  return encodeTlv(0x03, content);
}

export function encodeSequence(...items: Uint8Array[]): Uint8Array {
  return encodeTlv(0x30, concatBytes(...items));
}

const UTC_TIME_RE = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})$/;
const GENERALIZED_TIME_RE =
  /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.(\d+))?(Z|[+-]\d{4})$/;

export function parseTime(buf: Uint8Array, node: DerNode): Date {
  const text = Buffer.from(buf.slice(node.contentStart, node.end)).toString("latin1");
  let year: number;
  let rest: RegExpMatchArray | null;
  if (node.tag === 0x17) {
    rest = UTC_TIME_RE.exec(text);
    if (!rest) throw new DerError("bad UTCTime");
    const yy = Number(rest[1]);
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
  } else if (node.tag === 0x18) {
    rest = GENERALIZED_TIME_RE.exec(text);
    if (!rest) throw new DerError("bad GeneralizedTime");
    year = Number(rest[1]);
  } else {
    throw new DerError("bad time tag");
  }
  const month = Number(rest[2]);
  const day = Number(rest[3]);
  const hour = Number(rest[4]);
  const minute = Number(rest[5]);
  const second = rest[6] ? Number(rest[6]) : 0;
  const fraction = node.tag === 0x18 && rest[7] ? Number(`0.${rest[7]}`) : 0;
  const zone: string = rest[rest.length - 1]!;
  let ms = Date.UTC(year, month - 1, day, hour, minute, second);
  const parsed = new Date(ms);
  if (
    parsed.getUTCFullYear() !== year ||
    parsed.getUTCMonth() !== month - 1 ||
    parsed.getUTCDate() !== day ||
    parsed.getUTCHours() !== hour ||
    parsed.getUTCMinutes() !== minute ||
    parsed.getUTCSeconds() !== second
  ) {
    throw new DerError("time out of range");
  }
  ms += Math.floor(fraction * 1000);
  if (zone !== "Z") {
    const sign = zone[0] === "+" ? 1 : -1;
    const offsetMinutes = Number(zone.slice(1, 3)) * 60 + Number(zone.slice(3, 5));
    ms -= sign * offsetMinutes * 60_000;
  }
  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour > 23 ||
    minute > 59 ||
    second > 60
  ) {
    throw new DerError("time out of range");
  }
  return new Date(ms);
}

export function decodeBitString(buf: Uint8Array, node: DerNode): Uint8Array {
  if (node.tag !== 0x03 || node.contentLen === 0) throw new DerError("bad BIT STRING");
  const unused = buf[node.contentStart]!;
  if (unused > 7) throw new DerError("bad BIT STRING padding");
  return buf.slice(node.contentStart + 1, node.end);
}
