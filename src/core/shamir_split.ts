// SPDX-License-Identifier: Apache-2.0
// Port of shamir_split.py (frozen Bubble v1.0.0 commit 84a9320).
//
// Shamir threshold secret sharing over GF(2^8) with the AES polynomial 0x11b.

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, randomBytes, utf8 } from "./bytes.js";

export const GF_POLY = 0x11b;
export const MAX_SHARES = 255;
export const COMMITMENT_DOMAIN = utf8("bubble-shamir-v1|");

export class ShamirError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ShamirError";
  }
}

export class ShamirValidationError extends ShamirError {
  constructor(message: string) {
    super(message);
    this.name = "ShamirValidationError";
  }
}

function gfMul(a: number, b: number): number {
  let res = 0;
  a &= 0xff;
  let bb = b;
  while (bb) {
    if (bb & 1) res ^= a;
    a <<= 1;
    if (a & 0x100) a ^= GF_POLY;
    bb >>= 1;
  }
  return res & 0xff;
}

function gfPow(a: number, exponent: number): number {
  let result = 1;
  let base = a & 0xff;
  let e = exponent;
  while (e) {
    if (e & 1) result = gfMul(result, base);
    base = gfMul(base, base);
    e >>= 1;
  }
  return result;
}

function gfInv(a: number): number {
  if (a === 0) throw new Error("inverse of 0 does not exist");
  return gfPow(a, 254);
}

function requireInt(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new ShamirValidationError(`${name} must be an integer`);
  }
  return value;
}

function asBytes(value: unknown, name: string): Uint8Array {
  if (value instanceof Uint8Array) return value;
  throw new ShamirValidationError(`${name} must be bytes`);
}

interface ParsedShards {
  raws: Uint8Array[];
  xs: number[];
  payloads: Uint8Array[];
}

function parseShards(shards: unknown, threshold: unknown): ParsedShards {
  const th = requireInt(threshold, "threshold");
  if (th < 1 || th > MAX_SHARES) {
    throw new ShamirValidationError(`threshold must be between 1 and ${MAX_SHARES}`);
  }
  if (
    shards === null ||
    shards === undefined ||
    shards instanceof Uint8Array ||
    typeof shards === "string"
  ) {
    throw new ShamirValidationError("shards must be a sequence of shard byte strings");
  }
  let rawList: unknown[];
  try {
    rawList = Array.from(shards as Iterable<unknown>);
  } catch {
    throw new ShamirValidationError("shards must be an iterable");
  }
  if (rawList.length < th) {
    throw new ShamirValidationError(
      `need at least ${th} shards to reconstruct, got ${rawList.length}`,
    );
  }
  if (rawList.length > MAX_SHARES) {
    throw new ShamirValidationError(`too many shards supplied: ${rawList.length} > ${MAX_SHARES}`);
  }
  const raws: Uint8Array[] = [];
  const xs: number[] = [];
  const payloads: Uint8Array[] = [];
  const seen = new Set<number>();
  let shareLen: number | null = null;
  for (const rawValue of rawList) {
    const raw = asBytes(rawValue, "shard");
    if (raw.length < 2) {
      throw new ShamirValidationError("shard too short: expected x byte plus payload");
    }
    const x = raw[0]!;
    if (x === 0) throw new ShamirValidationError("shard x-coordinate 0 is reserved and refused");
    if (seen.has(x)) throw new ShamirValidationError("duplicate x-coordinate in provided shards");
    seen.add(x);
    const payload = raw.slice(1);
    if (shareLen === null) shareLen = payload.length;
    else if (payload.length !== shareLen) throw new ShamirValidationError("inconsistent shard sizes");
    raws.push(raw);
    xs.push(x);
    payloads.push(payload);
  }
  return { raws, xs, payloads };
}

function interpolate(xs: number[], payloads: Uint8Array[]): Uint8Array {
  const shareLen = payloads[0]!.length;
  const secretBytes = new Uint8Array(shareLen);
  for (let idx = 0; idx < shareLen; idx++) {
    const ys = payloads.map((p) => p[idx]!);
    let secretByte = 0;
    for (let i = 0; i < xs.length; i++) {
      const xi = xs[i]!;
      let num = 1;
      let den = 1;
      for (let j = 0; j < xs.length; j++) {
        if (i === j) continue;
        const xj = xs[j]!;
        num = gfMul(num, xj);
        den = gfMul(den, xi ^ xj);
      }
      const li = gfMul(num, gfInv(den));
      secretByte ^= gfMul(ys[i]!, li);
    }
    secretBytes[idx] = secretByte;
  }
  return secretBytes;
}

export interface SplitResult {
  shards: Uint8Array[];
  commitments: string[];
  n: number;
  k: number;
  version: number;
}

export function split(
  secret: Uint8Array,
  options: { threshold: number; shares: number },
): SplitResult {
  if (!(secret instanceof Uint8Array)) {
    throw new ShamirValidationError("secret must be bytes");
  }
  if (secret.length === 0) throw new ShamirValidationError("secret must not be empty");
  const threshold = requireInt(options.threshold, "threshold");
  const shares = requireInt(options.shares, "shares");
  if (!(1 <= threshold && threshold <= shares && shares <= MAX_SHARES)) {
    throw new ShamirValidationError(
      `invalid parameters: require 1 <= threshold <= shares <= ${MAX_SHARES}`,
    );
  }

  const coeffsPerByte: number[][] = [];
  for (const byte of secret) {
    const coeffs = [byte, ...randomBytes(threshold - 1)];
    coeffsPerByte.push(coeffs);
  }

  const shards: Uint8Array[] = [];
  for (let x = 1; x <= shares; x++) {
    const shard = new Uint8Array(1 + secret.length);
    shard[0] = x;
    let idx = 1;
    for (const coeffs of coeffsPerByte) {
      let y = coeffs[coeffs.length - 1]!;
      for (let k = coeffs.length - 2; k >= 0; k--) {
        y = gfMul(y, x) ^ coeffs[k]!;
      }
      shard[idx++] = y;
    }
    shards.push(shard);
  }

  return {
    shards,
    commitments: shards.map((shard) => commitment(shard)),
    n: shares,
    k: threshold,
    version: 1,
  };
}

export function combine(shards: unknown, options: { threshold: number }): Uint8Array {
  const parsed = parseShards(shards, options.threshold);
  return interpolate(parsed.xs, parsed.payloads);
}

export function commitment(shard: unknown): string {
  const raw = asBytes(shard, "shard");
  return bytesToHex(sha256(concatBytes(COMMITMENT_DOMAIN, raw)));
}

function constantTimeStringEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function verifyCommitment(shard: unknown, expected: unknown): boolean {
  if (typeof expected !== "string") return false;
  return constantTimeStringEqual(commitment(shard), expected.toLowerCase());
}

export function combineVerified(
  shards: unknown,
  options: { threshold: number; commitments: unknown },
): Uint8Array {
  const parsed = parseShards(shards, options.threshold);
  const commitments = options.commitments;
  if (
    commitments === null ||
    commitments === undefined ||
    commitments instanceof Uint8Array ||
    typeof commitments === "string"
  ) {
    throw new ShamirValidationError("commitments must be a sequence of hex digests");
  }
  let commitmentList: unknown[];
  try {
    commitmentList = Array.from(commitments as Iterable<unknown>);
  } catch {
    throw new ShamirValidationError("commitments must be iterable");
  }
  if (commitmentList.length === 0) throw new ShamirValidationError("commitments must not be empty");
  for (let i = 0; i < parsed.raws.length; i++) {
    const raw = parsed.raws[i]!;
    const x = parsed.xs[i]!;
    if (x > commitmentList.length) {
      throw new ShamirValidationError(`shard ${x} has no matching commitment at index ${x - 1}`);
    }
    const expected = commitmentList[x - 1];
    if (typeof expected !== "string" || !constantTimeStringEqual(commitment(raw), expected.toLowerCase())) {
      throw new ShamirValidationError(`commitment mismatch for shard ${x}`);
    }
  }
  return interpolate(parsed.xs, parsed.payloads);
}
