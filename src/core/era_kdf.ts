// SPDX-License-Identifier: Apache-2.0
// Port of era_kdf.py (frozen Bubble v1.0.0 commit 84a9320).
//
// HKDF-SHA256 over a caller-supplied secret with a five-field, length-prefixed
// info: suite_id, era, habitat_digest, mlkem_ct_digest, purpose.

import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, uint32be, utf8 } from "./bytes.js";

export const KEY_LEN = 32;
export const MAX_FIELD_LEN = 65536;
export const MAX_ERA = 1024;

function isBytesLike(value: unknown): value is Uint8Array {
  return value instanceof Uint8Array;
}

function b(x: unknown): Uint8Array {
  let out: Uint8Array;
  if (typeof x === "string") out = utf8(x);
  else if (isBytesLike(x)) out = x;
  else {
    throw new TypeError(`KDF info field must be str or bytes-like, got ${typeof x}`);
  }
  if (out.length > MAX_FIELD_LEN) {
    throw new RangeError(`KDF info field too large: ${out.length} bytes (max ${MAX_FIELD_LEN})`);
  }
  return out;
}

function checkEra(era: unknown): number {
  if (typeof era !== "number" || !Number.isInteger(era)) {
    throw new TypeError(`era must be an int, got ${typeof era}`);
  }
  if (era < 0) throw new RangeError(`era must be non-negative, got ${era}`);
  if (era > MAX_ERA) throw new RangeError(`era must be <= ${MAX_ERA}, got ${era}`);
  return era;
}

function field(x: unknown): Uint8Array {
  const bytes = b(x);
  return concatBytes(uint32be(bytes.length), bytes);
}

export function deriveEraKey(
  secret: Uint8Array,
  options: {
    suite_id: string;
    era: number;
    habitat_digest: Uint8Array | string;
    mlkem_ct_digest: Uint8Array | string;
    purpose: string;
  },
): Uint8Array {
  const era = checkEra(options.era);
  if (
    (typeof options.habitat_digest === "string" || isBytesLike(options.habitat_digest)) &&
    options.habitat_digest.length === 0
  ) {
    throw new RangeError("habitat_digest must be non-empty");
  }
  if (
    (typeof options.mlkem_ct_digest === "string" || isBytesLike(options.mlkem_ct_digest)) &&
    options.mlkem_ct_digest.length === 0
  ) {
    throw new RangeError("mlkem_ct_digest must be non-empty");
  }
  const info = concatBytes(
    field(options.suite_id),
    field(String(era)),
    field(options.habitat_digest),
    field(options.mlkem_ct_digest),
    field(options.purpose),
  );
  return hkdf(sha256, secret, undefined, info, KEY_LEN);
}

export function ratchetStep(prevKey: Uint8Array, era: number, purpose = "era"): Uint8Array {
  checkEra(era);
  return hkdf(sha256, new Uint8Array(0), prevKey, utf8(`${purpose}:${era}`), KEY_LEN);
}

export function eraKeyChain(
  secret: Uint8Array,
  eras: Iterable<number>,
  options: {
    suite_id: string;
    habitat_digest: Uint8Array | string;
    mlkem_ct_digest: Uint8Array | string;
    purpose?: string;
  },
): Map<number, Uint8Array> {
  const out = new Map<number, Uint8Array>();
  const purpose = options.purpose ?? "era";
  let prev: Uint8Array | null = null;
  for (const era of eras) {
    if (prev === null) {
      prev = deriveEraKey(secret, {
        suite_id: options.suite_id,
        era,
        habitat_digest: options.habitat_digest,
        mlkem_ct_digest: options.mlkem_ct_digest,
        purpose,
      });
    } else {
      prev = ratchetStep(prev, era, purpose);
    }
    out.set(era, prev);
  }
  return out;
}

export function sha256Hex(data: Uint8Array): string {
  return bytesToHex(sha256(data));
}
