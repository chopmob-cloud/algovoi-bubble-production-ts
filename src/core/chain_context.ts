// SPDX-License-Identifier: Apache-2.0
// Port of the chain_context.py habitat factories (frozen Bubble v1.0.0
// commit 84a9320): EVM EIP-155 binding plus the genesis and named factories.

import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, uint64be, utf8 } from "./bytes.js";

export const RESERVED_GENESIS_IDS = new Set(["evm", "named"]);

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

export function makeHabitatDigestEvm(chainId: number, name: string): Uint8Array {
  if (!isInt(chainId) || chainId <= 0) {
    throw new RangeError(`chain_id must be a positive integer, got ${String(chainId)}`);
  }
  if (chainId >= 2 ** 64 || !Number.isSafeInteger(chainId)) {
    throw new RangeError(`chain_id must fit the EIP-155 u64 bound (< 2**64), got ${chainId}`);
  }
  if (typeof name !== "string" || name.length === 0 || name.includes("\u0000")) {
    throw new RangeError("name must be a non-empty string without null bytes");
  }
  return sha256(concatBytes(utf8("evm\u0000"), uint64be(chainId), utf8("\u0000"), utf8(name)));
}

export function makeHabitatDigest(options: {
  genesis_id: string;
  genesis_hash_b64: string;
}): Uint8Array {
  const { genesis_id: genesisId, genesis_hash_b64: genesisHashB64 } = options;
  if (typeof genesisId !== "string" || genesisId.length === 0) {
    throw new RangeError("genesis_id must be a non-empty string");
  }
  if (genesisId.includes("\u0000")) {
    throw new RangeError(
      "genesis_id must not contain null bytes; the null byte is used as a separator in the preimage and its presence would undermine the collision-resistance argument",
    );
  }
  if (RESERVED_GENESIS_IDS.has(genesisId)) {
    throw new RangeError(
      `genesis_id ${JSON.stringify(genesisId)} is reserved as a domain tag by another factory`,
    );
  }
  if (typeof genesisHashB64 !== "string") {
    throw new RangeError("genesis_hash_b64 must be a base64 string");
  }
  let raw: Uint8Array;
  try {
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(genesisHashB64) || genesisHashB64.length % 4 !== 0) {
      throw new Error("not valid base64");
    }
    raw = new Uint8Array(Buffer.from(genesisHashB64, "base64"));
  } catch (error) {
    throw new RangeError(`genesis_hash_b64 is not valid base64: ${error}`);
  }
  if (raw.length !== 32) {
    throw new RangeError(`genesis hash must decode to 32 bytes, got ${raw.length}`);
  }
  return sha256(concatBytes(utf8(genesisId), utf8("\u0000"), raw));
}

export function makeHabitatDigestNamed(canonicalName: string): Uint8Array {
  if (typeof canonicalName !== "string" || canonicalName.length === 0) {
    throw new RangeError("canonical_name must be a non-empty string");
  }
  if (canonicalName.includes("\u0000")) {
    throw new RangeError("canonical_name must not contain null bytes");
  }
  return sha256(concatBytes(utf8("named\u0000"), utf8(canonicalName)));
}
