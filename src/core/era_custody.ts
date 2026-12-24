// SPDX-License-Identifier: Apache-2.0
// Port of era_custody.py (frozen Bubble v1.0.0 commit 84a9320).
//
// Threshold root custody over the unchanged ERA core: a 32-byte ERA root seed
// split into k-of-n shards, reconstructed only inside a short-lived context.

import { sha256 } from "@noble/hashes/sha2.js";
import { constantTimeEqual, bytesToHex, concatBytes, hexToBytes, utf8 } from "./bytes.js";
import * as BL from "./bubble_life.js";
import * as EK from "./era_kdf.js";
import * as SS from "./shamir_split.js";

export const SEED_LEN = 32;
export const VERSION = 1;
export const ROOT_DOMAIN = utf8("bubble-era-root-v1|");
export const MIN_SHARES = 1;
export const MAX_SHARES = 255;

const METADATA_KEYS = ["version", "k", "n", "commitments", "root_commitment"] as const;
// Stricter than the Python reference, which checks only length ahead of
// bytes.fromhex: reject non-hex metadata at validation time.
const HEX64 = /^[0-9a-fA-F]{64}$/;

export class CustodyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CustodyError";
  }
}

export class CustodyValidationError extends CustodyError {
  constructor(message: string) {
    super(message);
    this.name = "CustodyValidationError";
  }
}

export class CustodyClosedError extends CustodyError {
  constructor(message: string) {
    super(message);
    this.name = "CustodyClosedError";
  }
}

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export interface CustodyMetadata {
  version: number;
  k: number;
  n: number;
  commitments: string[];
  root_commitment: string;
}

function rootCommitment(seed: Uint8Array, version: number, k: number, n: number): Uint8Array {
  const preimage = concatBytes(ROOT_DOMAIN, new Uint8Array([version, k, n]), seed);
  return sha256(preimage);
}

export function validateMetadata(metadata: unknown): CustodyMetadata {
  if (!isPlainRecord(metadata)) throw new CustodyValidationError("metadata must be a dict");
  const missing = METADATA_KEYS.filter((name) => !(name in metadata));
  if (missing.length > 0) {
    throw new CustodyValidationError(`metadata missing keys: [${missing.join(", ")}]`);
  }
  const version = metadata.version;
  const k = metadata.k;
  const n = metadata.n;
  const commitments = metadata.commitments;
  const rootCommitmentValue = metadata.root_commitment;
  if (!isInt(version) || !isInt(k) || !isInt(n)) {
    throw new CustodyValidationError("metadata version, k and n must be integers");
  }
  if (version !== VERSION) {
    throw new CustodyValidationError(`unsupported custody version: ${version}`);
  }
  if (!(MIN_SHARES <= k && k <= n && n <= MAX_SHARES)) {
    throw new CustodyValidationError("metadata k/n out of range");
  }
  if (!Array.isArray(commitments) || commitments.length === 0) {
    throw new CustodyValidationError("metadata commitments must be a non-empty list");
  }
  if (commitments.length !== n) {
    throw new CustodyValidationError("metadata commitments length must equal n");
  }
  if (!commitments.every((c) => typeof c === "string" && HEX64.test(c))) {
    throw new CustodyValidationError("metadata commitments must be 64-character hex strings");
  }
  if (typeof rootCommitmentValue !== "string" || !HEX64.test(rootCommitmentValue)) {
    throw new CustodyValidationError(
      "metadata root_commitment must be a 64-character hex string",
    );
  }
  return {
    version,
    k,
    n,
    commitments: [...(commitments as string[])],
    root_commitment: rootCommitmentValue,
  };
}

export interface SplitRootResult {
  shards: Uint8Array[];
  commitments: string[];
  k: number;
  n: number;
  version: number;
  root_commitment: string;
  metadata: CustodyMetadata;
}

export function splitRoot(
  seed: Uint8Array,
  options: { threshold: number; shares: number },
): SplitRootResult {
  if (!(seed instanceof Uint8Array)) throw new CustodyValidationError("seed must be bytes");
  if (seed.length !== SEED_LEN) throw new CustodyValidationError("seed must be exactly 32 bytes");
  const { threshold, shares } = options;
  if (!isInt(threshold) || !isInt(shares)) {
    throw new CustodyValidationError("threshold and shares must be integers");
  }
  if (!(MIN_SHARES <= threshold && threshold <= shares && shares <= MAX_SHARES)) {
    throw new CustodyValidationError("require 1 <= threshold <= shares <= 255");
  }
  let parts: SS.SplitResult;
  try {
    parts = SS.split(seed, { threshold, shares });
  } catch (error) {
    if (error instanceof SS.ShamirError) {
      throw new CustodyValidationError(error.message);
    }
    throw error;
  }
  const commitment = rootCommitment(seed, VERSION, threshold, shares);
  const metadata: CustodyMetadata = {
    version: VERSION,
    k: threshold,
    n: shares,
    commitments: [...parts.commitments],
    root_commitment: bytesToHex(commitment),
  };
  return {
    shards: [...parts.shards],
    commitments: [...parts.commitments],
    k: threshold,
    n: shares,
    version: VERSION,
    root_commitment: bytesToHex(commitment),
    metadata,
  };
}

export function reconstructRoot(
  shards: unknown,
  options: { metadata: unknown },
): Uint8Array {
  const meta = validateMetadata(options.metadata);
  let raw: Uint8Array;
  try {
    raw = SS.combineVerified(shards, {
      threshold: meta.k,
      commitments: meta.commitments,
    });
  } catch (error) {
    if (error instanceof SS.ShamirError) {
      throw new CustodyValidationError(error.message);
    }
    throw new CustodyValidationError(error instanceof Error ? error.message : String(error));
  }
  if (raw.length !== SEED_LEN) {
    throw new CustodyValidationError("reconstructed seed has the wrong length");
  }
  const commitment = rootCommitment(raw, meta.version, meta.k, meta.n);
  let expected: Uint8Array;
  try {
    expected = hexToBytes(meta.root_commitment.toLowerCase());
  } catch {
    throw new CustodyValidationError("metadata root_commitment must be a 64-character hex string");
  }
  if (!constantTimeEqual(commitment, expected)) {
    throw new CustodyValidationError("root commitment mismatch");
  }
  return raw;
}

export class RootCustody {
  private readonly shards: unknown;
  private readonly metadata: unknown;
  private buffer: Uint8Array | null = null;
  private active = false;
  private closed = false;

  constructor(shards: unknown, options: { metadata: unknown }) {
    this.shards = shards;
    this.metadata = options.metadata;
  }

  toString(): string {
    return (
      `RootCustody(active=${this.active ? "True" : "False"}, ` +
      `closed=${this.closed ? "True" : "False"}, root=<redacted>)`
    );
  }

  enter(): this {
    if (this.closed || this.active) {
      throw new CustodyClosedError("custody context is closed or already active");
    }
    this.active = true;
    try {
      this.buffer = reconstructRoot(this.shards, { metadata: this.metadata });
    } catch (error) {
      this.active = false;
      this.closed = true;
      this.buffer = null;
      throw error;
    }
    return this;
  }

  exit(): false {
    if (this.buffer !== null) this.buffer.fill(0);
    this.active = false;
    this.closed = true;
    return false;
  }

  private requireOpen(): Uint8Array {
    if (this.closed || !this.active || this.buffer === null) {
      throw new CustodyClosedError("custody context is not open");
    }
    return this.buffer;
  }

  keyAt(era: number): Uint8Array {
    return BL.keyAt(this.requireOpen(), era);
  }

  deriveEraKey(options: {
    suite_id: string;
    era: number;
    habitat_digest: Uint8Array | string;
    mlkem_ct_digest: Uint8Array | string;
    purpose: string;
  }): Uint8Array {
    return EK.deriveEraKey(this.requireOpen(), options);
  }

  seal(_plaintext: Uint8Array, _options: { era: number; habitat: Uint8Array }): Uint8Array {
    this.requireOpen();
    throw new CustodyValidationError(
      "sealing under a root-derived key was removed in v1.0.0 (updated 2026-12-22); " +
        "use EpochStore.create() and bubble_life.seal()",
    );
  }

  open_(blob: Uint8Array, options: { era: number; habitat: Uint8Array }): Uint8Array {
    const key = this.keyAt(options.era);
    return BL.open_(key, blob, { epoch: options.era, habitat: options.habitat });
  }
}

export function withCustody<T>(
  shards: unknown,
  metadata: unknown,
  callback: (custody: RootCustody) => T,
): T {
  const custody = new RootCustody(shards, { metadata });
  custody.enter();
  try {
    return callback(custody);
  } finally {
    custody.exit();
  }
}

export function sealWithShares(
  plaintext: Uint8Array,
  options: { shards: unknown; metadata: unknown; era: number; habitat: Uint8Array },
): Uint8Array {
  return withCustody(options.shards, options.metadata, (custody) =>
    custody.seal(plaintext, { era: options.era, habitat: options.habitat }),
  );
}

export function openWithShares(
  blob: Uint8Array,
  options: { shards: unknown; metadata: unknown; era: number; habitat: Uint8Array },
): Uint8Array {
  return withCustody(options.shards, options.metadata, (custody) =>
    custody.open_(blob, { era: options.era, habitat: options.habitat }),
  );
}
