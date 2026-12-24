// SPDX-License-Identifier: Apache-2.0
// Port of era_verify.py (frozen Bubble v1.0.0 commit 84a9320).
//
// The ERA front door: seal under an era key held in an EpochStore, open while
// the era is present, shred the era, refuse the same seal afterwards.

import * as fs from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, utf8 } from "./bytes.js";
import * as BL from "./bubble_life.js";
import * as CC from "./chain_context.js";
import * as ES from "./epoch_store.js";

export const FORMAT = "bubble-era-seal-v1";
export const DEMO_ERA = 7;
export const DEMO_VAULT_KEY = sha256(utf8("bubble-era-verify-demo-vault-key"));
export const DEMO_MESSAGE = utf8(
  "this message is sealed under era 7 and dies when era 7 is shredded",
);
export const DEMO_HABITAT = CC.makeHabitatDigestEvm(11155111, "sepolia");

const HEX_CHARS = "0123456789abcdefABCDEF";

export class EraVerifyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EraVerifyError";
  }
}

function isHex(value: unknown, length?: number): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  if (value.length % 2 !== 0) return false;
  if (length !== undefined && value.length !== length) return false;
  for (const ch of value) if (!HEX_CHARS.includes(ch)) return false;
  return true;
}

function checkEraValue(name: string, value: unknown): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new EraVerifyError(`${name} must be an integer`);
  }
  if (value < 1 || value > BL.MAX_EPOCH) {
    throw new EraVerifyError(`${name} must be in [1, ${BL.MAX_EPOCH}]`);
  }
  return value;
}

function decodeBase64Strict(text: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) {
    throw new EraVerifyError("blob must be valid base64");
  }
  const bytes = new Uint8Array(Buffer.from(text, "base64"));
  if (Buffer.from(bytes).toString("base64") !== text) {
    throw new EraVerifyError("blob must be valid base64");
  }
  return bytes;
}

export interface SealRecord {
  format: string;
  era: number;
  epoch: number;
  habitat: string;
  blob: string;
  plaintext_sha256: string;
}

export interface ParsedRecord {
  era: number;
  epoch: number;
  habitat: Uint8Array;
  blob: Uint8Array;
  expected: string;
}

export function parseRecord(record: unknown): ParsedRecord {
  if (typeof record !== "object" || record === null || Array.isArray(record)) {
    throw new EraVerifyError("seal record must be a JSON object");
  }
  const obj = record as Record<string, unknown>;
  const fmt = obj.format;
  if (fmt !== FORMAT) {
    throw new EraVerifyError(`unsupported seal format: ${String(fmt)}`);
  }
  const era = checkEraValue("era", obj.era);
  const epoch = checkEraValue("epoch", obj.epoch);

  const habitatHex = obj.habitat;
  if (!isHex(habitatHex)) {
    throw new EraVerifyError("habitat must be an even-length hex string");
  }
  const habitat = hexToBytes(habitatHex as string);

  const blobB64 = obj.blob;
  if (typeof blobB64 !== "string" || blobB64.length === 0) {
    throw new EraVerifyError("blob must be a non-empty base64 string");
  }
  const blob = decodeBase64Strict(blobB64);
  if (blob.length < BL.NONCE_BYTES + BL.TAG_BYTES) {
    throw new EraVerifyError("blob is too short");
  }

  const expected = obj.plaintext_sha256;
  if (!isHex(expected, 64)) {
    throw new EraVerifyError("plaintext_sha256 must be 64 hex characters");
  }
  return {
    era,
    epoch,
    habitat,
    blob,
    expected: (expected as string).toLowerCase(),
  };
}

function vaultKeyOrThrow(value: unknown): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== 32) {
    throw new EraVerifyError("vault key must be exactly 32 bytes");
  }
  return value;
}

export interface VerifyResult {
  status: "OPENED" | "REFUSED";
  reason: string;
  era: number;
}

export function verifySeal(
  record: unknown,
  storeRoot: string,
  options: { vault_key?: Uint8Array; window?: number } = {},
): VerifyResult {
  const vaultKey = vaultKeyOrThrow(options.vault_key ?? DEMO_VAULT_KEY);
  const window = options.window ?? 1;
  const parsed = parseRecord(record);
  const store = new ES.EpochStore(storeRoot, window);
  let key: Uint8Array;
  try {
    key = store.get(parsed.era, { vault_key: vaultKey, current: parsed.epoch });
  } catch (error) {
    if (error instanceof ES.StoreError) {
      return { status: "REFUSED", reason: error.message, era: parsed.era };
    }
    throw error;
  }
  let plain: Uint8Array;
  try {
    plain = BL.open_(key, parsed.blob, {
      epoch: parsed.epoch,
      habitat: parsed.habitat,
    });
  } catch (error) {
    if (error instanceof BL.LifeError) {
      return { status: "REFUSED", reason: error.message, era: parsed.era };
    }
    throw error;
  }
  const actual = bytesToHex(sha256(plain));
  if (actual !== parsed.expected) {
    return { status: "REFUSED", reason: "plaintext digest mismatch", era: parsed.era };
  }
  return { status: "OPENED", reason: "era key present and message recovered", era: parsed.era };
}

export function shredEra(
  storeRoot: string,
  era: number,
  options: { vault_key?: Uint8Array; window?: number } = {},
): number[] {
  const eraNum = checkEraValue("era", era);
  const vaultKey = vaultKeyOrThrow(options.vault_key ?? DEMO_VAULT_KEY);
  const window = options.window ?? 1;
  const store = new ES.EpochStore(storeRoot, window);
  return store.prune(eraNum + window + 1, { vault_key: vaultKey });
}

export function makeDemoSeal(
  storeRoot: string,
  options: { era?: number; message?: Uint8Array; vault_key?: Uint8Array } = {},
): SealRecord {
  const era = checkEraValue("era", options.era ?? DEMO_ERA);
  const message = options.message ?? DEMO_MESSAGE;
  if (!(message instanceof Uint8Array) || message.length === 0) {
    throw new EraVerifyError("message must be non-empty bytes");
  }
  const vaultKey = vaultKeyOrThrow(options.vault_key ?? DEMO_VAULT_KEY);
  const store = new ES.EpochStore(storeRoot, 1);
  const key = store.create(era, { vault_key: vaultKey });
  const blob = BL.seal(key, message, { epoch: era, habitat: DEMO_HABITAT });
  return {
    format: FORMAT,
    era,
    epoch: era,
    habitat: bytesToHex(DEMO_HABITAT),
    blob: Buffer.from(blob).toString("base64"),
    plaintext_sha256: bytesToHex(sha256(message)),
  };
}

export interface DemoResult {
  record: SealRecord;
  before: VerifyResult;
  destroyed: number[];
  after: VerifyResult;
  checks: [string, boolean][];
}

export function runDemo(storeRoot: string): DemoResult {
  const record = makeDemoSeal(storeRoot);
  const before = verifySeal(record, storeRoot);
  const destroyed = shredEra(storeRoot, record.era);
  const after = verifySeal(record, storeRoot);
  const checks: [string, boolean][] = [
    ["message opened before shred", before.status === "OPENED"],
    ["era listed as destroyed", destroyed.includes(record.era)],
    ["message refused after shred", after.status === "REFUSED"],
    ["refusal names the destroyed era", after.reason.toLowerCase().includes("destroyed")],
  ];
  return { record, before, destroyed, after, checks };
}

export function loadVaultKey(filePath: string): Uint8Array {
  const raw = fs.readFileSync(filePath, "utf8").trim();
  if (raw.length !== 64 || ![...raw].every((ch) => HEX_CHARS.includes(ch))) {
    throw new EraVerifyError("vault key file must contain exactly 64 hex characters");
  }
  return hexToBytes(raw);
}
