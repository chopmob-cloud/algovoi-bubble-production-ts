// SPDX-License-Identifier: Apache-2.0
// Port of bubble_life.py (frozen Bubble v1.0.0 commit 84a9320).
//
// AES-256-GCM seal/open with an epoch+habitat AAD and the forward-only HKDF
// ratchet. The sealed blob layout is nonce(12) || ciphertext || tag(16).

import { gcm } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, randomBytes, uint32be, uint64be, utf8 } from "./bytes.js";

export const RATCHET_LABEL: Uint8Array = utf8("bubble ratchet");
export const KEY_BYTES = 32;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
export const MAX_EPOCH = 100_000;

export class LifeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LifeError";
  }
}

function isBytesLike(value: unknown): value is Uint8Array {
  return value instanceof Uint8Array;
}

function checkKey(key: Uint8Array): void {
  if (!isBytesLike(key)) throw new LifeError("Key must be bytes");
  if (key.length !== KEY_BYTES) throw new LifeError(`Key must be ${KEY_BYTES} bytes`);
}

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

export function ratchet(dek: Uint8Array, epoch: number): Uint8Array {
  checkKey(dek);
  if (!isInt(epoch) || epoch < 2) {
    throw new LifeError("epoch must be an integer >= 2 for ratchet");
  }
  if (epoch > MAX_EPOCH) {
    throw new LifeError("epoch exceeds the supported maximum");
  }
  const info = concatBytes(RATCHET_LABEL, uint64be(epoch));
  return hkdf(sha256, dek, undefined, info, KEY_BYTES);
}

export function keyAt(seed: Uint8Array, epoch: number): Uint8Array {
  checkKey(seed);
  if (!isInt(epoch) || epoch < 1) {
    throw new LifeError("epoch must be an integer >= 1 for key_at");
  }
  if (epoch > MAX_EPOCH) {
    throw new LifeError("epoch exceeds the supported maximum");
  }
  let key: Uint8Array = new Uint8Array(seed);
  if (epoch === 1) return key;
  for (let e = 2; e <= epoch; e++) key = ratchet(key, e);
  return key;
}

function makeAad(epoch: number, habitat: Uint8Array): Uint8Array {
  if (!isInt(epoch) || epoch < 1 || epoch > MAX_EPOCH) {
    throw new LifeError("epoch must be an integer in [1, MAX_EPOCH] for AAD");
  }
  if (!isBytesLike(habitat)) throw new LifeError("habitat must be bytes");
  if (habitat.length > 0xffffffff) throw new LifeError("habitat is too long for AAD");
  return concatBytes(uint64be(epoch), uint32be(habitat.length), habitat);
}

export function seal(
  key: Uint8Array,
  plaintext: Uint8Array,
  options: { epoch: number; habitat: Uint8Array },
): Uint8Array {
  checkKey(key);
  if (!isBytesLike(plaintext)) throw new LifeError("plaintext must be bytes");
  const aad = makeAad(options.epoch, options.habitat);
  const nonce = randomBytes(NONCE_BYTES);
  const cipher = gcm(key, nonce, aad);
  const ciphertext = cipher.encrypt(plaintext);
  return concatBytes(nonce, ciphertext);
}

export function open_(
  key: Uint8Array,
  blob: Uint8Array,
  options: { epoch: number; habitat: Uint8Array },
): Uint8Array {
  checkKey(key);
  if (!isBytesLike(blob)) throw new LifeError("blob must be bytes");
  const minLen = NONCE_BYTES + TAG_BYTES;
  if (blob.length < minLen) throw new LifeError("blob is too short");
  const nonce = blob.slice(0, NONCE_BYTES);
  const ciphertext = blob.slice(NONCE_BYTES);
  const aad = makeAad(options.epoch, options.habitat);
  try {
    return gcm(key, nonce, aad).decrypt(ciphertext);
  } catch {
    throw new LifeError("decryption failed");
  }
}

export interface Policy {
  readonly name: "death" | "dormancy";
  readonly stale_after_days: number;
  readonly destroy_after_days: number | null;
  readonly retains_past: boolean;
}

export function makePolicy(policy: Policy): Policy {
  if (policy.name !== "death" && policy.name !== "dormancy") {
    throw new LifeError("unknown policy");
  }
  if (!isInt(policy.stale_after_days) || policy.stale_after_days < 0) {
    throw new LifeError("stale_after_days must be a non-negative integer");
  }
  if (policy.destroy_after_days !== null) {
    if (!isInt(policy.destroy_after_days) || policy.destroy_after_days < 0) {
      throw new LifeError("destroy_after_days must be a non-negative integer");
    }
    if (policy.destroy_after_days < policy.stale_after_days) {
      throw new LifeError("destroy_after_days must be >= stale_after_days");
    }
  } else if (policy.name === "dormancy") {
    throw new LifeError("dormancy requires destroy_after_days");
  }
  if (policy.name === "death" && policy.retains_past) {
    throw new LifeError("death policy cannot retain past epochs");
  }
  return policy;
}

export function death(options: { stale_after_days?: number } = {}): Policy {
  const staleAfter = options.stale_after_days ?? 2;
  if (!isInt(staleAfter) || staleAfter < 0) {
    throw new LifeError("stale_after_days must be a non-negative integer");
  }
  return makePolicy({
    name: "death",
    stale_after_days: staleAfter,
    destroy_after_days: staleAfter,
    retains_past: false,
  });
}

export function dormancy(options: { stale_after_days: number; destroy_after_days: number }): Policy {
  const { stale_after_days, destroy_after_days } = options;
  if (!isInt(stale_after_days) || !isInt(destroy_after_days)) {
    throw new LifeError("stale_after_days and destroy_after_days must be integers");
  }
  if (stale_after_days < 0 || destroy_after_days < 0) {
    throw new LifeError("day counts must be non-negative");
  }
  if (destroy_after_days < stale_after_days) {
    throw new LifeError("destroy_after_days must be >= stale_after_days");
  }
  return makePolicy({
    name: "dormancy",
    stale_after_days,
    destroy_after_days,
    retains_past: true,
  });
}

export function health(policy: Policy, options: { days_idle: number }): "alive" | "starving" | "dead" {
  const { days_idle } = options;
  if (!isInt(days_idle)) throw new LifeError("days_idle must be an integer");
  if (days_idle < 0) throw new LifeError("days_idle cannot be negative");
  if (policy.name === "death") {
    return days_idle <= policy.stale_after_days ? "alive" : "dead";
  }
  if (policy.name === "dormancy") {
    if (days_idle <= policy.stale_after_days) return "alive";
    if (days_idle <= policy.destroy_after_days!) return "starving";
    return "dead";
  }
  throw new LifeError("unknown policy");
}

export function openable(
  policy: Policy,
  options: { blob_epoch: number; current_epoch: number; days_idle: number },
): boolean {
  const { blob_epoch, current_epoch, days_idle } = options;
  if (
    !isInt(blob_epoch) ||
    !isInt(current_epoch) ||
    blob_epoch < 1 ||
    blob_epoch > MAX_EPOCH ||
    current_epoch < 1 ||
    current_epoch > MAX_EPOCH
  ) {
    throw new LifeError("epoch arguments must be integers in [1, MAX_EPOCH]");
  }
  if (blob_epoch > current_epoch) return false;
  const state = health(policy, { days_idle });
  if (state === "dead") return false;
  if (policy.name === "death") return blob_epoch === current_epoch;
  if (policy.name === "dormancy") {
    if (policy.destroy_after_days === null) return false;
    return current_epoch - blob_epoch <= policy.destroy_after_days;
  }
  throw new LifeError("unknown policy");
}

export function advance(current_epoch: number): number {
  if (!isInt(current_epoch) || current_epoch < 1) {
    throw new LifeError("current_epoch must be a positive integer");
  }
  if (current_epoch >= MAX_EPOCH) {
    throw new LifeError("current_epoch cannot advance past MAX_EPOCH");
  }
  return current_epoch + 1;
}
