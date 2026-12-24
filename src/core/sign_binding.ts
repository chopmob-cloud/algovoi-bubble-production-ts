// SPDX-License-Identifier: Apache-2.0
// Port of sign_binding.py (frozen Bubble v1.0.0 commit 84a9320).
//
// Dual-signature binding over Ed25519 and ML-DSA-65 with a context string
// bound to suite_id and era: context = "bubble-sig-v1|suite|era=N" and the
// signed message = context_bytes || sha256(payload).

import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8 } from "./bytes.js";

const SUITE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export class Ed25519PublicKey {
  private readonly raw: Uint8Array;

  private constructor(raw: Uint8Array) {
    this.raw = raw;
  }

  static fromPublicBytes(bytes: Uint8Array): Ed25519PublicKey {
    if (!(bytes instanceof Uint8Array) || bytes.length !== 32) {
      throw new Error("Ed25519 public key must be 32 bytes");
    }
    return new Ed25519PublicKey(new Uint8Array(bytes));
  }

  publicBytesRaw(): Uint8Array {
    return new Uint8Array(this.raw);
  }

  verify(signature: Uint8Array, message: Uint8Array): boolean {
    try {
      return ed25519.verify(signature, message, this.raw);
    } catch {
      return false;
    }
  }
}

export class Ed25519PrivateKey {
  private readonly seed: Uint8Array;
  private readonly pub: Uint8Array;

  private constructor(seed: Uint8Array, pub: Uint8Array) {
    this.seed = seed;
    this.pub = pub;
  }

  static generate(): Ed25519PrivateKey {
    const seed = ed25519.utils.randomSecretKey();
    return new Ed25519PrivateKey(seed, ed25519.getPublicKey(seed));
  }

  static fromPrivateBytes(seed: Uint8Array): Ed25519PrivateKey {
    if (!(seed instanceof Uint8Array) || seed.length !== 32) {
      throw new Error("Ed25519 private key must be 32 bytes");
    }
    const copy = new Uint8Array(seed);
    return new Ed25519PrivateKey(copy, ed25519.getPublicKey(copy));
  }

  publicKey(): Ed25519PublicKey {
    return Ed25519PublicKey.fromPublicBytes(this.pub);
  }

  privateBytesRaw(): Uint8Array {
    return new Uint8Array(this.seed);
  }

  sign(message: Uint8Array): Uint8Array {
    return ed25519.sign(message, this.seed);
  }
}

export class MLDSA65PublicKey {
  private readonly raw: Uint8Array;

  private constructor(raw: Uint8Array) {
    this.raw = raw;
  }

  static fromPublicBytes(bytes: Uint8Array): MLDSA65PublicKey {
    if (!(bytes instanceof Uint8Array) || bytes.length !== 1952) {
      throw new Error("ML-DSA-65 public key must be 1952 bytes");
    }
    return new MLDSA65PublicKey(new Uint8Array(bytes));
  }

  publicBytesRaw(): Uint8Array {
    return new Uint8Array(this.raw);
  }

  verify(signature: Uint8Array, message: Uint8Array): boolean {
    try {
      return ml_dsa65.verify(signature, message, this.raw);
    } catch {
      return false;
    }
  }
}

export class MLDSA65PrivateKey {
  private readonly secretKey: Uint8Array;
  private readonly seed: Uint8Array;
  private readonly pub: Uint8Array;

  private constructor(secretKey: Uint8Array, pub: Uint8Array, seed: Uint8Array) {
    this.secretKey = secretKey;
    this.seed = seed;
    this.pub = pub;
  }

  static generate(): MLDSA65PrivateKey {
    const seed = ed25519.utils.randomSecretKey();
    const pair = ml_dsa65.keygen(seed);
    return new MLDSA65PrivateKey(pair.secretKey, pair.publicKey, seed);
  }

  static fromSeedBytes(seed: Uint8Array): MLDSA65PrivateKey {
    if (!(seed instanceof Uint8Array) || seed.length !== 32) {
      throw new Error("ML-DSA-65 seed must be exactly 32 bytes");
    }
    const copy = new Uint8Array(seed);
    const pair = ml_dsa65.keygen(copy);
    return new MLDSA65PrivateKey(pair.secretKey, pair.publicKey, copy);
  }

  publicKey(): MLDSA65PublicKey {
    return MLDSA65PublicKey.fromPublicBytes(this.pub);
  }

  privateBytesRaw(): Uint8Array {
    return new Uint8Array(this.seed);
  }

  sign(message: Uint8Array): Uint8Array {
    return ml_dsa65.sign(message, this.secretKey);
  }
}

export type AnyPublicKey = Ed25519PublicKey | MLDSA65PublicKey;
export type AnyPrivateKey = Ed25519PrivateKey | MLDSA65PrivateKey;

export function newKey(): Ed25519PrivateKey {
  return Ed25519PrivateKey.generate();
}

export function newPqcKey(): MLDSA65PrivateKey {
  return MLDSA65PrivateKey.generate();
}

export function pqcKeyFromSeed(seed: Uint8Array): MLDSA65PrivateKey {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) {
    throw new Error("ML-DSA-65 seed must be exactly 32 bytes");
  }
  return MLDSA65PrivateKey.fromSeedBytes(seed);
}

export function contextString(options: { suite_id: string; era: number }): string {
  const { suite_id: suiteId, era } = options;
  if (typeof suiteId !== "string" || !SUITE_ID_RE.test(suiteId)) {
    throw new Error(
      "suite_id is not a valid token (allowed: [A-Za-z0-9._-], 1-64 chars; separators are not permitted inside fields)",
    );
  }
  if (typeof era !== "number" || !Number.isInteger(era) || era < 0) {
    throw new Error("era must be a non-negative int");
  }
  return `bubble-sig-v1|${suiteId}|era=${era}`;
}

export function contextMessage(options: {
  suite_id: string;
  era: number;
  payload: Uint8Array;
}): Uint8Array {
  const ctx = utf8(contextString({ suite_id: options.suite_id, era: options.era }));
  return concatBytes(ctx, sha256(options.payload));
}

function isBytesLike(value: unknown): value is Uint8Array {
  return value instanceof Uint8Array;
}

export function publicBytes(publicKey: unknown): Uint8Array {
  if (
    publicKey instanceof Ed25519PublicKey ||
    publicKey instanceof MLDSA65PublicKey
  ) {
    return publicKey.publicBytesRaw();
  }
  if (
    publicKey !== null &&
    typeof publicKey === "object" &&
    typeof (publicKey as { publicBytesRaw?: unknown }).publicBytesRaw === "function"
  ) {
    const raw = (publicKey as { publicBytesRaw(): unknown }).publicBytesRaw();
    if (isBytesLike(raw)) return new Uint8Array(raw);
  }
  throw new TypeError("public key must expose publicBytesRaw()");
}

export function sign(
  key: Ed25519PrivateKey | MLDSA65PrivateKey,
  options: { suite_id: string; era: number; payload: Uint8Array },
): Uint8Array {
  return key.sign(contextMessage(options));
}

export function verify(
  publicKey: unknown,
  signature: Uint8Array,
  options: { suite_id: string; era: number; payload: Uint8Array },
): boolean {
  try {
    const message = contextMessage(options);
    if (publicKey instanceof Ed25519PublicKey || publicKey instanceof MLDSA65PublicKey) {
      return publicKey.verify(signature, message);
    }
    return false;
  } catch {
    return false;
  }
}

export interface VerifyOptions {
  classical_public_key: unknown;
  pqc_public_key: unknown;
  suite_id: string;
  era: number;
  payload: Uint8Array;
}

export class SignatureBundle {
  readonly classical_sig: Uint8Array | null;
  readonly pqc_sig: Uint8Array | null;

  constructor(classical_sig: Uint8Array | null, pqc_sig: Uint8Array | null) {
    this.classical_sig = classical_sig;
    this.pqc_sig = pqc_sig;
  }

  verify(options: VerifyOptions): boolean {
    if (this.classical_sig === null || this.pqc_sig === null) return false;
    let sameKey: boolean;
    try {
      const left = publicBytes(options.classical_public_key);
      const right = publicBytes(options.pqc_public_key);
      sameKey = left.length === right.length && left.every((b, i) => b === right[i]);
    } catch {
      return false;
    }
    if (sameKey) return false;
    return (
      verify(options.classical_public_key, this.classical_sig, {
        suite_id: options.suite_id,
        era: options.era,
        payload: options.payload,
      }) &&
      verify(options.pqc_public_key, this.pqc_sig, {
        suite_id: options.suite_id,
        era: options.era,
        payload: options.payload,
      })
    );
  }
}

export interface SigningHalf {
  publicKeyBytes(): Uint8Array;
  sign(message: Uint8Array): Uint8Array;
}

export class SoftwareSigningHalf implements SigningHalf {
  private readonly key: Ed25519PrivateKey | MLDSA65PrivateKey;

  constructor(privateKey: Ed25519PrivateKey | MLDSA65PrivateKey) {
    if (
      !(privateKey instanceof Ed25519PrivateKey) &&
      !(privateKey instanceof MLDSA65PrivateKey)
    ) {
      throw new TypeError("private_key must be an Ed25519 or ML-DSA-65 private key object");
    }
    this.key = privateKey;
  }

  publicKeyBytes(): Uint8Array {
    return this.key.publicKey().publicBytesRaw();
  }

  sign(message: Uint8Array): Uint8Array {
    if (!isBytesLike(message)) throw new TypeError("message must be bytes-like");
    return this.key.sign(message);
  }
}

export class HsmSigningHalf implements SigningHalf {
  private readonly key: SigningHalf;

  constructor(hsmKey: SigningHalf) {
    if (!isSigningHalf(hsmKey)) {
      throw new TypeError("hsm_key must expose publicKeyBytes() and sign()");
    }
    this.key = hsmKey;
  }

  publicKeyBytes(): Uint8Array {
    return this.key.publicKeyBytes();
  }

  sign(message: Uint8Array): Uint8Array {
    if (!isBytesLike(message)) throw new TypeError("message must be bytes-like");
    return this.key.sign(message);
  }
}

export function isSigningHalf(value: unknown): value is SigningHalf {
  if (isBytesLike(value)) return false;
  if (value === null || typeof value !== "object") return false;
  const candidate = value as { publicKeyBytes?: unknown; sign?: unknown };
  return typeof candidate.publicKeyBytes === "function" && typeof candidate.sign === "function";
}

function halfPublicBytes(half: unknown, name: string): Uint8Array {
  if (!isSigningHalf(half)) {
    throw new TypeError(
      `${name} must be a SigningHalf with publicKeyBytes() and sign(); raw key bytes are refused (F8)`,
    );
  }
  const raw = half.publicKeyBytes();
  if (!isBytesLike(raw) || raw.length === 0) {
    throw new RangeError(`${name}.publicKeyBytes() must return non-empty bytes`);
  }
  return new Uint8Array(raw);
}

export function bundleFromHalves(options: {
  classical_half: SigningHalf;
  pqc_half: SigningHalf;
  suite_id: string;
  era: number;
  payload: Uint8Array;
}): SignatureBundle {
  const classicalPub = halfPublicBytes(options.classical_half, "classical_half");
  const pqcPub = halfPublicBytes(options.pqc_half, "pqc_half");
  if (
    classicalPub.length === pqcPub.length &&
    classicalPub.every((b, i) => b === pqcPub[i])
  ) {
    throw new Error(
      "classical and PQC keys must be distinct: one key cannot occupy both roles",
    );
  }
  const message = contextMessage({
    suite_id: options.suite_id,
    era: options.era,
    payload: options.payload,
  });
  return new SignatureBundle(
    options.classical_half.sign(message),
    options.pqc_half.sign(message),
  );
}

export function bundleFor(options: {
  classical_key: Ed25519PrivateKey;
  pqc_key: Ed25519PrivateKey | MLDSA65PrivateKey;
  suite_id: string;
  era: number;
  payload: Uint8Array;
}): SignatureBundle {
  const classicalPub = options.classical_key.publicKey().publicBytesRaw();
  const pqcPub = options.pqc_key.publicKey().publicBytesRaw();
  if (
    classicalPub.length === pqcPub.length &&
    classicalPub.every((b, i) => b === pqcPub[i])
  ) {
    throw new Error(
      "classical and PQC keys must be distinct: one key cannot occupy both roles",
    );
  }
  return bundleFromHalves({
    classical_half: new SoftwareSigningHalf(options.classical_key),
    pqc_half: new SoftwareSigningHalf(options.pqc_key),
    suite_id: options.suite_id,
    era: options.era,
    payload: options.payload,
  });
}
