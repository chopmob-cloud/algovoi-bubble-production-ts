// SPDX-License-Identifier: Apache-2.0
// Port of production_common.py (algovoi-bubble-production 0.1.0).
//
// Shared hybrid-signature statements for the production overlays. Uses the
// frozen Bubble v1.0.0 sign_binding construction and canonical JSON.

import * as fs from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, utf8 } from "./core/bytes.js";
import * as canon from "./core/canon.js";
import * as SB from "./core/sign_binding.js";

export const PRODUCTION_SUITE = "bubble-production-v1";
const STATEMENT_KEYS = new Set([
  "payload",
  "suite_id",
  "era",
  "classical_signature",
  "pqc_signature",
]);

export class CryptoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CryptoError";
  }
}

export class CryptoUnavailableError extends CryptoError {
  constructor(message: string) {
    super(message);
    this.name = "CryptoUnavailableError";
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export class HybridPublicKey {
  readonly classical: Uint8Array;
  readonly pqc: Uint8Array;

  constructor(classical: Uint8Array, pqc: Uint8Array) {
    if (!(classical instanceof Uint8Array) || classical.length !== 32) {
      throw new CryptoError("classical public key must be 32 bytes");
    }
    if (!(pqc instanceof Uint8Array) || pqc.length !== 1952) {
      throw new CryptoError("ML-DSA-65 public key must be 1952 bytes");
    }
    this.classical = new Uint8Array(classical);
    this.pqc = new Uint8Array(pqc);
  }

  toDict(): { classical: string; pqc: string } {
    return { classical: bytesToHex(this.classical), pqc: bytesToHex(this.pqc) };
  }

  static fromDict(value: unknown): HybridPublicKey {
    if (!isPlainRecord(value)) {
      throw new CryptoError("public key mapping must have classical and pqc");
    }
    const keys = Object.keys(value);
    if (keys.length !== 2 || !keys.includes("classical") || !keys.includes("pqc")) {
      throw new CryptoError("public key mapping must have classical and pqc");
    }
    const classical = value.classical;
    const pqc = value.pqc;
    if (typeof classical !== "string" || typeof pqc !== "string") {
      throw new CryptoError("malformed public key hex");
    }
    try {
      return new HybridPublicKey(hexToBytes(classical), hexToBytes(pqc));
    } catch {
      throw new CryptoError("malformed public key hex");
    }
  }
}

export class HybridKeyPair {
  readonly classicalKey: SB.Ed25519PrivateKey;
  readonly pqcKey: SB.MLDSA65PrivateKey;
  private readonly _public: HybridPublicKey;

  constructor(options?: {
    classicalKey?: SB.Ed25519PrivateKey;
    pqcKey?: SB.MLDSA65PrivateKey;
  }) {
    this.classicalKey = options?.classicalKey ?? SB.newKey();
    this.pqcKey = options?.pqcKey ?? SB.newPqcKey();
    this._public = new HybridPublicKey(
      this.classicalKey.publicKey().publicBytesRaw(),
      this.pqcKey.publicKey().publicBytesRaw(),
    );
  }

  static generate(): HybridKeyPair {
    return new HybridKeyPair();
  }

  static fromPrivateSeeds(classicalSeed: Uint8Array, pqcSeed: Uint8Array): HybridKeyPair {
    if (!(classicalSeed instanceof Uint8Array) || classicalSeed.length !== 32) {
      throw new CryptoError("classical seed must be 32 bytes");
    }
    if (!(pqcSeed instanceof Uint8Array) || pqcSeed.length !== 32) {
      throw new CryptoError("PQC seed must be 32 bytes");
    }
    return new HybridKeyPair({
      classicalKey: SB.Ed25519PrivateKey.fromPrivateBytes(classicalSeed),
      pqcKey: SB.pqcKeyFromSeed(pqcSeed),
    });
  }

  get public(): HybridPublicKey {
    return this._public;
  }
}

function canonicalPayload(payload: unknown): Uint8Array {
  if (!isPlainRecord(payload)) {
    throw new CryptoError("statement payload must be a dict");
  }
  return canon.canonicalBytes(payload);
}

export interface SignedStatement {
  payload: Record<string, unknown>;
  suite_id: string;
  era: number;
  classical_signature: string;
  pqc_signature: string;
}

export function signPayload(
  keypair: HybridKeyPair,
  payload: Record<string, unknown>,
  options: { era: number; suite_id?: string },
): SignedStatement {
  const suiteId = options.suite_id ?? PRODUCTION_SUITE;
  if (!(keypair instanceof HybridKeyPair)) {
    throw new CryptoError("signer must be a HybridKeyPair");
  }
  const encoded = canonicalPayload(payload);
  const bundle = SB.bundleFor({
    classical_key: keypair.classicalKey,
    pqc_key: keypair.pqcKey,
    suite_id: suiteId,
    era: options.era,
    payload: encoded,
  });
  return {
    payload,
    suite_id: suiteId,
    era: options.era,
    classical_signature: bytesToHex(bundle.classical_sig!),
    pqc_signature: bytesToHex(bundle.pqc_sig!),
  };
}

export function verifySignedStatement(
  statement: unknown,
  publicKey: unknown,
  options: { expected_suite?: string; expected_era: number },
): boolean {
  const expectedSuite = options.expected_suite ?? PRODUCTION_SUITE;
  const expectedEra = options.expected_era;
  try {
    if (!isPlainRecord(statement)) return false;
    const keys = Object.keys(statement);
    if (keys.length !== STATEMENT_KEYS.size || !keys.every((k) => STATEMENT_KEYS.has(k))) {
      return false;
    }
    if (!(publicKey instanceof HybridPublicKey)) return false;
    if (statement.suite_id !== expectedSuite) return false;
    if (
      typeof expectedEra !== "number" ||
      !Number.isInteger(expectedEra) ||
      expectedEra < 0 ||
      statement.era !== expectedEra
    ) {
      return false;
    }
    const payload = statement.payload;
    if (!isPlainRecord(payload)) return false;
    const encoded = canonicalPayload(payload);
    if (typeof statement.classical_signature !== "string") return false;
    if (typeof statement.pqc_signature !== "string") return false;
    const classicalSig = hexToBytes(statement.classical_signature);
    const pqcSig = hexToBytes(statement.pqc_signature);
    if (classicalSig.length === 0 || pqcSig.length === 0) return false;
    const edPub = SB.Ed25519PublicKey.fromPublicBytes(publicKey.classical);
    const pqcPub = SB.MLDSA65PublicKey.fromPublicBytes(publicKey.pqc);
    const bundle = new SB.SignatureBundle(classicalSig, pqcSig);
    return bundle.verify({
      classical_public_key: edPub,
      pqc_public_key: pqcPub,
      suite_id: expectedSuite,
      era: expectedEra,
      payload: encoded,
    });
  } catch {
    return false;
  }
}

export function payloadDigest(payload: Record<string, unknown>): string {
  return bytesToHex(sha256(canonicalPayload(payload)));
}

// fsync_directory helper: matches the Python helper (a no-op on Windows).
export function fsyncDirectory(path: string): void {
  if (process.platform === "win32") return;
  const fd = fs.openSync(path, fs.constants.O_RDONLY | (fs.constants.O_DIRECTORY ?? 0));
  try {
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

// utf8 re-export keeps the helper reachable for modules that import it here.
export { utf8 };
