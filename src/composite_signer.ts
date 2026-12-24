// SPDX-License-Identifier: Apache-2.0
// Port of composite_signer.py (algovoi-bubble-production 0.1.0).
//
// Composite hybrid signer facade for PKCS#11 and cloud KMS backends. The
// broker sees one SignerProvider. Internally the facade requires two signing
// halves, one Ed25519 half and one ML-DSA-65 half, each supplied by a backend.

import { sha256 } from "@noble/hashes/sha2.js";
import * as canon from "./core/canon.js";
import { bytesToHex, concatBytes, utf8 } from "./core/bytes.js";
import * as SB from "./core/sign_binding.js";
import {
  HybridPublicKey,
  PRODUCTION_SUITE,
  verifySignedStatement,
  type SignedStatement,
} from "./production_common.js";
import {
  KeyRef,
  SIGNER_ALGORITHM,
  SignerAdapterError,
  SignerProvider,
} from "./signer_adapter.js";

export interface SigningBackend {
  capability(keyRef: KeyRef, role: string): boolean;
  health(): boolean;
  publicBytes(keyRef: KeyRef): Uint8Array;
  sign(keyRef: KeyRef, message: Uint8Array): Uint8Array;
}

export abstract class SigningHalf {
  abstract readonly role: string;
  abstract get key_ref(): KeyRef;
  abstract get public_bytes(): Uint8Array;
  abstract health(): boolean;
  abstract sign(message: Uint8Array): Uint8Array;
}

interface HalfConfig {
  role: string;
  expectedBytes: number;
}

export class BackendSigningHalf extends SigningHalf {
  readonly role: string;
  readonly expectedBytes: number;
  readonly #backend: SigningBackend;
  readonly #ref: KeyRef;
  readonly #public: Uint8Array;

  constructor(backend: SigningBackend, keyRef: KeyRef, config: HalfConfig) {
    super();
    if (!(keyRef instanceof KeyRef)) {
      throw new SignerAdapterError("half key_ref must be a KeyRef");
    }
    if (
      backend === null ||
      backend === undefined ||
      typeof backend.capability !== "function" ||
      typeof backend.sign !== "function"
    ) {
      throw new SignerAdapterError("half backend is not a signing backend");
    }
    this.role = config.role;
    this.expectedBytes = config.expectedBytes;
    this.#backend = backend;
    this.#ref = keyRef;
    let supported: unknown;
    try {
      supported = backend.capability(keyRef, this.role);
    } catch {
      throw new SignerAdapterError("signing provider capability check failed");
    }
    if (supported !== true) {
      throw new SignerAdapterError("signing provider does not support the required half");
    }
    let raw: unknown;
    try {
      raw = backend.publicBytes(keyRef);
    } catch {
      throw new SignerAdapterError("signing provider public key unavailable");
    }
    if (!(raw instanceof Uint8Array) || raw.length !== this.expectedBytes) {
      throw new SignerAdapterError("signing provider public key has wrong length");
    }
    this.#public = new Uint8Array(raw);
  }

  get key_ref(): KeyRef {
    return this.#ref;
  }

  get public_bytes(): Uint8Array {
    return this.#public;
  }

  health(): boolean {
    try {
      return this.#backend.health() === true;
    } catch {
      return false;
    }
  }

  sign(message: Uint8Array): Uint8Array {
    if (!(message instanceof Uint8Array) || message.length === 0) {
      throw new SignerAdapterError("half signing message must be non-empty bytes");
    }
    let sig: unknown;
    try {
      sig = this.#backend.sign(this.#ref, message);
    } catch {
      throw new SignerAdapterError("signing provider unavailable");
    }
    if (!(sig instanceof Uint8Array) || sig.length === 0) {
      throw new SignerAdapterError("signing provider returned no signature");
    }
    return new Uint8Array(sig);
  }

  toString(): string {
    return `${this.constructor.name}(<provider hidden>)`;
  }
}

export class PKCS11SigningHalf extends BackendSigningHalf {
  constructor(backend: SigningBackend, keyRef: KeyRef, options: { role?: string } = {}) {
    const role = options.role ?? "classical";
    if (role !== "classical" && role !== "pqc") {
      throw new SignerAdapterError("PKCS#11 half role must be classical or pqc");
    }
    super(backend, keyRef, { role, expectedBytes: role === "classical" ? 32 : 1952 });
  }
}

export class KmsSigningHalf extends BackendSigningHalf {
  constructor(backend: SigningBackend, keyRef: KeyRef, options: { role?: string } = {}) {
    const role = options.role ?? "pqc";
    if (role !== "classical" && role !== "pqc") {
      throw new SignerAdapterError("KMS half role must be classical or pqc");
    }
    super(backend, keyRef, { role, expectedBytes: role === "classical" ? 32 : 1952 });
  }
}

export class CompositeHybridSigner extends SignerProvider {
  readonly #ref: KeyRef;
  readonly #classical: SigningHalf;
  readonly #pqc: SigningHalf;
  readonly #public: HybridPublicKey;

  constructor(
    keyId: string,
    classical: SigningHalf,
    pqc: SigningHalf,
    options: { key_version?: string } = {},
  ) {
    super();
    this.#ref = new KeyRef(keyId, options.key_version ?? "1");
    if (!(classical instanceof SigningHalf) || !(pqc instanceof SigningHalf)) {
      throw new SignerAdapterError("both halves must be SigningHalf instances");
    }
    if (classical.role !== "classical") {
      throw new SignerAdapterError("classical half has the wrong role");
    }
    if (pqc.role !== "pqc") {
      throw new SignerAdapterError("PQC half has the wrong role");
    }
    let publicKey: HybridPublicKey;
    try {
      publicKey = new HybridPublicKey(classical.public_bytes, pqc.public_bytes);
    } catch {
      throw new SignerAdapterError("hybrid public key is invalid");
    }
    if (sameBytes(publicKey.classical, publicKey.pqc)) {
      throw new SignerAdapterError("classical and PQC halves must use distinct keys");
    }
    this.#classical = classical;
    this.#pqc = pqc;
    this.#public = publicKey;
  }

  get key_id(): string {
    return this.#ref.key_id;
  }

  get key_ref(): KeyRef {
    return this.#ref;
  }

  get public(): HybridPublicKey {
    return this.#public;
  }

  health(): boolean {
    try {
      return this.#classical.health() === true && this.#pqc.health() === true;
    } catch {
      return false;
    }
  }

  sign(message: Uint8Array): SignedStatement {
    if (!(message instanceof Uint8Array) || message.length === 0) {
      throw new SignerAdapterError("message must be non-empty bytes");
    }
    if (!this.health()) {
      throw new SignerAdapterError("sign provider unavailable");
    }
    const payload = { message_hex: bytesToHex(message) };
    let classicalSig: Uint8Array;
    let pqcSig: Uint8Array;
    try {
      const encoded = canon.canonicalBytes(payload);
      const context = utf8(SB.contextString({ suite_id: PRODUCTION_SUITE, era: 0 }));
      const signedMessage = concatBytes(context, sha256(encoded));
      classicalSig = this.#classical.sign(signedMessage);
      pqcSig = this.#pqc.sign(signedMessage);
    } catch {
      throw new SignerAdapterError("signing provider unavailable");
    }
    const statement: SignedStatement = {
      payload,
      suite_id: PRODUCTION_SUITE,
      era: 0,
      classical_signature: bytesToHex(classicalSig),
      pqc_signature: bytesToHex(pqcSig),
    };
    if (!verifySignedStatement(statement, this.#public, { expected_era: 0 })) {
      throw new SignerAdapterError("signer returned invalid statement");
    }
    return statement;
  }

  toString(): string {
    return "CompositeHybridSigner(<provider handles and private material hidden>)";
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
