// SPDX-License-Identifier: Apache-2.0
// Port of signer_adapter.py (algovoi-bubble-production 0.1.0).
//
// Signer provider adapter contract: an adapter holds or references a hybrid
// signing key and exposes only public key material, an opaque key reference,
// a health check and a sign operation.

import { bytesToHex } from "./core/bytes.js";
import {
  HybridKeyPair,
  HybridPublicKey,
  signPayload,
  type SignedStatement,
} from "./production_common.js";

export const SIGNER_ALGORITHM = "bubble-production-hybrid-v1";
const KEY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
const KEY_VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}$/;

export class SignerAdapterError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SignerAdapterError";
  }
}

export class KeyRef {
  readonly key_id: string;
  readonly version: string;

  constructor(key_id: unknown, version: unknown = "1") {
    if (typeof key_id !== "string" || !KEY_ID_RE.test(key_id)) {
      throw new SignerAdapterError("key_id must be a bounded token");
    }
    if (typeof version !== "string" || !KEY_VERSION_RE.test(version)) {
      throw new SignerAdapterError("key version must be a bounded token");
    }
    this.key_id = key_id;
    this.version = version;
  }
}

export abstract class SignerProvider {
  readonly algorithm_id: string = SIGNER_ALGORITHM;

  abstract get key_id(): string;
  abstract get key_ref(): KeyRef;
  abstract get public(): HybridPublicKey;
  abstract health(): boolean;
  abstract sign(message: Uint8Array): SignedStatement;
}

export class SoftwareSigner extends SignerProvider {
  readonly #ref: KeyRef;
  readonly #keypair: HybridKeyPair;

  constructor(keyId: string, keypair: HybridKeyPair, options: { key_version?: string } = {}) {
    super();
    this.#ref = new KeyRef(keyId, options.key_version ?? "1");
    if (!(keypair instanceof HybridKeyPair)) {
      throw new SignerAdapterError("signer keypair must be a HybridKeyPair");
    }
    this.#keypair = keypair;
  }

  get key_id(): string {
    return this.#ref.key_id;
  }

  get key_ref(): KeyRef {
    return this.#ref;
  }

  get public(): HybridPublicKey {
    return this.#keypair.public;
  }

  health(): boolean {
    return true;
  }

  sign(message: Uint8Array): SignedStatement {
    if (!(message instanceof Uint8Array) || message.length === 0) {
      throw new SignerAdapterError("message must be non-empty bytes");
    }
    return signPayload(this.#keypair, { message_hex: bytesToHex(message) }, { era: 0 });
  }

  toString(): string {
    return "SoftwareSigner(<private material hidden>)";
  }
}
