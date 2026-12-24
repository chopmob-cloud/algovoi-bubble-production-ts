// SPDX-License-Identifier: Apache-2.0
// Port of pkcs11_backend.py (algovoi-bubble-production 0.1.0).
//
// PKCS#11 token backend for the composite hybrid signer. The backend keeps
// the user PIN and token session inside this object. It looks up private and
// public key objects by pinned label and CKA_ID, never exports private key
// material, and supports Ed25519 through CKM_EDDSA. An ML-DSA-65 mechanism is
// used only when the deployment explicitly supplies a supported mechanism
// value; SoftHSM 2.6.1 does not advertise one, so capability returns false
// rather than pretending the token can sign the PQC half.
//
// The Python reference imports the python-pkcs11 module internally. Node has
// no equivalent binding in this package, so the binding API and the library
// loader are injected through the constructor (options.api, options.lib_loader).

import { KeyRef, SignerAdapterError } from "./signer_adapter.js";

export interface Pkcs11Api {
  Attribute: { CLASS: string; LABEL: string; ID: string; EC_POINT: string };
  ObjectClass: { PUBLIC_KEY: string; PRIVATE_KEY: string };
  mechanism(value: number): unknown;
}

export interface Pkcs11Session {
  token: Pkcs11Token;
  getObjects(attributes: Record<string, unknown>): Iterable<Pkcs11Object> | null | undefined;
  close(): void;
}

export interface Pkcs11Object {
  getAttribute(attribute: string): unknown;
  sign(message: Uint8Array, options: { mechanism: unknown }): unknown;
}

export interface Pkcs11Slot {
  getMechanisms(): Iterable<unknown> | null | undefined;
}

export interface Pkcs11Token {
  slot: Pkcs11Slot;
  open(options: { user_pin: string; rw: boolean }): Pkcs11Session;
}

export interface Pkcs11Lib {
  getTokens(options: { token_label: string }): Iterable<Pkcs11Token> | null | undefined;
}

export type Pkcs11LibLoader = (modulePath: string) => Pkcs11Lib;

export class PKCS11KeySpec {
  readonly label: string;
  readonly object_id: Uint8Array;
  readonly role: string;
  readonly mechanism: number | null;

  constructor(label: unknown, object_id: unknown, role: unknown, mechanism: unknown = null) {
    if (typeof label !== "string" || label.length === 0) {
      throw new SignerAdapterError("PKCS#11 key label must be non-empty");
    }
    if (!(object_id instanceof Uint8Array) || object_id.length === 0) {
      throw new SignerAdapterError("PKCS#11 key id must be non-empty bytes");
    }
    if (role !== "classical" && role !== "pqc") {
      throw new SignerAdapterError("PKCS#11 role must be classical or pqc");
    }
    if (mechanism !== null && !(typeof mechanism === "number" && Number.isInteger(mechanism))) {
      throw new SignerAdapterError("PKCS#11 mechanism must be an int or None");
    }
    this.label = label;
    this.object_id = new Uint8Array(object_id);
    this.role = role;
    this.mechanism = mechanism as number | null;
  }
}

export interface PKCS11BackendOptions {
  module_path: string;
  token_label: string;
  user_pin: string;
  key_specs: Map<KeyRef, PKCS11KeySpec> | Array<[KeyRef, PKCS11KeySpec]>;
  lib_loader?: Pkcs11LibLoader;
  api?: Pkcs11Api;
}

export class PKCS11TokenBackend {
  readonly #modulePath: string;
  readonly #tokenLabel: string;
  readonly #pin: string;
  readonly #specs: Array<[KeyRef, PKCS11KeySpec]>;
  readonly #loadLib: Pkcs11LibLoader;
  readonly #api: Pkcs11Api;

  constructor(options: PKCS11BackendOptions) {
    const { module_path, token_label, user_pin, key_specs } = options;
    if (typeof module_path !== "string" || module_path.length === 0) {
      throw new SignerAdapterError("PKCS#11 module path must be non-empty");
    }
    if (typeof token_label !== "string" || token_label.length === 0) {
      throw new SignerAdapterError("PKCS#11 token label must be non-empty");
    }
    if (typeof user_pin !== "string" || user_pin.length === 0) {
      throw new SignerAdapterError("PKCS#11 user PIN must be non-empty");
    }
    const entries =
      key_specs instanceof Map
        ? [...key_specs.entries()]
        : Array.isArray(key_specs)
          ? [...key_specs]
          : null;
    if (entries === null || entries.length === 0) {
      throw new SignerAdapterError("PKCS#11 key specs must be a mapping");
    }
    for (const [ref, spec] of entries) {
      if (!(ref instanceof KeyRef) || !(spec instanceof PKCS11KeySpec)) {
        throw new SignerAdapterError("invalid PKCS#11 key spec entry");
      }
    }
    if (options.lib_loader === undefined) {
      throw new SignerAdapterError("PKCS#11 native binding is not installed");
    }
    if (options.api === undefined) {
      throw new SignerAdapterError("PKCS#11 binding API is required");
    }
    this.#modulePath = module_path;
    this.#tokenLabel = token_label;
    this.#pin = user_pin;
    this.#specs = entries;
    this.#loadLib = options.lib_loader;
    this.#api = options.api;
  }

  toString(): string {
    return "PKCS11TokenBackend(<PIN, session and private objects hidden>)";
  }

  #spec(keyRef: unknown, role: string): PKCS11KeySpec {
    if (!(keyRef instanceof KeyRef)) {
      throw new SignerAdapterError("PKCS#11 key reference is invalid");
    }
    const found = this.#specs.find(
      ([ref]) => ref.key_id === keyRef.key_id && ref.version === keyRef.version,
    );
    if (found === undefined || found[1].role !== role) {
      throw new SignerAdapterError("PKCS#11 key reference is not provisioned");
    }
    return found[1];
  }

  #open(): Pkcs11Session {
    try {
      const lib = this.#loadLib(this.#modulePath);
      let token: Pkcs11Token | undefined;
      const seq = lib.getTokens({ token_label: this.#tokenLabel });
      if (seq != null) {
        for (const candidate of seq) {
          token = candidate;
          break;
        }
      }
      if (token === undefined) {
        throw new SignerAdapterError("PKCS#11 token unavailable");
      }
      return token.open({ user_pin: this.#pin, rw: false });
    } catch (error) {
      if (error instanceof SignerAdapterError) throw error;
      throw new SignerAdapterError("PKCS#11 token unavailable");
    }
  }

  static #mechanismName(mechanism: unknown): string {
    let value = mechanism;
    if (mechanism !== null && typeof mechanism === "object" && "name" in (mechanism as object)) {
      value = (mechanism as { name: unknown }).name;
    }
    return String(value).toUpperCase();
  }

  capability(keyRef: unknown, role: string): boolean {
    let spec: PKCS11KeySpec;
    try {
      spec = this.#spec(keyRef, role);
    } catch (error) {
      if (error instanceof SignerAdapterError) return false;
      throw error;
    }
    if (spec.mechanism === null) return false;
    let supported: unknown[] = [];
    try {
      const session = this.#open();
      try {
        const seq = session.token.slot.getMechanisms();
        supported = seq != null ? Array.from(seq) : [];
      } finally {
        session.close();
      }
    } catch {
      return false;
    }
    const want = role === "classical" ? "EDDSA" : "ML_DSA";
    if (!supported.some((m) => PKCS11TokenBackend.#mechanismName(m) === want)) {
      return false;
    }
    try {
      const session = this.#open();
      try {
        this.#findObject(session, spec, "PUBLIC_KEY");
        this.#findObject(session, spec, "PRIVATE_KEY");
      } finally {
        session.close();
      }
    } catch {
      return false;
    }
    return true;
  }

  health(): boolean {
    try {
      const session = this.#open();
      session.close();
      return true;
    } catch {
      return false;
    }
  }

  #findObject(session: Pkcs11Session, spec: PKCS11KeySpec, objectClass: string): Pkcs11Object {
    const attributes: Record<string, unknown> = {};
    attributes[this.#api.Attribute.CLASS] =
      objectClass === "PUBLIC_KEY"
        ? this.#api.ObjectClass.PUBLIC_KEY
        : this.#api.ObjectClass.PRIVATE_KEY;
    attributes[this.#api.Attribute.LABEL] = spec.label;
    attributes[this.#api.Attribute.ID] = spec.object_id;
    const objects = session.getObjects(attributes);
    let found: Pkcs11Object | undefined;
    if (objects != null) {
      for (const candidate of objects) {
        found = candidate;
        break;
      }
    }
    if (found === undefined) {
      throw new SignerAdapterError("PKCS#11 key object unavailable");
    }
    return found;
  }

  #publicFor(keyRef: unknown, role: string): Uint8Array {
    const spec = this.#spec(keyRef, role);
    const session = this.#open();
    try {
      const obj = this.#findObject(session, spec, "PUBLIC_KEY");
      const point = obj.getAttribute(this.#api.Attribute.EC_POINT);
      if (!(point instanceof Uint8Array)) {
        throw new SignerAdapterError("PKCS#11 public key is malformed");
      }
      // PKCS#11 returns the Ed25519 point wrapped in a DER OCTET STRING.
      if (point.length === 34 && point[0] === 0x04 && point[1] === 0x20) {
        return new Uint8Array(point.slice(2));
      }
      if (point.length === 32) {
        return new Uint8Array(point);
      }
      throw new SignerAdapterError("PKCS#11 public key has wrong length");
    } catch (error) {
      if (error instanceof SignerAdapterError) throw error;
      throw new SignerAdapterError("PKCS#11 public key unavailable");
    } finally {
      try {
        session.close();
      } catch {
        // ignore
      }
    }
  }

  publicBytes(keyRef: unknown): Uint8Array {
    for (const role of ["classical", "pqc"]) {
      try {
        return this.#publicFor(keyRef, role);
      } catch (error) {
        if (error instanceof SignerAdapterError) continue;
        throw error;
      }
    }
    throw new SignerAdapterError("PKCS#11 public key unavailable");
  }

  sign(keyRef: unknown, message: unknown): Uint8Array {
    if (!(message instanceof Uint8Array) || message.length === 0) {
      throw new SignerAdapterError("PKCS#11 signing message must be non-empty");
    }
    let spec: PKCS11KeySpec | null = null;
    for (const role of ["classical", "pqc"]) {
      try {
        spec = this.#spec(keyRef, role);
        break;
      } catch (error) {
        if (error instanceof SignerAdapterError) continue;
        throw error;
      }
    }
    if (spec === null || spec.mechanism === null) {
      throw new SignerAdapterError("PKCS#11 key reference is not provisioned");
    }
    const mechanism = this.#api.mechanism(spec.mechanism);
    const session = this.#open();
    try {
      const obj = this.#findObject(session, spec, "PRIVATE_KEY");
      const sig = obj.sign(new Uint8Array(message), { mechanism });
      if (!(sig instanceof Uint8Array) || sig.length === 0) {
        throw new SignerAdapterError("PKCS#11 returned no signature");
      }
      return new Uint8Array(sig);
    } catch (error) {
      if (error instanceof SignerAdapterError) throw error;
      throw new SignerAdapterError("PKCS#11 signing failed");
    } finally {
      try {
        session.close();
      } catch {
        // ignore
      }
    }
  }
}
