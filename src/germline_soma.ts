// SPDX-License-Identifier: Apache-2.0
// Port of germline_soma.py (algovoi-bubble-production 0.1.0).
//
// Germline/soma split: governance custody is independent of operational roots.
// The germline key signs rotation approvals and can force a new operational
// lineage. It has no derivation path to the soma root or any era key. The soma
// is the working 32-byte root consumed by unchanged bubble_life.key_at.

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, randomBytes } from "./core/bytes.js";
import * as BL from "./core/bubble_life.js";
import {
  HybridKeyPair,
  HybridPublicKey,
  PRODUCTION_SUITE,
  payloadDigest,
  signPayload,
  verifySignedStatement,
  type SignedStatement,
} from "./production_common.js";

export const SCHEMA = "bubble-germline-soma-v1";
export const ROOT_BYTES = 32;
export const MAX_REASON_LEN = 256;
export const ROTATION_TYPE = "germline-soma-rotation-v1";
export const VETO_TYPE = "germline-soma-veto-v1";
const HEX64_RE = /^[0-9a-f]{64}$/;
const VETO_KEYS = new Set(["schema", "type", "action_digest", "era", "reason"]);

export class GermlineSomaError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GermlineSomaError";
  }
}

export class RotationError extends GermlineSomaError {
  constructor(message: string) {
    super(message);
    this.name = "RotationError";
  }
}

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function commitment(root: Uint8Array): string {
  return bytesToHex(sha256(root));
}

function requireRoot(value: unknown, name = "soma root"): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== ROOT_BYTES) {
    throw new GermlineSomaError(`${name} must be exactly 32 bytes`);
  }
  return value;
}

function requireReason(value: unknown): string {
  if (typeof value !== "string" || !value.trim() || value.length > MAX_REASON_LEN) {
    throw new GermlineSomaError("reason must be a non-empty bounded string");
  }
  return value;
}

export class SomaState {
  readonly #root: Uint8Array;
  readonly generation: number;
  readonly era: number;

  constructor(options: { root: Uint8Array; generation?: number; era?: number }) {
    requireRoot(options.root);
    const generation = options.generation ?? 0;
    const era = options.era ?? 1;
    if (!isInt(generation) || generation < 0) {
      throw new GermlineSomaError("generation must be a non-negative int");
    }
    if (!isInt(era) || era < 1) {
      throw new GermlineSomaError("era must be an integer >= 1");
    }
    this.#root = new Uint8Array(options.root);
    this.generation = generation;
    this.era = era;
  }

  get root(): Uint8Array {
    return new Uint8Array(this.#root);
  }

  get commitment(): string {
    return commitment(this.#root);
  }

  eraKey(era?: number): Uint8Array {
    const target = era === undefined ? this.era : era;
    if (!isInt(target) || target < 1) {
      throw new GermlineSomaError("era must be an integer >= 1");
    }
    return BL.keyAt(this.#root, target);
  }
}

export class GermlineAuthority {
  readonly #keypair: HybridKeyPair;

  constructor(keypair?: HybridKeyPair) {
    this.#keypair = keypair ?? HybridKeyPair.generate();
  }

  get public(): HybridPublicKey {
    return this.#keypair.public;
  }

  toString(): string {
    return "GermlineAuthority(<governance key hidden>)";
  }

  /** @internal */
  get innerKeypair(): HybridKeyPair {
    return this.#keypair;
  }
}

export function createGermline(keypair?: HybridKeyPair): GermlineAuthority {
  return new GermlineAuthority(keypair);
}

export function createSomaRoot(): Uint8Array {
  return randomBytes(ROOT_BYTES);
}

export function createSoma(options: {
  root?: Uint8Array;
  era?: number;
  generation?: number;
} = {}): SomaState {
  const root = options.root ?? createSomaRoot();
  return new SomaState({ root, generation: options.generation ?? 0, era: options.era ?? 1 });
}

export function approveRotation(
  germline: GermlineAuthority,
  soma: SomaState,
  newSomaRoot: Uint8Array,
  options: { reason: string },
): SignedStatement {
  if (!(germline instanceof GermlineAuthority)) {
    throw new GermlineSomaError("germline must be a GermlineAuthority");
  }
  if (!(soma instanceof SomaState)) {
    throw new GermlineSomaError("soma must be a SomaState");
  }
  const newRoot = requireRoot(newSomaRoot, "new soma root");
  requireReason(options?.reason);
  const payload: Record<string, unknown> = {
    schema: SCHEMA,
    type: ROTATION_TYPE,
    generation: soma.generation + 1,
    old_commitment: soma.commitment,
    new_commitment: commitment(newRoot),
    old_era: soma.era,
    new_era: soma.era + 1,
    reason: options.reason,
  };
  return signPayload(germline.innerKeypair, payload, {
    era: soma.era,
    suite_id: PRODUCTION_SUITE,
  });
}

export function applyRotation(
  soma: SomaState,
  approval: unknown,
  newSomaRoot: Uint8Array,
  germlinePublic: HybridPublicKey,
  options: { expected_type?: string } = {},
): SomaState {
  const expectedType = options.expected_type ?? ROTATION_TYPE;
  if (!(soma instanceof SomaState)) {
    throw new RotationError("soma must be a SomaState");
  }
  if (expectedType !== ROTATION_TYPE) {
    throw new RotationError("unsupported approval type");
  }
  if (!(germlinePublic instanceof HybridPublicKey)) {
    throw new RotationError("germline public key is required");
  }
  const newRoot = requireRoot(newSomaRoot, "new soma root");
  if (
    !verifySignedStatement(approval, germlinePublic, {
      expected_suite: PRODUCTION_SUITE,
      expected_era: soma.era,
    })
  ) {
    throw new RotationError("rotation approval signature is invalid");
  }
  const payload = (approval as SignedStatement).payload;
  if (!isPlainRecord(payload)) {
    throw new RotationError("malformed rotation approval payload");
  }
  if (payload.schema !== SCHEMA || payload.type !== ROTATION_TYPE) {
    throw new RotationError("wrong approval schema or type");
  }
  if (payload.generation !== soma.generation + 1) {
    throw new RotationError("rotation generation is not the next generation");
  }
  if (payload.old_commitment !== soma.commitment) {
    throw new RotationError("rotation approval names a different old soma");
  }
  if (payload.new_commitment !== commitment(newRoot)) {
    throw new RotationError("new soma root does not match approved commitment");
  }
  if (payload.old_era !== soma.era || payload.new_era !== soma.era + 1) {
    throw new RotationError("rotation era transition is invalid");
  }
  const reason = payload.reason;
  if (typeof reason !== "string" || !reason.trim() || reason.length > MAX_REASON_LEN) {
    throw new RotationError("rotation reason is invalid");
  }
  return new SomaState({ root: newRoot, generation: soma.generation + 1, era: soma.era + 1 });
}

export function approvalDigest(approval: SignedStatement): string {
  return payloadDigest(approval.payload);
}

export function signVeto(
  germline: GermlineAuthority,
  options: { action_digest: string; era: number; reason: string },
): SignedStatement {
  if (!(germline instanceof GermlineAuthority)) {
    throw new GermlineSomaError("germline must be a GermlineAuthority");
  }
  if (typeof options?.action_digest !== "string" || !HEX64_RE.test(options.action_digest)) {
    throw new GermlineSomaError("action_digest must be 64 lowercase hex characters");
  }
  if (!isInt(options.era) || options.era < 1) {
    throw new GermlineSomaError("era must be an integer >= 1");
  }
  requireReason(options.reason);
  const payload: Record<string, unknown> = {
    schema: SCHEMA,
    type: VETO_TYPE,
    action_digest: options.action_digest,
    era: options.era,
    reason: options.reason,
  };
  return signPayload(germline.innerKeypair, payload, {
    era: options.era,
    suite_id: PRODUCTION_SUITE,
  });
}

export function verifyVeto(
  statement: unknown,
  germlinePublic: HybridPublicKey,
  options: { expected_action_digest?: string; expected_era?: number } = {},
): boolean {
  try {
    if (!isPlainRecord(statement)) {
      return false;
    }
    const payload = statement.payload;
    if (!isPlainRecord(payload)) {
      return false;
    }
    const keys = Object.keys(payload);
    if (keys.length !== VETO_KEYS.size || !keys.every((key) => VETO_KEYS.has(key))) {
      return false;
    }
    if (payload.schema !== SCHEMA || payload.type !== VETO_TYPE) {
      return false;
    }
    const actionDigest = payload.action_digest;
    const era = payload.era;
    const reason = payload.reason;
    if (typeof actionDigest !== "string" || !HEX64_RE.test(actionDigest)) {
      return false;
    }
    if (!isInt(era) || era < 1) {
      return false;
    }
    if (typeof reason !== "string" || !reason.trim() || reason.length > MAX_REASON_LEN) {
      return false;
    }
    if (options.expected_action_digest !== undefined) {
      if (
        typeof options.expected_action_digest !== "string" ||
        actionDigest !== options.expected_action_digest
      ) {
        return false;
      }
    }
    if (options.expected_era !== undefined) {
      if (!isInt(options.expected_era) || era !== options.expected_era) {
        return false;
      }
    }
    return verifySignedStatement(statement, germlinePublic, {
      expected_suite: PRODUCTION_SUITE,
      expected_era: era,
    });
  } catch {
    return false;
  }
}
