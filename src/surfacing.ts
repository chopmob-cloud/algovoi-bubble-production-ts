// SPDX-License-Identifier: Apache-2.0
// Port of surfacing.py (algovoi-bubble-production 0.1.0).
//
// Each custodian periodically signs a surfacing record binding its domain,
// share commitment, era and monotonic counter, anchored before acceptance. A
// missing surfacing record quarantines a domain for high-risk actions and
// raises a rotation alarm; it never destroys or reshards a share.

import {
  HybridKeyPair,
  HybridPublicKey,
  PRODUCTION_SUITE,
  payloadDigest,
  signPayload,
  verifySignedStatement,
  type SignedStatement,
} from "./production_common.js";

export const SCHEMA = "bubble-surfacing-v1";
export const SURFACING_TYPE = "bubble-surfacing-record-v1";
export const BURST_TYPE = "bubble-burst-receipt-v1";
export const MAX_REASON_LEN = 256;

const TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const SURFACING_KEYS = new Set([
  "schema",
  "type",
  "custodian_id",
  "domain",
  "share_commitment",
  "era",
  "counter",
]);
const BURST_KEYS = new Set([
  "schema",
  "type",
  "custodian_id",
  "domain",
  "share_commitment",
  "era",
  "last_counter",
  "reason",
]);

export class SurfacingError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SurfacingError";
  }
}

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function token(value: unknown, name: string): string {
  if (typeof value !== "string" || !TOKEN_RE.test(value)) {
    throw new SurfacingError(`${name} must be a token of 1-64 safe characters`);
  }
  return value;
}

function hex64(value: unknown, name: string): string {
  if (typeof value !== "string" || !HEX64_RE.test(value)) {
    throw new SurfacingError(`${name} must be 64 lowercase hex characters`);
  }
  return value;
}

export class Custodian {
  readonly custodian_id: string;
  readonly domain: string;
  readonly share_commitment: string;
  readonly public: HybridPublicKey;

  constructor(input: {
    custodian_id: string;
    domain: string;
    share_commitment: string;
    public: HybridPublicKey;
  }) {
    token(input?.custodian_id, "custodian_id");
    token(input?.domain, "domain");
    hex64(input?.share_commitment, "share_commitment");
    if (!(input?.public instanceof HybridPublicKey)) {
      throw new SurfacingError("custodian public key is required");
    }
    this.custodian_id = input.custodian_id;
    this.domain = input.domain;
    this.share_commitment = input.share_commitment;
    this.public = input.public;
  }
}

export function registerCustodian(
  custodianId: string,
  domain: string,
  shareCommitment: string,
): { custodian: Custodian; keypair: HybridKeyPair } {
  const keypair = HybridKeyPair.generate();
  return {
    custodian: new Custodian({
      custodian_id: token(custodianId, "custodian_id"),
      domain: token(domain, "domain"),
      share_commitment: hex64(shareCommitment, "share_commitment"),
      public: keypair.public,
    }),
    keypair,
  };
}

function checkPair(custodian: unknown, keypair: unknown): void {
  if (!(custodian instanceof Custodian)) {
    throw new SurfacingError("custodian must be a registered Custodian");
  }
  if (!(keypair instanceof HybridKeyPair) || !samePublic(keypair.public, custodian.public)) {
    throw new SurfacingError("keypair does not match custodian public key");
  }
}

function samePublic(a: HybridPublicKey, b: HybridPublicKey): boolean {
  if (a.classical.length !== b.classical.length || a.pqc.length !== b.pqc.length) return false;
  for (let i = 0; i < a.classical.length; i++) if (a.classical[i] !== b.classical[i]) return false;
  for (let i = 0; i < a.pqc.length; i++) if (a.pqc[i] !== b.pqc[i]) return false;
  return true;
}

function publicId(key: HybridPublicKey): string {
  return `${bytesKey(key.classical)}\0${bytesKey(key.pqc)}`;
}

function bytesKey(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i]!.toString(16).padStart(2, "0");
  return out;
}

export function makeSurfacingRecord(
  custodian: Custodian,
  keypair: HybridKeyPair,
  options: { era: number; counter: number },
): SignedStatement {
  checkPair(custodian, keypair);
  if (!isInt(options?.era) || options.era < 1) {
    throw new SurfacingError("era must be an integer >= 1");
  }
  if (!isInt(options.counter) || options.counter < 1) {
    throw new SurfacingError("counter must be an integer >= 1");
  }
  const payload: Record<string, unknown> = {
    schema: SCHEMA,
    type: SURFACING_TYPE,
    custodian_id: custodian.custodian_id,
    domain: custodian.domain,
    share_commitment: custodian.share_commitment,
    era: options.era,
    counter: options.counter,
  };
  return signPayload(keypair, payload, { era: options.era, suite_id: PRODUCTION_SUITE });
}

export function makeBurstReceipt(
  custodian: Custodian,
  keypair: HybridKeyPair,
  options: { era: number; last_counter: number; reason: string },
): SignedStatement {
  checkPair(custodian, keypair);
  if (!isInt(options?.era) || options.era < 1) {
    throw new SurfacingError("era must be an integer >= 1");
  }
  if (!isInt(options.last_counter) || options.last_counter < 0) {
    throw new SurfacingError("last_counter must be an integer >= 0");
  }
  if (
    typeof options.reason !== "string" ||
    !options.reason.trim() ||
    options.reason.length > MAX_REASON_LEN
  ) {
    throw new SurfacingError("reason must be a non-empty bounded string");
  }
  const payload: Record<string, unknown> = {
    schema: SCHEMA,
    type: BURST_TYPE,
    custodian_id: custodian.custodian_id,
    domain: custodian.domain,
    share_commitment: custodian.share_commitment,
    era: options.era,
    last_counter: options.last_counter,
    reason: options.reason,
  };
  return signPayload(keypair, payload, { era: options.era, suite_id: PRODUCTION_SUITE });
}

export function verifyBurstReceipt(
  receipt: unknown,
  custodian: unknown,
  options: { expected_era?: number } = {},
): boolean {
  try {
    if (!(custodian instanceof Custodian)) {
      return false;
    }
    if (!isPlainRecord(receipt)) {
      return false;
    }
    const payload = receipt.payload;
    if (!isPlainRecord(payload)) {
      return false;
    }
    const keys = Object.keys(payload);
    if (keys.length !== BURST_KEYS.size || !keys.every((key) => BURST_KEYS.has(key))) {
      return false;
    }
    const era = payload.era;
    if (!isInt(era) || era < 1) {
      return false;
    }
    if (options.expected_era !== undefined) {
      if (!isInt(options.expected_era) || options.expected_era !== era) {
        return false;
      }
    }
    if (
      !verifySignedStatement(receipt, custodian.public, {
        expected_suite: PRODUCTION_SUITE,
        expected_era: era,
      })
    ) {
      return false;
    }
    if (payload.schema !== SCHEMA || payload.type !== BURST_TYPE) {
      return false;
    }
    if (
      payload.custodian_id !== custodian.custodian_id ||
      payload.domain !== custodian.domain ||
      payload.share_commitment !== custodian.share_commitment
    ) {
      return false;
    }
    const reason = payload.reason;
    if (typeof reason !== "string" || !reason.trim() || reason.length > MAX_REASON_LEN) {
      return false;
    }
    const lastCounter = payload.last_counter;
    if (!isInt(lastCounter) || lastCounter < 0) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export interface SurfacingReport {
  era: number;
  ok: boolean;
  surfaced: string[];
  missing: string[];
  quarantined: string[];
  requires_rotation: boolean;
  shares_destroyed: boolean;
  destruction_independent: boolean;
}

export type AnchorFn = (digest: string) => Record<string, unknown>;

export class SurfacingMonitor {
  readonly #custodians: Map<string, Custodian>;
  readonly #requireAnchor: boolean;
  readonly #lastCounter = new Map<string, number>();
  readonly #surfaced = new Map<string, { digest: string; anchor: Record<string, unknown> | null }>();

  constructor(
    registry: unknown,
    options: { require_anchor?: boolean } = {},
  ) {
    const custodians = new Map<string, Custodian>();
    let source: unknown[];
    if (registry instanceof Map) {
      const items = [...registry.entries()];
      for (const [key, value] of items) {
        if (!(value instanceof Custodian)) {
          throw new SurfacingError("registry entries must be Custodian objects");
        }
        if (key !== value.custodian_id) {
          throw new SurfacingError("registry keys must match custodian_id");
        }
      }
      source = items.map(([, value]) => value);
    } else if (isPlainRecord(registry)) {
      const items = Object.entries(registry);
      for (const [key, value] of items) {
        if (!(value instanceof Custodian)) {
          throw new SurfacingError("registry entries must be Custodian objects");
        }
        if (key !== value.custodian_id) {
          throw new SurfacingError("registry keys must match custodian_id");
        }
      }
      source = items.map(([, value]) => value);
    } else if (Array.isArray(registry)) {
      source = registry;
    } else {
      throw new SurfacingError("registry must be a mapping or iterable");
    }
    const domains = new Set<string>();
    const publicKeys = new Set<string>();
    for (const custodian of source) {
      if (!(custodian instanceof Custodian)) {
        throw new SurfacingError("registry entries must be Custodian objects");
      }
      if (custodians.has(custodian.custodian_id)) {
        throw new SurfacingError(`duplicate custodian: ${custodian.custodian_id}`);
      }
      if (domains.has(custodian.domain)) {
        throw new SurfacingError(`duplicate custodian domain: ${custodian.domain}`);
      }
      const pid = publicId(custodian.public);
      if (publicKeys.has(pid)) {
        throw new SurfacingError("duplicate custodian public key across registry entries");
      }
      custodians.set(custodian.custodian_id, custodian);
      domains.add(custodian.domain);
      publicKeys.add(pid);
    }
    if (custodians.size === 0) {
      throw new SurfacingError("registry must not be empty");
    }
    this.#custodians = custodians;
    this.#requireAnchor = Boolean(options.require_anchor ?? true);
  }

  submit(record: unknown, options: { anchor?: AnchorFn } = {}): string {
    const anchor = options.anchor;
    if (!isPlainRecord(record)) {
      throw new SurfacingError("record must be a signed statement");
    }
    const payload = record.payload;
    if (!isPlainRecord(payload)) {
      throw new SurfacingError("malformed surfacing record payload");
    }
    const payloadKeys = Object.keys(payload);
    if (
      payloadKeys.length !== SURFACING_KEYS.size ||
      !payloadKeys.every((key) => SURFACING_KEYS.has(key))
    ) {
      throw new SurfacingError("malformed surfacing record payload");
    }
    const custodianId = payload.custodian_id;
    if (typeof custodianId !== "string" || !this.#custodians.has(custodianId)) {
      throw new SurfacingError("unregistered custodian");
    }
    const custodian = this.#custodians.get(custodianId)!;
    const era = payload.era;
    const counter = payload.counter;
    if (!isInt(era) || era < 1) {
      throw new SurfacingError("era must be an integer >= 1");
    }
    if (!isInt(counter) || counter < 1) {
      throw new SurfacingError("counter must be an integer >= 1");
    }
    if (payload.schema !== SCHEMA || payload.type !== SURFACING_TYPE) {
      throw new SurfacingError("wrong surfacing schema or type");
    }
    if (
      payload.domain !== custodian.domain ||
      payload.share_commitment !== custodian.share_commitment
    ) {
      throw new SurfacingError("record does not match registered custodian binding");
    }
    if (
      !verifySignedStatement(record, custodian.public, {
        expected_suite: PRODUCTION_SUITE,
        expected_era: era,
      })
    ) {
      throw new SurfacingError("surfacing signature is invalid");
    }
    const last = this.#lastCounter.get(custodianId);
    if (last !== undefined && counter <= last) {
      throw new SurfacingError("surfacing counter is not strictly increasing");
    }

    const digest = payloadDigest(payload);
    let anchorReceipt: Record<string, unknown> | null = null;
    if (this.#requireAnchor && anchor === undefined) {
      throw new SurfacingError("an external anchor is required before acceptance");
    }
    if (anchor !== undefined) {
      if (typeof anchor !== "function") {
        throw new SurfacingError("anchor must be callable");
      }
      let receipt: unknown;
      try {
        receipt = anchor(digest);
      } catch {
        throw new SurfacingError("anchor failed; record refused");
      }
      if (!isPlainRecord(receipt)) {
        throw new SurfacingError("anchor receipt must be a mapping");
      }
      if (receipt.digest !== digest) {
        throw new SurfacingError("anchor receipt does not bind this record");
      }
      const anchorId = receipt.anchor_id;
      if (typeof anchorId !== "string" || !anchorId.trim()) {
        throw new SurfacingError("anchor receipt must identify its anchor");
      }
      anchorReceipt = { ...receipt };
    }

    this.#lastCounter.set(custodianId, counter);
    this.#surfaced.set(`${custodian.domain}\0${era}`, { digest, anchor: anchorReceipt });
    return digest;
  }

  evaluate(options: { era: number }): SurfacingReport {
    const era = options?.era;
    if (!isInt(era) || era < 1) {
      throw new SurfacingError("era must be an integer >= 1");
    }
    const domains = [...new Set([...this.#custodians.values()].map((c) => c.domain))].sort();
    const surfaced = domains.filter((domain) => this.#surfaced.has(`${domain}\0${era}`));
    const missing = domains.filter((domain) => !this.#surfaced.has(`${domain}\0${era}`));
    return {
      era,
      ok: missing.length === 0,
      surfaced,
      missing,
      quarantined: [...missing],
      requires_rotation: missing.length > 0,
      shares_destroyed: false,
      destruction_independent: true,
    };
  }
}
