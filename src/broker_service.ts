// SPDX-License-Identifier: Apache-2.0
// Port of broker_service.py (algovoi-bubble-production 0.1.0).
//
// Phase 2 out-of-process custody broker engine and Unix socket service. The
// broker authenticates signed caller requests, enforces caller/operation/
// algorithm policy, persists nonce and rate state, writes and anchors audit
// records before authority is returned, and signs responses bound to the
// request digest. It is an additive production protocol; frozen Bubble v1.0.0
// is unused here and remains unchanged.
//
// Deviations from the Python reference:
// - Node has no SO_PEERCRED socket option, so a BrokerUnixServer given a
//   non-null allowedUids refuses at construction rather than accepting
//   connections it can never authorize. broker_launcher.build reports this
//   as a LauncherError.
// - The Unix socket transport uses node:net and is refused on Windows, as in
//   the Python reference (no socket.AF_UNIX there).
// - start()/stop() return Promises because node:net listen/close are async.

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as path from "node:path";
import { sha256 } from "@noble/hashes/sha2.js";
import * as canon from "./core/canon.js";
import { bytesToHex, hexToBytes } from "./core/bytes.js";
import { AuditLog } from "./audit_log.js";
import { MetricsError, ProductionMetrics } from "./production_metrics.js";
import { writeAllSync } from "./write_all.js";
import {
  CryptoError,
  HybridKeyPair,
  HybridPublicKey,
  fsyncDirectory,
  payloadDigest,
  signPayload,
  verifySignedStatement,
  type SignedStatement,
} from "./production_common.js";
import {
  KeyRef,
  SignerProvider,
  SoftwareSigner,
  SIGNER_ALGORITHM,
} from "./signer_adapter.js";

// Re-exported so callers importing broker_service see the same names the
// Python module exposes (it imports these from signer_adapter).
export { SignerProvider, SoftwareSigner, KeyRef };

export const PROTOCOL = "bubble-production-broker-v1";
export const BROKER_VERSION = "0.1.0";
export const SIGN_ALGORITHM = SIGNER_ALGORITHM;
export const OPERATIONS: ReadonlySet<string> = new Set([
  "health",
  "public_key",
  "sign",
  "ceremony",
]);
export const MAX_REQUEST_BYTES = 65536;
export const MAX_BODY_BYTES = 32768;
export const DEFAULT_MAX_CLOCK_SKEW = 60;
export const DEFAULT_RATE_LIMIT = 10;
export const DEFAULT_RATE_WINDOW = 60;
export const DEFAULT_NONCE_TTL = 86400;
export const STATE_SCHEMA = "bubble-production-broker-state-v1";
export const TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
export const HEX64_RE = /^[0-9a-f]{64}$/;
export const REQUEST_PAYLOAD_KEYS: ReadonlySet<string> = new Set([
  "protocol",
  "caller_id",
  "operation",
  "key_id",
  "algorithm",
  "nonce",
  "created_at",
  "body",
  "body_digest",
]);
export const RESPONSE_PAYLOAD_KEYS: ReadonlySet<string> = new Set([
  "protocol",
  "broker_version",
  "request_digest",
  "ok",
  "result",
  "error",
  "created_at",
]);
export const STATEMENT_KEYS: ReadonlySet<string> = new Set([
  "payload",
  "suite_id",
  "era",
  "classical_signature",
  "pqc_signature",
]);

export class BrokerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BrokerError";
  }
}

export class BrokerAuthError extends BrokerError {
  constructor(message: string) {
    super(message);
    this.name = "BrokerAuthError";
  }
}

export class BrokerPolicyError extends BrokerError {
  constructor(message: string) {
    super(message);
    this.name = "BrokerPolicyError";
  }
}

export class BrokerStateError extends BrokerError {
  constructor(message: string) {
    super(message);
    this.name = "BrokerStateError";
  }
}

export function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function hasExactKeys(value: unknown, keys: ReadonlySet<string>): boolean {
  if (!isPlainObject(value)) return false;
  const own = Object.keys(value);
  return own.length === keys.size && own.every((k) => keys.has(k));
}

function requireToken(value: unknown, name: string): string {
  if (typeof value !== "string" || !TOKEN_RE.test(value)) {
    throw new BrokerPolicyError(`${name} must be a bounded token`);
  }
  return value;
}

export function keyFingerprint(publicKey: unknown): string {
  if (!(publicKey instanceof HybridPublicKey)) {
    throw new BrokerPolicyError("public key must be a HybridPublicKey");
  }
  const prefix = Buffer.from("bubble-production-broker-key-v1", "utf8");
  const material = Buffer.concat([
    prefix,
    Buffer.from(publicKey.classical),
    Buffer.from(publicKey.pqc),
  ]);
  return bytesToHex(sha256(new Uint8Array(material)));
}

export class CallerPolicy {
  readonly caller_id: string;
  readonly public_key: HybridPublicKey;
  readonly operations: readonly string[];
  readonly algorithms: readonly string[];
  readonly key_ids: readonly string[];

  constructor(args: {
    caller_id: unknown;
    public_key: unknown;
    operations: unknown;
    algorithms: unknown;
    key_ids?: unknown;
  }) {
    this.caller_id = requireToken(args.caller_id, "caller_id");
    if (!(args.public_key instanceof HybridPublicKey)) {
      throw new BrokerPolicyError(
        "caller public_key must be a HybridPublicKey",
      );
    }
    this.public_key = args.public_key;
    const fields: Array<[string, unknown]> = [
      ["operations", args.operations],
      ["algorithms", args.algorithms],
      ["key_ids", args.key_ids ?? []],
    ];
    for (const [fieldName, values] of fields) {
      if (!Array.isArray(values)) {
        throw new BrokerPolicyError(`${fieldName} must be a tuple`);
      }
      if (fieldName !== "key_ids" && values.length === 0) {
        throw new BrokerPolicyError(`${fieldName} must be a non-empty tuple`);
      }
      for (const item of values) requireToken(item, fieldName);
      if (new Set(values).size !== values.length) {
        throw new BrokerPolicyError(`${fieldName} must be unique`);
      }
    }
    const operations = [...(args.operations as string[])];
    for (const operation of operations) {
      if (!OPERATIONS.has(operation)) {
        throw new BrokerPolicyError(
          `unsupported caller operation: ${operation}`,
        );
      }
    }
    this.operations = operations;
    this.algorithms = [...(args.algorithms as string[])];
    this.key_ids = [...((args.key_ids as string[] | undefined) ?? [])];
  }
}

interface BrokerStateData {
  schema: string;
  nonces: Map<string, number>;
  rate: Map<string, number[]>;
}

function serialiseState(state: BrokerStateData): string {
  const nonces = Object.fromEntries(
    [...state.nonces.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  );
  const rate = Object.fromEntries(
    [...state.rate.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  );
  // Python json.dumps(sort_keys=True): alphabetical top-level order.
  return JSON.stringify({ nonces, rate, schema: state.schema });
}

export class BrokerState {
  readonly #path: string;
  #state: BrokerStateData;

  constructor(statePath: string) {
    this.#path = statePath;
    this.#state = this.#load();
  }

  #load(): BrokerStateData {
    if (!fs.existsSync(this.#path)) {
      return { schema: STATE_SCHEMA, nonces: new Map(), rate: new Map() };
    }
    let raw: unknown;
    try {
      raw = JSON.parse(fs.readFileSync(this.#path, "utf8"));
    } catch {
      throw new BrokerStateError("broker state is unreadable");
    }
    if (
      !isPlainObject(raw) ||
      Object.keys(raw).length !== 3 ||
      !["schema", "nonces", "rate"].every((k) => k in raw) ||
      raw.schema !== STATE_SCHEMA ||
      !isPlainObject(raw.nonces) ||
      !isPlainObject(raw.rate)
    ) {
      throw new BrokerStateError("broker state is malformed");
    }
    const nonces = new Map<string, number>();
    for (const [nonce, expiry] of Object.entries(raw.nonces)) {
      if (!HEX64_RE.test(nonce) || !isInt(expiry) || expiry < 0) {
        throw new BrokerStateError("broker state nonce entry is malformed");
      }
      nonces.set(nonce, expiry);
    }
    const rate = new Map<string, number[]>();
    for (const [caller, timestamps] of Object.entries(raw.rate)) {
      if (
        !TOKEN_RE.test(caller) ||
        !Array.isArray(timestamps) ||
        timestamps.some((stamp) => !isInt(stamp) || stamp < 0)
      ) {
        throw new BrokerStateError("broker state rate entry is malformed");
      }
      rate.set(caller, timestamps as number[]);
    }
    return { schema: STATE_SCHEMA, nonces, rate };
  }

  #save(state: BrokerStateData): void {
    fs.mkdirSync(path.dirname(this.#path), { recursive: true });
    const temp = `${this.#path}.tmp`;
    const data = Buffer.from(serialiseState(state), "utf8");
    const fd = fs.openSync(temp, "w", 0o600);
    try {
      writeAllSync(fd, data);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(temp, this.#path);
    fsyncDirectory(path.dirname(this.#path));
    try {
      fs.chmodSync(this.#path, 0o600);
    } catch {
      /* best effort, as in the reference */
    }
  }

  checkAndRecord(args: {
    callerId: string;
    nonce: string;
    now: number;
    limit: number;
    window: number;
    nonceTtl: number;
  }): string {
    const { callerId, nonce, now, limit, window, nonceTtl } = args;
    const nonces = new Map<string, number>();
    for (const [key, expiry] of this.#state.nonces) {
      if (expiry > now) nonces.set(key, expiry);
    }
    const rate = new Map<string, number[]>();
    for (const [caller, stamps] of this.#state.rate) {
      rate.set(
        caller,
        stamps.filter((stamp) => stamp > now - window),
      );
    }
    if (nonces.has(nonce)) {
      this.#state = { schema: STATE_SCHEMA, nonces, rate };
      try {
        this.#save(this.#state);
      } catch {
        throw new BrokerStateError("broker state could not be persisted");
      }
      return "replayed nonce";
    }
    const entries = rate.get(callerId) ?? [];
    if (entries.length >= limit) {
      this.#state = { schema: STATE_SCHEMA, nonces, rate };
      try {
        this.#save(this.#state);
      } catch {
        throw new BrokerStateError("broker state could not be persisted");
      }
      return "rate limit exceeded";
    }
    nonces.set(nonce, now + nonceTtl);
    entries.push(now);
    rate.set(callerId, entries);
    const next: BrokerStateData = { schema: STATE_SCHEMA, nonces, rate };
    try {
      this.#save(next);
    } catch {
      throw new BrokerStateError("broker state could not be persisted");
    }
    this.#state = next;
    return "";
  }

  /** Test helper mirroring reading the persisted file back. */
  snapshot(): { schema: string; nonces: Record<string, number>; rate: Record<string, number[]> } {
    return JSON.parse(serialiseState(this.#state));
  }
}

export interface BrokerEngineOptions {
  audit: AuditLog;
  statePath: string;
  signers?: Record<string, SignerProvider> | Map<string, SignerProvider> | null;
  ceremonyHandler?: ((callerId: string, body: Record<string, unknown>) => unknown) | null;
  rateLimit?: number;
  rateWindow?: number;
  maxClockSkew?: number;
  nonceTtl?: number;
  clock?: () => number;
  metrics?: ProductionMetrics | null;
}

interface SignerBinding {
  key_id: string;
  version: string;
  algorithm_id: string;
  public_key: HybridPublicKey | null;
}

type RefuseBase = {
  caller?: string;
  operation?: string;
  keyId?: string;
  algorithm?: string;
  requestDigest?: string | null;
  messageDigest?: string;
};

export class BrokerEngine {
  readonly #brokerKeypair: HybridKeyPair;
  readonly #public: HybridPublicKey;
  readonly #callers: Map<string, CallerPolicy>;
  readonly #audit: AuditLog;
  readonly #state: BrokerState;
  readonly #signers: Map<string, SignerProvider>;
  readonly #signerBindings: Map<string, SignerBinding>;
  readonly #ceremonyHandler:
    | ((callerId: string, body: Record<string, unknown>) => unknown)
    | null;
  readonly #rateLimit: number;
  readonly #rateWindow: number;
  readonly #maxClockSkew: number;
  readonly #nonceTtl: number;
  readonly #clock: () => number;
  readonly #metrics: ProductionMetrics | null;

  constructor(
    brokerKeypair: unknown,
    callers:
      | Iterable<CallerPolicy>
      | Record<string, CallerPolicy>,
    options: BrokerEngineOptions,
  ) {
    if (!(brokerKeypair instanceof HybridKeyPair)) {
      throw new BrokerPolicyError(
        "broker keypair must be a HybridKeyPair",
      );
    }
    if (!isPlainObject(options) || !(options.audit instanceof AuditLog)) {
      throw new BrokerPolicyError("audit must be an AuditLog");
    }
    const metrics = options.metrics ?? null;
    if (metrics !== null && !(metrics instanceof ProductionMetrics)) {
      throw new BrokerPolicyError("metrics must be a ProductionMetrics");
    }
    this.#metrics = metrics;
    const rateLimit = options.rateLimit ?? DEFAULT_RATE_LIMIT;
    const rateWindow = options.rateWindow ?? DEFAULT_RATE_WINDOW;
    const maxClockSkew = options.maxClockSkew ?? DEFAULT_MAX_CLOCK_SKEW;
    const nonceTtl = options.nonceTtl ?? DEFAULT_NONCE_TTL;
    for (const [name, value] of [
      ["rate_limit", rateLimit],
      ["rate_window", rateWindow],
      ["max_clock_skew", maxClockSkew],
      ["nonce_ttl", nonceTtl],
    ] as Array<[string, unknown]>) {
      if (!isInt(value) || value <= 0) {
        throw new BrokerPolicyError(`${name} must be a positive int`);
      }
    }
    if (typeof options.statePath !== "string" || options.statePath.length === 0) {
      throw new BrokerPolicyError("state_path is required");
    }
    let callerList: unknown[];
    if (callers instanceof Map) {
      callerList = [...callers.values()];
    } else if (Array.isArray(callers)) {
      callerList = callers;
    } else if (
      typeof callers === "object" &&
      callers !== null &&
      typeof (callers as Iterable<CallerPolicy>)[Symbol.iterator] === "function"
    ) {
      callerList = [...(callers as Iterable<CallerPolicy>)];
    } else if (typeof callers === "object" && callers !== null) {
      callerList = Object.values(callers);
    } else {
      throw new BrokerPolicyError("callers must be CallerPolicy objects");
    }
    const callersMap = new Map<string, CallerPolicy>();
    for (const caller of callerList) {
      if (!(caller instanceof CallerPolicy)) {
        throw new BrokerPolicyError("callers must be CallerPolicy objects");
      }
      if (callersMap.has(caller.caller_id)) {
        throw new BrokerPolicyError("duplicate caller_id");
      }
      callersMap.set(caller.caller_id, caller);
    }
    const signersMap = new Map<string, SignerProvider>();
    if (options.signers instanceof Map) {
      for (const [k, v] of options.signers) signersMap.set(k, v);
    } else if (options.signers != null) {
      for (const [k, v] of Object.entries(options.signers)) signersMap.set(k, v);
    }
    const signerBindings = new Map<string, SignerBinding>();
    for (const [keyId, signer] of signersMap) {
      if (typeof keyId !== "string" || !TOKEN_RE.test(keyId)) {
        throw new BrokerPolicyError("signer key_id is invalid");
      }
      if (!(signer instanceof SignerProvider)) {
        throw new BrokerPolicyError("signer must implement SignerProvider");
      }
      let algorithmId: unknown;
      try {
        algorithmId = signer.algorithm_id;
      } catch {
        throw new BrokerPolicyError("signer algorithm is not supported");
      }
      if (typeof algorithmId !== "string" || algorithmId !== SIGN_ALGORITHM) {
        throw new BrokerPolicyError("signer algorithm is not supported");
      }
      let keyRef: unknown;
      try {
        keyRef = signer.key_ref;
      } catch {
        throw new BrokerPolicyError("signer key reference is invalid");
      }
      if (!(keyRef instanceof KeyRef)) {
        throw new BrokerPolicyError("signer key reference is invalid");
      }
      const refKeyId: unknown = keyRef.key_id;
      const refVersion: unknown = keyRef.version;
      if (typeof refKeyId !== "string" || typeof refVersion !== "string") {
        throw new BrokerPolicyError("signer key reference is invalid");
      }
      if (refKeyId !== keyId) {
        throw new BrokerPolicyError("signer key reference key_id does not match");
      }
      let liveKeyId: unknown;
      try {
        liveKeyId = signer.key_id;
      } catch {
        throw new BrokerPolicyError("signer must match its key_id");
      }
      if (typeof liveKeyId !== "string" || liveKeyId !== keyId) {
        throw new BrokerPolicyError("signer must match its key_id");
      }
      let signerPublic: unknown = null;
      try {
        signerPublic = signer.public;
      } catch {
        signerPublic = null;
      }
      if (signerPublic !== null && !(signerPublic instanceof HybridPublicKey)) {
        throw new BrokerPolicyError("signer public key is invalid");
      }
      signerBindings.set(keyId, {
        key_id: keyId,
        version: refVersion,
        algorithm_id: algorithmId,
        public_key: signerPublic as HybridPublicKey | null,
      });
    }
    this.#brokerKeypair = brokerKeypair;
    this.#public = brokerKeypair.public;
    this.#callers = callersMap;
    this.#audit = options.audit;
    this.#state = new BrokerState(options.statePath);
    this.#signers = signersMap;
    this.#signerBindings = signerBindings;
    this.#ceremonyHandler = options.ceremonyHandler ?? null;
    this.#rateLimit = rateLimit;
    this.#rateWindow = rateWindow;
    this.#maxClockSkew = maxClockSkew;
    this.#nonceTtl = nonceTtl;
    this.#clock =
      options.clock ??
      (() => Math.floor(Date.now() / 1000));
  }

  get broker_public(): HybridPublicKey {
    return this.#public;
  }

  get fingerprint(): string {
    return keyFingerprint(this.#public);
  }

  #signerBindingCurrent(keyId: string, signer: SignerProvider): boolean {
    const binding = this.#signerBindings.get(keyId);
    if (binding === undefined) return false;
    const pinned = binding;
    if (pinned.public_key === null) return false;
    try {
      const liveAlgorithm: unknown = signer.algorithm_id;
      const liveKeyId: unknown = signer.key_id;
      const liveRef: unknown = signer.key_ref;
      const livePublic: unknown = signer.public;
      if (typeof liveAlgorithm !== "string" || liveAlgorithm !== pinned.algorithm_id) {
        return false;
      }
      if (typeof liveKeyId !== "string" || liveKeyId !== pinned.key_id) {
        return false;
      }
      if (!(liveRef instanceof KeyRef)) return false;
      const refKeyId: unknown = liveRef.key_id;
      const refVersion: unknown = liveRef.version;
      if (
        typeof refKeyId !== "string" ||
        typeof refVersion !== "string" ||
        refKeyId !== pinned.key_id ||
        refVersion !== pinned.version
      ) {
        return false;
      }
      if (!(livePublic instanceof HybridPublicKey)) return false;
      const a = livePublic;
      const b = pinned.public_key;
      return (
        bytesToHex(a.classical) === bytesToHex(b.classical) &&
        bytesToHex(a.pqc) === bytesToHex(b.pqc)
      );
    } catch {
      return false;
    }
  }

  #signerPublicFor(keyId: string): HybridPublicKey | null {
    const binding = this.#signerBindings.get(keyId);
    return binding !== undefined ? binding.public_key : null;
  }

  #statementBindsMessage(
    statement: unknown,
    publicKey: HybridPublicKey | null,
    message: Uint8Array,
  ): boolean {
    if (publicKey === null || !(publicKey instanceof HybridPublicKey)) return false;
    if (!isPlainObject(statement)) return false;
    if (!verifySignedStatement(statement, publicKey, { expected_era: 0 })) {
      return false;
    }
    const payload = statement.payload;
    if (!isPlainObject(payload) || Object.keys(payload).length !== 1) return false;
    const key = Object.keys(payload)[0];
    const value = payload[key!];
    if (typeof key !== "string" || key !== "message_hex") return false;
    if (typeof value !== "string") return false;
    return value === bytesToHex(message);
  }

  #signerHealthy(signer: SignerProvider): boolean {
    try {
      return signer.health() === true;
    } catch {
      return false;
    }
  }

  #response(args: {
    ok: boolean;
    result: Record<string, unknown> | null;
    error: string;
    request_digest: string;
  }): SignedStatement {
    const payload: Record<string, unknown> = {
      protocol: PROTOCOL,
      broker_version: BROKER_VERSION,
      request_digest: args.request_digest,
      ok: args.ok,
      result: args.result ?? {},
      error: args.error,
      created_at: this.#clock(),
    };
    return signPayload(this.#brokerKeypair, payload, { era: 0 });
  }

  #refuse(reason: string, base: RefuseBase = {}): SignedStatement {
    let caller = base.caller;
    let operation = base.operation;
    let keyId = base.keyId;
    let algorithm = base.algorithm;
    if (typeof caller !== "string" || !TOKEN_RE.test(caller)) caller = "unknown";
    if (typeof operation !== "string" || !TOKEN_RE.test(operation)) operation = "unknown";
    if (typeof keyId !== "string" || !TOKEN_RE.test(keyId)) keyId = "unknown";
    if (typeof algorithm !== "string" || !TOKEN_RE.test(algorithm)) algorithm = "unknown";
    let requestDigest = base.requestDigest;
    if (typeof requestDigest !== "string" || !HEX64_RE.test(requestDigest)) {
      requestDigest = bytesToHex(sha256(new TextEncoder().encode("malformed-request")));
    }
    this.#audit.append({
      record_type: "policy_refusal",
      caller,
      operation,
      key_id: keyId,
      algorithm,
      request_digest: requestDigest,
      message_digest: base.messageDigest ?? "",
      outcome: "refused",
    });
    if (this.#metrics !== null) {
      const lower = reason.toLowerCase();
      let label: string;
      if (lower.includes("rate limit")) {
        label = "rate_limit";
      } else if (
        [
          "unknown caller",
          "invalid request signature",
          "caller mismatch",
          "stale request",
          "invalid request timestamp",
          "nonce must be 64 lowercase hex characters",
          "replayed nonce",
        ].includes(reason)
      ) {
        label = "bad_auth";
      } else {
        label = "bad_policy";
      }
      try {
        this.#metrics.inc("broker_refusals_total", 1, { reason: label });
        if (label === "rate_limit") {
          this.#metrics.inc("broker_rate_limit_hits_total", 1, {
            reason: label,
          });
        }
      } catch (error) {
        if (!(error instanceof MetricsError)) throw error;
      }
    }
    return this.#response({
      ok: false,
      result: {},
      error: reason,
      request_digest: requestDigest,
    });
  }

  #payloadDigestOf(payload: unknown): string | null {
    try {
      if (!isPlainObject(payload)) return null;
      return payloadDigest(payload);
    } catch {
      return null;
    }
  }

  handleRequest(request: unknown): SignedStatement {
    const now = this.#clock();
    if (!Number.isFinite(now)) {
      return this.#refuse("invalid request timestamp");
    }
    if (!hasExactKeys(request, STATEMENT_KEYS)) {
      return this.#refuse("malformed request");
    }
    const req = request as Record<string, unknown>;
    const payload = req.payload;
    if (!isPlainObject(payload)) {
      return this.#refuse("malformed request payload");
    }
    const requestDigest = this.#payloadDigestOf(payload);
    const callerId = payload.caller_id;
    const operation = payload.operation;
    const keyId = payload.key_id;
    const algorithm = payload.algorithm;
    const base: RefuseBase = {
      caller: typeof callerId === "string" ? callerId : "unknown",
      operation: typeof operation === "string" ? operation : "unknown",
      keyId: typeof keyId === "string" ? keyId : "unknown",
      algorithm: typeof algorithm === "string" ? algorithm : "unknown",
      requestDigest,
    };
    if (typeof callerId !== "string" || !TOKEN_RE.test(callerId)) {
      return this.#refuse("malformed request payload", base);
    }
    const policy = this.#callers.get(callerId);
    if (policy === undefined) {
      return this.#refuse("unknown caller", base);
    }
    if (!verifySignedStatement(req, policy.public_key, { expected_era: 0 })) {
      return this.#refuse("invalid request signature", base);
    }
    if (!hasExactKeys(payload, REQUEST_PAYLOAD_KEYS)) {
      return this.#refuse("malformed request payload", base);
    }
    if (payload.protocol !== PROTOCOL) {
      return this.#refuse("protocol mismatch", base);
    }
    if (
      typeof operation !== "string" ||
      !policy.operations.includes(operation) ||
      !OPERATIONS.has(operation)
    ) {
      return this.#refuse("operation not allowed", base);
    }
    if (
      typeof algorithm !== "string" ||
      !policy.algorithms.includes(algorithm) ||
      algorithm !== SIGN_ALGORITHM
    ) {
      return this.#refuse("algorithm not allowed", base);
    }
    if (typeof keyId !== "string" || !TOKEN_RE.test(keyId)) {
      return this.#refuse("invalid key id", base);
    }
    const nonce = payload.nonce;
    if (typeof nonce !== "string" || !HEX64_RE.test(nonce)) {
      return this.#refuse("nonce must be 64 lowercase hex characters", base);
    }
    const createdAt = payload.created_at;
    if (!isInt(createdAt)) {
      return this.#refuse("invalid request timestamp", base);
    }
    const skew = Math.abs(now - createdAt);
    if (this.#metrics !== null) {
      try {
        this.#metrics.setValue("clock_skew_seconds", Math.min(skew, 1_000_000_000_000));
      } catch (error) {
        if (!(error instanceof MetricsError)) throw error;
      }
    }
    if (skew > this.#maxClockSkew) {
      return this.#refuse("stale request", base);
    }
    const body = payload.body;
    if (!isPlainObject(body)) {
      return this.#refuse("request body must be an object", base);
    }
    let bodyBytes: Uint8Array;
    try {
      bodyBytes = canon.canonicalBytes(body);
    } catch {
      return this.#refuse("request body is not canonicalizable", base);
    }
    if (bodyBytes.length > MAX_BODY_BYTES) {
      return this.#refuse("request body too large", base);
    }
    const bodyDigest = bytesToHex(sha256(bodyBytes));
    const claimedBodyDigest = payload.body_digest;
    if (
      typeof claimedBodyDigest !== "string" ||
      !timingSafeEqualStr(claimedBodyDigest, bodyDigest)
    ) {
      return this.#refuse("body digest mismatch", base);
    }
    let signer: SignerProvider | undefined;
    let message: Uint8Array | undefined;
    let messageDigest = "";
    if (operation === "public_key") {
      signer = this.#signers.get(keyId);
      if (signer === undefined) {
        return this.#refuse("unknown key", base);
      }
      if (!policy.key_ids.includes(keyId)) {
        return this.#refuse("key not allowed", base);
      }
    } else if (operation === "sign") {
      signer = this.#signers.get(keyId);
      if (signer === undefined) {
        return this.#refuse("unknown key", base);
      }
      if (!policy.key_ids.includes(keyId)) {
        return this.#refuse("key not allowed", base);
      }
      if (!hasExactKeys(body, new Set(["message_hex"]))) {
        return this.#refuse("invalid sign body", base);
      }
      const messageHex = body.message_hex;
      if (
        typeof messageHex !== "string" ||
        messageHex.length % 2 !== 0 ||
        !/^[0-9a-f]*$/.test(messageHex) ||
        messageHex.length === 0
      ) {
        return this.#refuse("invalid sign body", base);
      }
      try {
        message = hexToBytes(messageHex);
      } catch {
        return this.#refuse("invalid sign body", base);
      }
      messageDigest = bytesToHex(sha256(message));
    } else if (operation === "ceremony") {
      if (this.#ceremonyHandler === null) {
        return this.#refuse("ceremony unavailable", base);
      }
    }
    const stateError = this.#state.checkAndRecord({
      callerId,
      nonce,
      now,
      limit: this.#rateLimit,
      window: this.#rateWindow,
      nonceTtl: this.#nonceTtl,
    });
    if (stateError !== "") {
      return this.#refuse(stateError, base);
    }
    if (signer !== undefined) {
      if (!this.#signerBindingCurrent(keyId, signer)) {
        return this.#refuse("sign provider binding changed", base);
      }
      if (!this.#signerHealthy(signer)) {
        return this.#refuse("sign provider unavailable", base);
      }
    }
    if (operation === "health") {
      this.#audit.append({
        record_type: "capability_request",
        caller: callerId,
        operation,
        key_id: keyId,
        algorithm: algorithm as string,
        request_digest: requestDigest as string,
        outcome: "authorized",
      });
      return this.#response({
        ok: true,
        result: { status: "ok", broker_version: BROKER_VERSION },
        error: "",
        request_digest: requestDigest as string,
      });
    }
    if (operation === "public_key") {
      if (signer === undefined) {
        return this.#refuse("unknown key", base);
      }
      const publicKey = this.#signerPublicFor(keyId);
      if (publicKey === null) {
        return this.#refuse("sign provider unavailable", base);
      }
      this.#audit.append({
        record_type: "public_key",
        caller: callerId,
        operation,
        key_id: keyId,
        algorithm: algorithm as string,
        request_digest: requestDigest as string,
        outcome: "authorized",
      });
      return this.#response({
        ok: true,
        result: {
          key_id: keyId,
          algorithm: algorithm as string,
          public_key: publicKey.toDict(),
        },
        error: "",
        request_digest: requestDigest as string,
      });
    }
    if (operation === "sign") {
      if (signer === undefined || message === undefined) {
        return this.#refuse("unknown key", base);
      }
      let statement: unknown;
      try {
        statement = signer.sign(message);
      } catch {
        return this.#refuse("sign provider failed", {
          ...base,
          messageDigest,
        });
      }
      if (!this.#signerBindingCurrent(keyId, signer)) {
        return this.#refuse("sign provider binding changed", {
          ...base,
          messageDigest,
        });
      }
      if (
        !this.#statementBindsMessage(
          statement,
          this.#signerPublicFor(keyId),
          message,
        )
      ) {
        return this.#refuse("sign provider returned invalid statement", {
          ...base,
          messageDigest,
        });
      }
      this.#audit.append({
        record_type: "sign",
        caller: callerId,
        operation,
        key_id: keyId,
        algorithm: algorithm as string,
        request_digest: requestDigest as string,
        message_digest: messageDigest,
        outcome: "authorized",
      });
      return this.#response({
        ok: true,
        result: {
          key_id: keyId,
          algorithm: algorithm as string,
          statement: statement as SignedStatement,
        },
        error: "",
        request_digest: requestDigest as string,
      });
    }
    if (operation === "ceremony") {
      this.#audit.append({
        record_type: "ceremony_request",
        caller: callerId,
        operation,
        key_id: keyId,
        algorithm: algorithm as string,
        request_digest: requestDigest as string,
        outcome: "authorized",
      });
      let result: unknown;
      try {
        result = this.#ceremonyHandler!(callerId, body);
      } catch {
        return this.#refuse("ceremony refused", base);
      }
      if (!isPlainObject(result)) {
        return this.#refuse("ceremony result is invalid", base);
      }
      return this.#response({
        ok: true,
        result: result as Record<string, unknown>,
        error: "",
        request_digest: requestDigest as string,
      });
    }
    return this.#refuse("operation not allowed", base);
  }
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

export interface BrokerUnixServerOptions {
  allowedUids?: Set<number> | null;
  mode?: number;
  maxRequestBytes?: number;
  maxConnectionSeconds?: number;
  maxConnections?: number;
  clock?: () => number;
}

export class BrokerUnixServer {
  /** Optional metrics reference surfaced for the launcher (mirrors Python's dynamic attribute). */
  metrics: unknown = null;
  readonly #engine: BrokerEngine;
  readonly #path: string;
  readonly #mode: number;
  readonly #maxRequestBytes: number;
  readonly #maxConnectionSeconds: number;
  readonly #slots: number;
  #active = 0;
  #stop: boolean;
  #server: net.Server | null = null;
  #sockets = new Set<net.Socket>();

  constructor(
    engine: BrokerEngine,
    socketPath: string,
    options: BrokerUnixServerOptions = {},
  ) {
    if (process.platform === "win32") {
      throw new BrokerError("AF_UNIX is unavailable on this platform");
    }
    if (!(engine instanceof BrokerEngine)) {
      throw new BrokerPolicyError("engine must be a BrokerEngine");
    }
    const allowedUids = options.allowedUids ?? null;
    if (allowedUids !== null) {
      if (!(allowedUids instanceof Set)) {
        throw new BrokerPolicyError("allowed_uids must be a frozenset or None");
      }
      throw new BrokerPolicyError(
        "allowed_uids requires SO_PEERCRED, which Node does not expose; refusing to start",
      );
    }
    const maxConnectionSeconds = options.maxConnectionSeconds ?? 10.0;
    if (
      typeof maxConnectionSeconds !== "number" ||
      !Number.isFinite(maxConnectionSeconds) ||
      maxConnectionSeconds <= 0
    ) {
      throw new BrokerPolicyError("max_connection_seconds must be positive");
    }
    const maxConnections = options.maxConnections ?? 32;
    if (!isInt(maxConnections) || maxConnections <= 0) {
      throw new BrokerPolicyError("max_connections must be a positive int");
    }
    const mode = options.mode ?? 0o600;
    if (!isInt(mode) || mode < 0 || (mode & ~0o600) !== 0) {
      throw new BrokerPolicyError("mode must permit owner read/write only");
    }
    const maxRequestBytes = options.maxRequestBytes ?? MAX_REQUEST_BYTES;
    if (!isInt(maxRequestBytes) || maxRequestBytes <= 0 || maxRequestBytes > MAX_REQUEST_BYTES) {
      throw new BrokerPolicyError("max_request_bytes is out of range");
    }
    this.#engine = engine;
    this.#path = socketPath;
    this.#mode = mode;
    this.#maxRequestBytes = maxRequestBytes;
    this.#maxConnectionSeconds = maxConnectionSeconds;
    this.#slots = maxConnections;
    this.#stop = false;
  }

  async #handle(socket: net.Socket): Promise<void> {
    const deadline = Date.now() + this.#maxConnectionSeconds * 1000;
    try {
      const data = await this.#readLine(socket, deadline);
      if (data === null) {
        socket.destroy();
        return;
      }
      const line = data.subarray(0, data.indexOf(0x0a) === -1 ? data.length : data.indexOf(0x0a));
      if (line.length === 0) {
        socket.destroy();
        return;
      }
      let request: unknown;
      try {
        request = JSON.parse(Buffer.from(line).toString("utf8"));
      } catch {
        socket.destroy();
        return;
      }
      let response: SignedStatement;
      try {
        response = this.#engine.handleRequest(request);
      } catch {
        socket.destroy();
        return;
      }
      const out = Buffer.from(canon.canonicalBytes(response as unknown as Record<string, unknown>));
      socket.end(Buffer.concat([out, Buffer.from([0x0a])]), () => {
        socket.destroy();
      });
    } catch {
      socket.destroy();
    }
  }

  #readLine(socket: net.Socket, deadline: number): Promise<Buffer | null> {
    return new Promise((resolve) => {
      let data = Buffer.alloc(0);
      let settled = false;
      const finish = (value: Buffer | null): void => {
        if (settled) return;
        settled = true;
        socket.removeListener("data", onData);
        socket.removeListener("end", onEnd);
        socket.removeListener("error", onError);
        socket.removeListener("close", onClose);
        clearTimeout(timer);
        resolve(value);
      };
      const checkSize = (): boolean => {
        if (data.length > this.#maxRequestBytes) {
          finish(null);
          return false;
        }
        return true;
      };
      const onData = (chunk: Buffer): void => {
        data = Buffer.concat([data, chunk]);
        if (data.includes(0x0a)) {
          if (!checkSize()) return;
          finish(data);
          return;
        }
        checkSize();
      };
      const onEnd = (): void => {
        finish(data.length > 0 ? data : null);
      };
      const onError = (): void => finish(null);
      const onClose = (): void => finish(null);
      const timer = setTimeout(() => finish(null), Math.max(0, deadline - Date.now()));
      timer.unref?.();
      socket.on("data", onData);
      socket.on("end", onEnd);
      socket.on("error", onError);
      socket.on("close", onClose);
    });
  }

  async start(): Promise<void> {
    if (this.#server !== null) {
      throw new BrokerError("broker server already started");
    }
    let existing: fs.Stats | null = null;
    try {
      existing = fs.lstatSync(this.#path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        throw new BrokerError("broker socket path is not inspectable");
      }
      existing = null;
    }
    if (existing !== null) {
      if (!existing.isSocket()) {
        throw new BrokerError("broker socket path exists and is not a socket");
      }
      if (typeof process.getuid === "function" && existing.uid !== process.getuid()) {
        throw new BrokerError("broker socket path is owned by another account");
      }
      try {
        fs.unlinkSync(this.#path);
      } catch {
        throw new BrokerError("stale broker socket could not be removed");
      }
    }
    fs.mkdirSync(path.dirname(this.#path), { recursive: true });
    const server = net.createServer();
    this.#server = server;
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(this.#path, () => resolve());
    });
    try {
      fs.chmodSync(this.#path, this.#mode);
    } catch {
      /* best effort */
    }
    server.on("connection", (socket: net.Socket) => {
      if (this.#active >= this.#slots) {
        socket.on("error", () => undefined);
        socket.destroy();
        return;
      }
      this.#active += 1;
      this.#sockets.add(socket);
      const deadlineTimer = setTimeout(
        () => socket.destroy(),
        this.#maxConnectionSeconds * 1000,
      );
      deadlineTimer.unref?.();
      socket.on("error", () => {
        try {
          socket.destroy();
        } catch {
          /* ignore */
        }
      });
      socket.once("close", () => {
        clearTimeout(deadlineTimer);
        this.#active -= 1;
        this.#sockets.delete(socket);
      });
      void this.#handle(socket);
    });
  }

  async stop(): Promise<void> {
    this.#stop = true;
    for (const socket of this.#sockets) {
      try {
        socket.destroy();
      } catch {
        /* ignore */
      }
    }
    const server = this.#server;
    this.#server = null;
    if (server !== null) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    try {
      if (fs.existsSync(this.#path)) fs.unlinkSync(this.#path);
    } catch {
      /* ignore */
    }
  }
}
