// SPDX-License-Identifier: Apache-2.0
// Port of ceremony.py (algovoi-bubble-production 0.1.0).
//
// Phase 3 transient ceremony coordinator.
//
// The coordinator validates a short-lived ceremony request and signed domain
// approvals, consumes the one-time certificate and nonce, then performs the
// requested operation in a separate worker subprocess. The coordinator never
// reconstructs the root; the worker does so transiently and returns only a
// scoped result (an era key hex value, a sealed blob or plaintext), never root
// material.
//
// Deviations from the Python reference:
// - Node has no flock/msvcrt locking; `<state>.lock` is created and left in
//   place as the same marker the reference uses, but mutual exclusion is
//   in-process only (no cross-process lock against a Python coordinator).
// - The default worker command runs the compiled ceremony_worker.js with the
//   current Node executable instead of `python -m ceremony_worker`;
//   worker_environment() keeps the same allowlist and omits PYTHONPATH, which
//   Node does not use for module resolution.
// - execute() and the worker invocation are synchronous (spawnSync).

import * as fs from "node:fs";
import * as path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import * as BL from "./core/bubble_life.js";
import { bytesToHex } from "./core/bytes.js";
import {
  PRODUCTION_SUITE,
  HybridKeyPair,
  HybridPublicKey,
  fsyncDirectory,
  payloadDigest,
  signPayload,
  verifySignedStatement,
} from "./production_common.js";
import { MetricsError, ProductionMetrics } from "./production_metrics.js";
import { writeAllSync } from "./write_all.js";
export const SCHEMA = "bubble-production-ceremony-request-v1";
export const APPROVAL_TYPE = "bubble-production-ceremony-approval-v1";
export const STATE_SCHEMA = "bubble-production-ceremony-state-v1";
export const DEFAULT_MAX_CLOCK_SKEW = 60;
const HEX64_RE = /^[0-9a-f]{64}$/;
const TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
const REQUEST_KEYS: ReadonlySet<string> = new Set([
  "schema",
  "action",
  "root_commitment",
  "target_era",
  "purpose",
  "suite_id",
  "certificate_id",
  "topology",
  "nonce",
  "created_at",
]);
const APPROVAL_PAYLOAD_KEYS: ReadonlySet<string> = new Set([
  "schema",
  "type",
  "request_digest",
  "domain",
]);
const WORKER_ENV_KEYS = [
  "PATH",
  "SYSTEMROOT",
  "WINDIR",
  "PATHEXT",
  "TEMP",
  "TMP",
  "HOME",
  "LANG",
  "LC_ALL",
];
const WORKER_SCRIPT = fileURLToPath(new URL("./ceremony_worker.js", import.meta.url));

export class CeremonyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CeremonyError";
  }
}

export class CeremonyPolicyError extends CeremonyError {
  constructor(message: string) {
    super(message);
    this.name = "CeremonyPolicyError";
  }
}

export class CeremonyReplayError extends CeremonyError {
  constructor(message: string) {
    super(message);
    this.name = "CeremonyReplayError";
  }
}

export class CeremonyWorkerError extends CeremonyError {
  constructor(message: string) {
    super(message);
    this.name = "CeremonyWorkerError";
  }
}

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isHex64(value: unknown): value is string {
  return typeof value === "string" && HEX64_RE.test(value);
}

function isToken(value: unknown): value is string {
  return typeof value === "string" && TOKEN_RE.test(value);
}

function hasExactKeys(value: unknown, keys: ReadonlySet<string>): boolean {
  if (!isPlainObject(value)) return false;
  const own = Object.keys(value);
  return own.length === keys.size && own.every((k) => keys.has(k));
}

export function workerEnvironment(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const key of WORKER_ENV_KEYS) {
    const value = process.env[key];
    if (value !== undefined) env[key] = value;
  }
  return env;
}

export interface CeremonyPolicyInit {
  k: unknown;
  n: unknown;
  domain_keys: unknown;
  allowed_actions: unknown;
  max_clock_skew?: unknown;
  max_era?: unknown;
}

export class CeremonyPolicy {
  readonly k: number;
  readonly n: number;
  readonly domain_keys: ReadonlyMap<string, HybridPublicKey>;
  readonly allowed_actions: readonly string[];
  readonly max_clock_skew: number;
  readonly max_era: number;

  constructor(init: CeremonyPolicyInit) {
    const k = init.k;
    const n = init.n;
    if (!isInt(k) || !isInt(n) || k < 2 || n < k) {
      throw new CeremonyPolicyError("ceremony requires 2 <= k <= n");
    }
    const rawDomainKeys = init.domain_keys;
    let entries: Array<[string, unknown]>;
    if (rawDomainKeys instanceof Map) {
      entries = [...rawDomainKeys.entries()];
    } else if (isPlainObject(rawDomainKeys)) {
      entries = Object.entries(rawDomainKeys);
    } else {
      throw new CeremonyPolicyError("ceremony needs at least n registered domains");
    }
    if (entries.length < n) {
      throw new CeremonyPolicyError("ceremony needs at least n registered domains");
    }
    const domainKeys = new Map<string, HybridPublicKey>();
    for (const [domain, publicKey] of entries) {
      if (!isToken(domain)) {
        throw new CeremonyPolicyError("domain names must be bounded tokens");
      }
      if (!(publicKey instanceof HybridPublicKey)) {
        throw new CeremonyPolicyError("domain keys must be HybridPublicKey objects");
      }
      domainKeys.set(domain, publicKey);
    }
    const rawActions = init.allowed_actions;
    if (!Array.isArray(rawActions) || rawActions.length === 0) {
      throw new CeremonyPolicyError("allowed_actions must be a non-empty tuple");
    }
    const actions: string[] = [];
    for (const action of rawActions) {
      if (!isToken(action)) {
        throw new CeremonyPolicyError("actions must be bounded tokens");
      }
      if (action === "root") {
        throw new CeremonyPolicyError("root-return actions are never allowed");
      }
      actions.push(action);
    }
    if (new Set(actions).size !== actions.length) {
      throw new CeremonyPolicyError("allowed_actions must be unique");
    }
    const maxClockSkew = init.max_clock_skew ?? DEFAULT_MAX_CLOCK_SKEW;
    if (!isInt(maxClockSkew) || maxClockSkew <= 0) {
      throw new CeremonyPolicyError("max_clock_skew must be a positive int");
    }
    const maxEra = init.max_era ?? BL.MAX_EPOCH;
    if (!isInt(maxEra) || maxEra < 1 || maxEra > BL.MAX_EPOCH) {
      throw new CeremonyPolicyError("max_era is out of range");
    }
    this.k = k;
    this.n = n;
    this.domain_keys = domainKeys;
    this.allowed_actions = actions;
    this.max_clock_skew = maxClockSkew;
    this.max_era = maxEra;
  }
}

export function makeCeremonyRequest(args: {
  action: unknown;
  root_commitment: unknown;
  target_era: unknown;
  purpose: unknown;
  suite_id: unknown;
  certificate_id: unknown;
  topology: unknown;
  nonce: unknown;
  created_at: unknown;
}): Record<string, unknown> {
  const {
    action,
    root_commitment: rootCommitment,
    target_era: targetEra,
    purpose,
    suite_id: suiteId,
    certificate_id: certificateId,
    topology,
    nonce,
    created_at: createdAt,
  } = args;
  if (!isToken(action)) {
    throw new CeremonyPolicyError("action must be a bounded token");
  }
  if (!isHex64(rootCommitment)) {
    throw new CeremonyPolicyError("root_commitment must be 64 lowercase hex");
  }
  if (!isInt(targetEra) || targetEra < 1 || targetEra > BL.MAX_EPOCH) {
    throw new CeremonyPolicyError("target_era is out of range");
  }
  if (!isToken(purpose)) {
    throw new CeremonyPolicyError("purpose must be a bounded token");
  }
  if (!isToken(suiteId)) {
    throw new CeremonyPolicyError("suite_id must be a bounded token");
  }
  if (!isToken(certificateId)) {
    throw new CeremonyPolicyError("certificate_id must be a bounded token");
  }
  if (!isHex64(nonce)) {
    throw new CeremonyPolicyError("nonce must be 64 lowercase hex");
  }
  if (!isInt(createdAt) || createdAt < 0) {
    throw new CeremonyPolicyError("created_at must be a non-negative int");
  }
  if (
    !hasExactKeys(topology, new Set(["k", "n", "domains"]))
  ) {
    throw new CeremonyPolicyError("topology must contain k, n and domains");
  }
  const topo = topology as Record<string, unknown>;
  if (
    !isInt(topo.k) ||
    !isInt(topo.n) ||
    topo.k < 2 ||
    topo.n < topo.k
  ) {
    throw new CeremonyPolicyError("topology threshold is invalid");
  }
  const domains = topo.domains;
  if (!Array.isArray(domains) || domains.length !== topo.n) {
    throw new CeremonyPolicyError("topology domains must match n");
  }
  for (const domain of domains) {
    if (!isToken(domain)) {
      throw new CeremonyPolicyError("topology domains must be bounded tokens");
    }
  }
  if (new Set(domains).size !== domains.length) {
    throw new CeremonyPolicyError("topology domains must be unique");
  }
  return {
    schema: SCHEMA,
    action,
    root_commitment: rootCommitment,
    target_era: targetEra,
    purpose,
    suite_id: suiteId,
    certificate_id: certificateId,
    topology: { k: topo.k, n: topo.n, domains: [...(domains as string[])] },
    nonce,
    created_at: createdAt,
  };
}

export function signCeremonyApproval(
  keypair: unknown,
  request: unknown,
  domain: unknown,
): Record<string, unknown> {
  if (!(keypair instanceof HybridKeyPair)) {
    throw new CeremonyPolicyError("approval keypair must be a HybridKeyPair");
  }
  if (!isPlainObject(request)) {
    throw new CeremonyPolicyError("request must be a dict");
  }
  if (!isToken(domain)) {
    throw new CeremonyPolicyError("domain must be a bounded token");
  }
  const payload: Record<string, unknown> = {
    schema: SCHEMA,
    type: APPROVAL_TYPE,
    request_digest: payloadDigest(request),
    domain,
  };
  return signPayload(keypair, payload, {
    era: 0,
    suite_id: PRODUCTION_SUITE,
  }) as unknown as Record<string, unknown>;
}

function sortedJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map((item) => sortedJson(item)).join(",")}]`;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort();
    return `{${keys
      .map((key) => `${JSON.stringify(key)}:${sortedJson(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function withFileLock<T>(
  statePath: string,
  callback: (lockExisted: boolean) => T,
): T {
  const lockPath = path.join(
    path.dirname(statePath),
    path.basename(statePath) + ".lock",
  );
  fs.mkdirSync(path.dirname(lockPath), { recursive: true });
  const existed = fs.existsSync(lockPath);
  const handle = fs.openSync(lockPath, "a+");
  try {
    try {
      fs.chmodSync(lockPath, 0o600);
    } catch {
      /* best effort */
    }
    return callback(existed);
  } finally {
    fs.closeSync(handle);
  }
}

export interface CeremonyCoordinatorOptions {
  clock?: () => number;
  worker_command?: string[] | null;
  worker_timeout?: number;
  metrics?: ProductionMetrics | null;
}

export class CeremonyCoordinator {
  readonly #policy: CeremonyPolicy;
  readonly #statePath: string;
  readonly #clock: () => number;
  readonly #workerCommand: string[] | null;
  readonly #workerTimeout: number;
  readonly #metrics: ProductionMetrics | null;
  #state: { schema: string; certificates: string[]; nonces: string[] };

  constructor(
    policy: unknown,
    statePath: string,
    options: CeremonyCoordinatorOptions = {},
  ) {
    const metrics = options.metrics ?? null;
    if (metrics !== null && !(metrics instanceof ProductionMetrics)) {
      throw new CeremonyPolicyError("metrics must be a ProductionMetrics");
    }
    this.#metrics = metrics;
    if (!(policy instanceof CeremonyPolicy)) {
      throw new CeremonyPolicyError("policy must be a CeremonyPolicy");
    }
    const workerTimeout = options.worker_timeout ?? 30.0;
    if (
      typeof workerTimeout !== "number" ||
      !Number.isFinite(workerTimeout) ||
      workerTimeout <= 0
    ) {
      throw new CeremonyPolicyError("worker_timeout must be positive");
    }
    this.#policy = policy;
    this.#statePath = path.resolve(statePath);
    this.#clock = options.clock ?? (() => Math.floor(Date.now() / 1000));
    this.#workerCommand = options.worker_command
      ? [...options.worker_command]
      : null;
    this.#workerTimeout = workerTimeout;
    this.#state = this.#load();
  }

  #load(): { schema: string; certificates: string[]; nonces: string[] } {
    if (!fs.existsSync(this.#statePath)) {
      return { schema: STATE_SCHEMA, certificates: [], nonces: [] };
    }
    let raw: unknown;
    try {
      raw = JSON.parse(fs.readFileSync(this.#statePath, "utf8"));
    } catch {
      throw new CeremonyError("ceremony state is unreadable");
    }
    if (
      !isPlainObject(raw) ||
      Object.keys(raw).length !== 3 ||
      !["schema", "certificates", "nonces"].every((k) => k in raw) ||
      raw.schema !== STATE_SCHEMA ||
      !Array.isArray(raw.certificates) ||
      !Array.isArray(raw.nonces) ||
      raw.certificates.some((v) => typeof v !== "string" || !isToken(v)) ||
      raw.nonces.some((v) => !isHex64(v))
    ) {
      throw new CeremonyError("ceremony state is malformed");
    }
    return {
      schema: STATE_SCHEMA,
      certificates: [...(raw.certificates as string[])],
      nonces: [...(raw.nonces as string[])],
    };
  }

  #save(state: { schema: string; certificates: string[]; nonces: string[] }): void {
    fs.mkdirSync(path.dirname(this.#statePath), { recursive: true });
    const temp = `${this.#statePath}.tmp`;
    const data = Buffer.from(
      JSON.stringify({
        certificates: state.certificates,
        nonces: state.nonces,
        schema: state.schema,
      }),
      "utf8",
    );
    const handle = fs.openSync(temp, "w", 0o600);
    try {
      writeAllSync(handle, data);
      fs.fsyncSync(handle);
    } finally {
      fs.closeSync(handle);
    }
    fs.renameSync(temp, this.#statePath);
    fsyncDirectory(path.dirname(this.#statePath));
    try {
      fs.chmodSync(this.#statePath, 0o600);
    } catch {
      /* best effort */
    }
  }

  #validateRequest(
    request: unknown,
    approvals: unknown,
  ): { request: Record<string, unknown>; domains: string[] } {
    if (!hasExactKeys(request, REQUEST_KEYS)) {
      throw new CeremonyPolicyError("ceremony request has an unexpected shape");
    }
    const req = request as Record<string, unknown>;
    if (req.schema !== SCHEMA) {
      throw new CeremonyPolicyError("ceremony request schema mismatch");
    }
    const action = req.action;
    if (!isToken(action) || !this.#policy.allowed_actions.includes(action)) {
      throw new CeremonyPolicyError("ceremony action is not allowed");
    }
    if (!isHex64(req.root_commitment)) {
      throw new CeremonyPolicyError("root_commitment must be 64 lowercase hex");
    }
    const targetEra = req.target_era;
    if (!isInt(targetEra) || !(1 <= targetEra && targetEra <= this.#policy.max_era)) {
      throw new CeremonyPolicyError("target_era is out of range");
    }
    if (!isToken(req.purpose)) {
      throw new CeremonyPolicyError("purpose must be a bounded token");
    }
    if (!isToken(req.suite_id)) {
      throw new CeremonyPolicyError("suite_id must be a bounded token");
    }
    if (!isToken(req.certificate_id)) {
      throw new CeremonyPolicyError("certificate_id must be a bounded token");
    }
    if (!isHex64(req.nonce)) {
      throw new CeremonyPolicyError("nonce must be 64 lowercase hex");
    }
    const createdAt = req.created_at;
    if (!isInt(createdAt)) {
      throw new CeremonyPolicyError("created_at must be an integer");
    }
    const now = this.#clock();
    if (!Number.isFinite(now)) {
      throw new CeremonyPolicyError("clock returned a non-finite value");
    }
    if (Math.abs(now - createdAt) > this.#policy.max_clock_skew) {
      throw new CeremonyPolicyError("ceremony request is stale or not yet valid");
    }
    const topology = req.topology;
    if (!hasExactKeys(topology, new Set(["k", "n", "domains"]))) {
      throw new CeremonyPolicyError("topology must contain k, n and domains");
    }
    const topo = topology as Record<string, unknown>;
    if (topo.k !== this.#policy.k || topo.n !== this.#policy.n) {
      throw new CeremonyPolicyError("topology threshold does not match policy");
    }
    const domains = topo.domains;
    const policyDomains = [...this.#policy.domain_keys.keys()];
    if (
      !Array.isArray(domains) ||
      domains.length !== this.#policy.n ||
      new Set(domains).size !== this.#policy.n ||
      domains.length !== policyDomains.length ||
      !domains.every((d) => typeof d === "string" && this.#policy.domain_keys.has(d))
    ) {
      throw new CeremonyPolicyError(
        "topology domains do not match registered domains",
      );
    }
    if (!Array.isArray(approvals)) {
      throw new CeremonyPolicyError("approvals must be a list");
    }
    const digest = payloadDigest(req);
    const seen = new Set<string>();
    const verified: string[] = [];
    for (const approval of approvals) {
      if (!isPlainObject(approval)) {
        throw new CeremonyPolicyError("approval must be a signed statement");
      }
      const payload = approval.payload;
      if (!hasExactKeys(payload, APPROVAL_PAYLOAD_KEYS)) {
        throw new CeremonyPolicyError("approval payload has an unexpected shape");
      }
      const payloadObj = payload as Record<string, unknown>;
      const domain = payloadObj.domain;
      if (!isToken(domain) || !this.#policy.domain_keys.has(domain)) {
        throw new CeremonyPolicyError("approval names an unregistered domain");
      }
      if (seen.has(domain)) {
        throw new CeremonyPolicyError("duplicate approval domain");
      }
      const domainKey = this.#policy.domain_keys.get(domain)!;
      if (
        !verifySignedStatement(approval, domainKey, {
          expected_suite: PRODUCTION_SUITE,
          expected_era: 0,
        })
      ) {
        throw new CeremonyPolicyError("approval signature is invalid");
      }
      if (
        payloadObj.schema !== SCHEMA ||
        payloadObj.type !== APPROVAL_TYPE ||
        payloadObj.request_digest !== digest
      ) {
        throw new CeremonyPolicyError("approval is not bound to this request");
      }
      seen.add(domain);
      verified.push(domain);
    }
    if (verified.length < this.#policy.k) {
      throw new CeremonyPolicyError("insufficient ceremony approvals");
    }
    return { request: req, domains: verified };
  }

  #consume(request: Record<string, unknown>): void {
    withFileLock(this.#statePath, (lockExisted) => {
      if (!fs.existsSync(this.#statePath)) {
        if (lockExisted) {
          throw new CeremonyError("ceremony state is missing after prior use");
        }
        this.#state = { schema: STATE_SCHEMA, certificates: [], nonces: [] };
      } else {
        this.#state = this.#load();
      }
      const certificates = new Set(this.#state.certificates);
      const nonces = new Set(this.#state.nonces);
      const certificateId = request.certificate_id as string;
      const nonce = request.nonce as string;
      if (certificates.has(certificateId)) {
        throw new CeremonyReplayError("certificate already used");
      }
      if (nonces.has(nonce)) {
        throw new CeremonyReplayError("nonce already used");
      }
      certificates.add(certificateId);
      nonces.add(nonce);
      const nextState = {
        schema: STATE_SCHEMA,
        certificates: [...certificates].sort(),
        nonces: [...nonces].sort(),
      };
      this.#save(nextState);
      this.#state = nextState;
    });
  }

  #workerEnv(): Record<string, string> {
    return workerEnvironment();
  }

  #invokeWorker(
    request: Record<string, unknown>,
    operation: Record<string, unknown>,
  ): Record<string, unknown> {
    const command = this.#workerCommand ?? [process.execPath, WORKER_SCRIPT];
    const payload = sortedJson({ request, operation });
    const started = process.hrtime.bigint();
    let completed;
    try {
      completed = spawnSync(command[0]!, command.slice(1), {
        input: payload,
        encoding: "utf8",
        env: this.#workerEnv(),
        cwd: path.dirname(fileURLToPath(import.meta.url)),
        timeout: Math.round(this.#workerTimeout * 1000),
        maxBuffer: 16 * 1024 * 1024,
      });
    } catch (error) {
      throw new CeremonyWorkerError(
        "ceremony worker failed to start or timed out",
      );
    } finally {
      if (this.#metrics !== null) {
        try {
          const elapsed =
            Number(process.hrtime.bigint() - started) / 1_000_000_000;
          this.#metrics.setValue("ceremony_latency_seconds", elapsed);
        } catch (error) {
          if (!(error instanceof MetricsError)) throw error;
        }
      }
    }
    if (completed.error) {
      throw new CeremonyWorkerError(
        "ceremony worker failed to start or timed out",
      );
    }
    const stdout = typeof completed.stdout === "string" ? completed.stdout : "";
    const lines = stdout.split(/\r?\n/).filter((line) => line.trim() !== "");
    if (lines.length === 0) {
      throw new CeremonyWorkerError("ceremony worker returned no result");
    }
    let output: unknown;
    try {
      output = JSON.parse(lines[lines.length - 1]!);
    } catch {
      throw new CeremonyWorkerError("ceremony worker result is not JSON");
    }
    if (
      !isPlainObject(output) ||
      Object.keys(output).length !== 3 ||
      !["ok", "result", "error"].every((k) => k in output)
    ) {
      throw new CeremonyWorkerError(
        "ceremony worker result has an unexpected shape",
      );
    }
    if (output.ok !== true) {
      const errorValue = output.error;
      throw new CeremonyWorkerError(
        `ceremony worker refused: ${
          typeof errorValue === "string" ? errorValue : "invalid error"
        }`,
      );
    }
    if (completed.status !== 0) {
      throw new CeremonyWorkerError("ceremony worker exited non-zero");
    }
    const result = output.result;
    if (!isPlainObject(result)) {
      throw new CeremonyWorkerError(
        "ceremony worker result payload is invalid",
      );
    }
    return result;
  }

  execute(
    request: unknown,
    approvals: unknown,
    options: { operation: unknown },
  ): Record<string, unknown> {
    if (!isPlainObject(options) || !isPlainObject(options.operation)) {
      throw new CeremonyPolicyError("operation must be a dict");
    }
    const { request: validRequest } = this.#validateRequest(request, approvals);
    this.#consume(validRequest);
    let operation: Record<string, unknown> = options.operation;
    if (validRequest.action === "seal" || validRequest.action === "open") {
      operation = { ...operation, vault_store: this.vault_store_path };
    }
    return this.#invokeWorker(validRequest, operation);
  }

  get vault_store_path(): string {
    return path.join(
      path.dirname(this.#statePath),
      path.basename(this.#statePath) + ".vault",
    );
  }
}

// Re-exported for parity with the Python module surface.
export { HybridKeyPair, HybridPublicKey, bytesToHex };
