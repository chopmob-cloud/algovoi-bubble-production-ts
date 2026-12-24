// SPDX-License-Identifier: Apache-2.0
// Port of audit_log.py (algovoi-bubble-production 0.1.0).
//
// Durable append-only signed hash-chained audit log. Each record is a
// hybrid-signed statement over a canonical payload carrying sequence,
// previous hash, caller, operation, key, request digest and outcome. Records
// are written and fsynced, then the head is anchored before append returns.
// If anchoring fails the record is rolled back by truncation so no authority
// is returned without an anchor.
//
// Deviation from the Python reference: the reference can infer a witness
// verification key by introspecting a bound method or closure (__self__,
// __closure__). JavaScript does not expose closures, so callers must pass
// anchor_public or anchor_verifier explicitly; otherwise unverifiable
// receipts are refused fail-closed.

import { sha256 } from "@noble/hashes/sha2.js";
import fs from "node:fs";
import path from "node:path";
import * as canon from "./core/canon.js";
import { bytesToHex, utf8 } from "./core/bytes.js";
import {
  HybridKeyPair,
  HybridPublicKey,
  fsyncDirectory,
  signPayload,
  verifySignedStatement,
  type SignedStatement,
} from "./production_common.js";
import { MetricsError, ProductionMetrics } from "./production_metrics.js";
import { verifyReceipt } from "./witness.js";
import { writeAllSync } from "./write_all.js";

export const AUDIT_SCHEMA = "bubble-production-audit-v1";
export const BROKER_VERSION = "0.1.0";
export const POLICY_VERSION = "bubble-production-profile-v1";
export const GENESIS_HASH = "0".repeat(64);
const TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
const RECORD_TYPE_RE = /^[a-z][a-z0-9_]{0,63}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

export class AuditError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuditError";
  }
}

export class AuditAnchorError extends AuditError {
  constructor(message: string) {
    super(message);
    this.name = "AuditAnchorError";
  }
}

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function requireHex64(value: unknown, name: string, options: { allow_empty?: boolean } = {}): string {
  if (options.allow_empty === true && value === "") return value as string;
  if (typeof value !== "string" || !HEX64_RE.test(value)) {
    throw new AuditError(`${name} must be 64 lowercase hex characters`);
  }
  return value;
}

function requireToken(value: unknown, name: string): string {
  if (typeof value !== "string" || !TOKEN_RE.test(value)) {
    throw new AuditError(`${name} must be a bounded token`);
  }
  return value;
}

export function recordHash(payload: Record<string, unknown>): string {
  return bytesToHex(sha256(canon.canonicalBytes(payload)));
}

type AnchorFn = (streamId: string, sequence: number, digest: string) => unknown;
type AnchorVerifier = (receipt: Record<string, unknown>) => boolean;

export interface AuditLogOptions {
  anchor: AnchorFn;
  anchor_public?: HybridPublicKey | null;
  anchor_verifier?: AnchorVerifier | null;
  anchor_owner?: unknown;
  stream_id?: string;
  clock?: () => number;
  policy_version?: string;
  broker_version?: string;
  metrics?: ProductionMetrics | null;
}

interface VerifiedRecord {
  payload: Record<string, unknown>;
  record_hash: string;
  [key: string]: unknown;
}

export class AuditLog {
  readonly #metrics: ProductionMetrics | null;
  readonly #keypair: HybridKeyPair;
  readonly #public: HybridPublicKey;
  readonly #path: string;
  readonly #anchor: AnchorFn;
  readonly #anchorOwner: unknown;
  readonly #anchorPublic: HybridPublicKey | null;
  readonly #anchorVerifier: AnchorVerifier | null;
  readonly #streamId: string;
  readonly #clock: () => number;
  readonly #policyVersion: string;
  readonly #brokerVersion: string;
  #sequence = 0;
  #head = GENESIS_HASH;

  constructor(filePath: string, keypair: HybridKeyPair, options: AuditLogOptions) {
    const metrics = options.metrics ?? null;
    if (metrics !== null && !(metrics instanceof ProductionMetrics)) {
      throw new AuditError("metrics must be a ProductionMetrics");
    }
    this.#metrics = metrics;
    if (!(keypair instanceof HybridKeyPair)) {
      throw new AuditError("audit keypair must be a HybridKeyPair");
    }
    if (typeof options.anchor !== "function") {
      throw new AuditError("audit anchor callback is required");
    }
    if (
      options.anchor_public != null &&
      !(options.anchor_public instanceof HybridPublicKey)
    ) {
      throw new AuditError("anchor_public must be a HybridPublicKey");
    }
    if (
      options.anchor_verifier != null &&
      typeof options.anchor_verifier !== "function"
    ) {
      throw new AuditError("anchor_verifier must be callable");
    }
    requireToken(options.stream_id ?? "broker-audit", "stream_id");
    requireToken(options.policy_version ?? POLICY_VERSION, "policy_version");
    requireToken(options.broker_version ?? BROKER_VERSION, "broker_version");
    this.#keypair = keypair;
    this.#public = keypair.public;
    this.#path = path.resolve(filePath);
    this.#anchor = options.anchor;
    this.#anchorOwner = options.anchor_owner ?? null;
    this.#anchorPublic = options.anchor_public ?? null;
    this.#anchorVerifier = options.anchor_verifier ?? null;
    this.#streamId = options.stream_id ?? "broker-audit";
    this.#clock = options.clock ?? (() => Math.floor(Date.now() / 1000));
    this.#policyVersion = options.policy_version ?? POLICY_VERSION;
    this.#brokerVersion = options.broker_version ?? BROKER_VERSION;
    if (fs.existsSync(this.#path)) {
      let records: VerifiedRecord[];
      try {
        records = this.#readAndVerify();
      } catch (error) {
        this.#countChainFailure();
        throw error;
      }
      if (records.length > 0) {
        const last = records[records.length - 1]!;
        this.#sequence = last.payload.sequence as number;
        this.#head = last.payload._record_hash as string;
      }
      this.#recoverPending();
    }
    this.#checkWitnessAlignment();
  }

  get keypair_public(): HybridPublicKey {
    return this.#public;
  }

  get stream_id(): string {
    return this.#streamId;
  }

  head(): [number, string] {
    return [this.#sequence, this.#head];
  }

  #readLines(): Record<string, unknown>[] {
    if (!fs.existsSync(this.#path)) return [];
    let text: string;
    try {
      text = fs.readFileSync(this.#path, "utf8");
    } catch {
      throw new AuditError("audit log is unreadable");
    }
    const records: Record<string, unknown>[] = [];
    const lines = text.split(/\r\n|\n|\r/);
    // Python str.splitlines() has no trailing empty element for a final newline
    if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
    lines.forEach((line, i) => {
      const index = i + 1;
      if (line.trim() === "") {
        throw new AuditError(`audit log line ${index} is blank`);
      }
      let record: unknown;
      try {
        record = JSON.parse(line);
      } catch {
        throw new AuditError(`audit log line ${index} is not JSON`);
      }
      if (typeof record !== "object" || record === null || Array.isArray(record)) {
        throw new AuditError(`audit log line ${index} is not an object`);
      }
      records.push(record as Record<string, unknown>);
    });
    return records;
  }

  #readAndVerify(): VerifiedRecord[] {
    const records = this.#readLines();
    let previous = GENESIS_HASH;
    let expectedSequence = 1;
    const expectedKeys = [
      "classical_signature",
      "era",
      "payload",
      "pqc_signature",
      "record_hash",
      "suite_id",
    ];
    records.forEach((record, index) => {
      const keys = Object.keys(record).sort();
      if (JSON.stringify(keys) !== JSON.stringify(expectedKeys)) {
        throw new AuditError("audit record has an unexpected shape");
      }
      const payload = record.payload;
      if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
        throw new AuditError("audit record payload is not an object");
      }
      const p = payload as Record<string, unknown>;
      if (p.schema !== AUDIT_SCHEMA) {
        throw new AuditError("audit record schema is not supported");
      }
      if (p.sequence !== expectedSequence) {
        throw new AuditError("audit sequence is not contiguous");
      }
      if (p.previous_hash !== previous) {
        throw new AuditError("audit previous hash mismatch");
      }
      if (record.record_hash !== recordHash(p)) {
        throw new AuditError("audit record hash mismatch");
      }
      const statementOnly: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(record)) {
        if (k !== "record_hash") statementOnly[k] = v;
      }
      if (
        !verifySignedStatement(statementOnly as unknown as SignedStatement, this.#public, {
          expected_era: 0,
        })
      ) {
        throw new AuditError("audit record signature is invalid");
      }
      const withHash = { ...p, _record_hash: record.record_hash };
      records[index] = { ...record, payload: withHash };
      previous = record.record_hash as string;
      expectedSequence += 1;
    });
    return records as VerifiedRecord[];
  }

  #countChainFailure(): void {
    if (this.#metrics !== null) {
      try {
        this.#metrics.inc("audit_chain_failures_total", 1, { reason: "audit_chain_failure" });
      } catch (error) {
        if (!(error instanceof MetricsError)) throw error;
      }
    }
  }

  verify(): VerifiedRecord[] {
    try {
      const records = this.#readAndVerify();
      if (records.length !== this.#sequence) {
        throw new AuditError("audit log truncation detected");
      }
      const lastHash =
        records.length > 0 ? (records[records.length - 1]!.record_hash as string) : GENESIS_HASH;
      if (lastHash !== this.#head) {
        throw new AuditError("audit head mismatch");
      }
      return records;
    } catch (error) {
      if (error instanceof AuditError) {
        this.#countChainFailure();
      }
      throw error;
    }
  }

  #validateAnchor(receipt: unknown, streamId: string, sequence: number, digest: string): void {
    if (typeof receipt !== "object" || receipt === null || Array.isArray(receipt)) {
      throw new AuditAnchorError("anchor receipt must be a mapping");
    }
    const r = receipt as Record<string, unknown>;
    if (r.stream_id !== streamId) {
      throw new AuditAnchorError("anchor receipt stream mismatch");
    }
    if (r.sequence !== sequence) {
      throw new AuditAnchorError("anchor receipt sequence mismatch");
    }
    if (r.digest !== digest) {
      throw new AuditAnchorError("anchor receipt digest mismatch");
    }
    const anchorId = r.anchor_id;
    if (typeof anchorId !== "string" || !TOKEN_RE.test(anchorId)) {
      throw new AuditAnchorError("anchor receipt id is invalid");
    }
    let verified = false;
    if (this.#anchorVerifier !== null) {
      try {
        verified = Boolean(this.#anchorVerifier(r));
      } catch {
        verified = false;
      }
    } else if (this.#anchorPublic !== null) {
      try {
        verified = Boolean(verifyReceipt(r, this.#anchorPublic));
      } catch {
        verified = false;
      }
    } else {
      throw new AuditAnchorError("anchor receipt verification key is unavailable");
    }
    if (!verified) {
      throw new AuditAnchorError("anchor receipt signature is invalid");
    }
  }

  #pendingPath(): string {
    return this.#path + ".pending";
  }

  #clearPending(): void {
    const pending = this.#pendingPath();
    try {
      fs.unlinkSync(pending);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        throw new AuditAnchorError("audit pending anchor file could not be cleared");
      }
    }
    try {
      fsyncDirectory(path.dirname(this.#path));
    } catch {
      // ignore
    }
  }

  #writePending(line: Uint8Array, sequence: number, digest: string): void {
    const pending = this.#pendingPath();
    const data = Buffer.from(
      JSON.stringify({ digest, line: Buffer.from(line).toString("utf8"), sequence }),
      "utf8",
    );
    const dir = path.dirname(pending);
    fs.mkdirSync(dir, { recursive: true });
    const temp = `${pending}.tmp`;
    const fd = fs.openSync(temp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC, 0o600);
    try {
      writeAllSync(fd, data);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(temp, pending);
    try {
      fs.chmodSync(pending, 0o600);
    } catch {
      // ignore
    }
    fsyncDirectory(dir);
  }

  #recoverPending(): void {
    const pending = this.#pendingPath();
    if (!fs.existsSync(pending)) return;
    let raw: unknown;
    try {
      raw = JSON.parse(fs.readFileSync(pending, "utf8"));
    } catch {
      throw new AuditAnchorError("audit pending anchor file is unreadable");
    }
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
      throw new AuditAnchorError("audit pending anchor file is malformed");
    }
    const r = raw as Record<string, unknown>;
    const keys = Object.keys(r).sort();
    if (
      JSON.stringify(keys) !== JSON.stringify(["digest", "line", "sequence"]) ||
      !isInt(r.sequence) ||
      typeof r.digest !== "string" ||
      !HEX64_RE.test(r.digest) ||
      typeof r.line !== "string" ||
      !r.line.endsWith("\n")
    ) {
      throw new AuditAnchorError("audit pending anchor file is malformed");
    }
    const sequence = r.sequence;
    const digest = r.digest;
    if (sequence !== this.#sequence && sequence !== this.#sequence + 1) {
      throw new AuditAnchorError("audit pending anchor sequence does not follow local head");
    }
    if (sequence === this.#sequence && digest !== this.#head) {
      throw new AuditAnchorError("audit pending anchor does not match local head");
    }
    let lineRecord: unknown;
    try {
      lineRecord = JSON.parse(r.line);
    } catch {
      throw new AuditAnchorError("audit pending anchor line is not JSON");
    }
    if (
      typeof lineRecord !== "object" ||
      lineRecord === null ||
      Array.isArray(lineRecord) ||
      (lineRecord as Record<string, unknown>).record_hash !== digest
    ) {
      throw new AuditAnchorError("audit pending anchor line does not match digest");
    }
    let receipt: unknown;
    try {
      receipt = this.#anchor(this.#streamId, sequence, digest);
      this.#validateAnchor(receipt, this.#streamId, sequence, digest);
    } catch (error) {
      if (error instanceof AuditAnchorError) throw error;
      throw new AuditAnchorError(`audit anchor failed: ${(error as Error).message}`);
    }
    if (sequence === this.#sequence + 1) {
      const lineBytes = Buffer.from(r.line, "utf8");
      fs.mkdirSync(path.dirname(this.#path), { recursive: true });
      const fd = fs.openSync(
        this.#path,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND,
        0o600,
      );
      try {
        writeAllSync(fd, lineBytes);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      fsyncDirectory(path.dirname(this.#path));
      this.#sequence = sequence;
      this.#head = digest;
    }
    this.#clearPending();
  }

  #checkWitnessAlignment(): void {
    const owner = this.#anchorOwner;
    if (owner === null || (typeof owner !== "object" && typeof owner !== "function")) return;
    const headFn = (owner as { head?: unknown }).head;
    if (typeof headFn !== "function") return;
    let remote: unknown;
    try {
      remote = (headFn as (streamId: string) => unknown).call(owner, this.#streamId);
    } catch {
      return;
    }
    if (remote === null || remote === undefined) {
      if (this.#sequence) {
        throw new AuditAnchorError("audit anchor has no head for a non-empty local log");
      }
      return;
    }
    if (typeof remote !== "object" || Array.isArray(remote)) {
      throw new AuditAnchorError("audit anchor head is malformed");
    }
    const head = remote as { sequence?: unknown; digest?: unknown };
    if (head.sequence !== this.#sequence || head.digest !== this.#head) {
      throw new AuditAnchorError("audit anchor head does not match local audit head");
    }
  }

  #ensureAnchorCurrent(): void {
    if (this.#sequence === 0) return;
    try {
      const receipt = this.#anchor(this.#streamId, this.#sequence, this.#head);
      this.#validateAnchor(receipt, this.#streamId, this.#sequence, this.#head);
    } catch (error) {
      if (this.#metrics !== null) {
        try {
          this.#metrics.inc("anchor_failures_total", 1, { reason: "anchor_failure" });
        } catch (metricError) {
          if (!(metricError instanceof MetricsError)) throw metricError;
        }
      }
      if (error instanceof AuditAnchorError) throw error;
      throw new AuditAnchorError(`audit anchor failed: ${(error as Error).message}`);
    }
  }

  reconcile_anchor(): void {
    this.#ensureAnchorCurrent();
  }

  append(entry: {
    record_type: string;
    caller: string;
    operation: string;
    key_id: string;
    algorithm: string;
    request_digest: string;
    outcome: string;
    message_digest?: string;
  }): Record<string, unknown> {
    if (typeof entry.record_type !== "string" || !RECORD_TYPE_RE.test(entry.record_type)) {
      throw new AuditError("record_type must be a lowercase token");
    }
    requireToken(entry.caller, "caller");
    requireToken(entry.operation, "operation");
    requireToken(entry.key_id, "key_id");
    requireToken(entry.algorithm, "algorithm");
    requireToken(entry.outcome, "outcome");
    requireHex64(entry.request_digest, "request_digest");
    const messageDigest = entry.message_digest ?? "";
    requireHex64(messageDigest, "message_digest", { allow_empty: true });
    const timestamp = this.#clock();
    if (!isInt(timestamp) || timestamp < 0) {
      throw new AuditError("audit timestamp must be a non-negative int");
    }
    this.#recoverPending();
    const sequence = this.#sequence + 1;
    const payload: Record<string, unknown> = {
      schema: AUDIT_SCHEMA,
      version: 1,
      sequence,
      previous_hash: this.#head,
      timestamp,
      record_type: entry.record_type,
      caller: entry.caller,
      operation: entry.operation,
      key_id: entry.key_id,
      algorithm: entry.algorithm,
      request_digest: entry.request_digest,
      message_digest: messageDigest,
      outcome: entry.outcome,
      policy_version: this.#policyVersion,
      broker_version: this.#brokerVersion,
    };
    const statement = signPayload(this.#keypair, payload, { era: 0 });
    const digest = recordHash(payload);
    const record: Record<string, unknown> = { ...statement, record_hash: digest };
    const line = new Uint8Array([...canon.canonicalBytes(record), 0x0a]);
    fs.mkdirSync(path.dirname(this.#path), { recursive: true });
    const size = fs.existsSync(this.#path) ? fs.statSync(this.#path).size : 0;
    this.#writePending(line, sequence, digest);
    try {
      const fd = fs.openSync(
        this.#path,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND,
        0o600,
      );
      try {
        try {
          fs.chmodSync(this.#path, 0o600);
        } catch {
          // ignore
        }
        writeAllSync(fd, Buffer.from(line));
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      fsyncDirectory(path.dirname(this.#path));
    } catch (error) {
      this.#clearPending();
      throw error;
    }
    try {
      const receipt = this.#anchor(this.#streamId, sequence, digest);
      this.#validateAnchor(receipt, this.#streamId, sequence, digest);
    } catch (error) {
      if (this.#metrics !== null) {
        try {
          this.#metrics.inc("anchor_failures_total", 1, { reason: "anchor_failure" });
        } catch (metricError) {
          if (!(metricError instanceof MetricsError)) throw metricError;
        }
      }
      try {
        const fd = fs.openSync(this.#path, "r+");
        try {
          fs.ftruncateSync(fd, size);
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
        fsyncDirectory(path.dirname(this.#path));
      } catch {
        // ignore
      }
      this.#clearPending();
      if (error instanceof AuditAnchorError) throw error;
      throw new AuditAnchorError(`audit anchor failed: ${(error as Error).message}`);
    }
    this.#sequence = sequence;
    this.#head = digest;
    this.#clearPending();
    return record;
  }
}
