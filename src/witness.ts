// SPDX-License-Identifier: Apache-2.0
// Port of witness.py (algovoi-bubble-production 0.1.0).
//
// Durable monotonic head anchor signed by a separate witness key on a
// separate host. Host separation is enforced on declared host names; it is
// not remote attestation. The Python reference takes an OS advisory file lock
// (fcntl.flock / msvcrt.locking) on <state>.lock; Node lacks flock, so this
// port uses an exclusive lock file <state>.lock.ts (pid+timestamp, stale
// detection) and relies on Node's single event loop inside one process.
// Cross-process mutual exclusion with a Python process on the same state file
// is not provided.

import * as fs from "node:fs";
import { randomUUID } from "node:crypto";
import path from "node:path";
import {
  HybridKeyPair,
  HybridPublicKey,
  fsyncDirectory,
  signPayload,
  verifySignedStatement,
} from "./production_common.js";
import { MetricsError, ProductionMetrics } from "./production_metrics.js";
import { writeAllSync } from "./write_all.js";

export const WITNESS_SCHEMA = "bubble-production-witness-v1";
export const GENESIS_DIGEST = "0".repeat(64);
// Identifies this process instance, so a lock left by a previous process with
// the same PID (container PID 1 after restart) is recognised as stale.
const PROCESS_TOKEN = randomUUID();
const TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

export class WitnessError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WitnessError";
  }
}

export class WitnessRollbackError extends WitnessError {}
export class WitnessConflictError extends WitnessError {}

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function requireHex64(value: unknown, name: string): string {
  if (typeof value !== "string" || !HEX64_RE.test(value)) {
    throw new WitnessError(`${name} must be 64 lowercase hex characters`);
  }
  return value;
}

function hostKey(value: string): string {
  return value.replace(/\.+$/, "").toLowerCase();
}

function sleepSync(ms: number): void {
  const buffer = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(buffer, 0, 0, ms);
}

function tryPublishExclusive(targetPath: string, payload: string): boolean {
  const tempPath = `${targetPath}.${process.pid}.${randomUUID()}.tmp`;
  let fd: number | null = null;
  try {
    // Write a complete private temp file, then hard-link it into place.
    // linkSync fails with EEXIST if the target exists, so a contender can
    // never observe a half-written lock file.
    fd = fs.openSync(
      tempPath,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
      0o600,
    );
    writeAllSync(fd, payload);
    fs.closeSync(fd);
    fd = null;
    try {
      fs.linkSync(tempPath, targetPath);
      return true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") return false;
      throw error;
    }
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      fs.unlinkSync(tempPath);
    } catch {
      // ignore cleanup failure
    }
  }
}

function lockOwnerState(text: string): "alive" | "dead" {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    // A torn or corrupt lock file is left by a crashed writer.
    return "dead";
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return "dead";
  }
  const raw = parsed as { pid?: unknown; proc?: unknown };
  if (typeof raw.pid !== "number") return "dead";
  if (raw.pid === process.pid) {
    return raw.proc === PROCESS_TOKEN ? "alive" : "dead";
  }
  try {
    process.kill(raw.pid, 0);
    return "alive";
  } catch (error) {
    // EPERM means the process exists but belongs to another user; only ESRCH
    // proves the owner is gone.
    return (error as NodeJS.ErrnoException).code === "EPERM" ? "alive" : "dead";
  }
}

function withFileLock<T>(filePath: string, fn: () => T): T {
  const lockPath = `${filePath}.lock.ts`;
  const reclaimPath = `${lockPath}.reclaim`;
  fs.mkdirSync(path.dirname(lockPath), { recursive: true });
  const started = Date.now();
  const payload = JSON.stringify({
    pid: process.pid,
    ts: Date.now(),
    token: randomUUID(),
    proc: PROCESS_TOKEN,
  });
  for (;;) {
    if (tryPublishExclusive(lockPath, payload)) break;
    let text: string | null = null;
    try {
      text = fs.readFileSync(lockPath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        // The owner released the lock between our EEXIST and this read.
        continue;
      }
    }
    const stale = text !== null && lockOwnerState(text) === "dead";
    if (stale) {
      // Serialise stale recovery under a second exclusive file and re-check
      // the lock token before unlinking, so two recoverers cannot both
      // remove a successor's freshly published lock.
      const reclaimPayload = JSON.stringify({
        pid: process.pid,
        ts: Date.now(),
        token: randomUUID(),
        proc: PROCESS_TOKEN,
      });
      if (tryPublishExclusive(reclaimPath, reclaimPayload)) {
        try {
          let current: string | null = null;
          try {
            current = fs.readFileSync(lockPath, "utf8");
          } catch (error) {
            if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
          }
          if (current !== null && current === text) {
            try {
              fs.unlinkSync(lockPath);
            } catch (error) {
              if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
            }
          }
        } finally {
          try {
            if (fs.readFileSync(reclaimPath, "utf8") === reclaimPayload) {
              fs.unlinkSync(reclaimPath);
            }
          } catch {
            // ignore
          }
        }
        continue;
      }
      let reclaimText: string | null = null;
      try {
        reclaimText = fs.readFileSync(reclaimPath, "utf8");
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") continue;
      }
      if (reclaimText !== null && lockOwnerState(reclaimText) === "dead") {
        try {
          fs.unlinkSync(reclaimPath);
        } catch {
          // ignore
        }
        continue;
      }
    }
    if (Date.now() - started > 10_000) {
      throw new WitnessError("witness state lock could not be acquired");
    }
    sleepSync(10);
  }
  try {
    return fn();
  } finally {
    try {
      // Only release the lock if it is still the one this caller published.
      if (fs.readFileSync(lockPath, "utf8") === payload) {
        fs.unlinkSync(lockPath);
      }
    } catch {
      // ignore
    }
  }
}

interface StreamEntry {
  sequence: number;
  digest: string;
  receipt: Record<string, unknown>;
}

interface WitnessState {
  schema: string;
  streams: Record<string, StreamEntry>;
}

function ownStream(streams: Record<string, StreamEntry>, streamId: string): StreamEntry | undefined {
  return Object.prototype.hasOwnProperty.call(streams, streamId) ? streams[streamId] : undefined;
}

export class Witness {
  readonly #keypair: HybridKeyPair;
  readonly #public: HybridPublicKey;
  readonly #path: string;
  readonly #host: string;
  readonly #brokerHost: string;
  readonly #keyId: string;
  readonly #metrics: ProductionMetrics | null;
  #state: WitnessState;

  constructor(
    keypair: HybridKeyPair,
    filePath: string,
    options: {
      host: string;
      broker_host: string;
      key_id?: string;
      metrics?: ProductionMetrics | null;
    },
  ) {
    if (options.metrics != null && !(options.metrics instanceof ProductionMetrics)) {
      throw new WitnessError("metrics must be a ProductionMetrics");
    }
    this.#metrics = options.metrics ?? null;
    if (!(keypair instanceof HybridKeyPair)) {
      throw new WitnessError("witness keypair must be a HybridKeyPair");
    }
    if (typeof options.host !== "string" || !TOKEN_RE.test(options.host)) {
      throw new WitnessError("witness host must be a bounded token");
    }
    if (typeof options.broker_host !== "string" || !TOKEN_RE.test(options.broker_host)) {
      throw new WitnessError("broker host must be a bounded token");
    }
    if (hostKey(options.host) === hostKey(options.broker_host)) {
      throw new WitnessError("witness must be on a separate host from the broker");
    }
    const keyId = options.key_id ?? "witness-1";
    if (typeof keyId !== "string" || !TOKEN_RE.test(keyId)) {
      throw new WitnessError("witness key_id must be a bounded token");
    }
    this.#keypair = keypair;
    this.#public = keypair.public;
    this.#path = path.resolve(filePath);
    this.#host = options.host;
    this.#brokerHost = options.broker_host;
    this.#keyId = keyId;
    this.#state = this.#load();
  }

  get public(): HybridPublicKey {
    return this.#public;
  }

  get anchor_id(): string {
    return this.#keyId;
  }

  toString(): string {
    return "Witness(<private key hidden>)";
  }

  #countConflict(label: string): void {
    if (this.#metrics !== null) {
      try {
        this.#metrics.inc("witness_conflicts_total", 1, { reason: label });
      } catch (error) {
        if (!(error instanceof MetricsError)) throw error;
      }
    }
  }

  #load(): WitnessState {
    if (!fs.existsSync(this.#path)) {
      return { schema: WITNESS_SCHEMA, streams: {} };
    }
    let raw: unknown;
    try {
      raw = JSON.parse(fs.readFileSync(this.#path, "utf8"));
    } catch {
      throw new WitnessError("witness state is unreadable");
    }
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
      throw new WitnessError("witness state is malformed");
    }
    const record = raw as Record<string, unknown>;
    const keys = Object.keys(record).sort();
    if (
      keys.length !== 2 ||
      keys[0] !== "schema" ||
      keys[1] !== "streams" ||
      record.schema !== WITNESS_SCHEMA ||
      typeof record.streams !== "object" ||
      record.streams === null ||
      Array.isArray(record.streams)
    ) {
      throw new WitnessError("witness state is malformed");
    }
    const streams = record.streams as Record<string, unknown>;
    for (const [streamId, entry] of Object.entries(streams)) {
      if (!TOKEN_RE.test(streamId)) {
        throw new WitnessError("witness state entry is malformed");
      }
      if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
        throw new WitnessError("witness state entry is malformed");
      }
      const e = entry as Record<string, unknown>;
      if (
        !isInt(e.sequence) ||
        e.sequence < 1 ||
        typeof e.digest !== "string" ||
        !HEX64_RE.test(e.digest) ||
        typeof e.receipt !== "object" ||
        e.receipt === null ||
        Array.isArray(e.receipt)
      ) {
        throw new WitnessError("witness state entry is malformed");
      }
    }
    return raw as WitnessState;
  }

  #save(state: WitnessState): void {
    fs.mkdirSync(path.dirname(this.#path), { recursive: true });
    const temp = `${this.#path}.${randomUUID()}.tmp`;
    const data = Buffer.from(JSON.stringify(sortKeys(state)), "utf8");
    const fd = fs.openSync(temp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC, 0o600);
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
      // ignore
    }
  }

  head(streamId: string): { sequence: number; digest: string; receipt: Record<string, unknown> } | null {
    if (typeof streamId !== "string" || !TOKEN_RE.test(streamId)) {
      throw new WitnessError("stream_id must be a bounded token");
    }
    return withFileLock(this.#path, () => {
      this.#state = this.#load();
      const entry = ownStream(this.#state.streams, streamId);
      if (entry === undefined) return null;
      return {
        sequence: entry.sequence,
        digest: entry.digest,
        receipt: structuredClone(entry.receipt),
      };
    });
  }

  anchor(streamId: string, sequence: number, digest: string): Record<string, unknown> {
    if (typeof streamId !== "string" || !TOKEN_RE.test(streamId)) {
      throw new WitnessError("stream_id must be a bounded token");
    }
    if (!isInt(sequence) || sequence < 1) {
      throw new WitnessError("sequence must be an integer >= 1");
    }
    requireHex64(digest, "digest");
    return withFileLock(this.#path, () => {
      this.#state = this.#load();
      const streams = this.#state.streams;
      const current = ownStream(streams, streamId);
      let previousDigest: string;
      if (current === undefined) {
        if (sequence !== 1) {
          this.#countConflict("head_conflict");
          throw new WitnessRollbackError("witness requires genesis sequence 1");
        }
        previousDigest = GENESIS_DIGEST;
      } else {
        const currentSequence = current.sequence;
        if (sequence < currentSequence) {
          this.#countConflict("head_conflict");
          throw new WitnessRollbackError("witness head rollback refused");
        }
        if (sequence === currentSequence) {
          if (digest === current.digest) {
            return structuredClone(current.receipt);
          }
          this.#countConflict("witness_conflict");
          throw new WitnessConflictError("witness head conflict at sequence");
        }
        if (sequence !== currentSequence + 1) {
          this.#countConflict("head_conflict");
          throw new WitnessRollbackError("witness sequence gap refused");
        }
        previousDigest = current.digest;
      }
      const payload = {
        schema: WITNESS_SCHEMA,
        stream_id: streamId,
        sequence,
        digest,
        previous_digest: previousDigest,
        anchor_id: this.#keyId,
      };
      const statement = signPayload(this.#keypair, payload, { era: 0 });
      const receipt: Record<string, unknown> = {
        ...payload,
        statement,
      };
      const nextState: WitnessState = {
        schema: WITNESS_SCHEMA,
        streams: {
          ...streams,
          [streamId]: { sequence, digest, receipt },
        },
      };
      this.#save(nextState);
      this.#state = nextState;
      return structuredClone(receipt);
    });
  }
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = Object.create(null);
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = sortKeys((value as Record<string, unknown>)[key]);
    }
    return out;
  }
  return value;
}

export function verifyReceipt(receipt: unknown, publicKey: HybridPublicKey): boolean {
  try {
    if (typeof receipt !== "object" || receipt === null || Array.isArray(receipt)) return false;
    const r = receipt as Record<string, unknown>;
    const expectedKeys = [
      "anchor_id",
      "digest",
      "previous_digest",
      "schema",
      "sequence",
      "statement",
      "stream_id",
    ];
    if (JSON.stringify(Object.keys(r).sort()) !== JSON.stringify(expectedKeys)) return false;
    if (r.schema !== WITNESS_SCHEMA) return false;
    if (typeof r.stream_id !== "string" || !TOKEN_RE.test(r.stream_id)) return false;
    if (!isInt(r.sequence) || r.sequence < 1) return false;
    if (typeof r.digest !== "string" || !HEX64_RE.test(r.digest)) return false;
    if (typeof r.previous_digest !== "string" || !HEX64_RE.test(r.previous_digest)) return false;
    if (typeof r.anchor_id !== "string" || !TOKEN_RE.test(r.anchor_id)) return false;
    const statement = r.statement;
    if (!verifySignedStatement(statement as never, publicKey, { expected_era: 0 })) return false;
    const payload = (statement as { payload?: unknown }).payload;
    if (typeof payload !== "object" || payload === null || Array.isArray(payload)) return false;
    const p = payload as Record<string, unknown>;
    const payloadKeys = [
      "anchor_id",
      "digest",
      "previous_digest",
      "schema",
      "sequence",
      "stream_id",
    ];
    if (JSON.stringify(Object.keys(p).sort()) !== JSON.stringify(payloadKeys)) return false;
    return (
      p.schema === WITNESS_SCHEMA &&
      p.stream_id === r.stream_id &&
      p.sequence === r.sequence &&
      p.digest === r.digest &&
      p.previous_digest === r.previous_digest &&
      p.anchor_id === r.anchor_id
    );
  } catch {
    return false;
  }
}
