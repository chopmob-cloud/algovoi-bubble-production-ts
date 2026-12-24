// SPDX-License-Identifier: Apache-2.0
// Port of ceremony_launcher.py (algovoi-bubble-production 0.1.0).
//
// Reference ceremony launcher: loads a ceremony policy JSON file, runs a
// single ceremony request with signed domain approvals, optionally writes the
// result to an exclusive result file and a Prometheus metrics snapshot.
//
// Deviations from the Python reference:
// - Synchronous throughout (fs sync calls), matching the reference.
// - `main(argv)` returns the exit code instead of calling argparse's
//   SystemExit; usage errors print to stderr and return 2.
// - Directory fsync after renames is skipped on Windows (as in the reference,
//   which only fsyncs directories on POSIX).

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import {
  CeremonyCoordinator,
  CeremonyError,
  CeremonyPolicy,
} from "./ceremony.js";
import { HybridPublicKey } from "./production_common.js";
import { ProductionMetrics } from "./production_metrics.js";

export const MAX_INPUT_BYTES = 1048576;
const POLICY_KEYS = new Set([
  "k",
  "n",
  "domain_keys",
  "allowed_actions",
  "max_clock_skew",
  "max_era",
]);

export class CeremonyLauncherError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CeremonyLauncherError";
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function openNoFollow(filePath: string, flags: number, mode?: number): number {
  const extra = (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
  if (mode === undefined) return fs.openSync(filePath, flags | extra);
  return fs.openSync(filePath, flags | extra, mode);
}

function loadJsonObject(filePath: string, what: string): Record<string, unknown> {
  let fd: number;
  try {
    fd = openNoFollow(filePath, fs.constants.O_RDONLY);
  } catch {
    throw new CeremonyLauncherError(`${what} is unreadable`);
  }
  try {
    let stats: fs.Stats;
    try {
      stats = fs.fstatSync(fd);
    } catch {
      throw new CeremonyLauncherError(`${what} is unreadable`);
    }
    if (!stats.isFile()) {
      throw new CeremonyLauncherError(`${what} must be a regular file`);
    }
    if (stats.size > MAX_INPUT_BYTES) {
      throw new CeremonyLauncherError(`${what} is too large`);
    }
    const chunks: Buffer[] = [];
    let total = 0;
    const buffer = Buffer.alloc(65536);
    for (;;) {
      let read: number;
      try {
        read = fs.readSync(fd, buffer, 0, buffer.length, null);
      } catch {
        throw new CeremonyLauncherError(`${what} is unreadable`);
      }
      if (read === 0) break;
      total += read;
      if (total > MAX_INPUT_BYTES) {
        throw new CeremonyLauncherError(`${what} is too large`);
      }
      chunks.push(Buffer.from(buffer.subarray(0, read)));
    }
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks));
    } catch {
      throw new CeremonyLauncherError(`${what} is not JSON`);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new CeremonyLauncherError(`${what} is not JSON`);
    }
    if (!isPlainObject(parsed)) {
      throw new CeremonyLauncherError(`${what} must be a JSON object`);
    }
    return parsed;
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      /* ignore */
    }
  }
}

export function loadPolicy(policyPath: string): CeremonyPolicy {
  const raw = loadJsonObject(policyPath, "policy");
  for (const key of Object.keys(raw)) {
    if (!POLICY_KEYS.has(key)) {
      throw new CeremonyLauncherError("policy contains unknown fields");
    }
  }
  for (const required of ["k", "n", "domain_keys", "allowed_actions"]) {
    if (!(required in raw)) {
      throw new CeremonyLauncherError("policy is missing required fields");
    }
  }
  const rawKeys = raw.domain_keys;
  if (!isPlainObject(rawKeys)) {
    throw new CeremonyLauncherError("policy domain_keys must be an object");
  }
  const domainKeys = new Map<string, HybridPublicKey>();
  for (const name of Object.keys(rawKeys)) {
    try {
      domainKeys.set(name, HybridPublicKey.fromDict(rawKeys[name]));
    } catch {
      throw new CeremonyLauncherError("policy domain key is invalid");
    }
  }
  const rawActions = raw.allowed_actions;
  if (
    !Array.isArray(rawActions) ||
    !rawActions.every((action) => typeof action === "string")
  ) {
    throw new CeremonyLauncherError("policy allowed_actions must be a list of strings");
  }
  const init: {
    k: unknown;
    n: unknown;
    domain_keys: Map<string, HybridPublicKey>;
    allowed_actions: string[];
    max_clock_skew?: unknown;
    max_era?: unknown;
  } = {
    k: raw.k,
    n: raw.n,
    domain_keys: domainKeys,
    allowed_actions: [...rawActions],
  };
  if ("max_clock_skew" in raw) init.max_clock_skew = raw.max_clock_skew;
  if ("max_era" in raw) init.max_era = raw.max_era;
  try {
    return new CeremonyPolicy(init);
  } catch (error) {
    if (error instanceof CeremonyError) {
      throw new CeremonyLauncherError(error.message);
    }
    throw error;
  }
}

export function build(
  policyPath: string,
  statePath: string,
  options: { metrics?: unknown } = {},
): { coordinator: CeremonyCoordinator; metrics: ProductionMetrics } {
  const metrics =
    options.metrics === undefined ? new ProductionMetrics() : options.metrics;
  if (!(metrics instanceof ProductionMetrics)) {
    throw new CeremonyLauncherError("metrics must be a ProductionMetrics");
  }
  const policy = loadPolicy(policyPath);
  const coordinator = new CeremonyCoordinator(policy, statePath, { metrics });
  return { coordinator, metrics };
}

function resolvedDestination(filePath: string): string {
  const absolute = path.resolve(filePath);
  let directory = path.dirname(absolute);
  try {
    directory = fs.realpathSync(directory);
  } catch {
    /* keep absolute directory */
  }
  return path.join(directory, path.basename(absolute));
}

interface PreparedSnapshot {
  fd: number | null;
  tmp: string;
  target: string;
}

function prepareSnapshot(targetPath: string | null): PreparedSnapshot | null {
  if (!targetPath) return null;
  const target = path.resolve(targetPath);
  try {
    let exists = false;
    try {
      const stats = fs.lstatSync(target);
      exists = true;
      if (!stats.isFile()) {
        throw new CeremonyLauncherError("metrics snapshot is not writable");
      }
    } catch (error) {
      if (error instanceof CeremonyLauncherError) throw error;
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        throw new CeremonyLauncherError("metrics snapshot is not writable");
      }
    }
    void exists;
    const directory = path.dirname(target);
    const base = path.basename(target);
    let fd: number | null = null;
    let tmp = "";
    for (let attempt = 0; attempt < 8; attempt += 1) {
      tmp = path.join(
        directory,
        `.${base}.${crypto.randomBytes(8).toString("hex")}.tmp`,
      );
      try {
        fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
        break;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
          throw new CeremonyLauncherError("metrics snapshot is not writable");
        }
      }
    }
    if (fd === null) {
      throw new CeremonyLauncherError("metrics snapshot is not writable");
    }
    return { fd, tmp, target };
  } catch (error) {
    if (error instanceof CeremonyLauncherError) throw error;
    throw new CeremonyLauncherError("metrics snapshot is not writable");
  }
}

function writeAll(fd: number, data: Buffer): void {
  let offset = 0;
  while (offset < data.length) {
    const written = fs.writeSync(fd, data, offset, data.length - offset);
    if (!Number.isInteger(written) || written <= 0) {
      throw new CeremonyLauncherError("metrics snapshot is not writable");
    }
    offset += written;
  }
}

function fsyncDirectory(directory: string): void {
  if (process.platform === "win32") return;
  const fd = fs.openSync(directory, fs.constants.O_RDONLY);
  try {
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function writeSnapshot(prepared: PreparedSnapshot, metrics: ProductionMetrics): void {
  try {
    if (prepared.fd === null) throw new Error("snapshot fd closed");
    writeAll(prepared.fd, Buffer.from(metrics.renderPrometheus(), "utf8"));
    fs.fsyncSync(prepared.fd);
    fs.closeSync(prepared.fd);
    prepared.fd = null;
    fs.renameSync(prepared.tmp, prepared.target);
    fsyncDirectory(path.dirname(prepared.target));
  } catch (error) {
    if (prepared.fd !== null) {
      try {
        fs.closeSync(prepared.fd);
      } catch {
        /* ignore */
      }
      prepared.fd = null;
    }
    try {
      fs.unlinkSync(prepared.tmp);
    } catch {
      /* ignore */
    }
    if (error instanceof CeremonyLauncherError) throw error;
    throw new CeremonyLauncherError("metrics snapshot is not writable");
  }
}

function discardSnapshot(prepared: PreparedSnapshot | null): void {
  if (prepared === null) return;
  if (prepared.fd !== null) {
    try {
      fs.closeSync(prepared.fd);
    } catch {
      /* ignore */
    }
    prepared.fd = null;
  }
  try {
    fs.unlinkSync(prepared.tmp);
  } catch {
    /* ignore */
  }
}

export interface CeremonyRunParams {
  policy_path: string;
  state_path: string;
  request_path: string;
  approvals_path: string;
  operation_path: string;
  metrics_snapshot?: string;
  result_file?: string;
}

function dumpSorted(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => dumpSorted(item)).join(", ")}]`;
  const keys = Object.keys(value as Record<string, unknown>).sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}: ${dumpSorted((value as Record<string, unknown>)[key])}`)
    .join(", ")}}`;
}

export function run(params: CeremonyRunParams): Record<string, unknown> {
  const { coordinator, metrics } = build(params.policy_path, params.state_path);
  const request = loadJsonObject(params.request_path, "request");
  const approvalsRaw = loadJsonObject(params.approvals_path, "approvals");
  const approvals = approvalsRaw.approvals;
  if (!Array.isArray(approvals)) {
    throw new CeremonyLauncherError("approvals file must contain an approvals list");
  }
  const operation = loadJsonObject(params.operation_path, "operation");
  const metricsSnapshot = params.metrics_snapshot ?? "";
  const resultTarget = params.result_file ?? "";
  if (resultTarget && metricsSnapshot) {
    if (resolvedDestination(resultTarget) === resolvedDestination(metricsSnapshot)) {
      throw new CeremonyLauncherError("result and snapshot destinations must differ");
    }
  }
  let resultFd: number | null = null;
  if (resultTarget) {
    try {
      resultFd = openNoFollow(
        resultTarget,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
        0o600,
      );
    } catch {
      throw new CeremonyLauncherError("result file is not writable");
    }
  }
  let prepared: PreparedSnapshot | null = null;
  let resultWritten = false;
  try {
    prepared = prepareSnapshot(metricsSnapshot || null);
    const result = coordinator.execute(request, approvals, { operation });
    if (resultFd !== null) {
      const payload = Buffer.from(
        dumpSorted({ ok: true, result }) + "\n",
        "utf8",
      );
      try {
        writeAll(resultFd, payload);
        fs.fsyncSync(resultFd);
        fs.closeSync(resultFd);
        resultFd = null;
      } catch {
        throw new CeremonyLauncherError("result file is not writable");
      }
      resultWritten = true;
    }
    if (prepared !== null) {
      writeSnapshot(prepared, metrics);
      prepared = null;
    }
    return result;
  } catch (error) {
    discardSnapshot(prepared);
    const hadResultFd = resultFd !== null;
    if (resultFd !== null) {
      try {
        fs.closeSync(resultFd);
      } catch {
        /* ignore */
      }
      resultFd = null;
    }
    if (hadResultFd || !resultWritten) {
      if (resultTarget) {
        try {
          fs.unlinkSync(resultTarget);
        } catch {
          /* ignore */
        }
      }
    }
    throw error;
  }
}

const FLAGS: Array<[string, string]> = [
  ["--policy", "policy_path"],
  ["--state", "state_path"],
  ["--request", "request_path"],
  ["--approvals", "approvals_path"],
  ["--operation", "operation_path"],
  ["--metrics-snapshot", "metrics_snapshot"],
  ["--result-file", "result_file"],
];
const OPTIONAL_FLAGS = new Set(["--metrics-snapshot", "--result-file"]);
const REQUIRED_FLAGS = FLAGS.filter(([flag]) => !OPTIONAL_FLAGS.has(flag)).map(([flag]) => flag);

function parseArgs(argv: string[]): Record<string, string> | null {
  const byFlag = new Map(FLAGS);
  const parsed: Record<string, string> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i]!;
    let flag = token;
    let value: string | undefined;
    const equals = token.indexOf("=");
    if (token.startsWith("--") && equals > 0) {
      flag = token.slice(0, equals);
      value = token.slice(equals + 1);
    }
    const key = byFlag.get(flag);
    if (key === undefined) {
      process.stderr.write(`ceremony_launcher: error: unrecognized arguments: ${token}\n`);
      return null;
    }
    if (value === undefined) {
      if (i + 1 >= argv.length) {
        process.stderr.write(`ceremony_launcher: error: argument ${flag}: expected one argument\n`);
        return null;
      }
      i += 1;
      value = argv[i]!;
    }
    parsed[key] = value;
  }
  const missing = REQUIRED_FLAGS.filter((flag) => {
    const key = byFlag.get(flag)!;
    return parsed[key] === undefined;
  });
  if (missing.length > 0) {
    process.stderr.write(
      `ceremony_launcher: error: the following arguments are required: ${missing.join(", ")}\n`,
    );
    return null;
  }
  return parsed;
}

export function main(argv: string[] = process.argv.slice(2)): number {
  const args = parseArgs(argv);
  if (args === null) return 2;
  let result: Record<string, unknown>;
  try {
    result = run({
      policy_path: args.policy_path!,
      state_path: args.state_path!,
      request_path: args.request_path!,
      approvals_path: args.approvals_path!,
      operation_path: args.operation_path!,
      metrics_snapshot: args.metrics_snapshot ?? "",
      result_file: args.result_file ?? "",
    });
  } catch (error) {
    if (error instanceof CeremonyError) {
      console.log(dumpSorted({ ok: false, error: error.message }));
      return 1;
    }
    if (error instanceof CeremonyLauncherError) {
      console.log(dumpSorted({ ok: false, error: error.message }));
      return 2;
    }
    console.log(dumpSorted({ ok: false, error: "ceremony execution failed" }));
    return 3;
  }
  if ((args.result_file ?? "") !== "") {
    console.log(dumpSorted({ ok: true, result_written: true }));
  } else {
    console.log(
      dumpSorted({ ok: true, result_keys: Object.keys(result).sort() }),
    );
  }
  return 0;
}

// CLI entry point when invoked directly.
if (
  process.argv[1] &&
  (() => {
    try {
      return (
        fs.realpathSync(process.argv[1]) ===
        fs.realpathSync(fileURLToPath(import.meta.url))
      );
    } catch {
      return false;
    }
  })()
) {
  process.exitCode = main(process.argv.slice(2));
}
