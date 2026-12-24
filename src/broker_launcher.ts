// SPDX-License-Identifier: Apache-2.0
// Port of broker_launcher.py (algovoi-bubble-production 0.1.0).
//
// Reference broker launcher configuration helpers.
//
// Deviations from the Python reference:
// - `main()` returns a Promise (servers and the optional metrics listener start
//   and stop asynchronously in Node); `parse_config`, `load_anchor_public`,
//   `load_callers` and `build` keep their synchronous shapes.
// - `broker_launcher.build` constructs a `BrokerUnixServer`, which refuses to
//   start on Windows (no AF_UNIX in the TypeScript port), matching the
//   reference's platform guard. It also refuses a non-null allowedUids because
//   Node exposes no SO_PEERCRED; build reports that as a LauncherError.
// - Memory locking uses `witness_launcher.lock_memory`, which fails closed on
//   POSIX (Node has no mlockall); set BUBBLE_BROKER_MEMLOCK=0 to start without
//   it on Linux.

import * as fs from "node:fs";
import { inspect } from "node:util";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import {
  BrokerPolicyError,
  BrokerUnixServer,
  CallerPolicy,
  BrokerEngine,
} from "./broker_service.js";
import { AuditLog } from "./audit_log.js";
import { CryptoError, HybridPublicKey } from "./production_common.js";
import * as keyStore from "./key_store.js";
import { MetricsHTTPServer } from "./metrics_http.js";
import { ProductionMetrics } from "./production_metrics.js";
import { WitnessClient } from "./witness_client.js";
import { LauncherError, dumpSorted, lockMemory } from "./witness_launcher.js";
import { hexToBytes } from "./core/bytes.js";

export { LauncherError };

export const REQUIRED = [
  "BUBBLE_BROKER_KEY_FILE",
  "BUBBLE_BROKER_STATE",
  "BUBBLE_BROKER_AUDIT",
  "BUBBLE_BROKER_SOCKET",
  "BUBBLE_BROKER_ALLOWED_UID",
  "BUBBLE_BROKER_CALLERS_FILE",
  "BUBBLE_WITNESS_ENDPOINT",
  "BUBBLE_WITNESS_CA_FILE",
  "BUBBLE_WITNESS_CERTFILE",
  "BUBBLE_WITNESS_KEYFILE",
  "BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE",
];

export interface BrokerConfigInit {
  key_file: string;
  state_path: string;
  audit_path: string;
  socket_path: string;
  allowed_uid: number;
  callers_file: string;
  witness_host: string;
  witness_port: number;
  witness_server_name: string;
  witness_ca_file: string;
  witness_certfile: string;
  witness_keyfile: string;
  witness_anchor_file: string;
  caller_id?: string;
  max_request_bytes?: number;
  memlock?: boolean;
  metrics_host?: string;
  metrics_port?: number;
}

export class BrokerConfig {
  readonly key_file: string;
  readonly state_path: string;
  readonly audit_path: string;
  readonly socket_path: string;
  readonly allowed_uid: number;
  readonly callers_file: string;
  readonly witness_host: string;
  readonly witness_port: number;
  readonly witness_server_name: string;
  readonly witness_ca_file: string;
  readonly witness_certfile: string;
  readonly witness_keyfile: string;
  readonly witness_anchor_file: string;
  readonly caller_id: string;
  readonly max_request_bytes: number;
  readonly memlock: boolean;
  readonly metrics_host: string;
  readonly metrics_port: number;

  constructor(init: BrokerConfigInit) {
    this.key_file = init.key_file;
    this.state_path = init.state_path;
    this.audit_path = init.audit_path;
    this.socket_path = init.socket_path;
    this.allowed_uid = init.allowed_uid;
    this.callers_file = init.callers_file;
    this.witness_host = init.witness_host;
    this.witness_port = init.witness_port;
    this.witness_server_name = init.witness_server_name;
    this.witness_ca_file = init.witness_ca_file;
    this.witness_certfile = init.witness_certfile;
    this.witness_keyfile = init.witness_keyfile;
    this.witness_anchor_file = init.witness_anchor_file;
    this.caller_id = init.caller_id ?? "bubble-broker";
    this.max_request_bytes = init.max_request_bytes ?? 65536;
    this.memlock = init.memlock ?? true;
    this.metrics_host = init.metrics_host ?? "";
    this.metrics_port = init.metrics_port ?? 0;
  }

  toString(): string {
    return "BrokerConfig(<paths, key material and environment hidden>)";
  }

  [inspect.custom](): string {
    return this.toString();
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parsePyInt(text: unknown): number | null {
  if (typeof text !== "string") return null;
  const trimmed = text.trim();
  if (!/^[+-]?\d+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return Number.isSafeInteger(value) ? value : null;
}

function asciiDigits(text: string): boolean {
  return text.length > 0 && /^[0-9]+$/.test(text);
}

function parseIPv4(text: string): number[] | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const bytes: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    bytes.push(value);
  }
  return bytes;
}

function parseIPv6(text: string): number[] | null {
  const doubleColon = text.indexOf("::");
  if (doubleColon !== -1 && text.indexOf("::", doubleColon + 2) !== -1) return null;
  const parseSide = (side: string, allowIpv4Tail: boolean): number[] | null => {
    if (side === "") return [];
    const groups = side.split(":");
    const out: number[] = [];
    for (let i = 0; i < groups.length; i += 1) {
      const group = groups[i]!;
      if (group.includes(".")) {
        if (!allowIpv4Tail || i !== groups.length - 1) return null;
        const v4 = parseIPv4(group);
        if (v4 === null) return null;
        out.push((v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!);
        continue;
      }
      if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
      out.push(parseInt(group, 16));
    }
    return out;
  };
  if (doubleColon === -1) {
    const all = parseSide(text, true);
    if (all === null || all.length !== 8) return null;
    return all.flatMap((group) => [group >> 8, group & 0xff]);
  }
  const left = parseSide(text.slice(0, doubleColon), false);
  const right = parseSide(text.slice(doubleColon + 2), true);
  if (left === null || right === null) return null;
  if (left.length + right.length >= 8) return null;
  const groups = [...left, ...new Array(8 - left.length - right.length).fill(0), ...right];
  if (groups.length !== 8) return null;
  return groups.flatMap((group) => [group >> 8, group & 0xff]);
}

function ipv6ToString(bytes: number[]): string {
  // IPv4-mapped: ::ffff:a.b.c.d (matches Python's str(IPv6Address)).
  if (
    bytes.slice(0, 10).every((b) => b === 0) &&
    bytes[10] === 0xff &&
    bytes[11] === 0xff
  ) {
    return `::ffff:${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`;
  }
  const groups: number[] = [];
  for (let i = 0; i < 16; i += 2) groups.push((bytes[i]! << 8) | bytes[i + 1]!);
  // RFC 5952 / Python: compress the longest run of two or more zero groups
  // (first one wins on a tie).
  let bestStart = -1;
  let bestLen = 0;
  let start = -1;
  for (let i = 0; i <= groups.length; i += 1) {
    if (i < groups.length && groups[i] === 0) {
      if (start === -1) start = i;
    } else if (start !== -1) {
      const len = i - start;
      if (len > bestLen) {
        bestStart = start;
        bestLen = len;
      }
      start = -1;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(":");
  }
  const head = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
  const tail = groups
    .slice(bestStart + bestLen)
    .map((g) => g.toString(16))
    .join(":");
  return `${head}::${tail}`;
}

export function parseConfig(environ: unknown): BrokerConfig {
  if (!isPlainObject(environ)) {
    throw new LauncherError("environment must be a mapping");
  }
  for (const name of REQUIRED) {
    const value = environ[name];
    if (typeof value !== "string" || value.trim() === "") {
      throw new LauncherError(`missing configuration: ${name}`);
    }
  }
  for (const key of Object.keys(environ)) {
    if (
      (key.startsWith("BUBBLE_BROKER_PKCS11_") || key === "BUBBLE_BROKER_SIGNER_BACKEND") &&
      typeof environ[key] === "string" &&
      (environ[key] as string).trim() !== ""
    ) {
      throw new LauncherError("signer backend configuration is not wired in this launcher");
    }
  }
  const uid = parsePyInt(environ.BUBBLE_BROKER_ALLOWED_UID);
  const maxBytes = parsePyInt(environ.BUBBLE_BROKER_MAX_REQUEST_BYTES ?? "65536");
  if (uid === null || maxBytes === null) {
    throw new LauncherError("invalid numeric configuration");
  }
  if (uid < 0 || maxBytes <= 0 || maxBytes > 65536) {
    throw new LauncherError("invalid UID or request bound");
  }
  const endpoint = (environ.BUBBLE_WITNESS_ENDPOINT as string).trim();
  if (endpoint === "" || /\s/.test(endpoint)) {
    throw new LauncherError("witness endpoint must not contain whitespace");
  }
  let host: string;
  let portText: string;
  if (endpoint.startsWith("[")) {
    const close = endpoint.indexOf("]", 1);
    if (close < 0) {
      throw new LauncherError("witness endpoint must be host:port");
    }
    host = endpoint.slice(1, close);
    const rest = endpoint.slice(close + 1);
    if (!rest.startsWith(":")) {
      throw new LauncherError("witness endpoint must be host:port");
    }
    portText = rest.slice(1);
    if (!host || !host.includes(":")) {
      throw new LauncherError("bracketed endpoint must be an IPv6 address");
    }
  } else {
    const colon = endpoint.lastIndexOf(":");
    if (colon <= 0) {
      throw new LauncherError("witness endpoint must be host:port");
    }
    host = endpoint.slice(0, colon);
    portText = endpoint.slice(colon + 1);
    if (!host || host.includes(":") || host.includes("[") || host.includes("]")) {
      throw new LauncherError("witness endpoint must be host:port");
    }
  }
  if (!asciiDigits(portText)) {
    throw new LauncherError("witness endpoint must be host:port");
  }
  const wport = Number(portText);
  if (wport < 1 || wport > 65535) {
    throw new LauncherError("witness port out of range");
  }
  if (host === "*" || host === "0.0.0.0" || host === "::") {
    throw new LauncherError("wildcard witness endpoints are not allowed");
  }
  if (endpoint.startsWith("[")) {
    const bytes = parseIPv6(host);
    if (bytes === null) {
      throw new LauncherError("bracketed endpoint must be an IPv6 address");
    }
    const unspecified = bytes.every((b) => b === 0);
    const mappedUnspecified =
      bytes.slice(0, 10).every((b) => b === 0) &&
      bytes[10] === 0xff &&
      bytes[11] === 0xff &&
      bytes.slice(12).every((b) => b === 0);
    if (unspecified || mappedUnspecified) {
      throw new LauncherError("wildcard witness endpoints are not allowed");
    }
    host = ipv6ToString(bytes);
  } else {
    const v4 = parseIPv4(host);
    if (v4 !== null) {
      if (v4.every((b) => b === 0)) {
        throw new LauncherError("wildcard witness endpoints are not allowed");
      }
      host = v4.join(".");
    }
  }
  if (/\s/.test(host)) {
    throw new LauncherError("witness host must not contain whitespace");
  }
  const serverNameRaw = environ.BUBBLE_WITNESS_SERVER_NAME;
  const serverName =
    (typeof serverNameRaw === "string" ? serverNameRaw.trim() : host) || host;
  const callerIdRaw = environ.BUBBLE_BROKER_CALLER_ID;
  const callerId =
    typeof callerIdRaw === "string" ? callerIdRaw.trim() : "bubble-broker";
  if (!callerId) {
    throw new LauncherError("caller id must not be empty");
  }
  const metricsHostRaw = environ.BUBBLE_BROKER_METRICS_HOST ?? "";
  const metricsPortRaw = environ.BUBBLE_BROKER_METRICS_PORT ?? "";
  if (typeof metricsHostRaw !== "string" || typeof metricsPortRaw !== "string") {
    throw new LauncherError("metrics host and port must be set together");
  }
  const metricsHost = metricsHostRaw.trim();
  const metricsPortText = metricsPortRaw.trim();
  let metricsPort = 0;
  if (metricsHost || metricsPortText) {
    if (!metricsHost || !metricsPortText) {
      throw new LauncherError("metrics host and port must be set together");
    }
    if (!asciiDigits(metricsPortText)) {
      throw new LauncherError("metrics port must be numeric");
    }
    metricsPort = Number(metricsPortText);
    if (metricsPort < 1 || metricsPort > 65535) {
      throw new LauncherError("metrics port out of range");
    }
  }
  const memlockRaw = environ.BUBBLE_BROKER_MEMLOCK ?? "1";
  const memlock = !["0", "false", "False"].includes(memlockRaw as string);
  return new BrokerConfig({
    key_file: (environ.BUBBLE_BROKER_KEY_FILE as string).trim(),
    state_path: (environ.BUBBLE_BROKER_STATE as string).trim(),
    audit_path: (environ.BUBBLE_BROKER_AUDIT as string).trim(),
    socket_path: (environ.BUBBLE_BROKER_SOCKET as string).trim(),
    allowed_uid: uid,
    callers_file: (environ.BUBBLE_BROKER_CALLERS_FILE as string).trim(),
    witness_host: host,
    witness_port: wport,
    witness_server_name: serverName,
    witness_ca_file: (environ.BUBBLE_WITNESS_CA_FILE as string).trim(),
    witness_certfile: (environ.BUBBLE_WITNESS_CERTFILE as string).trim(),
    witness_keyfile: (environ.BUBBLE_WITNESS_KEYFILE as string).trim(),
    witness_anchor_file: (environ.BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE as string).trim(),
    caller_id: callerId,
    max_request_bytes: maxBytes,
    memlock,
    metrics_host: metricsHost,
    metrics_port: metricsPort,
  });
}

export function loadAnchorPublic(filePath: string): HybridPublicKey {
  let stats: fs.Stats;
  try {
    stats = fs.lstatSync(filePath);
  } catch {
    throw new LauncherError("anchor public file is missing or unsafe");
  }
  if (stats.isSymbolicLink() || !stats.isFile()) {
    throw new LauncherError("anchor public file is missing or unsafe");
  }
  let raw: unknown;
  try {
    const text = fs.readFileSync(filePath, "utf8");
    raw = JSON.parse(text);
  } catch {
    throw new LauncherError("anchor public file is invalid");
  }
  if (!isPlainObject(raw)) {
    throw new LauncherError("anchor public file has unexpected fields");
  }
  const keys = Object.keys(raw);
  const expected = ["schema", "classical_public_hex", "pqc_public_hex"];
  if (keys.length !== expected.length || !expected.every((k) => keys.includes(k))) {
    throw new LauncherError("anchor public file has unexpected fields");
  }
  if (raw.schema !== "bubble-production-anchor-public-v1") {
    throw new LauncherError("anchor public file schema is not supported");
  }
  try {
    const classical = hexToBytes(raw.classical_public_hex as string);
    const pqc = hexToBytes(raw.pqc_public_hex as string);
    return new HybridPublicKey(classical, pqc);
  } catch {
    throw new LauncherError("anchor public file is invalid");
  }
}

export function loadCallers(filePath: string): Map<string, CallerPolicy> {
  let stats: fs.Stats;
  try {
    stats = fs.lstatSync(filePath);
  } catch {
    throw new LauncherError("callers file is missing or unsafe");
  }
  if (stats.isSymbolicLink() || !stats.isFile()) {
    throw new LauncherError("callers file is missing or unsafe");
  }
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    throw new LauncherError("callers file is unreadable or malformed");
  }
  if (!isPlainObject(raw)) {
    throw new LauncherError("callers file has unexpected fields");
  }
  const keys = Object.keys(raw);
  if (keys.length !== 2 || !keys.includes("schema") || !keys.includes("callers")) {
    throw new LauncherError("callers file has unexpected fields");
  }
  if (raw.schema !== "bubble-production-callers-v1") {
    throw new LauncherError("callers file schema is not supported");
  }
  const callers = raw.callers;
  if (!Array.isArray(callers) || callers.length === 0) {
    throw new LauncherError("callers must be a non-empty list");
  }
  const result = new Map<string, CallerPolicy>();
  const entryKeys = [
    "caller_id",
    "classical_public_hex",
    "pqc_public_hex",
    "operations",
    "algorithms",
    "key_ids",
  ];
  for (const item of callers) {
    if (!isPlainObject(item)) {
      throw new LauncherError("caller entry has unexpected fields");
    }
    const itemKeys = Object.keys(item);
    if (itemKeys.length !== entryKeys.length || !entryKeys.every((k) => itemKeys.includes(k))) {
      throw new LauncherError("caller entry has unexpected fields");
    }
    if (
      !Array.isArray(item.operations) ||
      !Array.isArray(item.algorithms) ||
      !Array.isArray(item.key_ids) ||
      !item.operations.every((x) => typeof x === "string") ||
      !item.algorithms.every((x) => typeof x === "string") ||
      !item.key_ids.every((x) => typeof x === "string")
    ) {
      throw new LauncherError("caller entry has unexpected fields");
    }
    let policy: CallerPolicy;
    try {
      const publicKey = new HybridPublicKey(
        hexToBytes(item.classical_public_hex as string),
        hexToBytes(item.pqc_public_hex as string),
      );
      policy = new CallerPolicy({
        caller_id: item.caller_id,
        public_key: publicKey,
        operations: [...(item.operations as string[])],
        algorithms: [...(item.algorithms as string[])],
        key_ids: [...(item.key_ids as string[])],
      });
    } catch {
      throw new LauncherError("caller entry is invalid");
    }
    if (result.has(policy.caller_id)) {
      throw new LauncherError("duplicate caller_id");
    }
    result.set(policy.caller_id, policy);
  }
  return result;
}

export function build(config: BrokerConfig, metrics?: unknown): BrokerUnixServer {
  const resolvedMetrics = metrics === undefined ? new ProductionMetrics() : metrics;
  if (!(resolvedMetrics instanceof ProductionMetrics)) {
    throw new LauncherError("metrics must be a ProductionMetrics");
  }
  const keypair = keyStore.loadHybridKeypair(config.key_file);
  const callers = loadCallers(config.callers_file);
  const anchorPublic = loadAnchorPublic(config.witness_anchor_file);
  const client = new WitnessClient(config.witness_host, config.witness_port, {
    server_name: config.witness_server_name,
    ca_file: config.witness_ca_file,
    certfile: config.witness_certfile,
    keyfile: config.witness_keyfile,
    anchor_public: anchorPublic,
    caller_id: config.caller_id,
  });
  const audit = new AuditLog(config.audit_path, keypair, {
    anchor: (streamId, sequence, digest) => client.anchor(streamId, sequence, digest),
    anchor_public: anchorPublic,
    metrics: resolvedMetrics,
  });
  const engine = new BrokerEngine(keypair, [...callers.values()], {
    audit,
    statePath: config.state_path,
    metrics: resolvedMetrics,
  });
  const server = (() => {
    try {
      return new BrokerUnixServer(engine, config.socket_path, {
        allowedUids: new Set([config.allowed_uid]),
        maxRequestBytes: config.max_request_bytes,
      });
    } catch (error) {
      if (error instanceof BrokerPolicyError) throw new LauncherError(error.message);
      throw error;
    }
  })();
  server.metrics = resolvedMetrics;
  return server;
}

export async function main(environ?: Record<string, unknown>): Promise<number> {
  try {
    return await runMain(environ ?? (process.env as Record<string, unknown>));
  } catch (error) {
    if (error instanceof LauncherError) {
      console.log(dumpSorted({ ok: false, error: error.message }));
      return 2;
    }
    console.log(dumpSorted({ ok: false, error: "broker startup failed" }));
    return 3;
  }
}

async function runMain(environ: Record<string, unknown>): Promise<number> {
  const config = parseConfig({ ...environ });
  if (config.memlock) lockMemory();
  const server = build(config);
  let metricsServer: MetricsHTTPServer | null = null;
  if (config.metrics_host) {
    metricsServer = new MetricsHTTPServer(
      server.metrics as ProductionMetrics,
      config.metrics_host,
      config.metrics_port,
    );
    await metricsServer.start();
  }
  const stopped = new Promise<void>((resolve) => {
    const handler = () => resolve();
    process.once("SIGTERM", handler);
    process.once("SIGINT", handler);
  });
  try {
    await server.start();
    await stopped;
  } finally {
    try {
      await server.stop();
    } finally {
      if (metricsServer !== null) await metricsServer.stop();
    }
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
  main().then((code) => {
    process.exitCode = code;
  });
}
