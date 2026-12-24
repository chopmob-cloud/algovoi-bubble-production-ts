// SPDX-License-Identifier: Apache-2.0
// Port of witness_launcher.py (algovoi-bubble-production 0.1.0).
//
// Reference witness launcher configuration and process entrypoint.
//
// Deviations from the Python reference:
// - `main()` returns a Promise because starting the TLS listener and the
//   optional metrics listener is asynchronous in Node; signal handling awaits
//   SIGTERM/SIGINT and then stops the servers.
// - `lock_memory()`: Node has no mlockall binding. On Windows it is a no-op
//   like the reference. On POSIX it fails closed with the same
//   "memory locking failed; refusing to start" error the reference raises when
//   mlockall is refused, so an operator must set BUBBLE_WITNESS_MEMLOCK=0 to
//   start without memory locking.

import { inspect } from "node:util";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import * as keyStore from "./key_store.js";
import { MetricsHTTPServer } from "./metrics_http.js";
import { ProductionMetrics } from "./production_metrics.js";
import { Witness } from "./witness.js";
import { WitnessTLSServer } from "./witness_service.js";

export const REQUIRED = [
  "BUBBLE_WITNESS_KEY_FILE",
  "BUBBLE_WITNESS_STATE_PATH",
  "BUBBLE_WITNESS_HOST",
  "BUBBLE_WITNESS_BROKER_HOST",
  "BUBBLE_WITNESS_BIND_HOST",
  "BUBBLE_WITNESS_PORT",
  "BUBBLE_WITNESS_CERTFILE",
  "BUBBLE_WITNESS_KEYFILE",
  "BUBBLE_WITNESS_CLIENT_CA_FILE",
  "BUBBLE_WITNESS_ALLOWED_CALLERS",
  "BUBBLE_WITNESS_STREAM_GRANTS",
];

export class LauncherError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LauncherError";
  }
}

export interface WitnessConfigInit {
  key_file: string;
  state_path: string;
  host: string;
  broker_host: string;
  bind_host: string;
  port: number;
  certfile: string;
  keyfile: string;
  client_ca_file: string;
  allowed_callers: string[];
  stream_grants: Array<[string, string[]]>;
  key_id?: string;
  request_timeout?: number;
  max_connections?: number;
  memlock?: boolean;
  metrics_host?: string;
  metrics_port?: number;
}

export class WitnessConfig {
  readonly key_file: string;
  readonly state_path: string;
  readonly host: string;
  readonly broker_host: string;
  readonly bind_host: string;
  readonly port: number;
  readonly certfile: string;
  readonly keyfile: string;
  readonly client_ca_file: string;
  readonly allowed_callers: readonly string[];
  readonly stream_grants: ReadonlyArray<readonly [string, readonly string[]]>;
  readonly key_id: string;
  readonly request_timeout: number;
  readonly max_connections: number;
  readonly memlock: boolean;
  readonly metrics_host: string;
  readonly metrics_port: number;

  constructor(init: WitnessConfigInit) {
    this.key_file = init.key_file;
    this.state_path = init.state_path;
    this.host = init.host;
    this.broker_host = init.broker_host;
    this.bind_host = init.bind_host;
    this.port = init.port;
    this.certfile = init.certfile;
    this.keyfile = init.keyfile;
    this.client_ca_file = init.client_ca_file;
    this.allowed_callers = Object.freeze([...init.allowed_callers]);
    this.stream_grants = Object.freeze(
      init.stream_grants.map(([caller, streams]) => [caller, Object.freeze([...streams])] as const),
    );
    this.key_id = init.key_id ?? "witness-1";
    this.request_timeout = init.request_timeout ?? 5.0;
    this.max_connections = init.max_connections ?? 16;
    this.memlock = init.memlock ?? true;
    this.metrics_host = init.metrics_host ?? "";
    this.metrics_port = init.metrics_port ?? 0;
  }

  toString(): string {
    return "WitnessConfig(<paths, key material and environment hidden>)";
  }

  [inspect.custom](): string {
    return this.toString();
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseIntStrict(text: unknown): number | null {
  if (typeof text !== "string") return null;
  const trimmed = text.trim();
  if (!/^[+-]?\d+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return Number.isSafeInteger(value) ? value : null;
}

function parseFloatLoose(text: unknown): number | null {
  if (typeof text !== "string") return null;
  const trimmed = text.trim();
  if (trimmed === "") return null;
  if (/^[+-]?(inf|infinity)$/i.test(trimmed)) {
    return trimmed.startsWith("-") ? -Infinity : Infinity;
  }
  if (/^[+-]?nan$/i.test(trimmed)) return Number.NaN;
  if (!/^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/.test(trimmed)) return null;
  return Number(trimmed);
}

function asciiDigits(text: string): boolean {
  return text.length > 0 && /^[0-9]+$/.test(text);
}

export function parseConfig(environ: unknown): WitnessConfig {
  if (!isPlainObject(environ)) {
    throw new LauncherError("environment must be a mapping");
  }
  for (const name of REQUIRED) {
    const value = environ[name];
    if (typeof value !== "string" || value.trim() === "") {
      throw new LauncherError(`missing configuration: ${name}`);
    }
  }
  const port = parseIntStrict(environ.BUBBLE_WITNESS_PORT);
  const timeout = parseFloatLoose(environ.BUBBLE_WITNESS_REQUEST_TIMEOUT ?? "5.0");
  const maxConn = parseIntStrict(environ.BUBBLE_WITNESS_MAX_CONNECTIONS ?? "16");
  if (port === null || timeout === null || maxConn === null) {
    throw new LauncherError("invalid numeric configuration");
  }
  if (port < 0 || port > 65535) {
    throw new LauncherError("witness port out of range");
  }
  if (!Number.isFinite(timeout) || timeout <= 0) {
    throw new LauncherError("request timeout must be a positive finite number");
  }
  if (maxConn < 1 || maxConn > 128) {
    throw new LauncherError("max connections out of range");
  }
  const memlockRaw = environ.BUBBLE_WITNESS_MEMLOCK ?? "1";
  const memlock = !["0", "false", "False"].includes(memlockRaw as string);
  const metricsHostRaw = environ.BUBBLE_WITNESS_METRICS_HOST ?? "";
  const metricsPortRaw = environ.BUBBLE_WITNESS_METRICS_PORT ?? "";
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
  const callersRaw = environ.BUBBLE_WITNESS_ALLOWED_CALLERS as string;
  const callers = callersRaw
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part !== "");
  if (callers.length === 0) {
    throw new LauncherError("allowed callers must not be empty");
  }
  const grantsRaw = environ.BUBBLE_WITNESS_STREAM_GRANTS as string;
  const grants = new Map<string, string[]>();
  for (const pair of grantsRaw
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part !== "")) {
    const colon = pair.indexOf(":");
    if (colon < 0) {
      throw new LauncherError("stream grants must be caller:stream pairs");
    }
    const caller = pair.slice(0, colon).trim();
    const stream = pair.slice(colon + 1).trim();
    if (!caller || !stream || !callers.includes(caller)) {
      throw new LauncherError("stream grant names an unknown caller or stream");
    }
    let bucket = grants.get(caller);
    if (bucket === undefined) {
      bucket = [];
      grants.set(caller, bucket);
    }
    if (!bucket.includes(stream)) bucket.push(stream);
  }
  if (grants.size === 0) {
    throw new LauncherError("stream grants must not be empty");
  }
  const streamGrants: Array<[string, string[]]> = [...grants.keys()]
    .sort()
    .map((caller) => [caller, [...grants.get(caller)!]]);
  const keyIdRaw = environ.BUBBLE_WITNESS_KEY_ID ?? "witness-1";
  if (typeof keyIdRaw !== "string") {
    throw new LauncherError("invalid numeric configuration");
  }
  return new WitnessConfig({
    key_file: (environ.BUBBLE_WITNESS_KEY_FILE as string).trim(),
    state_path: (environ.BUBBLE_WITNESS_STATE_PATH as string).trim(),
    host: (environ.BUBBLE_WITNESS_HOST as string).trim(),
    broker_host: (environ.BUBBLE_WITNESS_BROKER_HOST as string).trim(),
    bind_host: (environ.BUBBLE_WITNESS_BIND_HOST as string).trim(),
    port,
    certfile: (environ.BUBBLE_WITNESS_CERTFILE as string).trim(),
    keyfile: (environ.BUBBLE_WITNESS_KEYFILE as string).trim(),
    client_ca_file: (environ.BUBBLE_WITNESS_CLIENT_CA_FILE as string).trim(),
    allowed_callers: callers,
    stream_grants: streamGrants,
    key_id: keyIdRaw.trim() || "witness-1",
    request_timeout: timeout,
    max_connections: maxConn,
    memlock,
    metrics_host: metricsHost,
    metrics_port: metricsPort,
  });
}

export function lockMemory(): void {
  if (process.platform === "win32") return;
  throw new LauncherError("memory locking failed; refusing to start");
}

export function build(
  config: WitnessConfig,
  metrics: unknown = undefined,
): WitnessTLSServer {
  const resolvedMetrics = metrics === undefined ? new ProductionMetrics() : metrics;
  if (!(resolvedMetrics instanceof ProductionMetrics)) {
    throw new LauncherError("metrics must be a ProductionMetrics");
  }
  const keypair = keyStore.loadHybridKeypair(config.key_file);
  const witness = new Witness(keypair, config.state_path, {
    host: config.host,
    broker_host: config.broker_host,
    key_id: config.key_id,
    metrics: resolvedMetrics,
  });
  const server = new WitnessTLSServer(witness, config.bind_host, config.port, {
    certfile: config.certfile,
    keyfile: config.keyfile,
    client_ca_file: config.client_ca_file,
    allowed_callers: config.allowed_callers,
    stream_grants: Object.fromEntries(
      config.stream_grants.map(([caller, streams]) => [caller, [...streams]]),
    ),
    request_timeout: config.request_timeout,
    max_connections: config.max_connections,
  });
  server.metrics = resolvedMetrics;
  return server;
}

export function dumpSorted(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => dumpSorted(item)).join(", ")}]`;
  const keys = Object.keys(value as Record<string, unknown>).sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}: ${dumpSorted((value as Record<string, unknown>)[key])}`)
    .join(", ")}}`;
}

export async function main(environ?: Record<string, unknown>): Promise<number> {
  try {
    return await runMain(environ ?? (process.env as Record<string, unknown>));
  } catch (error) {
    if (error instanceof LauncherError) {
      console.log(dumpSorted({ ok: false, error: error.message }));
      return 2;
    }
    console.log(dumpSorted({ ok: false, error: "witness startup failed" }));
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
