// SPDX-License-Identifier: Apache-2.0
// Port of witness_service.py (algovoi-bubble-production 0.1.0).
//
// TLS 1.3 mutual-authentication service for a separately operated witness.
//
// Deviations from the Python reference:
// - Node's listener is event driven rather than thread-per-connection.
//   `start()` and `stop()` return Promises because `listen`/`close` are async;
//   everything else (request decoding, caller/stream grants, witness lock
//   semantics, response framing and error strings) matches the reference.
// - Concurrent connections are bounded by the same `max_connections` semaphore
//   applied at accept time; the witness store calls are synchronous and the
//   event loop runs them one at a time, which gives the same serialisation the
//   reference gets from its threading.Lock.
// - TLS 1.3 session tickets are disabled with SSL_OP_NO_TICKET (the OpenSSL
//   equivalent of the reference's `num_tickets = 0`).

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as tls from "node:tls";
import type { Socket } from "node:net";

import { canonicalBytes } from "./core/canon.js";
import { TLSRevocationError, TLSRevocationPolicy } from "./tls_revocation.js";
import { commonNameFromDer, assertCertKeyMatch } from "./tls_channel.js";
import { Witness, WitnessError } from "./witness.js";

export const WITNESS_RPC_SCHEMA = "bubble-production-witness-rpc-v1";
export const MAX_WITNESS_REQUEST_BYTES = 4096;
export const MAX_WITNESS_RESPONSE_BYTES = 32768;
export const MAX_WITNESS_CONNECTIONS = 128;
const TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

export class WitnessServiceError extends WitnessError {
  constructor(message: string) {
    super(message);
    this.name = "WitnessServiceError";
  }
}

function requireExactStr(value: unknown, name: string): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 255 ||
    value !== value.trim() ||
    /[\u0000-\u001f\u007f]/.test(value)
  ) {
    throw new WitnessServiceError(
      `${name} must be a bounded string without control characters`,
    );
  }
  return value;
}

function requireToken(value: unknown, name: string): string {
  if (typeof value !== "string" || !TOKEN_RE.test(value)) {
    throw new WitnessServiceError(`${name} must be a bounded token`);
  }
  return value;
}

function requirePath(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new WitnessServiceError(`${name} must name an existing file`);
  }
  let isFile = false;
  try {
    const stat = fs.lstatSync(value);
    isFile = stat.isFile() && !stat.isSymbolicLink();
  } catch {
    isFile = false;
  }
  if (!isFile) {
    throw new WitnessServiceError(`${name} must name an existing file`);
  }
  return value;
}

function privateKeyModeOk(keyPath: string): boolean {
  if (process.platform === "win32") return true;
  try {
    const mode = fs.lstatSync(keyPath).mode;
    return (mode & 0o077) === 0;
  } catch {
    return false;
  }
}

function requirePrivateKeyPath(value: unknown, name: string): string {
  const keyPath = requirePath(value, name);
  if (!privateKeyModeOk(keyPath)) {
    throw new WitnessServiceError(`${name} must be owner-only`);
  }
  return keyPath;
}

function requirePort(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new WitnessServiceError(`${name} must be an integer`);
  }
  if (value < 0 || value > 65535) {
    throw new WitnessServiceError(`${name} is out of range`);
  }
  return value;
}

function requireIntBound(
  value: unknown,
  name: string,
  lower: number,
  upper: number,
): number {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < lower ||
    value > upper
  ) {
    throw new WitnessServiceError(`${name} is out of range`);
  }
  return value;
}

function requireTimeout(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new WitnessServiceError(`${name} must be a positive finite number`);
  }
  return value;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, expected: string[]): boolean {
  const keys = Object.keys(value);
  return (
    keys.length === expected.length &&
    expected.every((key) => Object.prototype.hasOwnProperty.call(value, key))
  );
}

export interface DecodedWitnessRequest {
  schema: string;
  operation: "anchor" | "checkpoint";
  caller_id: string;
  stream_id: string;
  sequence?: number;
  digest?: string;
}

export function decodeWitnessRequest(
  raw: Uint8Array,
  peerCommonName: string,
): DecodedWitnessRequest | null {
  if (raw.length > MAX_WITNESS_REQUEST_BYTES) return null;
  const newline = raw.indexOf(0x0a);
  const lineBytes = newline >= 0 ? raw.slice(0, newline) : raw;
  if (lineBytes.length === 0) return null;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(lineBytes);
  } catch {
    return null;
  }
  let request: unknown;
  try {
    request = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isPlainObject(request)) return null;
  if (request.schema !== WITNESS_RPC_SCHEMA) return null;
  const operation = request.operation;
  const callerId = request.caller_id;
  const streamId = request.stream_id;
  if (operation !== "anchor" && operation !== "checkpoint") return null;
  if (typeof callerId !== "string" || !TOKEN_RE.test(callerId)) return null;
  if (callerId !== peerCommonName) return null;
  if (typeof streamId !== "string" || !TOKEN_RE.test(streamId)) return null;
  if (operation === "anchor") {
    if (
      !exactKeys(request, [
        "schema",
        "operation",
        "caller_id",
        "stream_id",
        "sequence",
        "digest",
      ])
    ) {
      return null;
    }
    const sequence = request.sequence;
    const digest = request.digest;
    if (
      typeof sequence !== "number" ||
      !Number.isInteger(sequence) ||
      sequence < 1
    ) {
      return null;
    }
    if (typeof digest !== "string" || !HEX64_RE.test(digest)) return null;
    return {
      schema: WITNESS_RPC_SCHEMA,
      operation,
      caller_id: callerId,
      stream_id: streamId,
      sequence,
      digest,
    };
  }
  if (!exactKeys(request, ["schema", "operation", "caller_id", "stream_id"])) {
    return null;
  }
  return {
    schema: WITNESS_RPC_SCHEMA,
    operation,
    caller_id: callerId,
    stream_id: streamId,
  };
}

export interface WitnessTLSServerInit {
  certfile: unknown;
  keyfile: unknown;
  client_ca_file: unknown;
  allowed_callers: unknown;
  stream_grants?: unknown;
  max_request_bytes?: unknown;
  request_timeout?: unknown;
  max_connections?: unknown;
  revocation?: unknown;
}

export class WitnessTLSServer {
  /** Optional metrics reference surfaced for the launcher (mirrors Python's dynamic attribute). */
  metrics: unknown = null;
  readonly #witness: Witness;
  readonly #host: string;
  readonly #port: number;
  readonly #certPem: Buffer;
  readonly #keyPem: Buffer;
  readonly #clientCaPem: Buffer;
  readonly #allowedCallers: ReadonlySet<string>;
  readonly #streamGrants: Map<string, ReadonlySet<string>>;
  readonly #maxRequestBytes: number;
  readonly #requestTimeout: number;
  readonly #maxConnections: number;
  readonly #revocation: TLSRevocationPolicy;
  #server: tls.Server | null = null;
  #actualPort: number | null = null;
  #stopping = false;
  #slots = 0;
  #sockets = new Set<Socket>();
  #activeHandlers = 0;

  constructor(
    witness: unknown,
    host: unknown,
    port: unknown,
    init: WitnessTLSServerInit,
  ) {
    if (!(witness instanceof Witness)) {
      throw new WitnessServiceError("witness must be a Witness");
    }
    this.#witness = witness;
    this.#host = requireExactStr(host, "host");
    this.#port = requirePort(port, "port");
    const certPath = requirePath(init.certfile, "certfile");
    const keyPath = requirePrivateKeyPath(init.keyfile, "keyfile");
    const clientCaPath = requirePath(init.client_ca_file, "client_ca_file");
    const rawCallers = init.allowed_callers;
    if (
      typeof rawCallers === "string" ||
      rawCallers instanceof Uint8Array
    ) {
      throw new WitnessServiceError(
        "allowed_callers must be a collection of tokens",
      );
    }
    let callers: unknown[];
    try {
      if (
        rawCallers === null ||
        rawCallers === undefined ||
        typeof (rawCallers as Iterable<unknown>)[Symbol.iterator] !== "function"
      ) {
        throw new TypeError("not iterable");
      }
      callers = [...(rawCallers as Iterable<unknown>)];
    } catch {
      throw new WitnessServiceError(
        "allowed_callers must be a collection of tokens",
      );
    }
    if (callers.length === 0) {
      throw new WitnessServiceError("allowed_callers must not be empty");
    }
    this.#allowedCallers = new Set(
      callers.map((caller) => requireToken(caller, "allowed_callers")),
    );
    const grants = new Map<string, ReadonlySet<string>>();
    if (init.stream_grants !== undefined && init.stream_grants !== null) {
      const rawGrants = init.stream_grants;
      let entries: Array<[unknown, unknown]>;
      if (rawGrants instanceof Map) {
        entries = [...rawGrants.entries()];
      } else if (isPlainObject(rawGrants)) {
        entries = Object.entries(rawGrants);
      } else {
        throw new WitnessServiceError("stream_grants must be a mapping");
      }
      for (const [caller, streams] of entries) {
        const callerToken = requireToken(caller, "stream_grants");
        if (typeof streams === "string" || streams instanceof Uint8Array) {
          throw new WitnessServiceError(
            "stream_grants values must be collections",
          );
        }
        let values: unknown[];
        try {
          if (
            streams === null ||
            streams === undefined ||
            typeof (streams as Iterable<unknown>)[Symbol.iterator] !== "function"
          ) {
            throw new TypeError("not iterable");
          }
          values = [...(streams as Iterable<unknown>)];
        } catch {
          throw new WitnessServiceError(
            "stream_grants values must be collections",
          );
        }
        if (!this.#allowedCallers.has(callerToken)) {
          throw new WitnessServiceError("stream_grants caller is not allowed");
        }
        grants.set(
          callerToken,
          new Set(values.map((stream) => requireToken(stream, "stream_grants"))),
        );
      }
    }
    this.#streamGrants = grants;
    this.#maxRequestBytes = requireIntBound(
      init.max_request_bytes === undefined
        ? MAX_WITNESS_REQUEST_BYTES
        : init.max_request_bytes,
      "max_request_bytes",
      1,
      MAX_WITNESS_REQUEST_BYTES,
    );
    this.#requestTimeout = requireTimeout(
      init.request_timeout === undefined ? 5.0 : init.request_timeout,
      "request_timeout",
    );
    this.#maxConnections = requireIntBound(
      init.max_connections === undefined ? 16 : init.max_connections,
      "max_connections",
      1,
      MAX_WITNESS_CONNECTIONS,
    );
    let certPem: Buffer;
    let keyPem: Buffer;
    let clientCaPem: Buffer;
    try {
      certPem = fs.readFileSync(certPath);
      keyPem = fs.readFileSync(keyPath);
      clientCaPem = fs.readFileSync(clientCaPath);
      tls.createSecureContext({
        ca: clientCaPem,
        cert: certPem,
        key: keyPem,
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
        secureOptions: crypto.constants.SSL_OP_NO_TICKET,
      });
      assertCertKeyMatch(certPem, keyPem);
    } catch {
      throw new WitnessServiceError("witness TLS server configuration failed");
    }
    this.#certPem = certPem;
    this.#keyPem = keyPem;
    this.#clientCaPem = clientCaPem;
    try {
      if (
        init.revocation !== undefined &&
        init.revocation !== null &&
        !(init.revocation instanceof TLSRevocationPolicy)
      ) {
        throw new TLSRevocationError("revocation must be a TLSRevocationPolicy");
      }
      this.#revocation =
        init.revocation === undefined || init.revocation === null
          ? TLSRevocationPolicy.forCaFile(clientCaPath)
          : (init.revocation as TLSRevocationPolicy);
    } catch (error) {
      if (error instanceof TLSRevocationError) {
        throw new WitnessServiceError(
          "witness TLS server revocation configuration failed",
        );
      }
      throw error;
    }
  }

  get port(): number {
    if (this.#actualPort === null) {
      throw new WitnessServiceError("witness TLS server is not started");
    }
    return this.#actualPort;
  }

  #errorResponse(): Record<string, unknown> {
    return {
      schema: WITNESS_RPC_SCHEMA,
      ok: false,
      error: "witness refused request",
    };
  }

  #encode(response: Record<string, unknown>): Uint8Array {
    let payload = canonicalBytes(response);
    if (payload.length + 1 > MAX_WITNESS_RESPONSE_BYTES) {
      payload = canonicalBytes(this.#errorResponse());
    }
    const data = new Uint8Array(payload.length + 1);
    data.set(payload, 0);
    data[payload.length] = 0x0a;
    return data;
  }

  #readRequest(
    socket: tls.TLSSocket,
    maxBytes: number,
    remaining: () => number,
  ): Promise<Buffer | null> {
    return new Promise<Buffer | null>((resolve) => {
      const chunks: Buffer[] = [];
      let total = 0;
      let done = false;
      let deadlineTimer: ReturnType<typeof setTimeout> | null = null;
      const cleanup = () => {
        socket.off("data", onData);
        socket.off("end", onEnd);
        socket.off("close", onClose);
        socket.off("error", onError);
        socket.off("timeout", onTimeout);
        if (deadlineTimer !== null) {
          clearTimeout(deadlineTimer);
          deadlineTimer = null;
        }
      };
      const finish = (value: Buffer | null) => {
        if (done) return;
        done = true;
        cleanup();
        resolve(value);
      };
      const onData = (chunk: Buffer) => {
        chunks.push(chunk);
        total += chunk.length;
        if (chunk.includes(0x0a)) {
          finish(total > maxBytes ? null : Buffer.concat(chunks));
          return;
        }
        if (total > maxBytes) {
          finish(null);
        }
      };
      const onEnd = () => finish(total > maxBytes ? null : Buffer.concat(chunks));
      const onClose = () => finish(total > maxBytes ? null : Buffer.concat(chunks));
      const onError = () => finish(null);
      const onTimeout = () => finish(null);
      socket.on("data", onData);
      socket.on("end", onEnd);
      socket.on("close", onClose);
      socket.on("error", onError);
      socket.on("timeout", onTimeout);
      // Absolute deadline: a client that trickles bytes must not reset this.
      let left: number;
      try {
        left = Math.max(1, Math.ceil(remaining()));
      } catch {
        finish(null);
        return;
      }
      deadlineTimer = setTimeout(() => finish(null), left);
      try {
        socket.setTimeout(Math.max(1, Math.round(left)));
      } catch {
        finish(null);
      }
    });
  }

  async #handle(socket: tls.TLSSocket): Promise<void> {
    const deadline = Date.now() + Math.round(this.#requestTimeout * 1000);
    const remaining = (): number => {
      const left = deadline - Date.now();
      if (left <= 0) throw new WitnessServiceError("witness deadline exceeded");
      return left;
    };
    try {
      const peer = socket.getPeerCertificate(false);
      const der = peer && peer.raw ? new Uint8Array(peer.raw) : null;
      if (der === null || der.length === 0) return;
      await this.#revocation.checkPeerCertificateAsync(der, {
        timeout: remaining() / 1000,
      });
      const peerCommonName = commonNameFromDer(der);
      if (peerCommonName === null) return;
      if (!this.#allowedCallers.has(peerCommonName)) return;
      const data = await this.#readRequest(
        socket,
        this.#maxRequestBytes,
        remaining,
      );
      if (data === null) return;
      const request = decodeWitnessRequest(new Uint8Array(data), peerCommonName);
      if (request === null) return;
      const granted = this.#streamGrants.get(request.caller_id);
      if (!granted || !granted.has(request.stream_id)) {
        await this.#send(socket, this.#errorResponse(), remaining);
        return;
      }
      let response: Record<string, unknown>;
      try {
        let receipt: unknown;
        if (request.operation === "anchor") {
          receipt = this.#witness.anchor(
            request.stream_id,
            request.sequence!,
            request.digest!,
          );
        } else {
          const entry = this.#witness.head(request.stream_id);
          receipt = entry === null ? null : entry.receipt;
        }
        response = {
          schema: WITNESS_RPC_SCHEMA,
          ok: true,
          receipt,
        };
      } catch {
        response = this.#errorResponse();
      }
      await this.#send(socket, response, remaining);
    } catch {
      return;
    } finally {
      socket.destroy();
    }
  }

  #send(
    socket: tls.TLSSocket,
    response: Record<string, unknown>,
    remaining: () => number,
  ): Promise<void> {
    const data = this.#encode(response);
    remaining();
    return new Promise<void>((resolve) => {
      socket.setTimeout(Math.max(1, Math.round(remaining())));
      socket.write(Buffer.from(data), () => {
        socket.end();
        resolve();
      });
      socket.once("error", () => resolve());
    });
  }

  async start(): Promise<void> {
    if (this.#server !== null) {
      throw new WitnessServiceError("witness TLS server already started");
    }
    const server = tls.createServer({
      ca: this.#clientCaPem,
      cert: this.#certPem,
      key: this.#keyPem,
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      requestCert: true,
      rejectUnauthorized: true,
      secureOptions: crypto.constants.SSL_OP_NO_TICKET,
    });
    this.#stopping = false;
    server.on("connection", (socket: Socket) => {
      if (this.#stopping || this.#slots >= this.#maxConnections) {
        socket.destroy();
        return;
      }
      this.#slots += 1;
      this.#sockets.add(socket);
      socket.once("close", () => {
        this.#sockets.delete(socket);
        this.#slots = Math.max(0, this.#slots - 1);
      });
      socket.setTimeout(Math.round(this.#requestTimeout * 1000), () => {
        socket.destroy();
      });
    });
    server.on("secureConnection", (socket: tls.TLSSocket) => {
      if (this.#stopping) {
        socket.destroy();
        return;
      }
      this.#activeHandlers += 1;
      this.#handle(socket)
        .catch(() => undefined)
        .finally(() => {
          this.#activeHandlers -= 1;
        });
    });
    server.on("tlsClientError", () => undefined);
    await new Promise<void>((resolve, reject) => {
      const onError = () => {
        cleanup();
        server.close();
        reject(new WitnessServiceError("witness TLS listener failed"));
      };
      const onListening = () => {
        cleanup();
        resolve();
      };
      const cleanup = () => {
        server.off("error", onError);
        server.off("listening", onListening);
      };
      server.once("error", onError);
      server.once("listening", onListening);
      server.listen({ host: this.#host, port: this.#port });
    });
    server.on("error", () => undefined);
    const address = server.address();
    this.#actualPort =
      address && typeof address === "object" ? address.port : this.#port;
    this.#server = server;
  }

  async stop(): Promise<void> {
    this.#stopping = true;
    const server = this.#server;
    this.#server = null;
    if (server !== null) {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    }
    for (const socket of this.#sockets) {
      try {
        socket.destroy();
      } catch {
        /* ignore */
      }
    }
    const deadline = Date.now() + (this.#requestTimeout + 1) * 1000;
    while (this.#activeHandlers > 0 && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    this.#actualPort = null;
    this.#slots = 0;
  }
}
