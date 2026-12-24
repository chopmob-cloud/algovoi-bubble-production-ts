// SPDX-License-Identifier: Apache-2.0
// Port of transport_tls.py (algovoi-bubble-production 0.1.0).
//
// TLS mutual-authentication broker transport. The broker engine stays
// transport independent; this module adds a TLS 1.3 mTLS channel for the
// existing signed broker request/response protocol.
//
// Deviations from the Python reference:
// - Node's I/O is asynchronous: `BrokerTLSClientTransport.exchange` and
//   `BrokerTLSServer.start`/`stop` return Promises (the TypeScript BrokerClient
//   awaits `exchange`), and the server is event driven rather than
//   thread-per-connection.
// - TLS 1.3 session tickets are disabled with SSL_OP_NO_TICKET (OpenSSL's
//   equivalent of the reference's `num_tickets = 0`).
// - The private key/certificate pairing is checked eagerly (Node's
//   createSecureContext does not), matching the reference's configuration
//   failure behaviour.

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as tls from "node:tls";
import type { Socket } from "node:net";

import { canonicalBytes } from "./core/canon.js";
import {
  BrokerAuthError,
  BrokerClientError,
  MAX_RESPONSE_BYTES,
} from "./broker_client.js";
import {
  BrokerEngine,
  BrokerError,
  BrokerPolicyError,
  MAX_REQUEST_BYTES,
} from "./broker_service.js";
import { TLSRevocationError, TLSRevocationPolicy } from "./tls_revocation.js";
import {
  TlsChannelError,
  assertCertKeyMatch,
  commonNameFromDer,
  tlsExchangeAsync,
} from "./tls_channel.js";

export class BrokerTLSConfigError extends BrokerError {
  constructor(message: string) {
    super(message);
    this.name = "BrokerTLSConfigError";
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
    throw new BrokerTLSConfigError(
      `${name} must be a bounded string without control characters`,
    );
  }
  return value;
}

function requirePath(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new BrokerTLSConfigError(`${name} must name an existing file`);
  }
  let isFile = false;
  try {
    const stat = fs.lstatSync(value);
    isFile = stat.isFile() && !stat.isSymbolicLink();
  } catch {
    isFile = false;
  }
  if (!isFile) {
    throw new BrokerTLSConfigError(`${name} must name an existing file`);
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
    throw new BrokerTLSConfigError(`${name} must be owner-only`);
  }
  return keyPath;
}

function requirePort(value: unknown, name: string, allowZero: boolean): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new BrokerTLSConfigError(`${name} must be an integer`);
  }
  const lower = allowZero ? 0 : 1;
  if (value < lower || value > 65535) {
    throw new BrokerTLSConfigError(`${name} is out of range`);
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
    throw new BrokerTLSConfigError(`${name} is out of range`);
  }
  return value;
}

function requireTimeout(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new BrokerTLSConfigError(`${name} must be a positive finite number`);
  }
  return value;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function decodeResponse(raw: Uint8Array): Record<string, unknown> {
  if (raw.length > MAX_RESPONSE_BYTES) {
    throw new BrokerAuthError("broker response is too large");
  }
  const newline = raw.indexOf(0x0a);
  const lineBytes = newline >= 0 ? raw.slice(0, newline) : raw;
  if (lineBytes.length === 0) {
    throw new BrokerAuthError("broker returned no response");
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(lineBytes);
  } catch {
    throw new BrokerAuthError("broker response is not JSON");
  }
  let response: unknown;
  try {
    response = JSON.parse(text);
  } catch {
    throw new BrokerAuthError("broker response is not JSON");
  }
  if (!isPlainObject(response)) {
    throw new BrokerAuthError("broker response is not an object");
  }
  return response;
}

function requestCallerMatches(request: unknown, peerCommonName: string): boolean {
  if (!isPlainObject(request)) return false;
  const payload = request.payload;
  if (!isPlainObject(payload)) return false;
  const callerId = payload.caller_id;
  if (typeof callerId !== "string" || callerId.length === 0) return false;
  return callerId === peerCommonName;
}

export interface BrokerTLSClientInit {
  server_name?: unknown;
  ca_file: unknown;
  certfile: unknown;
  keyfile: unknown;
  timeout?: unknown;
  revocation?: unknown;
}

export class BrokerTLSClientTransport {
  readonly #host: string;
  readonly #port: number;
  readonly #serverName: string;
  readonly #caFile: string;
  readonly #certfile: string;
  readonly #keyfile: string;
  readonly #timeout: number;
  readonly #revocation: TLSRevocationPolicy;

  constructor(host: unknown, port: unknown, init: BrokerTLSClientInit) {
    this.#host = requireExactStr(host, "host");
    this.#port = requirePort(port, "port", false);
    this.#serverName =
      init.server_name === undefined || init.server_name === null
        ? this.#host
        : requireExactStr(init.server_name, "server_name");
    this.#caFile = requirePath(init.ca_file, "ca_file");
    this.#certfile = requirePath(init.certfile, "certfile");
    this.#keyfile = requirePrivateKeyPath(init.keyfile, "keyfile");
    this.#timeout = requireTimeout(
      init.timeout === undefined ? 5.0 : init.timeout,
      "timeout",
    );
    try {
      const certPem = fs.readFileSync(this.#certfile);
      const keyPem = fs.readFileSync(this.#keyfile);
      tls.createSecureContext({
        ca: fs.readFileSync(this.#caFile),
        cert: certPem,
        key: keyPem,
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
      });
      assertCertKeyMatch(certPem, keyPem);
    } catch {
      throw new BrokerTLSConfigError("TLS client configuration failed");
    }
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
          ? TLSRevocationPolicy.forCaFile(this.#caFile)
          : (init.revocation as TLSRevocationPolicy);
    } catch (error) {
      if (error instanceof TLSRevocationError) {
        throw new BrokerTLSConfigError(
          "TLS client revocation configuration failed",
        );
      }
      throw error;
    }
  }

  async exchange(request: Record<string, unknown>): Promise<Record<string, unknown>> {
    const payload = canonicalBytes(request);
    const data = new Uint8Array(payload.length + 1);
    data.set(payload, 0);
    data[payload.length] = 0x0a;
    let raw: Uint8Array;
    try {
      raw = await tlsExchangeAsync(
        {
          host: this.#host,
          port: this.#port,
          server_name: this.#serverName,
          ca_file: this.#caFile,
          certfile: this.#certfile,
          keyfile: this.#keyfile,
          timeout: this.#timeout,
          max_response_bytes: MAX_RESPONSE_BYTES,
          stop_at_newline: true,
        },
        data,
        this.#revocation,
      );
    } catch (error) {
      if (error instanceof TlsChannelError) {
        throw new BrokerClientError("broker TLS transport failed");
      }
      throw error;
    }
    return decodeResponse(raw);
  }
}

export interface BrokerTLSServerInit {
  certfile: unknown;
  keyfile: unknown;
  client_ca_file: unknown;
  max_request_bytes?: unknown;
  request_timeout?: unknown;
  max_connections?: unknown;
  revocation?: unknown;
}

export class BrokerTLSServer {
  readonly #engine: BrokerEngine;
  readonly #host: string;
  readonly #port: number;
  readonly #certPem: Buffer;
  readonly #keyPem: Buffer;
  readonly #clientCaPem: Buffer;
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

  constructor(engine: unknown, host: unknown, port: unknown, init: BrokerTLSServerInit) {
    if (!(engine instanceof BrokerEngine)) {
      throw new BrokerPolicyError("engine must be a BrokerEngine");
    }
    this.#engine = engine;
    this.#host = requireExactStr(host, "host");
    this.#port = requirePort(port, "port", true);
    const certPath = requirePath(init.certfile, "certfile");
    const keyPath = requirePrivateKeyPath(init.keyfile, "keyfile");
    const clientCaPath = requirePath(init.client_ca_file, "client_ca_file");
    this.#maxRequestBytes = requireIntBound(
      init.max_request_bytes === undefined
        ? MAX_REQUEST_BYTES
        : init.max_request_bytes,
      "max_request_bytes",
      1,
      MAX_REQUEST_BYTES,
    );
    this.#requestTimeout = requireTimeout(
      init.request_timeout === undefined ? 5.0 : init.request_timeout,
      "request_timeout",
    );
    this.#maxConnections = requireIntBound(
      init.max_connections === undefined ? 16 : init.max_connections,
      "max_connections",
      1,
      128,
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
      throw new BrokerTLSConfigError("TLS server configuration failed");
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
        throw new BrokerTLSConfigError(
          "TLS server revocation configuration failed",
        );
      }
      throw error;
    }
  }

  get port(): number {
    if (this.#actualPort === null) {
      throw new BrokerError("broker TLS server is not started");
    }
    return this.#actualPort;
  }

  #readRequest(
    socket: tls.TLSSocket,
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
        socket.off("close", onEnd);
        socket.off("error", onError);
        socket.off("timeout", onError);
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
          finish(total > this.#maxRequestBytes ? null : Buffer.concat(chunks));
          return;
        }
        if (total > this.#maxRequestBytes) finish(null);
      };
      const onEnd = () =>
        finish(total > this.#maxRequestBytes ? null : Buffer.concat(chunks));
      const onError = () => finish(null);
      socket.on("data", onData);
      socket.on("end", onEnd);
      socket.on("close", onEnd);
      socket.on("error", onError);
      socket.on("timeout", onError);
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
      if (left <= 0) throw new BrokerError("TLS deadline exceeded");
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
      const data = await this.#readRequest(socket, remaining);
      if (data === null) return;
      const lineBytes = data.subarray(0, data.indexOf(0x0a) >= 0 ? data.indexOf(0x0a) : data.length);
      if (lineBytes.length === 0) return;
      let text: string;
      let request: unknown;
      try {
        text = new TextDecoder("utf-8", { fatal: true }).decode(lineBytes);
        request = JSON.parse(text);
      } catch {
        return;
      }
      if (!requestCallerMatches(request, peerCommonName)) return;
      const response = this.#engine.handleRequest(request as Record<string, unknown>);
      const payload = canonicalBytes(response);
      const out = new Uint8Array(payload.length + 1);
      out.set(payload, 0);
      out[payload.length] = 0x0a;
      remaining();
      await new Promise<void>((resolve) => {
        socket.setTimeout(Math.max(1, Math.round(remaining())));
        socket.write(Buffer.from(out), () => {
          socket.end();
          resolve();
        });
        socket.once("error", () => resolve());
      });
    } catch {
      return;
    } finally {
      socket.destroy();
    }
  }

  async start(): Promise<void> {
    if (this.#server !== null) {
      throw new BrokerError("broker TLS server already started");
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
        reject(new BrokerError("broker TLS listener failed"));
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
