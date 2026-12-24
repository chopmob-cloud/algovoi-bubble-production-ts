// SPDX-License-Identifier: Apache-2.0
// Port of witness_client.py (algovoi-bubble-production 0.1.0).
//
// Authenticated TLS client for a separately operated witness anchor.
//
// Deviations from the Python reference:
// - Node sockets are asynchronous. `anchor()` and `checkpoint()` keep the
//   synchronous contract the audit log and broker engine rely on by running
//   the TLS exchange in a short-lived helper process (tls_channel.ts); the
//   in-process async path is available as `exchangeAsync()`.
// - TLS configuration is validated by building a secure context; the wire
//   protocol, response decoding, receipt verification and error messages match
//   the reference.

import * as fs from "node:fs";
import * as tls from "node:tls";

import { canonicalBytes } from "./core/canon.js";
import { HybridPublicKey } from "./production_common.js";
import { TLSRevocationPolicy, TLSRevocationError } from "./tls_revocation.js";
import {
  TlsChannelError,
  assertCertKeyMatch,
  tlsExchangeAsync,
  tlsExchangeSync,
  type TlsClientConfig,
} from "./tls_channel.js";
import { WitnessError, verifyReceipt } from "./witness.js";

export const WITNESS_RPC_SCHEMA = "bubble-production-witness-rpc-v1";
export const MAX_WITNESS_RESPONSE_BYTES = 32768;
const TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;

export class WitnessClientError extends WitnessError {
  constructor(message: string) {
    super(message);
    this.name = "WitnessClientError";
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
    throw new WitnessClientError(
      `${name} must be a bounded string without control characters`,
    );
  }
  return value;
}

function requireToken(value: unknown, name: string): string {
  if (typeof value !== "string" || !TOKEN_RE.test(value)) {
    throw new WitnessClientError(`${name} must be a bounded token`);
  }
  return value;
}

function requirePath(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new WitnessClientError(`${name} must name an existing file`);
  }
  let isFile = false;
  try {
    const stat = fs.lstatSync(value);
    isFile = stat.isFile() && !stat.isSymbolicLink();
  } catch {
    isFile = false;
  }
  if (!isFile) {
    throw new WitnessClientError(`${name} must name an existing file`);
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
    throw new WitnessClientError(`${name} must be owner-only`);
  }
  return keyPath;
}

function requirePort(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new WitnessClientError(`${name} must be an integer`);
  }
  if (value < 1 || value > 65535) {
    throw new WitnessClientError(`${name} is out of range`);
  }
  return value;
}

function requireTimeout(value: unknown, name: string): number {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    value <= 0
  ) {
    throw new WitnessClientError(`${name} must be a positive finite number`);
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

export function decodeWitnessResponse(raw: Uint8Array): Record<string, unknown> {
  if (raw.length > MAX_WITNESS_RESPONSE_BYTES) {
    throw new WitnessClientError("witness response is too large");
  }
  const newline = raw.indexOf(0x0a);
  const lineBytes = newline >= 0 ? raw.slice(0, newline) : raw;
  if (lineBytes.length === 0) {
    throw new WitnessClientError("witness returned no response");
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(lineBytes);
  } catch {
    throw new WitnessClientError("witness response is not JSON");
  }
  let response: unknown;
  try {
    response = JSON.parse(text);
  } catch {
    throw new WitnessClientError("witness response is not JSON");
  }
  if (!isPlainObject(response)) {
    throw new WitnessClientError("witness response is not an object");
  }
  if (response.schema !== WITNESS_RPC_SCHEMA) {
    throw new WitnessClientError("witness response schema is invalid");
  }
  const ok = response.ok;
  if (typeof ok !== "boolean") {
    throw new WitnessClientError("witness response outcome is invalid");
  }
  if (ok) {
    if (!exactKeys(response, ["schema", "ok", "receipt"])) {
      throw new WitnessClientError("witness response has an unexpected shape");
    }
    const receipt = response.receipt;
    if (receipt !== null && !isPlainObject(receipt)) {
      throw new WitnessClientError("witness receipt is not an object");
    }
    return response;
  }
  if (!exactKeys(response, ["schema", "ok", "error"])) {
    throw new WitnessClientError("witness response has an unexpected shape");
  }
  const error = response.error;
  if (typeof error !== "string" || error.length === 0 || error.length > 255) {
    throw new WitnessClientError("witness error is invalid");
  }
  throw new WitnessClientError("witness refused request");
}

export interface WitnessClientInit {
  server_name?: unknown;
  ca_file: unknown;
  certfile: unknown;
  keyfile: unknown;
  anchor_public: unknown;
  caller_id: unknown;
  timeout?: unknown;
  revocation?: unknown;
}

export class WitnessClient {
  readonly #host: string;
  readonly #port: number;
  readonly #serverName: string;
  readonly #caFile: string;
  readonly #certfile: string;
  readonly #keyfile: string;
  readonly #callerId: string;
  readonly #anchorPublic: HybridPublicKey;
  readonly #timeout: number;
  readonly #revocation: TLSRevocationPolicy;

  constructor(host: unknown, port: unknown, init: WitnessClientInit) {
    this.#host = requireExactStr(host, "host");
    this.#port = requirePort(port, "port");
    this.#serverName =
      init.server_name === undefined || init.server_name === null
        ? this.#host
        : requireExactStr(init.server_name, "server_name");
    this.#caFile = requirePath(init.ca_file, "ca_file");
    this.#certfile = requirePath(init.certfile, "certfile");
    this.#keyfile = requirePrivateKeyPath(init.keyfile, "keyfile");
    if (!(init.anchor_public instanceof HybridPublicKey)) {
      throw new WitnessClientError("anchor_public must be a HybridPublicKey");
    }
    this.#anchorPublic = init.anchor_public;
    this.#callerId = requireToken(init.caller_id, "caller_id");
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
      throw new WitnessClientError("witness TLS client configuration failed");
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
        throw new WitnessClientError(
          "witness TLS client revocation configuration failed",
        );
      }
      throw error;
    }
  }

  get anchor_public(): HybridPublicKey {
    return this.#anchorPublic;
  }

  #channelConfig(): TlsClientConfig {
    return {
      host: this.#host,
      port: this.#port,
      server_name: this.#serverName,
      ca_file: this.#caFile,
      certfile: this.#certfile,
      keyfile: this.#keyfile,
      timeout: this.#timeout,
      max_response_bytes: MAX_WITNESS_RESPONSE_BYTES,
      stop_at_newline: true,
    };
  }

  #exchange(request: Record<string, unknown>): Record<string, unknown> {
    const payload = canonicalBytes(request);
    const data = new Uint8Array(payload.length + 1);
    data.set(payload, 0);
    data[payload.length] = 0x0a;
    let raw: Uint8Array;
    try {
      raw = tlsExchangeSync(this.#channelConfig(), data, this.#revocation);
    } catch (error) {
      if (error instanceof TlsChannelError) {
        throw new WitnessClientError("witness TLS transport failed");
      }
      throw error;
    }
    return decodeWitnessResponse(raw);
  }

  async exchangeAsync(
    request: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const payload = canonicalBytes(request);
    const data = new Uint8Array(payload.length + 1);
    data.set(payload, 0);
    data[payload.length] = 0x0a;
    let raw: Uint8Array;
    try {
      raw = await tlsExchangeAsync(
        this.#channelConfig(),
        data,
        this.#revocation,
      );
    } catch (error) {
      if (error instanceof TlsChannelError) {
        throw new WitnessClientError("witness TLS transport failed");
      }
      throw error;
    }
    return decodeWitnessResponse(raw);
  }

  #verifyReceipt(
    receipt: unknown,
    bind: { stream_id: string; sequence?: number; digest?: string },
  ): Record<string, unknown> {
    if (!isPlainObject(receipt)) {
      throw new WitnessClientError("witness receipt is not an object");
    }
    if (!verifyReceipt(receipt, this.#anchorPublic)) {
      throw new WitnessClientError("witness receipt is invalid");
    }
    if (receipt.stream_id !== bind.stream_id) {
      throw new WitnessClientError("witness receipt does not bind request");
    }
    if (bind.sequence !== undefined && receipt.sequence !== bind.sequence) {
      throw new WitnessClientError("witness receipt does not bind request");
    }
    if (bind.digest !== undefined && receipt.digest !== bind.digest) {
      throw new WitnessClientError("witness receipt does not bind request");
    }
    return receipt;
  }

  anchor(
    stream_id: string,
    sequence: number,
    digest: string,
  ): Record<string, unknown> {
    const response = this.#exchange({
      schema: WITNESS_RPC_SCHEMA,
      operation: "anchor",
      caller_id: this.#callerId,
      stream_id,
      sequence,
      digest,
    });
    const receipt = response.receipt;
    return this.#verifyReceipt(receipt, {
      stream_id,
      sequence,
      digest,
    });
  }

  checkpoint(stream_id: string): Record<string, unknown> | null {
    const response = this.#exchange({
      schema: WITNESS_RPC_SCHEMA,
      operation: "checkpoint",
      caller_id: this.#callerId,
      stream_id,
    });
    const receipt = response.receipt;
    if (receipt === null || receipt === undefined) return null;
    return this.#verifyReceipt(receipt, { stream_id });
  }
}
