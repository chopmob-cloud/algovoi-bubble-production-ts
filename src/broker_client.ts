// SPDX-License-Identifier: Apache-2.0
// Port of broker_client.py (algovoi-bubble-production 0.1.0).
//
// Phase 2 signed broker client with pinned broker key and response binding.
//
// Deviation from the Python reference: Node I/O is asynchronous, so
// UnixTransport.exchange and BrokerClient.request return Promises. The
// in-process DirectTransport resolves immediately.

import * as crypto from "node:crypto";
import * as net from "node:net";
import { sha256 } from "@noble/hashes/sha2.js";
import * as canon from "./core/canon.js";
import { bytesToHex } from "./core/bytes.js";
import {
  BrokerAuthError as ServiceAuthError,
  BrokerEngine,
  BrokerError,
  HEX64_RE,
  MAX_BODY_BYTES,
  PROTOCOL,
  RESPONSE_PAYLOAD_KEYS,
  SIGN_ALGORITHM,
  STATEMENT_KEYS,
  TOKEN_RE,
  hasExactKeys,
  isPlainObject,
  keyFingerprint,
} from "./broker_service.js";
import {
  HybridKeyPair,
  HybridPublicKey,
  payloadDigest,
  signPayload,
  verifySignedStatement,
} from "./production_common.js";

export const MAX_RESPONSE_BYTES = 131072;

export class BrokerClientError extends BrokerError {
  constructor(message: string) {
    super(message);
    this.name = "BrokerClientError";
  }
}

export class BrokerAuthError extends BrokerClientError {
  constructor(message: string) {
    super(message);
    this.name = "BrokerAuthError";
  }
}

export interface BrokerTransport {
  exchange(request: Record<string, unknown>): unknown | Promise<unknown>;
}

export class DirectTransport implements BrokerTransport {
  readonly #engine: BrokerEngine;

  constructor(engine: unknown) {
    if (!(engine instanceof BrokerEngine)) {
      throw new BrokerClientError("direct transport requires a BrokerEngine");
    }
    this.#engine = engine;
  }

  exchange(request: Record<string, unknown>): Record<string, unknown> {
    return this.#engine.handleRequest(request) as unknown as Record<string, unknown>;
  }
}

export class UnixTransport implements BrokerTransport {
  readonly #path: string;
  readonly #timeoutMs: number;

  constructor(socketPath: string, options: { timeout?: number } = {}) {
    if (process.platform === "win32") {
      throw new BrokerClientError("AF_UNIX is unavailable on this platform");
    }
    this.#path = socketPath;
    this.#timeoutMs = Math.round((options.timeout ?? 5.0) * 1000);
  }

  exchange(request: Record<string, unknown>): Promise<Record<string, unknown>> {
    const data = Buffer.concat([
      Buffer.from(canon.canonicalBytes(request)),
      Buffer.from([0x0a]),
    ]);
    return new Promise((resolve, reject) => {
      const raw: Buffer[] = [];
      let total = 0;
      let done = false;
      const finish = (error: Error | null, value?: Record<string, unknown>): void => {
        if (done) return;
        done = true;
        socket.destroy();
        if (error !== null) reject(error);
        else resolve(value!);
      };
      const socket = net.createConnection({ path: this.#path });
      socket.setTimeout(this.#timeoutMs);
      socket.on("connect", () => {
        socket.write(data);
      });
      socket.on("data", (chunk: Buffer) => {
        raw.push(chunk);
        total += chunk.length;
        const joined = Buffer.concat(raw);
        if (joined.includes(0x0a) || joined.length > MAX_RESPONSE_BYTES) {
          finishParsed(Buffer.concat(raw));
        }
      });
      socket.on("end", () => finishParsed(Buffer.concat(raw)));
      socket.on("timeout", () => {
        finish(new BrokerClientError("broker transport failed"));
      });
      socket.on("error", () => {
        finish(new BrokerClientError("broker transport failed"));
      });

      function finishParsed(buffer: Buffer): void {
        if (buffer.length > MAX_RESPONSE_BYTES) {
          finish(new BrokerAuthError("broker response is too large"));
          return;
        }
        const nl = buffer.indexOf(0x0a);
        const line = nl === -1 ? buffer : buffer.subarray(0, nl);
        if (line.length === 0) {
          finish(new BrokerAuthError("broker returned no response"));
          return;
        }
        let response: unknown;
        try {
          response = JSON.parse(line.toString("utf8"));
        } catch {
          finish(new BrokerAuthError("broker response is not JSON"));
          return;
        }
        if (!isPlainObject(response)) {
          finish(new BrokerAuthError("broker response is not an object"));
          return;
        }
        finish(null, response);
      }
    });
  }
}

export interface BrokerClientOptions {
  callerId: string;
  callerKeypair: HybridKeyPair;
  brokerPublic: HybridPublicKey;
  pinnedFingerprint: string;
  transport?: BrokerTransport | null;
  endpoint?: string | null;
  clock?: () => number;
  nonceFactory?: () => string;
}

export class BrokerClient {
  readonly #callerId: string;
  readonly #callerKeypair: HybridKeyPair;
  readonly #brokerPublic: HybridPublicKey;
  readonly #pinnedFingerprint: string;
  readonly #transport: BrokerTransport;
  readonly #clock: () => number;
  readonly #nonceFactory: () => string;

  constructor(options: BrokerClientOptions) {
    const callerId = options.callerId;
    if (typeof callerId !== "string" || !TOKEN_RE.test(callerId)) {
      throw new BrokerClientError("caller_id must be a bounded token");
    }
    if (!(options.callerKeypair instanceof HybridKeyPair)) {
      throw new BrokerClientError("caller_keypair must be a HybridKeyPair");
    }
    if (!(options.brokerPublic instanceof HybridPublicKey)) {
      throw new BrokerClientError("broker_public must be a HybridPublicKey");
    }
    const pinned = options.pinnedFingerprint;
    if (typeof pinned !== "string" || !HEX64_RE.test(pinned)) {
      throw new BrokerClientError("pinned fingerprint must be 64 lowercase hex");
    }
    if (keyFingerprint(options.brokerPublic) !== pinned) {
      throw new BrokerClientError("pinned broker key fingerprint mismatch");
    }
    let transport: BrokerTransport;
    if (options.transport == null) {
      const endpoint = options.endpoint;
      if (typeof endpoint !== "string" || !endpoint.startsWith("unix://")) {
        throw new BrokerClientError("a unix:// endpoint or transport is required");
      }
      transport = new UnixTransport(endpoint.slice("unix://".length));
    } else {
      transport = options.transport;
    }
    if (typeof transport.exchange !== "function") {
      throw new BrokerClientError("transport must provide exchange(request)");
    }
    this.#callerId = callerId;
    this.#callerKeypair = options.callerKeypair;
    this.#brokerPublic = options.brokerPublic;
    this.#pinnedFingerprint = pinned;
    this.#transport = transport;
    this.#clock = options.clock ?? (() => Math.floor(Date.now() / 1000));
    this.#nonceFactory =
      options.nonceFactory ?? (() => crypto.randomBytes(32).toString("hex"));
  }

  async request(
    operation: string,
    options: {
      keyId: string;
      body: Record<string, unknown>;
      algorithm?: string;
    },
  ): Promise<Record<string, unknown>> {
    const { keyId, body } = options;
    const algorithm = options.algorithm ?? SIGN_ALGORITHM;
    if (typeof operation !== "string" || !TOKEN_RE.test(operation)) {
      throw new BrokerClientError("operation must be a bounded token");
    }
    if (typeof keyId !== "string" || !TOKEN_RE.test(keyId)) {
      throw new BrokerClientError("key_id must be a bounded token");
    }
    if (typeof algorithm !== "string" || !TOKEN_RE.test(algorithm)) {
      throw new BrokerClientError("algorithm must be a bounded token");
    }
    if (!isPlainObject(body)) {
      throw new BrokerClientError("body must be a dict");
    }
    let bodyBytes: Uint8Array;
    try {
      bodyBytes = canon.canonicalBytes(body);
    } catch {
      throw new BrokerClientError("body is not canonicalizable");
    }
    if (bodyBytes.length > MAX_BODY_BYTES) {
      throw new BrokerClientError("body is too large");
    }
    const nonce = this.#nonceFactory();
    if (typeof nonce !== "string" || !HEX64_RE.test(nonce)) {
      throw new BrokerClientError("nonce must be 64 lowercase hex");
    }
    const payload: Record<string, unknown> = {
      protocol: PROTOCOL,
      caller_id: this.#callerId,
      operation,
      key_id: keyId,
      algorithm,
      nonce,
      created_at: this.#clock(),
      body,
      body_digest: bytesToHex(sha256(bodyBytes)),
    };
    const request = signPayload(this.#callerKeypair, payload, { era: 0 });
    let response: unknown;
    try {
      response = await this.#transport.exchange(
        request as unknown as Record<string, unknown>,
      );
    } catch (error) {
      if (error instanceof BrokerClientError) throw error;
      throw new BrokerClientError("broker transport failed");
    }
    if (!hasExactKeys(response, STATEMENT_KEYS)) {
      throw new BrokerAuthError("broker response has an unexpected shape");
    }
    if (
      !verifySignedStatement(response, this.#brokerPublic, { expected_era: 0 })
    ) {
      throw new BrokerAuthError("broker response signature is invalid");
    }
    const resp = response as Record<string, unknown>;
    const responsePayload = resp.payload;
    if (!hasExactKeys(responsePayload, RESPONSE_PAYLOAD_KEYS)) {
      throw new BrokerAuthError(
        "broker response payload has an unexpected shape",
      );
    }
    const payloadObj = responsePayload as Record<string, unknown>;
    if (payloadObj.protocol !== PROTOCOL) {
      throw new BrokerAuthError("broker response protocol mismatch");
    }
    if (payloadObj.request_digest !== payloadDigest(payload)) {
      throw new BrokerAuthError("broker response does not bind this request");
    }
    if (typeof payloadObj.ok !== "boolean") {
      throw new BrokerAuthError("broker response ok is not boolean");
    }
    if (!isPlainObject(payloadObj.result)) {
      throw new BrokerAuthError("broker response result is not an object");
    }
    if (typeof payloadObj.error !== "string") {
      throw new BrokerAuthError("broker response error is not a string");
    }
    const createdAt = payloadObj.created_at;
    if (typeof createdAt !== "number" || !Number.isInteger(createdAt)) {
      throw new BrokerAuthError("broker response timestamp is invalid");
    }
    return payloadObj;
  }
}

// Re-export for parity with the Python module's exception surface.
export { ServiceAuthError };
