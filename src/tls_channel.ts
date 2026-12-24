// SPDX-License-Identifier: Apache-2.0
// Shared TLS 1.3 mutual-authentication channel used by the witness and broker
// transports.
//
// Node's socket API is asynchronous, while the Python reference exposes
// synchronous `exchange`/`anchor` methods that the synchronous audit log and
// broker engine sit on. To keep those contracts intact, `tlsExchangeAsync`
// performs the exchange in-process for async callers and `tlsExchangeSync`
// runs the same function in a short-lived helper process (this module, invoked
// directly) so a synchronous caller gets a blocking result.
//
// TLS 1.3 mutual authentication, hostname verification and the revocation
// policy mirror the Python reference: the peer certificate is checked by
// TLSRevocationPolicy after the handshake and before any payload is written.

import * as fs from "node:fs";
import * as net from "node:net";
import * as path from "node:path";
import * as tls from "node:tls";
import * as crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { children, decodeOid, readNode } from "./tls_der.js";
import { parseCertificate, TLSRevocationPolicy } from "./tls_revocation.js";

/**
 * Node's createSecureContext does not check that the private key matches the
 * certificate (OpenSSL only fails at handshake time), so the pairing is
 * verified here to fail configuration as early as the Python reference does.
 */
export function assertCertKeyMatch(certPem: Buffer, keyPem: Buffer): void {
  const privateKey = crypto.createPrivateKey(keyPem);
  const derived = crypto.createPublicKey(privateKey).export({
    type: "spki",
    format: "der",
  });
  const cert = new crypto.X509Certificate(certPem);
  const embedded = cert.publicKey.export({ type: "spki", format: "der" });
  if (!Buffer.from(derived).equals(Buffer.from(embedded))) {
    throw new Error("private key does not match certificate");
  }
}

export class TlsChannelError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TlsChannelError";
  }
}

export interface TlsClientConfig {
  host: string;
  port: number;
  server_name: string;
  ca_file: string;
  certfile: string;
  keyfile: string;
  timeout: number;
  max_response_bytes: number;
  stop_at_newline: boolean;
}

function buildConnectOptions(config: TlsClientConfig): tls.ConnectionOptions {
  let ca: Buffer;
  let cert: Buffer;
  let key: Buffer;
  try {
    ca = fs.readFileSync(config.ca_file);
    cert = fs.readFileSync(config.certfile);
    key = fs.readFileSync(config.keyfile);
  } catch {
    throw new TlsChannelError("TLS client configuration failed");
  }
  const servername = net.isIP(config.server_name) ? undefined : config.server_name;
  return {
    host: config.host,
    port: config.port,
    servername,
    ca,
    cert,
    key,
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
    rejectUnauthorized: true,
    checkServerIdentity: (_host, peer) =>
      tls.checkServerIdentity(config.server_name, peer),
  };
}

export async function tlsExchangeAsync(
  config: TlsClientConfig,
  payload: Uint8Array,
  revocation: TLSRevocationPolicy,
): Promise<Uint8Array> {
  const deadline = Date.now() + Math.round(config.timeout * 1000);
  const remaining = (): number => {
    const left = deadline - Date.now();
    if (left <= 0) throw new TlsChannelError("TLS deadline exceeded");
    return left;
  };
  let socket: tls.TLSSocket | null = null;
  try {
    socket = tls.connect(buildConnectOptions(config));
    socket.setTimeout(remaining());
    await new Promise<void>((resolve, reject) => {
      const sock = socket!;
      let deadlineTimer: ReturnType<typeof setTimeout> | null = null;
      const onSecure = () => {
        cleanup();
        resolve();
      };
      const onError = () => {
        cleanup();
        reject(new TlsChannelError("TLS handshake failed"));
      };
      const onTimeout = () => {
        cleanup();
        sock.destroy();
        reject(new TlsChannelError("TLS deadline exceeded"));
      };
      const cleanup = () => {
        sock.off("secureConnect", onSecure);
        sock.off("error", onError);
        sock.off("timeout", onTimeout);
        if (deadlineTimer !== null) {
          clearTimeout(deadlineTimer);
          deadlineTimer = null;
        }
      };
      sock.once("secureConnect", onSecure);
      sock.once("error", onError);
      sock.once("timeout", onTimeout);
      try {
        deadlineTimer = setTimeout(onTimeout, Math.max(1, Math.ceil(remaining())));
      } catch (error) {
        cleanup();
        reject(error);
      }
    });
    const peer = socket.getPeerCertificate(false);
    const der = peer && peer.raw ? new Uint8Array(peer.raw) : null;
    if (der === null || der.length === 0) {
      throw new TlsChannelError("TLS peer certificate is missing");
    }
    await revocation.checkPeerCertificateAsync(der, {
      timeout: remaining() / 1000,
    });
    const response = await new Promise<Buffer>((resolve, reject) => {
      const sock = socket!;
      const chunks: Buffer[] = [];
      let total = 0;
      let done = false;
      let deadlineTimer: ReturnType<typeof setTimeout> | null = null;
      const cleanup = () => {
        sock.off("data", onData);
        sock.off("end", finish);
        sock.off("close", finish);
        sock.off("error", onError);
        sock.off("timeout", onTimeout);
        if (deadlineTimer !== null) {
          clearTimeout(deadlineTimer);
          deadlineTimer = null;
        }
      };
      const finish = () => {
        if (done) return;
        done = true;
        cleanup();
        resolve(Buffer.concat(chunks));
      };
      const onError = () => {
        if (done) return;
        done = true;
        cleanup();
        reject(new TlsChannelError("TLS exchange failed"));
      };
      const onTimeout = () => {
        if (done) return;
        done = true;
        cleanup();
        reject(new TlsChannelError("TLS deadline exceeded"));
      };
      const onData = (chunk: Buffer) => {
        chunks.push(chunk);
        total += chunk.length;
        if (config.stop_at_newline && chunk.includes(0x0a)) {
          finish();
        } else if (total > config.max_response_bytes) {
          finish();
        }
      };
      sock.on("data", onData);
      sock.on("end", finish);
      sock.on("close", finish);
      sock.on("error", onError);
      sock.on("timeout", onTimeout);
      try {
        sock.setTimeout(Math.max(1, Math.round(remaining())));
        deadlineTimer = setTimeout(onTimeout, Math.max(1, Math.ceil(remaining())));
      } catch (error) {
        onTimeout();
        return;
      }
      sock.write(Buffer.from(payload), (error) => {
        if (error) onError();
      });
    });
    return new Uint8Array(response);
  } catch (error) {
    if (error instanceof TlsChannelError) throw error;
    throw new TlsChannelError("TLS exchange failed");
  } finally {
    socket?.destroy();
  }
}

export function tlsExchangeSync(
  config: TlsClientConfig,
  payload: Uint8Array,
  revocation: TLSRevocationPolicy,
): Uint8Array {
  const helper = fileURLToPath(import.meta.url);
  const input = JSON.stringify({
    config,
    revocation: revocation.bridgeConfig(),
    payload: Buffer.from(payload).toString("base64"),
  });
  const completed = spawnSync(process.execPath, [helper], {
    input,
    encoding: "utf8",
    timeout: Math.round((config.timeout + 5) * 1000),
    maxBuffer: config.max_response_bytes + 262_144,
  });
  if (completed.error || typeof completed.stdout !== "string") {
    throw new TlsChannelError("TLS exchange failed");
  }
  let output: { ok?: boolean; payload?: string; error?: string };
  try {
    output = JSON.parse(completed.stdout.trim());
  } catch {
    throw new TlsChannelError("TLS exchange failed");
  }
  if (output.ok === true && typeof output.payload === "string") {
    return new Uint8Array(Buffer.from(output.payload, "base64"));
  }
  throw new TlsChannelError(
    typeof output.error === "string" ? output.error : "TLS exchange failed",
  );
}

function decodeDirectoryString(tag: number, bytes: Uint8Array): string | null {
  const buf = Buffer.from(bytes);
  switch (tag) {
    case 0x0c: // UTF8String
    case 0x13: // PrintableString
    case 0x16: // IA5String
      return buf.toString("utf8");
    case 0x14: // TeletexString
      return buf.toString("latin1");
    case 0x1e: {
      // BMPString (UTF-16BE)
      if (buf.length % 2 !== 0) return null;
      const swapped = Buffer.alloc(buf.length);
      for (let i = 0; i < buf.length; i += 2) {
        swapped[i] = buf[i + 1]!;
        swapped[i + 1] = buf[i]!;
      }
      return swapped.toString("utf16le");
    }
    case 0x1c: {
      // UniversalString (UTF-32BE)
      if (buf.length % 4 !== 0) return null;
      let out = "";
      for (let i = 0; i < buf.length; i += 4) {
        const code = buf.readUInt32BE(i);
        if (code > 0x10ffff) return null;
        out += String.fromCodePoint(code);
      }
      return out;
    }
    default:
      return null;
  }
}

/**
 * Returns the single commonName of a DER certificate, or null when the
 * subject has zero or several commonName attributes. Matches Python's
 * `_peer_common_name`, which rejects ambiguous subjects.
 */
export function commonNameFromDer(der: Uint8Array): string | null {
  let subjectDer: Uint8Array;
  try {
    subjectDer = parseCertificate(der).subjectDer;
  } catch {
    return null;
  }
  const names: string[] = [];
  try {
    const root = readNode(subjectDer, 0);
    if (root.tag !== 0x30) return null;
    for (const rdn of children(subjectDer, root)) {
      if (rdn.tag !== 0x31) return null;
      for (const atv of children(subjectDer, rdn)) {
        if (atv.tag !== 0x30) return null;
        const fields = children(subjectDer, atv);
        if (fields.length !== 2) return null;
        const oid = decodeOid(subjectDer, fields[0]!);
        if (oid === "2.5.4.3") {
          const value = fields[1]!;
          const text = decodeDirectoryString(
            value.tag,
            subjectDer.slice(value.contentStart, value.end),
          );
          if (text === null) return null;
          names.push(text);
        }
      }
    }
  } catch {
    return null;
  }
  if (names.length !== 1 || !names[0]) return null;
  return names[0]!;
}

// Helper entry point for synchronous callers.
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  let input: string;
  try {
    input = fs.readFileSync(0, "utf8");
  } catch {
    process.stdout.write(JSON.stringify({ ok: false, error: "TLS exchange failed" }));
    process.exit(0);
  }
  const job = JSON.parse(input) as {
    config: TlsClientConfig;
    revocation: {
      crl_file: string;
      issuer_cert_file: string;
      ocsp_url: string | null;
      ocsp_timeout: number;
      max_ocsp_response_bytes: number;
      now_ms: number;
    };
    payload: string;
  };
  let policy: TLSRevocationPolicy;
  try {
    policy = new TLSRevocationPolicy({
      crl_file: job.revocation.crl_file,
      issuer_cert_file: job.revocation.issuer_cert_file,
      ocsp_url: job.revocation.ocsp_url,
      ocsp_timeout: job.revocation.ocsp_timeout,
      max_ocsp_response_bytes: job.revocation.max_ocsp_response_bytes,
      clock: () => new Date(job.revocation.now_ms),
    });
  } catch {
    process.stdout.write(
      JSON.stringify({ ok: false, error: "TLS client revocation configuration failed" }),
    );
    process.exit(0);
  }
  tlsExchangeAsync(
    job.config,
    new Uint8Array(Buffer.from(job.payload, "base64")),
    policy,
  ).then(
    (response) => {
      process.stdout.write(
        JSON.stringify({ ok: true, payload: Buffer.from(response).toString("base64") }),
      );
    },
    (error: unknown) => {
      const message =
        error instanceof TlsChannelError ? error.message : "TLS exchange failed";
      process.stdout.write(JSON.stringify({ ok: false, error: message }));
    },
  );
}
