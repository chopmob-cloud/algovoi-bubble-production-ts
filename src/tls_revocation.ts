// SPDX-License-Identifier: Apache-2.0
// Port of tls_revocation.py (algovoi-bubble-production 0.1.0).
//
// CRL and optional OCSP revocation checks for the TLS transports.
//
// Revocation checking is mandatory on every TLS handshake in the broker and
// witness transports. A caller may pass an explicit policy or let the transport
// derive one from the trusted CA file: the CRL is then read from the sibling
// path `<ca-file>.crl`. Missing, unreadable, expired, wrong-issuer or
// signature-invalid CRL data fails closed, and an OCSP failure never falls back
// to the CRL result.
//
// Deviations from the Python reference:
// - DER parsing is implemented locally (tls_der.ts) without an ASN.1 library;
//   the accepted certificate, CRL and BasicOCSPResponse profiles are the ones
//   the reference produces and verifies (DER, definite lengths, RSA/ECDSA/
//   Ed25519/Ed448 signatures).
// - Node has no blocking sockets, so `checkPeerCertificate` (synchronous, the
//   shape the audit log and broker engine consume) performs the OCSP HTTP POST
//   in a short-lived helper child process (`node dist/tls_revocation.js`),
//   while `checkPeerCertificateAsync` posts in-process for async callers.
// - CRL freshness compares millisecond-resolution Date values rather than
//   Python datetimes; the 60 s clock skew allowance is unchanged.

import * as crypto from "node:crypto";
import type { KeyObject } from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as path from "node:path";
import * as tls from "node:tls";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  DerError,
  children,
  decodeBitString,
  decodeInteger,
  decodeOid,
  encodeInteger,
  encodeOctetString,
  encodeOid,
  encodeSequence,
  parseTime,
  rawNode,
  readNode,
  type DerNode,
} from "./tls_der.js";

export class TLSRevocationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TLSRevocationError";
  }
}

export const MAX_CERT_BYTES = 1_048_576;
export const MAX_CRL_BYTES = 4_194_304;
export const MAX_OCSP_RESPONSE_BYTES = 65_536;
export const MAX_CLOCK_SKEW_SECONDS = 60.0;

const OID_BASIC_OCSP = "1.3.6.1.5.5.7.48.1.1";
const SIG_HASH_OIDS: Record<string, string> = {
  "1.2.840.113549.1.1.5": "sha1",
  "1.2.840.113549.1.1.14": "sha224",
  "1.2.840.113549.1.1.11": "sha256",
  "1.2.840.113549.1.1.12": "sha384",
  "1.2.840.113549.1.1.13": "sha512",
  "1.2.840.10045.4.1": "sha1",
  "1.2.840.10045.4.3.1": "sha224",
  "1.2.840.10045.4.3.2": "sha256",
  "1.2.840.10045.4.3.3": "sha384",
  "1.2.840.10045.4.3.4": "sha512",
};

function requirePath(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new TLSRevocationError(`${name} must name an existing file`);
  }
  try {
    if (!fs.statSync(value).isFile()) {
      throw new TLSRevocationError(`${name} must name an existing file`);
    }
  } catch (error) {
    if (error instanceof TLSRevocationError) throw error;
    throw new TLSRevocationError(`${name} must name an existing file`);
  }
  return value;
}

function requireTimeout(value: unknown, name: string): number {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    value <= 0
  ) {
    throw new TLSRevocationError(`${name} must be a positive finite number`);
  }
  return value;
}

function requireSize(value: unknown, name: string, upper: number): number {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < 1 ||
    value > upper
  ) {
    throw new TLSRevocationError(`${name} is out of range`);
  }
  return value;
}

function requireOcspUrl(value: unknown): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 2048) {
    throw new TLSRevocationError("ocsp_url must be a bounded HTTP(S) URL");
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      throw new TLSRevocationError("ocsp_url must be a bounded HTTP(S) URL");
    }
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new TLSRevocationError("ocsp_url must be a bounded HTTP(S) URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new TLSRevocationError("ocsp_url must be a bounded HTTP(S) URL");
  }
  if (!parsed.hostname) {
    throw new TLSRevocationError("ocsp_url must be a bounded HTTP(S) URL");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new TLSRevocationError("ocsp_url must not contain credentials");
  }
  if (parsed.port !== "") {
    const port = Number(parsed.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new TLSRevocationError("ocsp_url must be a bounded HTTP(S) URL");
    }
  }
  return value;
}

// ---------------------------------------------------------------------------
// DER-backed certificate, CRL and OCSP profiles
// ---------------------------------------------------------------------------

export interface CertificateInfo {
  der: Uint8Array;
  serial: bigint;
  issuerDer: Uint8Array;
  subjectDer: Uint8Array;
  keyBytes: Uint8Array;
  publicKey: KeyObject;
}

export function parseCertificate(der: Uint8Array): CertificateInfo {
  const root = readNode(der, 0);
  if (root.tag !== 0x30 || root.end !== der.length) {
    throw new DerError("certificate is not a single SEQUENCE");
  }
  const top = children(der, root);
  if (top.length !== 3) throw new DerError("certificate shape");
  const tbs = top[0]!;
  if (tbs.tag !== 0x30) throw new DerError("tbsCertificate shape");
  const fields = children(der, tbs);
  let index = 0;
  if (fields[0]?.tag === 0xa0) index = 1;
  const serialNode = fields[index];
  const issuerNode = fields[index + 2];
  const subjectNode = fields[index + 4];
  const spkiNode = fields[index + 5];
  if (!serialNode || !issuerNode || !subjectNode || !spkiNode) {
    throw new DerError("tbsCertificate fields");
  }
  if (
    serialNode.tag !== 0x02 ||
    issuerNode.tag !== 0x30 ||
    subjectNode.tag !== 0x30 ||
    spkiNode.tag !== 0x30
  ) {
    throw new DerError("tbsCertificate field tags");
  }
  const spkiChildren = children(der, spkiNode);
  if (spkiChildren.length !== 2 || spkiChildren[1]!.tag !== 0x03) {
    throw new DerError("subjectPublicKeyInfo shape");
  }
  const keyBytes = decodeBitString(der, spkiChildren[1]!);
  const spkiDer = rawNode(der, spkiNode);
  const publicKey = crypto.createPublicKey({
    key: Buffer.from(spkiDer),
    format: "der",
    type: "spki",
  });
  return {
    der,
    serial: decodeInteger(der, serialNode),
    issuerDer: rawNode(der, issuerNode),
    subjectDer: rawNode(der, subjectNode),
    keyBytes,
    publicKey,
  };
}

interface CrlInfo {
  issuerDer: Uint8Array;
  thisUpdate: Date;
  nextUpdate: Date | null;
  revoked: bigint[];
  tbsDer: Uint8Array;
  signature: Uint8Array;
  signatureOid: string | null;
}

function parseCrl(der: Uint8Array): CrlInfo {
  const root = readNode(der, 0);
  if (root.tag !== 0x30 || root.end !== der.length) {
    throw new DerError("CRL is not a single SEQUENCE");
  }
  const top = children(der, root);
  if (top.length !== 3) throw new DerError("CRL shape");
  const tbs = top[0]!;
  if (tbs.tag !== 0x30) throw new DerError("tbsCertList shape");
  const tbsFields = children(der, tbs);
  let index = 0;
  if (tbsFields[0]?.tag === 0x02) index = 1;
  const issuerNode = tbsFields[index + 1];
  const thisUpdateNode = tbsFields[index + 2];
  if (!issuerNode || !thisUpdateNode) throw new DerError("tbsCertList fields");
  if (issuerNode.tag !== 0x30) throw new DerError("CRL issuer");
  const thisUpdate = parseTime(der, thisUpdateNode);
  let cursor = index + 3;
  let nextUpdate: Date | null = null;
  const maybeNext = tbsFields[cursor];
  if (maybeNext && (maybeNext.tag === 0x17 || maybeNext.tag === 0x18)) {
    nextUpdate = parseTime(der, maybeNext);
    cursor += 1;
  }
  const revoked: bigint[] = [];
  const maybeRevoked = tbsFields[cursor];
  if (maybeRevoked && maybeRevoked.tag === 0x30) {
    for (const entry of children(der, maybeRevoked)) {
      if (entry.tag !== 0x30) throw new DerError("revoked entry shape");
      const entryFields = children(der, entry);
      if (!entryFields[0] || entryFields[0].tag !== 0x02) {
        throw new DerError("revoked entry serial");
      }
      revoked.push(decodeInteger(der, entryFields[0]));
    }
    cursor += 1;
  }
  const sigAlgNode = top[1]!;
  const sigValueNode = top[2]!;
  if (sigAlgNode.tag !== 0x30 || sigValueNode.tag !== 0x03) {
    throw new DerError("CRL signature shape");
  }
  const sigAlgFields = children(der, sigAlgNode);
  const sigOidNode = sigAlgFields[0];
  const signatureOid = sigOidNode ? decodeOid(der, sigOidNode) : null;
  return {
    issuerDer: rawNode(der, issuerNode),
    thisUpdate,
    nextUpdate,
    revoked,
    tbsDer: rawNode(der, tbs),
    signature: decodeBitString(der, sigValueNode),
    signatureOid,
  };
}

interface OcspSingleResponse {
  serial: bigint;
  status: "good" | "revoked" | "unknown" | "invalid";
  thisUpdate: Date | null;
  nextUpdate: Date | null;
}

interface OcspParsed {
  successful: boolean;
  single: OcspSingleResponse | null;
  tbsDer: Uint8Array;
  signature: Uint8Array;
  signatureOid: string | null;
}

function parseOcspResponse(der: Uint8Array): OcspParsed {
  const root = readNode(der, 0);
  if (root.tag !== 0x30 || root.end !== der.length) {
    throw new DerError("OCSP response shape");
  }
  const top = children(der, root);
  if (top.length < 1 || top[0]!.tag !== 0x0a) throw new DerError("OCSP status");
  const statusValue = decodeInteger(der, top[0]!);
  if (statusValue !== 0n) {
    return {
      successful: false,
      single: null,
      tbsDer: new Uint8Array(),
      signature: new Uint8Array(),
      signatureOid: null,
    };
  }
  if (top.length !== 2 || top[1]!.tag !== 0xa0) throw new DerError("OCSP responseBytes");
  const explicit = children(der, top[1]!);
  if (explicit.length !== 1 || explicit[0]!.tag !== 0x30) {
    throw new DerError("responseBytes shape");
  }
  const responseBytesFields = children(der, explicit[0]!);
  if (responseBytesFields.length !== 2) throw new DerError("responseBytes shape");
  const responseType = decodeOid(der, responseBytesFields[0]!);
  const responseOctets = responseBytesFields[1]!;
  if (responseType !== OID_BASIC_OCSP || responseOctets.tag !== 0x04) {
    throw new DerError("unsupported OCSP response type");
  }
  const basicDer = der.slice(responseOctets.contentStart, responseOctets.end);
  const basicRoot = readNode(basicDer, 0);
  if (basicRoot.tag !== 0x30 || basicRoot.end !== basicDer.length) {
    throw new DerError("BasicOCSPResponse shape");
  }
  const basicFields = children(basicDer, basicRoot);
  if (basicFields.length < 3) throw new DerError("BasicOCSPResponse fields");
  const tbsNode = basicFields[0]!;
  const sigAlgNode = basicFields[1]!;
  const sigValueNode = basicFields[2]!;
  if (
    tbsNode.tag !== 0x30 ||
    sigAlgNode.tag !== 0x30 ||
    sigValueNode.tag !== 0x03
  ) {
    throw new DerError("BasicOCSPResponse field tags");
  }
  const sigAlgFields = children(basicDer, sigAlgNode);
  const signatureOid = sigAlgFields[0]
    ? decodeOid(basicDer, sigAlgFields[0])
    : null;
  const tbsFields = children(basicDer, tbsNode);
  let tIndex = 0;
  // ResponseData: version [0] DEFAULT v1 (often omitted), responderID
  // (byName [1] or byKey [2]), producedAt GeneralizedTime, responses SEQUENCE.
  while (tbsFields[tIndex] !== undefined && tbsFields[tIndex]!.tag !== 0x18) {
    tIndex += 1;
  }
  const producedAtNode = tbsFields[tIndex];
  const responsesNode = tbsFields[tIndex + 1];
  if (!producedAtNode || !responsesNode || responsesNode.tag !== 0x30) {
    throw new DerError("ResponseData fields");
  }
  parseTime(basicDer, producedAtNode);
  const singles = children(basicDer, responsesNode);
  if (singles.length === 0 || singles[0]!.tag !== 0x30) {
    throw new DerError("SingleResponse shape");
  }
  const singleFields = children(basicDer, singles[0]!);
  if (singleFields.length < 3) throw new DerError("SingleResponse fields");
  const certIdNode = singleFields[0]!;
  const certStatusNode = singleFields[1]!;
  const thisUpdateNode = singleFields[2]!;
  if (certIdNode.tag !== 0x30) throw new DerError("CertID shape");
  const certIdFields = children(basicDer, certIdNode);
  if (certIdFields.length !== 4) throw new DerError("CertID fields");
  const serial = decodeInteger(basicDer, certIdFields[3]!);
  let status: OcspSingleResponse["status"];
  if (certStatusNode.tag === 0x80) status = "good";
  else if (certStatusNode.tag === 0xa1) status = "revoked";
  else if (certStatusNode.tag === 0x82) status = "unknown";
  else status = "invalid";
  const thisUpdate = parseTime(basicDer, thisUpdateNode);
  let nextUpdate: Date | null = null;
  const maybeNext = singleFields[3];
  if (maybeNext && maybeNext.tag === 0xa0) {
    const inner = readNode(basicDer, maybeNext.contentStart, maybeNext.end);
    nextUpdate = parseTime(basicDer, inner);
  }
  return {
    successful: true,
    single: { serial, status, thisUpdate, nextUpdate },
    tbsDer: rawNode(basicDer, tbsNode),
    signature: decodeBitString(basicDer, sigValueNode),
    signatureOid,
  };
}

function verifySignature(
  publicKey: KeyObject,
  signature: Uint8Array,
  data: Uint8Array,
  signatureOid: string | null,
  label: string,
): void {
  const keyType = publicKey.asymmetricKeyType;
  if (keyType === "rsa" || keyType === "rsa-pss") {
    const hash = signatureOid ? SIG_HASH_OIDS[signatureOid] : undefined;
    if (!hash) {
      throw new TLSRevocationError(`${label} signature algorithm is missing`);
    }
    if (keyType === "rsa-pss") {
      throw new TLSRevocationError(`${label} signature is invalid`);
    }
    let ok = false;
    try {
      ok = crypto.verify(
        hash,
        Buffer.from(data),
        { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
        Buffer.from(signature),
      );
    } catch {
      throw new TLSRevocationError(`${label} signature is invalid`);
    }
    if (!ok) throw new TLSRevocationError(`${label} signature is invalid`);
    return;
  }
  if (keyType === "ec") {
    const hash = signatureOid ? SIG_HASH_OIDS[signatureOid] : undefined;
    if (!hash) {
      throw new TLSRevocationError(`${label} signature algorithm is missing`);
    }
    let ok = false;
    try {
      ok = crypto.verify(
        hash,
        Buffer.from(data),
        { key: publicKey, dsaEncoding: "der" },
        Buffer.from(signature),
      );
    } catch {
      throw new TLSRevocationError(`${label} signature is invalid`);
    }
    if (!ok) throw new TLSRevocationError(`${label} signature is invalid`);
    return;
  }
  if (keyType === "ed25519" || keyType === "ed448") {
    let ok = false;
    try {
      ok = crypto.verify(
        null,
        Buffer.from(data),
        publicKey,
        Buffer.from(signature),
      );
    } catch {
      throw new TLSRevocationError(`${label} signature is invalid`);
    }
    if (!ok) throw new TLSRevocationError(`${label} signature is invalid`);
    return;
  }
  throw new TLSRevocationError(`${label} key type is not supported`);
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

function derToPem(der: Uint8Array, label: string): string {
  const body = Buffer.from(der).toString("base64").replace(/(.{64})/g, "$1\n");
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

function pemToDer(pem: string, label: string): Uint8Array | null {
  const begin = `-----BEGIN ${label}-----`;
  const end = `-----END ${label}-----`;
  const start = pem.indexOf(begin);
  if (start < 0) return null;
  const stop = pem.indexOf(end, start);
  if (stop < 0) return null;
  const body = pem.slice(start + begin.length, stop).replace(/\s+/g, "");
  if (body.length === 0) return null;
  try {
    return new Uint8Array(Buffer.from(body, "base64"));
  } catch {
    return null;
  }
}

function loadIssuerCerts(certPath: string): CertificateInfo[] {
  let data: Buffer;
  try {
    data = fs.readFileSync(certPath);
  } catch {
    throw new TLSRevocationError("issuer certificate file is unreadable");
  }
  const text = data.toString("latin1");
  const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  const result: CertificateInfo[] = [];
  try {
    if (blocks && blocks.length > 0) {
      for (const block of blocks) {
        const der = pemToDer(block, "CERTIFICATE");
        if (!der) throw new DerError("bad PEM block");
        result.push(parseCertificate(der));
      }
    } else {
      result.push(parseCertificate(new Uint8Array(data)));
    }
  } catch {
    throw new TLSRevocationError("issuer certificate file is invalid");
  }
  if (result.length === 0) {
    throw new TLSRevocationError("issuer certificate file is invalid");
  }
  return result;
}

function loadCrl(crlFile: string): CrlInfo {
  let data: Buffer;
  try {
    data = fs.readFileSync(crlFile);
  } catch {
    throw new TLSRevocationError("CRL file is missing or unreadable");
  }
  if (data.length < 1 || data.length > MAX_CRL_BYTES) {
    throw new TLSRevocationError("CRL file is missing or unreadable");
  }
  let der: Uint8Array | null = pemToDer(data.toString("latin1"), "X509 CRL");
  if (der === null) der = new Uint8Array(data);
  try {
    return parseCrl(der);
  } catch {
    throw new TLSRevocationError("CRL is malformed");
  }
}

export function buildOcspRequest(cert: CertificateInfo, issuer: CertificateInfo): Uint8Array {
  const nameHash = crypto
    .createHash("sha256")
    .update(Buffer.from(issuer.subjectDer))
    .digest();
  const keyHash = crypto
    .createHash("sha256")
    .update(Buffer.from(issuer.keyBytes))
    .digest();
  const sha256AlgId = encodeSequence(
    encodeOid("2.16.840.1.101.3.4.2.1"),
    encodeTlvNull(),
  );
  const certId = encodeSequence(
    sha256AlgId,
    encodeOctetString(new Uint8Array(nameHash)),
    encodeOctetString(new Uint8Array(keyHash)),
    encodeInteger(cert.serial),
  );
  return encodeSequence(
    encodeSequence(encodeSequence(encodeSequence(certId))),
  );
}

function encodeTlvNull(): Uint8Array {
  return Uint8Array.of(0x05, 0x00);
}

// ---------------------------------------------------------------------------
// OCSP HTTP POST (async, in-process)
// ---------------------------------------------------------------------------

function decodeChunkedBody(raw: Buffer): Buffer {
  const parts: Buffer[] = [];
  let pos = 0;
  for (;;) {
    const end = raw.indexOf("\r\n", pos);
    if (end < 0) throw new TLSRevocationError("OCSP HTTP response is malformed");
    const token = (raw.subarray(pos, end).toString("latin1").split(";")[0] ?? "").trim();
    if (!/^[0-9a-fA-F]+$/.test(token)) {
      throw new TLSRevocationError("OCSP HTTP response is malformed");
    }
    const size = Number.parseInt(token, 16);
    pos = end + 2;
    if (size === 0) break;
    if (pos + size + 2 > raw.length) {
      throw new TLSRevocationError("OCSP HTTP response is malformed");
    }
    parts.push(raw.subarray(pos, pos + size));
    pos += size;
    if (raw[pos] !== 0x0d || raw[pos + 1] !== 0x0a) {
      throw new TLSRevocationError("OCSP HTTP response is malformed");
    }
    pos += 2;
  }
  return Buffer.concat(parts);
}

function parseOcspHttpResponse(raw: Buffer, maxBytes: number): Uint8Array {
  const separator = raw.indexOf("\r\n\r\n");
  if (separator < 0) {
    throw new TLSRevocationError("OCSP HTTP response is malformed");
  }
  const head = raw.subarray(0, separator).toString("latin1");
  const lines = head.split("\r\n");
  const statusParts = (lines[0] ?? "").split(" ");
  if (statusParts.length < 2 || statusParts[1] !== "200") {
    throw new TLSRevocationError("OCSP HTTP status is not 200");
  }
  const chunked = lines.slice(1).some((line) => {
    const colon = line.indexOf(":");
    if (colon < 0 || line.slice(0, colon).trim().toLowerCase() !== "transfer-encoding") {
      return false;
    }
    return line
      .slice(colon + 1)
      .toLowerCase()
      .split(",")
      .map((part) => part.trim())
      .includes("chunked");
  });
  let payload = raw.subarray(separator + 4);
  if (chunked) payload = decodeChunkedBody(payload);
  if (payload.length < 1 || payload.length > maxBytes) {
    throw new TLSRevocationError("OCSP response is empty or too large");
  }
  return new Uint8Array(payload);
}

export async function httpPostOcsp(
  url: string,
  body: Uint8Array,
  timeoutSec: number,
  maxBytes: number,
): Promise<Uint8Array> {
  const parsed = new URL(url);
  const host = parsed.hostname;
  const connectHost =
    host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  const isHttps = parsed.protocol === "https:";
  const port = parsed.port ? Number(parsed.port) : isHttps ? 443 : 80;
  const target = `${parsed.pathname || "/"}${parsed.search}`;
  const deadline = Date.now() + Math.round(timeoutSec * 1000);
  const remaining = () => {
    const left = deadline - Date.now();
    if (left <= 0) throw new TLSRevocationError("OCSP deadline exceeded");
    return left;
  };
  const head = Buffer.from(
    `POST ${target} HTTP/1.1\r\n` +
      `Host: ${host}\r\n` +
      `Content-Type: application/ocsp-request\r\n` +
      `Content-Length: ${body.length}\r\n` +
      `Connection: close\r\n\r\n`,
    "ascii",
  );
  const request = Buffer.concat([head, Buffer.from(body)]);
  return await new Promise<Uint8Array>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    let timer: NodeJS.Timeout | null = null;
    let socket: net.Socket | tls.TLSSocket;
    const fail = (error: TLSRevocationError) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      socket?.destroy();
      reject(error);
    };
    const finish = () => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      let payload: Uint8Array;
      try {
        payload = parseOcspHttpResponse(Buffer.concat(chunks), maxBytes);
      } catch (error) {
        reject(
          error instanceof TLSRevocationError
            ? error
            : new TLSRevocationError("OCSP request failed"),
        );
        return;
      }
      resolve(payload);
    };
    const createConnection = isHttps
      ? () =>
          tls.connect({
            host: connectHost,
            port,
            servername: net.isIP(connectHost) ? undefined : connectHost,
            rejectUnauthorized: true,
          })
      : () => net.connect({ host: connectHost, port });
    try {
      socket = createConnection();
    } catch {
      reject(new TLSRevocationError("OCSP request failed"));
      return;
    }
    const armTimer = () => {
      if (timer) clearTimeout(timer);
      let left: number;
      try {
        left = remaining();
      } catch (error) {
        fail(error as TLSRevocationError);
        return;
      }
      timer = setTimeout(() => {
        fail(new TLSRevocationError("OCSP request failed"));
      }, left);
    };
    // Apply the timeout from the moment the socket exists, so a peer that
    // accepts TCP but stalls the TLS handshake is still bounded.
    armTimer();
    socket.once(isHttps ? "secureConnect" : "connect", () => {
      armTimer();
      socket.write(request, (error) => {
        if (error) fail(new TLSRevocationError("OCSP request failed"));
      });
    });
    socket.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes + 16_384) {
        fail(new TLSRevocationError("OCSP HTTP response is too large"));
        return;
      }
      chunks.push(chunk);
      try {
        armTimer();
      } catch {
        /* handled in armTimer */
      }
    });
    socket.once("end", finish);
    socket.once("close", () => {
      if (!settled && chunks.length > 0) finish();
    });
    socket.on("error", () => {
      fail(new TLSRevocationError("OCSP request failed"));
    });
  });
}

/** Synchronous wrapper used by `checkPeerCertificate`: posts in a helper process. */
export function httpPostOcspSync(
  url: string,
  body: Uint8Array,
  timeoutSec: number,
  maxBytes: number,
): Uint8Array {
  const helper = fileURLToPath(import.meta.url);
  const completed = spawnSync(process.execPath, [helper], {
    input: JSON.stringify({
      url,
      body: Buffer.from(body).toString("base64"),
      timeout: timeoutSec,
      max_bytes: maxBytes,
    }),
    encoding: "utf8",
    timeout: Math.round((timeoutSec + 5) * 1000),
    maxBuffer: maxBytes + 65_536,
  });
  if (completed.error || typeof completed.stdout !== "string") {
    throw new TLSRevocationError("OCSP request failed");
  }
  const text = completed.stdout.trim();
  let output: { ok?: boolean; body?: string; error?: string };
  try {
    output = JSON.parse(text);
  } catch {
    throw new TLSRevocationError("OCSP request failed");
  }
  if (output.ok === true && typeof output.body === "string") {
    return new Uint8Array(Buffer.from(output.body, "base64"));
  }
  throw new TLSRevocationError(
    typeof output.error === "string" ? output.error : "OCSP request failed",
  );
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

export interface TLSRevocationPolicyInit {
  crl_file?: unknown;
  issuer_cert_file?: unknown;
  ocsp_url?: unknown;
  ocsp_timeout?: unknown;
  max_ocsp_response_bytes?: unknown;
  clock?: unknown;
}

export type PolicyClock = () => Date;

export class TLSRevocationPolicy {
  readonly #crlFile: string;
  readonly #issuerCertPath: string;
  readonly #issuerCerts: CertificateInfo[];
  readonly #ocspUrl: string | null;
  readonly #ocspTimeout: number;
  readonly #maxOcspBytes: number;
  readonly #clock: PolicyClock | null;

  constructor(init: TLSRevocationPolicyInit) {
    this.#crlFile = requirePath(init.crl_file, "crl_file");
    const issuerPath = requirePath(init.issuer_cert_file, "issuer_cert_file");
    this.#issuerCertPath = issuerPath;
    this.#issuerCerts = loadIssuerCerts(issuerPath);
    this.#ocspUrl =
      init.ocsp_url === undefined || init.ocsp_url === null
        ? null
        : requireOcspUrl(init.ocsp_url);
    this.#ocspTimeout = requireTimeout(
      init.ocsp_timeout === undefined ? 2.0 : init.ocsp_timeout,
      "ocsp_timeout",
    );
    this.#maxOcspBytes = requireSize(
      init.max_ocsp_response_bytes === undefined
        ? MAX_OCSP_RESPONSE_BYTES
        : init.max_ocsp_response_bytes,
      "max_ocsp_response_bytes",
      MAX_OCSP_RESPONSE_BYTES,
    );
    const clock = init.clock === undefined || init.clock === null ? null : init.clock;
    if (clock !== null && typeof clock !== "function") {
      throw new TLSRevocationError("clock must be callable");
    }
    this.#clock = clock as PolicyClock | null;
  }

  static forCaFile(
    caFile: unknown,
    options: {
      ocsp_url?: unknown;
      ocsp_timeout?: unknown;
      max_ocsp_response_bytes?: unknown;
      clock?: unknown;
    } = {},
  ): TLSRevocationPolicy {
    const caPath = requirePath(caFile, "ca_file");
    return new TLSRevocationPolicy({
      crl_file: `${caPath}.crl`,
      issuer_cert_file: caPath,
      ocsp_url: options.ocsp_url,
      ocsp_timeout: options.ocsp_timeout,
      max_ocsp_response_bytes: options.max_ocsp_response_bytes,
      clock: options.clock,
    });
  }

  #now(): Date {
    if (this.#clock === null) return new Date();
    const value = this.#clock();
    if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
      throw new TLSRevocationError("clock returned a non-datetime value");
    }
    return value;
  }

  #checkFreshness(
    thisUpdate: Date,
    nextUpdate: Date | null,
    now: Date,
    label: string,
  ): void {
    const skew = now.getTime() + MAX_CLOCK_SKEW_SECONDS * 1000;
    if (thisUpdate.getTime() > skew) {
      throw new TLSRevocationError(`${label} is not yet valid`);
    }
    if (nextUpdate === null) {
      throw new TLSRevocationError(`${label} has no next-update time`);
    }
    if (nextUpdate.getTime() < now.getTime()) {
      throw new TLSRevocationError(`${label} is stale`);
    }
  }

  #checkCrl(cert: CertificateInfo, issuerCerts: CertificateInfo[], now: Date): void {
    const crl = loadCrl(this.#crlFile);
    if (!bytesEqual(crl.issuerDer, cert.issuerDer)) {
      throw new TLSRevocationError("CRL issuer does not match peer certificate");
    }
    let signerFound = false;
    for (const issuer of issuerCerts) {
      if (!bytesEqual(issuer.subjectDer, crl.issuerDer)) continue;
      try {
        verifySignature(
          issuer.publicKey,
          crl.signature,
          crl.tbsDer,
          crl.signatureOid,
          "CRL",
        );
        signerFound = true;
        break;
      } catch (error) {
        if (!(error instanceof TLSRevocationError)) throw error;
      }
    }
    if (!signerFound) {
      throw new TLSRevocationError("CRL signature or issuer is invalid");
    }
    this.#checkFreshness(crl.thisUpdate, crl.nextUpdate, now, "CRL");
    if (crl.revoked.some((serial) => serial === cert.serial)) {
      throw new TLSRevocationError("peer certificate is revoked");
    }
  }

  #checkOcspParsed(
    cert: CertificateInfo,
    issuerCerts: CertificateInfo[],
    now: Date,
    der: Uint8Array,
  ): void {
    let parsed: OcspParsed;
    try {
      parsed = parseOcspResponse(der);
    } catch {
      throw new TLSRevocationError("OCSP response is malformed");
    }
    if (!parsed.successful) {
      throw new TLSRevocationError("OCSP response is not successful");
    }
    const single = parsed.single;
    if (single === null) {
      throw new TLSRevocationError("OCSP response is malformed");
    }
    if (single.serial !== cert.serial) {
      throw new TLSRevocationError("OCSP response serial does not match");
    }
    if (single.thisUpdate === null) {
      throw new TLSRevocationError("OCSP response has no validity window");
    }
    this.#checkFreshness(
      single.thisUpdate,
      single.nextUpdate,
      now,
      "OCSP response",
    );
    let verified = false;
    for (const issuer of issuerCerts) {
      if (!bytesEqual(issuer.subjectDer, cert.issuerDer)) continue;
      try {
        verifySignature(
          issuer.publicKey,
          parsed.signature,
          parsed.tbsDer,
          parsed.signatureOid,
          "OCSP responder",
        );
      } catch (error) {
        if (!(error instanceof TLSRevocationError)) throw error;
        continue;
      }
      verified = true;
      break;
    }
    if (!verified) {
      throw new TLSRevocationError("OCSP responder signature is invalid");
    }
    if (single.status === "good") return;
    if (single.status === "revoked") {
      throw new TLSRevocationError("peer certificate is revoked");
    }
    if (single.status === "unknown") {
      throw new TLSRevocationError("OCSP certificate status is unknown");
    }
    throw new TLSRevocationError("OCSP certificate status is invalid");
  }

  #ocspRequest(cert: CertificateInfo, issuerCerts: CertificateInfo[]): Uint8Array {
    for (const issuer of issuerCerts) {
      if (!bytesEqual(issuer.subjectDer, cert.issuerDer)) continue;
      return buildOcspRequest(cert, issuer);
    }
    throw new TLSRevocationError("no trusted issuer for OCSP request");
  }

  #budget(timeout: number | null | undefined): number {
    return timeout === undefined || timeout === null
      ? this.#ocspTimeout
      : Math.min(this.#ocspTimeout, timeout);
  }

  #validateTimeout(timeout: unknown): void {
    if (
      timeout !== undefined &&
      timeout !== null &&
      (typeof timeout !== "number" || !Number.isFinite(timeout) || timeout <= 0)
    ) {
      throw new TLSRevocationError("revocation deadline must be positive and finite");
    }
  }

  #prepare(
    derCert: unknown,
    timeout: unknown,
  ): { cert: CertificateInfo; issuerCerts: CertificateInfo[]; now: Date } {
    this.#validateTimeout(timeout);
    if (
      !(derCert instanceof Uint8Array) ||
      derCert.length < 1 ||
      derCert.length > MAX_CERT_BYTES
    ) {
      throw new TLSRevocationError("peer certificate is missing or too large");
    }
    let cert: CertificateInfo;
    try {
      cert = parseCertificate(derCert);
    } catch {
      throw new TLSRevocationError("peer certificate is malformed");
    }
    const issuerCerts = this.#issuerCerts.filter((candidate) =>
      bytesEqual(candidate.subjectDer, cert.issuerDer),
    );
    if (issuerCerts.length === 0) {
      throw new TLSRevocationError("no trusted issuer for peer certificate");
    }
    return { cert, issuerCerts, now: this.#now() };
  }

  checkPeerCertificate(
    derCert: unknown,
    options: { timeout?: number | null } = {},
  ): void {
    const { cert, issuerCerts, now } = this.#prepare(derCert, options.timeout);
    this.#checkCrl(cert, issuerCerts, now);
    if (this.#ocspUrl !== null) {
      const body = this.#ocspRequest(cert, issuerCerts);
      const der = httpPostOcspSync(
        this.#ocspUrl,
        body,
        this.#budget(options.timeout),
        this.#maxOcspBytes,
      );
      this.#checkOcspParsed(cert, issuerCerts, now, der);
    }
  }

  async checkPeerCertificateAsync(
    derCert: unknown,
    options: { timeout?: number | null } = {},
  ): Promise<void> {
    const { cert, issuerCerts, now } = this.#prepare(derCert, options.timeout);
    this.#checkCrl(cert, issuerCerts, now);
    if (this.#ocspUrl !== null) {
      const body = this.#ocspRequest(cert, issuerCerts);
      const der = await httpPostOcsp(
        this.#ocspUrl,
        body,
        this.#budget(options.timeout),
        this.#maxOcspBytes,
      );
      this.#checkOcspParsed(cert, issuerCerts, now, der);
    }
  }

  /**
   * Serialisable description of this policy for the child-process bridge used
   * by synchronous TLS callers. `now_ms` is the policy clock evaluated once at
   * call time so the helper sees the same instant as its parent.
   */
  bridgeConfig(): {
    crl_file: string;
    issuer_cert_file: string;
    ocsp_url: string | null;
    ocsp_timeout: number;
    max_ocsp_response_bytes: number;
    now_ms: number;
  } {
    let nowMs: number;
    try {
      nowMs = this.#now().getTime();
    } catch {
      // Re-run to surface the same error the direct path would raise.
      nowMs = this.#now().getTime();
    }
    return {
      crl_file: this.#crlFile,
      issuer_cert_file: this.#issuerCertPath,
      ocsp_url: this.#ocspUrl,
      ocsp_timeout: this.#ocspTimeout,
      max_ocsp_response_bytes: this.#maxOcspBytes,
      now_ms: nowMs,
    };
  }
}

export { derToPem };

// Helper entry point for the synchronous OCSP POST path.
if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const input = fs.readFileSync(0, "utf8");
  const job = JSON.parse(input) as {
    url: string;
    body: string;
    timeout: number;
    max_bytes: number;
  };
  httpPostOcsp(
    job.url,
    new Uint8Array(Buffer.from(job.body, "base64")),
    job.timeout,
    job.max_bytes,
  ).then(
    (response) => {
      process.stdout.write(
        JSON.stringify({ ok: true, body: Buffer.from(response).toString("base64") }),
      );
    },
    (error: unknown) => {
      const message =
        error instanceof TLSRevocationError ? error.message : "OCSP request failed";
      process.stdout.write(JSON.stringify({ ok: false, error: message }));
    },
  );
}
