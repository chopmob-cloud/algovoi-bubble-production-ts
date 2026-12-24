// SPDX-License-Identifier: Apache-2.0
// Port of key_store.py (algovoi-bubble-production 0.1.0).
//
// Owner-only hybrid key seed store for reference deployment launchers.

import * as fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { bytesToHex, hexToBytes } from "./core/bytes.js";
import { HybridKeyPair } from "./production_common.js";

export const SCHEMA = "bubble-production-key-v1";
export const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export class KeyStoreError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KeyStoreError";
  }
}

// Python's Path.resolve() resolves every existing path component even when
// the final component does not exist yet; realpathSync alone would fall back
// to the unresolved path and miss a symlinked parent directory.
function realResolve(target: string): string {
  let current = path.resolve(target);
  const tail: string[] = [];
  for (;;) {
    try {
      const real = fs.realpathSync(current);
      return tail.length === 0 ? real : path.join(real, ...tail.reverse());
    } catch {
      const parent = path.dirname(current);
      if (parent === current) return path.resolve(target);
      tail.push(path.basename(current));
      current = parent;
    }
  }
}

function isInsideProject(target: string): boolean {
  const resolved = realResolve(target);
  const roots = new Set([PROJECT_ROOT, realResolve(process.cwd())]);
  for (const root of roots) {
    const rel = path.relative(root, resolved);
    const parentTraversal = rel === ".." || rel.startsWith(".." + path.sep);
    if (rel === "" || (!parentTraversal && !path.isAbsolute(rel))) {
      return true;
    }
  }
  return false;
}

function isSymlink(target: string): boolean {
  try {
    return fs.lstatSync(target).isSymbolicLink();
  } catch {
    return false;
  }
}

function exists(target: string): boolean {
  try {
    fs.lstatSync(target);
    return true;
  } catch {
    return false;
  }
}

export function keyRepr(_keypair: HybridKeyPair): string {
  return "<hybrid key pair: private material hidden>";
}

export function saveHybridKeypair(keypair: unknown, filePath: string): void {
  if (!(keypair instanceof HybridKeyPair)) {
    throw new KeyStoreError("keypair must be a HybridKeyPair");
  }
  const target = path.resolve(filePath);
  if (isSymlink(target) || isInsideProject(target)) {
    throw new KeyStoreError("key file must be outside the project tree and not a symlink");
  }
  if (exists(target)) {
    throw new KeyStoreError("refusing to overwrite existing key file");
  }
  const payload = {
    classical_seed: bytesToHex(keypair.classicalKey.privateBytesRaw()),
    pqc_seed: bytesToHex(keypair.pqcKey.privateBytesRaw()),
    schema: SCHEMA,
  };
  const data = Buffer.from(JSON.stringify(payload) + "\n", "utf8");
  let fd: number;
  try {
    fd = fs.openSync(
      target,
      fs.constants.O_WRONLY |
        fs.constants.O_CREAT |
        fs.constants.O_EXCL |
        (fs.constants.O_NOFOLLOW ?? 0),
      0o600,
    );
  } catch {
    throw new KeyStoreError("cannot create owner-only key file");
  }
  try {
    let offset = 0;
    while (offset < data.length) {
      const written = fs.writeSync(fd, data, offset, data.length - offset);
      if (written <= 0) {
        throw new KeyStoreError("short key file write");
      }
      offset += written;
    }
    fs.fsyncSync(fd);
  } catch (error) {
    if (error instanceof KeyStoreError) throw error;
    throw new KeyStoreError("cannot write key file");
  } finally {
    fs.closeSync(fd);
  }
}

export function loadHybridKeypair(filePath: string): HybridKeyPair {
  const target = path.resolve(filePath);
  if (isSymlink(target) || isInsideProject(target)) {
    throw new KeyStoreError("key file must be outside the project tree and not a symlink");
  }
  let fd: number;
  try {
    fd = fs.openSync(
      target,
      fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0),
    );
  } catch {
    throw new KeyStoreError("key file is missing or unsafe");
  }
  let raw: Buffer;
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1) {
      throw new KeyStoreError("key file must be a regular single-link file");
    }
    if (process.platform !== "win32" && (stat.mode & 0o077) !== 0) {
      throw new KeyStoreError("key file must be owner-only (0600)");
    }
    const chunks: Buffer[] = [];
    let total = 0;
    const buffer = Buffer.alloc(65536);
    for (;;) {
      const read = fs.readSync(fd, buffer, 0, buffer.length, null);
      if (read <= 0) break;
      total += read;
      if (total > 65536) {
        throw new KeyStoreError("key file is too large");
      }
      chunks.push(Buffer.from(buffer.subarray(0, read)));
    }
    raw = Buffer.concat(chunks);
  } catch (error) {
    if (error instanceof KeyStoreError) throw error;
    throw new KeyStoreError("key file is unreadable or malformed");
  } finally {
    fs.closeSync(fd);
  }
  let data: unknown;
  try {
    data = JSON.parse(raw.toString("utf8"));
  } catch {
    throw new KeyStoreError("key file is unreadable or malformed");
  }
  if (
    typeof data !== "object" ||
    data === null ||
    Array.isArray(data) ||
    Object.keys(data).length !== 3 ||
    !("schema" in data) ||
    !("classical_seed" in data) ||
    !("pqc_seed" in data)
  ) {
    throw new KeyStoreError("key file has unexpected fields");
  }
  const record = data as { schema?: unknown; classical_seed?: unknown; pqc_seed?: unknown };
  if (record.schema !== SCHEMA) {
    throw new KeyStoreError("key file schema is not supported");
  }
  let classical: Uint8Array;
  let pqc: Uint8Array;
  try {
    if (typeof record.classical_seed !== "string" || typeof record.pqc_seed !== "string") {
      throw new Error("hex is not a string");
    }
    classical = hexToBytes(record.classical_seed);
    pqc = hexToBytes(record.pqc_seed);
  } catch {
    throw new KeyStoreError("key seeds must be hex");
  }
  if (classical.length !== 32 || pqc.length !== 32) {
    throw new KeyStoreError("key seeds must be 32 bytes each");
  }
  return HybridKeyPair.fromPrivateSeeds(classical, pqc);
}
