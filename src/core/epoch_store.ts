// SPDX-License-Identifier: Apache-2.0
// Port of epoch_store.py (frozen Bubble v1.0.0 commit 84a9320).
//
// Encrypted at-rest era key store: AES-256-GCM per-era keys with the era as
// AAD, tombstoned destruction with a two-phase pending index, and a store
// lock serialising cooperating threads and processes.

import * as fs from "node:fs";
import * as path from "node:path";
import { gcm } from "@noble/ciphers/aes.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, uint64be } from "./bytes.js";

export class StoreError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StoreError";
  }
}

const LOCK_NAME = ".epoch-store.lock";
const INDEX_NAME = "index.json";
const SUBTLE_DELAY_MS = 25;

function sleepSync(ms: number): void {
  const shared = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(shared, 0, 0, ms);
}

function errCode(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException)?.code;
}

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function bytesAreLike(value: unknown): value is Uint8Array {
  return value instanceof Uint8Array;
}

let lockDepth = new Map<string, number>();

function lockKey(root: string): string {
  const resolved = path.resolve(root);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function processAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

function acquireLockFile(lockPath: string, root: string): number {
  const deadline = Date.now() + 60_000;
  for (;;) {
    let fd: number;
    try {
      fd = fs.openSync(
        lockPath,
        fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL,
        0o600,
      );
      try {
        writeAllSync(fd, Buffer.from(`${process.pid}\n`, "utf8"));
      } catch {
        // The lock is still held by an open descriptor; a reader that cannot
        // parse a pid treats a fresh lock as busy.
      }
      return fd;
    } catch (error) {
      if (errCode(error) !== "EEXIST") {
        if (errCode(error) === "ELOOP" || errCode(error) === "ENOTDIR") {
          throw new StoreError("store root must not be a symlink");
        }
        throw new StoreError("cannot open store lock");
      }
    }
    // Lock exists: check whether its owner is still alive before waiting.
    try {
      const content = fs.readFileSync(lockPath, "utf8").trim();
      const pid = Number.parseInt(content, 10);
      if (content.length > 0 && processAlive(pid)) {
        // Live holder (could also be this process on a re-entrant path that
        // was not tracked: treat as busy).
      } else if (content.length === 0) {
        // Fresh lock whose pid line has not landed yet: only treat as stale
        // after several seconds.
        const stat = fs.statSync(lockPath);
        if (Date.now() - stat.mtimeMs > 5_000) {
          try {
            fs.unlinkSync(lockPath);
          } catch {
            // somebody else cleaned it up
          }
        }
      } else {
        try {
          fs.unlinkSync(lockPath);
        } catch {
          // somebody else cleaned it up
        }
      }
    } catch (error) {
      if (errCode(error) === "ENOENT") continue;
    }
    if (Date.now() > deadline) {
      throw new StoreError("cannot lock store");
    }
    sleepSync(SUBTLE_DELAY_MS);
    void root;
  }
}

function releaseLockFile(lockPath: string, fd: number): void {
  try {
    fs.closeSync(fd);
  } finally {
    try {
      fs.unlinkSync(lockPath);
    } catch {
      // best effort
    }
  }
}

export function withStoreLock<T>(root: string, fn: () => T): T {
  const key = lockKey(root);
  const depth = lockDepth.get(key) ?? 0;
  if (depth > 0) {
    lockDepth.set(key, depth + 1);
    try {
      return fn();
    } finally {
      lockDepth.set(key, depth);
    }
  }
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(root);
  } catch (error) {
    throw new StoreError(error instanceof Error ? error.message : "cannot stat store root");
  }
  if (stat.isSymbolicLink()) throw new StoreError("store root must not be a symlink");
  const lockPath = path.join(root, LOCK_NAME);
  const fd = acquireLockFile(lockPath, root);
  lockDepth.set(key, 1);
  try {
    return fn();
  } finally {
    lockDepth.delete(key);
    releaseLockFile(lockPath, fd);
  }
}

function checkVaultKey(vaultKey: unknown): Uint8Array {
  if (!bytesAreLike(vaultKey) || vaultKey.length !== 32) {
    throw new StoreError("vault_key must be exactly 32 bytes");
  }
  return vaultKey;
}

function pendingProof(vaultKey: Uint8Array, era: number): string {
  const msg = concatBytes(
    Buffer.from("epoch-store-pending-v1:", "ascii"),
    uint64be(era),
  );
  return bytesToHex(hmac(sha256, vaultKey, msg));
}

function constantTimeStringEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function pathExists(filePath: string): boolean {
  try {
    fs.lstatSync(filePath);
    return true;
  } catch {
    return false;
  }
}

function writeAllSync(fd: number, data: Uint8Array): void {
  let offset = 0;
  const buffer = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  while (offset < buffer.length) {
    const written = fs.writeSync(fd, buffer, offset, buffer.length - offset, offset);
    if (!Number.isInteger(written) || written <= 0) {
      throw new StoreError("short write to store file");
    }
    offset += written;
  }
}

function readAllFromFd(fd: number): Buffer {
  const chunks: Buffer[] = [];
  const chunk = Buffer.allocUnsafe(65536);
  for (;;) {
    const n = fs.readSync(fd, chunk, 0, chunk.length, null);
    if (n === 0) break;
    chunks.push(Buffer.from(chunk.subarray(0, n)));
  }
  return Buffer.concat(chunks);
}

export interface RegularFileHandle {
  fd: number;
  stat: fs.Stats;
}

// Open a path as a regular file without following symlinks, verifying the
// inode did not change between lstat and open.
export function openRegularFile(filePath: string, flags: number): RegularFileHandle {
  let lst: fs.Stats;
  try {
    lst = fs.lstatSync(filePath);
  } catch (error) {
    if (errCode(error) === "ENOENT") {
      const notFound = new Error("not found");
      (notFound as NodeJS.ErrnoException).code = "ENOENT";
      throw notFound;
    }
    throw new StoreError("cannot stat era file");
  }
  if (!lst.isFile()) {
    throw new StoreError("era path must be a regular file");
  }
  const noFollow = (fs.constants as unknown as Record<string, number>).O_NOFOLLOW ?? 0;
  const finalFlags = flags | noFollow;
  let fd: number;
  try {
    fd = fs.openSync(filePath, finalFlags, 0o600);
  } catch (error) {
    if (errCode(error) === "ENOENT") throw error;
    throw new StoreError("cannot open era file");
  }
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) throw new StoreError("era path must be a regular file");
    if (fst.dev !== lst.dev || fst.ino !== lst.ino) {
      throw new StoreError("era path changed while opening");
    }
    return { fd, stat: fst };
  } catch (error) {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore
    }
    throw error;
  }
}

function atomicWrite(filePath: string, data: Uint8Array): void {
  const root = path.dirname(filePath) || ".";
  let tmp = "";
  let fd = -1;
  for (let attempt = 0; attempt < 128; attempt++) {
    tmp = path.join(root, `.tmp-${bytesToHex(randomBytes(8))}`);
    try {
      fd = fs.openSync(
        tmp,
        fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL,
        0o600,
      );
      break;
    } catch (error) {
      if (errCode(error) === "EEXIST") continue;
      throw error;
    }
  }
  if (fd < 0) throw new Error("cannot create temporary file");
  try {
    writeAllSync(fd, data);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = -1;
    try {
      fs.chmodSync(tmp, 0o600);
    } catch {
      // best effort
    }
    fs.renameSync(tmp, filePath);
    try {
      const dirFd = fs.openSync(root, fs.constants.O_RDONLY);
      try {
        fs.fsyncSync(dirFd);
      } finally {
        fs.closeSync(dirFd);
      }
    } catch {
      // directory fsync is best effort (Windows)
    }
  } catch (error) {
    if (fd >= 0) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      fs.unlinkSync(tmp);
    } catch {
      // ignore
    }
    throw error;
  }
}

function readIndexFile(indexPath: string): {
  destroyed: Set<number>;
  pending: Set<number>;
  pendingProofs: Map<number, string>;
} {
  let text: string;
  try {
    text = fs.readFileSync(indexPath, "utf8");
  } catch (error) {
    if (errCode(error) === "ENOENT") {
      return { destroyed: new Set(), pending: new Set(), pendingProofs: new Map() };
    }
    throw new StoreError("Failed to load index");
  }
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new StoreError("Failed to load index");
  }
  if (typeof data !== "object" || data === null || Array.isArray(data)) {
    throw new StoreError("Failed to load index");
  }
  const record = data as Record<string, unknown>;
  let destroyedRaw: unknown = record.destroyed ?? [];
  let pendingRaw: unknown = record.pending ?? [];
  let proofsRaw: unknown = record.pending_proofs ?? {};
  if (!Array.isArray(destroyedRaw) || !Array.isArray(pendingRaw)) {
    throw new StoreError("Failed to load index");
  }
  if (
    typeof proofsRaw !== "object" ||
    proofsRaw === null ||
    Array.isArray(proofsRaw)
  ) {
    throw new StoreError("Failed to load index");
  }
  const destroyed = new Set<number>();
  for (const era of destroyedRaw) {
    if (!isInt(era)) throw new StoreError("Failed to load index");
    destroyed.add(era);
  }
  const pending = new Set<number>();
  for (const era of pendingRaw) {
    if (!isInt(era)) throw new StoreError("Failed to load index");
    pending.add(era);
  }
  const pendingProofs = new Map<number, string>();
  for (const [key, value] of Object.entries(proofsRaw as Record<string, unknown>)) {
    if (typeof value !== "string") continue;
    if (!/^[0-9]+$/.test(key)) throw new StoreError("Failed to load index");
    const era = Number(key);
    if (!Number.isSafeInteger(era)) throw new StoreError("Failed to load index");
    if (pending.has(era)) pendingProofs.set(era, value);
  }
  return { destroyed, pending, pendingProofs };
}

export class EpochStore {
  readonly root: string;
  readonly window: number;
  private readonly indexPath: string;
  private destroyed = new Set<number>();
  private pending = new Set<number>();
  private pendingProofs = new Map<number, string>();

  constructor(root: string, window: number) {
    if (typeof root !== "string" || root.length === 0) {
      throw new StoreError("root must be a non-empty path");
    }
    if (!isInt(window) || window < 1) throw new StoreError("window must be >= 1");
    if (isSymlink(root)) throw new StoreError("store root must not be a symlink");
    fs.mkdirSync(root, { recursive: true, mode: 0o700 });
    if (isSymlink(root)) throw new StoreError("store root must not be a symlink");
    try {
      fs.chmodSync(root, 0o700);
    } catch {
      // chmod is a no-op on some platforms
    }
    this.root = root;
    this.window = window;
    this.indexPath = path.join(root, INDEX_NAME);
    this.loadIndex();
  }

  private loadIndex(): void {
    const loaded = readIndexFile(this.indexPath);
    this.destroyed = loaded.destroyed;
    this.pending = loaded.pending;
    this.pendingProofs = loaded.pendingProofs;
  }

  private saveIndex(): void {
    const destroyed = Array.from(this.destroyed).sort((a, b) => a - b);
    const pending = Array.from(this.pending).sort((a, b) => a - b);
    const pendingProofs: Record<string, string> = {};
    for (const era of pending) {
      const proof = this.pendingProofs.get(era);
      if (proof !== undefined) pendingProofs[String(era)] = proof;
    }
    const payload = { destroyed, pending, pending_proofs: pendingProofs };
    try {
      atomicWrite(this.indexPath, Buffer.from(JSON.stringify(payload), "utf8"));
    } catch (error) {
      if (error instanceof StoreError) throw error;
      throw new StoreError("Failed to save index");
    }
  }

  private eraPath(era: number): string {
    return path.join(this.root, String(era).padStart(12, "0"));
  }

  private ensureValidEra(era: unknown): number {
    if (!isInt(era) || era <= 0) throw new StoreError("era must be a positive integer");
    if (era >= 2 ** 64 || !Number.isSafeInteger(era)) {
      throw new StoreError("era must fit in an unsigned 64-bit integer");
    }
    return era;
  }

  eras(): number[] {
    return withStoreLock(this.root, () => {
      this.loadIndex();
      return this.erasLocked();
    });
  }

  private erasLocked(): number[] {
    const eras: number[] = [];
    for (const name of fs.readdirSync(this.root)) {
      if (name === INDEX_NAME) continue;
      if (name.length < 12 || name.length > 20) continue;
      if (!/^[0-9]+$/.test(name)) continue;
      const era = Number(name);
      if (!Number.isSafeInteger(era)) continue;
      if (era <= 0 || era >= 2 ** 64) continue;
      if (name !== String(era).padStart(12, "0")) continue;
      if (!this.destroyed.has(era) && !this.pending.has(era)) eras.push(era);
    }
    return eras.sort((a, b) => a - b);
  }

  put(era: number, key: Uint8Array, options: { vault_key: Uint8Array }): void {
    const eraNum = this.ensureValidEra(era);
    const vaultKey = checkVaultKey(options.vault_key);
    if (!bytesAreLike(key) || key.length !== 32) {
      throw new StoreError("key must be exactly 32 bytes");
    }
    withStoreLock(this.root, () => {
      this.loadIndex();
      this.putLocked(eraNum, key, vaultKey);
    });
  }

  private putLocked(era: number, key: Uint8Array, vaultKey: Uint8Array): void {
    if (this.destroyed.has(era) || this.pending.has(era)) {
      throw new StoreError("cannot resurrect a destroyed or pending-destroy era");
    }
    const filePath = this.eraPath(era);
    if (pathExists(filePath)) {
      throw new StoreError("era already stored");
    }
    const nonce = randomBytes(12);
    const aad = uint64be(era);
    const ciphertext = gcm(vaultKey, nonce, aad).encrypt(key);
    const data = concatBytes(nonce, ciphertext);
    try {
      atomicWrite(filePath, data);
    } catch (error) {
      if (error instanceof StoreError) throw error;
      throw new StoreError("failed to write era file");
    }
  }

  create(era: number, options: { vault_key: Uint8Array }): Uint8Array {
    const key = randomBytes(32);
    this.put(era, key, options);
    return key;
  }

  destroy(era: number, options: { vault_key: Uint8Array }): boolean {
    const eraNum = this.ensureValidEra(era);
    const vaultKey = checkVaultKey(options.vault_key);
    return withStoreLock(this.root, () => {
      this.loadIndex();
      if (this.destroyed.has(eraNum)) return false;
      return this.destroyLocked([eraNum], vaultKey).length === 1;
    });
  }

  get(
    era: number,
    options: { vault_key: Uint8Array; current?: number | null },
  ): Uint8Array {
    const eraNum = this.ensureValidEra(era);
    const vaultKey = checkVaultKey(options.vault_key);
    const current = options.current ?? null;
    return withStoreLock(this.root, () => {
      this.loadIndex();
      return this.getLocked(eraNum, vaultKey, current);
    });
  }

  private getLocked(era: number, vaultKey: Uint8Array, current: number | null): Uint8Array {
    if (this.destroyed.has(era)) throw new StoreError("era has been destroyed");
    if (this.pending.has(era)) throw new StoreError("era destruction is pending");
    if (current !== null) {
      if (!isInt(current)) throw new StoreError("invalid current value");
      if (era > current) throw new StoreError("era is in the future");
      if (era < current - this.window) throw new StoreError("era outside retained window");
    }
    return this.readEraKey(era, vaultKey);
  }

  private readEraKey(era: number, vaultKey: Uint8Array): Uint8Array {
    const filePath = this.eraPath(era);
    let data: Buffer;
    try {
      const handle = openRegularFile(filePath, fs.constants.O_RDONLY);
      try {
        data = readAllFromFd(handle.fd);
      } finally {
        fs.closeSync(handle.fd);
      }
    } catch (error) {
      if (error instanceof StoreError) throw error;
      if (errCode(error) === "ENOENT") throw new StoreError("unknown era");
      throw new StoreError("cannot read era file");
    }
    if (data.length < 12) throw new StoreError("corrupt era file");
    const nonce = new Uint8Array(data.subarray(0, 12));
    const ciphertext = new Uint8Array(data.subarray(12));
    let key: Uint8Array;
    try {
      key = gcm(vaultKey, nonce, uint64be(era)).decrypt(ciphertext);
    } catch {
      throw new StoreError("decryption failed");
    }
    if (key.length !== 32) throw new StoreError("decrypted key has invalid length");
    return key;
  }

  prune(current: number, options: { vault_key: Uint8Array }): number[] {
    if (!isInt(current) || current < 0) throw new StoreError("invalid current value");
    const vaultKey = checkVaultKey(options.vault_key);
    const threshold = current - this.window;
    if (threshold <= 1) return [];
    return withStoreLock(this.root, () => {
      this.loadIndex();
      return this.pruneLocked(threshold, vaultKey);
    });
  }

  private pruneLocked(threshold: number, vaultKey: Uint8Array): number[] {
    const candidates = new Set<number>();
    for (const era of this.eras()) {
      if (era < threshold) candidates.add(era);
    }
    for (const era of this.pending) {
      if (era < threshold) candidates.add(era);
    }
    const erasToPrune = Array.from(candidates).sort((a, b) => a - b);
    if (erasToPrune.length === 0) return [];
    return this.destroyLocked(erasToPrune, vaultKey);
  }

  private destroyLocked(erasToPrune: number[], vaultKey: Uint8Array): number[] {
    for (const era of erasToPrune) {
      if (this.pending.has(era)) {
        const proof = this.pendingProofs.get(era);
        if (proof === undefined) throw new StoreError("pending era has no completion proof");
        if (!constantTimeStringEqual(proof, pendingProof(vaultKey, era))) {
          throw new StoreError("invalid pending completion proof");
        }
      } else {
        this.getLocked(era, vaultKey, null);
      }
    }
    const destroyedNow: number[] = [];
    for (const era of erasToPrune) {
      const filePath = this.eraPath(era);
      if (!this.pending.has(era)) {
        this.pending.add(era);
        this.pendingProofs.set(era, pendingProof(vaultKey, era));
        try {
          this.saveIndex();
        } catch (error) {
          this.pending.delete(era);
          this.pendingProofs.delete(era);
          throw error;
        }
      }
      try {
        if (pathExists(filePath)) {
          const handle = openRegularFile(filePath, fs.constants.O_RDWR);
          try {
            const size = handle.stat.size;
            const zeros = new Uint8Array(size);
            let offset = 0;
            while (offset < zeros.length) {
              const written = fs.writeSync(
                handle.fd,
                zeros,
                offset,
                zeros.length - offset,
                offset,
              );
              if (!Number.isInteger(written) || written <= 0) {
                throw new StoreError("zero-progress write while destroying era data");
              }
              offset += written;
            }
            fs.fsyncSync(handle.fd);
          } finally {
            fs.closeSync(handle.fd);
          }
          fs.unlinkSync(filePath);
        }
      } catch (error) {
        if (errCode(error) === "ENOENT" && !pathExists(filePath)) {
          // already gone
        } else if (error instanceof StoreError) {
          throw new StoreError("failed to delete era file");
        } else if (errCode(error) === "ENOENT") {
          // race: gone
        } else {
          throw new StoreError("failed to delete era file");
        }
      }
      this.destroyed.add(era);
      this.pending.delete(era);
      this.pendingProofs.delete(era);
      try {
        this.saveIndex();
      } catch (error) {
        this.destroyed.delete(era);
        this.pending.add(era);
        this.pendingProofs.set(era, pendingProof(vaultKey, era));
        throw error;
      }
      destroyedNow.push(era);
    }
    return destroyedNow.sort((a, b) => a - b);
  }
}

function isSymlink(p: string): boolean {
  try {
    return fs.lstatSync(p).isSymbolicLink();
  } catch (error) {
    if (errCode(error) === "ENOENT") return false;
    throw new StoreError("cannot stat store root");
  }
}

// Keep hex helpers reachable for tests that build fixture stores.
export { hexToBytes };
