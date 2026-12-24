// SPDX-License-Identifier: Apache-2.0
// Port of era_destroy.py (Bubble v1.0.1 core module).
//
// Custodian-bound era store with terminal destruction. Era keys live only in
// an EraDestroyCustodian; the store directory holds a random store_id, era
// sets and tombstones, never key material. ReferenceCustodian is an in-process
// test double only and requires allowInsecureSandbox.

import * as fs from "node:fs";
import * as path from "node:path";
import { gcm } from "@noble/ciphers/aes.js";
import * as BL from "./bubble_life.js";
import { bytesToHex, concatBytes, hexToBytes, randomBytes } from "./bytes.js";
import * as ES from "./epoch_store.js";

export class EraDestroyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EraDestroyError";
  }
}

export class EraUnknownError extends EraDestroyError {
  constructor(message: string) {
    super(message);
    this.name = "EraUnknownError";
  }
}

export class EraDestroyedError extends EraDestroyError {
  constructor(message: string) {
    super(message);
    this.name = "EraDestroyedError";
  }
}

export class EraDestroyPendingError extends EraDestroyError {
  constructor(message: string) {
    super(message);
    this.name = "EraDestroyPendingError";
  }
}

export class CustodianUnsupported extends EraDestroyError {
  constructor(message: string) {
    super(message);
    this.name = "CustodianUnsupported";
  }
}

export class CustodianError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CustodianError";
  }
}

export class PruneIncompleteError extends EraDestroyError {
  readonly destroyed: number[];
  readonly failures: Map<number, Error>;

  constructor(destroyed: number[], failures: Map<number, Error>) {
    super(
      `prune incomplete: destroyed ${destroyed.length ? destroyed.join(", ") : "none"}; failed ${[
        ...failures.entries(),
      ]
        .sort(([a], [b]) => a - b)
        .map(([era, error]) => `${era} (${error.name})`)
        .join(", ")}`,
    );
    this.name = "PruneIncompleteError";
    this.destroyed = destroyed;
    this.failures = failures;
  }
}

export const REQUIRED_CAPABILITIES = new Set(["era-bound-key", "terminal-destroy"]);
export const STATUS_ALIVE = "alive";
export const STATUS_DESTROYED = "destroyed";
export const STATUS_PENDING = "pending";
export const STATUS_UNKNOWN = "unknown";

const INDEX_VERSION = 1;
const STORE_ID_BYTES = 32;
const SEAL_MAGIC = new TextEncoder().encode("BUBBLE-ERA-DESTROY-V1\0");
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const INDEX_NAME = "index.json";

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function checkEra(era: unknown): number {
  if (!isInt(era) || !Number.isSafeInteger(era) || era <= 0) {
    throw new EraDestroyError("era must be an integer in [1, 2**53 - 1]");
  }
  return era;
}

function checkEpochHabitat(epoch: unknown, habitat: unknown): [number, Uint8Array] {
  if (!isInt(epoch) || epoch < 1 || epoch > BL.MAX_EPOCH) {
    throw new EraDestroyError("epoch must be an integer in [1, MAX_EPOCH]");
  }
  if (!(habitat instanceof Uint8Array)) {
    throw new EraDestroyError("habitat must be bytes");
  }
  if (habitat.length > 0xffffffff) throw new EraDestroyError("habitat is too long");
  return [epoch, habitat];
}

function checkStoreId(storeId: unknown): Uint8Array {
  if (!(storeId instanceof Uint8Array) || storeId.length !== STORE_ID_BYTES) {
    throw new EraDestroyError("store_id must be exactly 32 bytes");
  }
  return storeId;
}

function sealAad(storeId: Uint8Array, era: number, epoch: number, habitat: Uint8Array): Uint8Array {
  const eraBytes = new Uint8Array(8);
  const epochBytes = new Uint8Array(8);
  new DataView(eraBytes.buffer).setBigUint64(0, BigInt(era), false);
  new DataView(epochBytes.buffer).setBigUint64(0, BigInt(epoch), false);
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, habitat.length, false);
  return concatBytes(
    new TextEncoder().encode("bubble-era-destroy-v1|"),
    storeId,
    eraBytes,
    epochBytes,
    len,
    habitat,
  );
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i]! ^ b[i]!);
  return diff === 0;
}

export abstract class EraDestroyCustodian {
  abstract capabilities(): Set<string> | ReadonlySet<string>;
  abstract create(storeId: Uint8Array, era: number): void;
  abstract seal(
    storeId: Uint8Array,
    era: number,
    plaintext: Uint8Array,
    options: { epoch: number; habitat: Uint8Array },
  ): Uint8Array;
  abstract open_(
    storeId: Uint8Array,
    era: number,
    blob: Uint8Array,
    options: { epoch: number; habitat: Uint8Array },
  ): Uint8Array;
  abstract destroy(storeId: Uint8Array, era: number): boolean;
  abstract status(storeId: Uint8Array, era: number): string;
  abstract close(): void;
}

interface Index {
  storeId: Uint8Array;
  eras: Set<number>;
  destroyed: Set<number>;
  pending: Set<number>;
}

function indexToJson(index: Index): Uint8Array {
  const payload = {
    version: INDEX_VERSION,
    store_id: bytesToHex(index.storeId),
    eras: [...index.eras].sort((a, b) => a - b),
    destroyed: [...index.destroyed].sort((a, b) => a - b),
    pending: [...index.pending].sort((a, b) => a - b),
  };
  return new TextEncoder().encode(JSON.stringify(payload));
}

function indexFromBytes(raw: Uint8Array): Index {
  let data: unknown;
  try {
    data = JSON.parse(new TextDecoder().decode(raw));
  } catch (error) {
    throw new EraDestroyError("store index is corrupt");
  }
  if (typeof data !== "object" || data === null || (data as { version?: unknown }).version !== INDEX_VERSION) {
    throw new EraDestroyError("store index has an unsupported version");
  }
  const obj = data as Record<string, unknown>;
  if (typeof obj.store_id !== "string") {
    throw new EraDestroyError("store index has an invalid store_id");
  }
  const storeHex = obj.store_id.toLowerCase();
  if (storeHex.length !== 2 * STORE_ID_BYTES || /[^0-9a-f]/.test(storeHex)) {
    throw new EraDestroyError("store index has an invalid store_id");
  }
  const readSet = (name: string): Set<number> => {
    const value = obj[name];
    if (!Array.isArray(value)) throw new EraDestroyError(`store index field ${name} is invalid`);
    const out = new Set<number>();
    for (const item of value) {
      if (!isInt(item) || !Number.isSafeInteger(item) || item <= 0) {
        throw new EraDestroyError(`store index field ${name} has an invalid era`);
      }
      if (out.has(item)) throw new EraDestroyError(`store index field ${name} has a duplicate`);
      out.add(item);
    }
    return out;
  };
  const eras = readSet("eras");
  const destroyed = readSet("destroyed");
  const pending = readSet("pending");
  for (const era of eras) if (destroyed.has(era)) throw new EraDestroyError("store index has inconsistent era sets");
  for (const era of pending) {
    if (destroyed.has(era) || !eras.has(era)) {
      throw new EraDestroyError("store index has inconsistent era sets");
    }
  }
  return { storeId: hexToBytes(storeHex), eras, destroyed, pending };
}

function writeAllSync(fd: number, data: Uint8Array): void {
  let offset = 0;
  const buffer = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  while (offset < buffer.length) {
    const written = fs.writeSync(fd, buffer, offset, buffer.length - offset, offset);
    if (!Number.isInteger(written) || written <= 0) throw new EraDestroyError("short write to store file");
    offset += written;
  }
}

function atomicWrite(filePath: string, data: Uint8Array): void {
  const root = path.dirname(filePath) || ".";
  let tmp = "";
  let fd = -1;
  for (let attempt = 0; attempt < 128; attempt++) {
    tmp = path.join(root, `.tmp-${bytesToHex(randomBytes(8))}`);
    try {
      fd = fs.openSync(tmp, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") continue;
      throw error;
    }
  }
  if (fd < 0) throw new EraDestroyError("cannot create temporary file");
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

export class DestroyableEraStore {
  readonly root: string;
  readonly window: number;
  private readonly custodian: EraDestroyCustodian;
  private readonly indexPath: string;

  constructor(root: string, options: { custodian: EraDestroyCustodian; window?: number }) {
    const window = options.window ?? 64;
    if (!isInt(window) || window < 1) throw new EraDestroyError("window must be an integer >= 1");
    if (!(options.custodian instanceof EraDestroyCustodian)) {
      throw new CustodianUnsupported("custodian must implement EraDestroyCustodian");
    }
    const caps = options.custodian.capabilities();
    for (const required of REQUIRED_CAPABILITIES) {
      if (!caps.has(required)) {
        throw new CustodianUnsupported(
          `custodian does not provide the required capabilities: ${[...REQUIRED_CAPABILITIES].sort().join(", ")}`,
        );
      }
    }
    try {
      if (fs.lstatSync(root).isSymbolicLink()) throw new EraDestroyError("store root must not be a symlink");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    fs.mkdirSync(root, { recursive: true, mode: 0o700 });
    try {
      if (fs.lstatSync(root).isSymbolicLink()) throw new EraDestroyError("store root must not be a symlink");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(root, 0o700);
      } catch {
        throw new EraDestroyError("cannot restrict store root permissions");
      }
    }
    this.root = root;
    this.window = window;
    this.custodian = options.custodian;
    this.indexPath = path.join(root, INDEX_NAME);

    ES.withStoreLock(this.root, () => {
      if (!fs.existsSync(this.indexPath)) {
        const index: Index = {
          storeId: randomBytes(STORE_ID_BYTES),
          eras: new Set(),
          destroyed: new Set(),
          pending: new Set(),
        };
        this.save(index);
      } else {
        this.load();
      }
    });
  }

  private load(): Index {
    let raw: Uint8Array;
    try {
      raw = fs.readFileSync(this.indexPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        throw new EraDestroyError("store index is missing");
      }
      throw new EraDestroyError("cannot read store index");
    }
    return indexFromBytes(raw);
  }

  private save(index: Index): void {
    try {
      atomicWrite(this.indexPath, indexToJson(index));
    } catch (error) {
      if (error instanceof EraDestroyError) throw error;
      throw new EraDestroyError("cannot save store index");
    }
  }

  private requireReadable(index: Index, era: number): void {
    if (index.destroyed.has(era)) throw new EraDestroyedError("era has been destroyed");
    if (index.pending.has(era)) throw new EraDestroyPendingError("era destruction is pending");
    if (!index.eras.has(era)) throw new EraUnknownError("unknown era");
  }

  private recordCustodianDestroyed(era: number): void {
    const index = this.load();
    let changed = false;
    if (index.eras.delete(era)) changed = true;
    if (index.pending.delete(era)) changed = true;
    if (!index.destroyed.has(era)) {
      index.destroyed.add(era);
      changed = true;
    }
    if (changed) {
      try {
        this.save(index);
      } catch {
        // best effort tombstone repair
      }
    }
  }

  get storeId(): Uint8Array {
    return ES.withStoreLock(this.root, () => this.load().storeId);
  }

  status(era: number): string {
    era = checkEra(era);
    return ES.withStoreLock(this.root, () => {
      const index = this.load();
      if (index.destroyed.has(era)) return STATUS_DESTROYED;
      if (index.pending.has(era)) return STATUS_PENDING;
      if (!index.eras.has(era)) return STATUS_UNKNOWN;
      let custodianStatus: string;
      try {
        custodianStatus = this.custodian.status(index.storeId, era);
      } catch (error) {
        if (error instanceof EraUnknownError) return STATUS_UNKNOWN;
        throw new CustodianError("custodian status failed");
      }
      if (custodianStatus === STATUS_ALIVE) return STATUS_ALIVE;
      if (custodianStatus === STATUS_PENDING) return STATUS_PENDING;
      if (custodianStatus === STATUS_DESTROYED) {
        this.recordCustodianDestroyed(era);
        return STATUS_DESTROYED;
      }
      if (custodianStatus === STATUS_UNKNOWN) return STATUS_UNKNOWN;
      throw new CustodianError("custodian returned an unknown status value");
    });
  }

  eras(): number[] {
    const candidates = ES.withStoreLock(this.root, () => {
      const index = this.load();
      return [...index.eras].filter((era) => !index.pending.has(era)).sort((a, b) => a - b);
    });
    return candidates.filter((era) => this.status(era) === STATUS_ALIVE);
  }

  create(era: number): void {
    era = checkEra(era);
    ES.withStoreLock(this.root, () => {
      const index = this.load();
      if (index.destroyed.has(era)) throw new EraDestroyedError("cannot re-create a destroyed era");
      if (index.pending.has(era)) throw new EraDestroyPendingError("era destruction is pending");
      if (index.eras.has(era)) throw new EraDestroyError("era already exists");
      try {
        this.custodian.create(index.storeId, era);
      } catch (error) {
        if (error instanceof EraDestroyError) throw error;
        throw new CustodianError("custodian create failed");
      }
      index.eras.add(era);
      try {
        this.save(index);
      } catch (error) {
        if (error instanceof EraDestroyError) throw error;
        throw new EraDestroyError("cannot save store index");
      }
    });
  }

  seal(
    era: number,
    plaintext: Uint8Array,
    options: { epoch: number; habitat: Uint8Array },
  ): Uint8Array {
    era = checkEra(era);
    if (!(plaintext instanceof Uint8Array)) throw new EraDestroyError("plaintext must be bytes");
    const [epoch, habitat] = checkEpochHabitat(options.epoch, options.habitat);
    return ES.withStoreLock(this.root, () => {
      const index = this.load();
      this.requireReadable(index, era);
      let blob: Uint8Array;
      try {
        blob = this.custodian.seal(index.storeId, era, plaintext, { epoch, habitat });
      } catch (error) {
        if (error instanceof EraDestroyedError) this.recordCustodianDestroyed(era);
        if (error instanceof EraDestroyError) throw error;
        throw new CustodianError("custodian seal failed");
      }
      if (!(blob instanceof Uint8Array)) throw new CustodianError("custodian returned a non-bytes blob");
      return blob;
    });
  }

  open_(
    era: number,
    blob: Uint8Array,
    options: { epoch: number; habitat: Uint8Array },
  ): Uint8Array {
    era = checkEra(era);
    if (!(blob instanceof Uint8Array)) throw new EraDestroyError("blob must be bytes");
    const [epoch, habitat] = checkEpochHabitat(options.epoch, options.habitat);
    return ES.withStoreLock(this.root, () => {
      const index = this.load();
      this.requireReadable(index, era);
      let plaintext: Uint8Array;
      try {
        plaintext = this.custodian.open_(index.storeId, era, blob, { epoch, habitat });
      } catch (error) {
        if (error instanceof EraDestroyedError) this.recordCustodianDestroyed(era);
        if (error instanceof EraDestroyError) throw error;
        throw new CustodianError("custodian open failed");
      }
      if (!(plaintext instanceof Uint8Array)) throw new CustodianError("custodian returned non-bytes plaintext");
      return plaintext;
    });
  }

  destroy(era: number): boolean {
    era = checkEra(era);
    return ES.withStoreLock(this.root, () => {
      const index = this.load();
      if (index.destroyed.has(era)) return false;
      if (!index.eras.has(era) && !index.pending.has(era)) {
        let custodianStatus: string;
        try {
          custodianStatus = this.custodian.status(index.storeId, era);
        } catch (error) {
          if (error instanceof EraUnknownError) {
            custodianStatus = STATUS_UNKNOWN;
          } else {
            throw new CustodianError("custodian status failed");
          }
        }
        if (custodianStatus === STATUS_DESTROYED) {
          index.destroyed.add(era);
          this.save(index);
          return false;
        }
        if (custodianStatus === STATUS_ALIVE || custodianStatus === STATUS_PENDING) {
          index.eras.add(era);
        } else if (custodianStatus === STATUS_UNKNOWN) {
          throw new EraUnknownError("unknown era");
        } else {
          throw new CustodianError("custodian returned an unknown status value");
        }
      }
      if (!index.pending.has(era)) {
        index.pending.add(era);
        this.save(index);
      }
      let destroyedNow: boolean;
      try {
        destroyedNow = this.custodian.destroy(index.storeId, era);
      } catch (error) {
        if (error instanceof EraUnknownError) destroyedNow = false;
        else if (error instanceof EraDestroyError) throw error;
        else throw new CustodianError("custodian destroy failed");
      }
      if (typeof destroyedNow !== "boolean") throw new CustodianError("custodian destroy returned a non-boolean");
      let status: string;
      try {
        status = this.custodian.status(index.storeId, era);
      } catch (error) {
        if (error instanceof EraUnknownError) status = STATUS_UNKNOWN;
        else throw new CustodianError("custodian status failed");
      }
      if (status === STATUS_ALIVE || status === STATUS_PENDING) {
        throw new CustodianError("custodian did not report the era as destroyed after destroy");
      }
      if (status !== STATUS_DESTROYED && status !== STATUS_UNKNOWN) {
        throw new CustodianError("custodian returned an unknown status value");
      }
      if (status === STATUS_UNKNOWN && !destroyedNow) {
        throw new CustodianError("custodian did not confirm destruction; era left pending");
      }
      index.eras.delete(era);
      index.pending.delete(era);
      index.destroyed.add(era);
      this.save(index);
      return destroyedNow;
    });
  }

  prune(current: number): number[] {
    if (!isInt(current) || current < 0) throw new EraDestroyError("current must be a non-negative integer");
    const threshold = current - this.window;
    if (threshold <= 1) return [];
    const candidates = ES.withStoreLock(this.root, () => {
      const index = this.load();
      return [...index.eras].filter((era) => era < threshold).sort((a, b) => a - b);
    });
    const destroyed: number[] = [];
    const failures = new Map<number, Error>();
    for (const era of candidates) {
      try {
        if (this.destroy(era)) destroyed.push(era);
      } catch (error) {
        if (error instanceof EraDestroyError || error instanceof CustodianError) failures.set(era, error);
        else throw error;
      }
    }
    if (failures.size > 0) throw new PruneIncompleteError(destroyed, failures);
    return destroyed;
  }
}

function entryKey(storeId: Uint8Array, era: number): string {
  return `${bytesToHex(checkStoreId(storeId))}:${checkEra(era)}`;
}

export class ReferenceCustodian extends EraDestroyCustodian {
  private readonly keys = new Map<string, Uint8Array>();
  private readonly destroyed = new Set<string>();
  private closed = false;

  constructor(options: { allowInsecureSandbox?: boolean } = {}) {
    super();
    if (!options.allowInsecureSandbox) {
      throw new CustodianError("ReferenceCustodian is a test double; pass allowInsecureSandbox: true");
    }
  }

  capabilities(): Set<string> {
    return new Set(["era-bound-key", "terminal-destroy", "reference-sandbox"]);
  }

  private requireOpen(): void {
    if (this.closed) throw new CustodianError("custodian is closed");
  }

  private keyFor(key: string): Uint8Array {
    if (this.destroyed.has(key)) throw new EraDestroyedError("era has been destroyed");
    const keyBytes = this.keys.get(key);
    if (!keyBytes) throw new EraUnknownError("era key does not exist in the custodian");
    return keyBytes;
  }

  create(store_id: Uint8Array, era: number): void {
    this.requireOpen();
    const key = entryKey(store_id, era);
    if (this.destroyed.has(key)) throw new EraDestroyedError("cannot re-create a destroyed era");
    if (this.keys.has(key)) return;
    this.keys.set(key, randomBytes(32));
  }

  seal(
    store_id: Uint8Array,
    era: number,
    plaintext: Uint8Array,
    options: { epoch: number; habitat: Uint8Array },
  ): Uint8Array {
    this.requireOpen();
    const key = entryKey(store_id, era);
    const keyBytes = this.keyFor(key);
    if (!(plaintext instanceof Uint8Array)) throw new CustodianError("plaintext must be bytes");
    let epoch: number;
    let habitat: Uint8Array;
    try {
      [epoch, habitat] = checkEpochHabitat(options.epoch, options.habitat);
    } catch (error) {
      throw new CustodianError(`seal refused: ${(error as Error).message}`);
    }
    const aad = sealAad(checkStoreId(store_id), era, epoch, habitat);
    const nonce = randomBytes(NONCE_BYTES);
    const ciphertext = gcm(keyBytes, nonce, aad).encrypt(plaintext);
    return concatBytes(SEAL_MAGIC, nonce, ciphertext);
  }

  open_(
    store_id: Uint8Array,
    era: number,
    blob: Uint8Array,
    options: { epoch: number; habitat: Uint8Array },
  ): Uint8Array {
    this.requireOpen();
    const key = entryKey(store_id, era);
    const keyBytes = this.keyFor(key);
    if (!(blob instanceof Uint8Array)) throw new CustodianError("blob must be bytes");
    let epoch: number;
    let habitat: Uint8Array;
    try {
      [epoch, habitat] = checkEpochHabitat(options.epoch, options.habitat);
    } catch (error) {
      throw new CustodianError(`open refused: ${(error as Error).message}`);
    }
    if (blob.length < SEAL_MAGIC.length + NONCE_BYTES + TAG_BYTES) {
      throw new CustodianError("open refused: blob is not a valid era-destroy seal");
    }
    const magic = blob.subarray(0, SEAL_MAGIC.length);
    if (!bytesEqual(magic, SEAL_MAGIC)) {
      throw new CustodianError("open refused: blob is not a valid era-destroy seal");
    }
    const nonce = blob.subarray(SEAL_MAGIC.length, SEAL_MAGIC.length + NONCE_BYTES);
    const ciphertext = blob.subarray(SEAL_MAGIC.length + NONCE_BYTES);
    const aad = sealAad(checkStoreId(store_id), era, epoch, habitat);
    try {
      return gcm(keyBytes, nonce, aad).decrypt(ciphertext);
    } catch (error) {
      throw new CustodianError("open refused: decryption failed");
    }
  }

  destroy(store_id: Uint8Array, era: number): boolean {
    this.requireOpen();
    const key = entryKey(store_id, era);
    if (this.destroyed.has(key)) return false;
    const keyBytes = this.keys.get(key);
    if (!keyBytes) throw new EraUnknownError("era key does not exist in the custodian");
    keyBytes.fill(0);
    this.keys.delete(key);
    this.destroyed.add(key);
    return true;
  }

  status(store_id: Uint8Array, era: number): string {
    this.requireOpen();
    const key = entryKey(store_id, era);
    if (this.destroyed.has(key)) return STATUS_DESTROYED;
    if (this.keys.has(key)) return STATUS_ALIVE;
    return STATUS_UNKNOWN;
  }

  close(): void {
    for (const keyBytes of this.keys.values()) keyBytes.fill(0);
    this.keys.clear();
    this.closed = true;
  }
}
