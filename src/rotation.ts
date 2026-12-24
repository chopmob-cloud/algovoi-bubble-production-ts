// SPDX-License-Identifier: Apache-2.0
// Port of rotation.py (algovoi-bubble-production 0.1.0).
//
// Resumable rotation re-seal with verify-before-retire. The old root and new
// root remain in memory only through the frozen era_custody split/reconstruct
// helpers. Persisted state contains plans, commitments and ciphertexts, never
// root material. Old shares are retired logically, not physically destroyed.

import { createHash, createHmac } from "node:crypto";
import * as fs from "node:fs";
import path from "node:path";
import { randomUUID } from "node:crypto";
import * as EC from "./core/era_custody.js";
import * as EVLT from "./era_vault.js";
import * as GS from "./germline_soma.js";
import { bytesToHex, hexToBytes, utf8 } from "./core/bytes.js";
import { writeAllSync } from "./write_all.js";
import {
  HybridKeyPair,
  HybridPublicKey,
  fsyncDirectory,
  signPayload,
  verifySignedStatement,
  type SignedStatement,
} from "./production_common.js";

export const STATE_SCHEMA = "bubble-production-rotation-state-v1";
export const REVOCATION_SCHEMA = "bubble-production-revocation-v1";
export const REVOCATION_OWNER_TYPE = "revocation-owner";
export const REVOCATION_QUORUM_TYPE = "revocation-quorum";
const TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
const HEX_RE = /^[0-9a-f]*$/;

export class RotationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RotationError";
  }
}

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function isHex(value: unknown): value is string {
  return typeof value === "string" && value.length % 2 === 0 && HEX_RE.test(value);
}

function requireBoundedText(value: unknown, name: string, maxLength = 256): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxLength ||
    [...value].some((ch) => ch.codePointAt(0)! < 32)
  ) {
    throw new RotationError(`${name} must be bounded non-empty text`);
  }
  return value;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function sha256Hex(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export interface RevocationPolicyOptions {
  owner_public: HybridPublicKey;
  quorum_publics: Record<string, HybridPublicKey> | Map<string, HybridPublicKey>;
  quorum_threshold: number;
}

export class RevocationPolicy {
  readonly owner_public: HybridPublicKey;
  readonly quorum_publics: Map<string, HybridPublicKey>;
  readonly quorum_threshold: number;

  constructor(options: RevocationPolicyOptions) {
    if (!(options.owner_public instanceof HybridPublicKey)) {
      throw new RotationError("revocation owner_public must be a HybridPublicKey");
    }
    const entries =
      options.quorum_publics instanceof Map
        ? [...options.quorum_publics.entries()]
        : options.quorum_publics !== null &&
            typeof options.quorum_publics === "object" &&
            !Array.isArray(options.quorum_publics)
          ? Object.entries(options.quorum_publics)
          : null;
    if (entries === null || entries.length === 0) {
      throw new RotationError("revocation quorum_publics must be a non-empty map");
    }
    for (const [keyId, publicKey] of entries) {
      if (typeof keyId !== "string" || !TOKEN_RE.test(keyId)) {
        throw new RotationError("revocation quorum signer id is invalid");
      }
      if (!(publicKey instanceof HybridPublicKey)) {
        throw new RotationError("revocation quorum public key is invalid");
      }
    }
    if (
      !isInt(options.quorum_threshold) ||
      options.quorum_threshold < 1 ||
      options.quorum_threshold > entries.length
    ) {
      throw new RotationError("revocation quorum threshold is invalid");
    }
    const represented = entries.map(([, pub]) => JSON.stringify(pub.toDict()));
    if (new Set(represented).size !== represented.length) {
      throw new RotationError("revocation quorum public keys must be distinct");
    }
    this.owner_public = options.owner_public;
    this.quorum_publics = new Map(entries);
    this.quorum_threshold = options.quorum_threshold;
  }
}

export interface RotationPlanOptions {
  old_soma: GS.SomaState;
  new_root: Uint8Array;
  approval: SignedStatement;
  mode: string;
  action_digest: string;
}

export class RotationPlan {
  readonly old_soma: GS.SomaState;
  readonly new_root: Uint8Array;
  readonly approval: SignedStatement;
  readonly mode: string;
  readonly action_digest: string;

  constructor(options: RotationPlanOptions) {
    this.old_soma = options.old_soma;
    this.new_root = options.new_root;
    this.approval = options.approval;
    this.mode = options.mode;
    this.action_digest = options.action_digest;
  }

  get old_commitment(): string {
    return this.old_soma.commitment;
  }

  get new_commitment(): string {
    return sha256Hex(this.new_root);
  }

  toString(): string {
    return `RotationPlan(mode=${JSON.stringify(this.mode)}, old_era=${JSON.stringify(this.old_soma.era)}, new_root=<redacted>)`;
  }
}

export function planRotation(
  oldSoma: GS.SomaState,
  newRoot: Uint8Array,
  germline: GS.GermlineAuthority,
  options: { reason: string; mode?: string },
): RotationPlan {
  if (!(oldSoma instanceof GS.SomaState)) {
    throw new RotationError("old_soma must be a SomaState");
  }
  if (!(newRoot instanceof Uint8Array) || newRoot.length !== 32) {
    throw new RotationError("new_root must be exactly 32 bytes");
  }
  if (!(germline instanceof GS.GermlineAuthority)) {
    throw new RotationError("germline must be a GermlineAuthority");
  }
  const mode = options.mode ?? "routine";
  if (mode !== "routine" && mode !== "revocation") {
    throw new RotationError("mode must be routine or revocation");
  }
  let approval: SignedStatement;
  try {
    approval = GS.approveRotation(germline, oldSoma, newRoot, { reason: options.reason });
  } catch (error) {
    if (error instanceof GS.GermlineSomaError) {
      throw new RotationError(error.message);
    }
    throw error;
  }
  return new RotationPlan({
    old_soma: oldSoma,
    new_root: new Uint8Array(newRoot),
    approval,
    mode,
    action_digest: GS.approvalDigest(approval),
  });
}

function revocationPayload(
  plan: RotationPlan,
  options: { statement_type: string; reason: string; signer_id?: string },
): Record<string, unknown> {
  if (!(plan instanceof RotationPlan)) {
    throw new RotationError("plan must be a RotationPlan");
  }
  if (plan.mode !== "revocation") {
    throw new RotationError("revocation authorization requires a revocation plan");
  }
  requireBoundedText(options.reason, "reason");
  const payload: Record<string, unknown> = {
    schema: REVOCATION_SCHEMA,
    type: options.statement_type,
    action_digest: plan.action_digest,
    old_commitment: plan.old_commitment,
    new_commitment: plan.new_commitment,
    mode: "revocation",
    reason: options.reason,
  };
  if (options.signer_id !== undefined) {
    if (typeof options.signer_id !== "string" || !TOKEN_RE.test(options.signer_id)) {
      throw new RotationError("revocation signer_id is invalid");
    }
    payload.signer_id = options.signer_id;
  }
  return payload;
}

export function signOwnerAuthorization(
  ownerKeypair: HybridKeyPair,
  plan: RotationPlan,
  options: { reason: string },
): SignedStatement {
  if (!(ownerKeypair instanceof HybridKeyPair)) {
    throw new RotationError("owner signer must be a HybridKeyPair");
  }
  return signPayload(
    ownerKeypair,
    revocationPayload(plan, { statement_type: REVOCATION_OWNER_TYPE, reason: options.reason }),
    { era: 0 },
  );
}

export function signQuorumAuthorization(
  quorumKeypair: HybridKeyPair,
  plan: RotationPlan,
  options: { signer_id: string; reason: string },
): SignedStatement {
  if (!(quorumKeypair instanceof HybridKeyPair)) {
    throw new RotationError("quorum signer must be a HybridKeyPair");
  }
  return signPayload(
    quorumKeypair,
    revocationPayload(plan, {
      statement_type: REVOCATION_QUORUM_TYPE,
      reason: options.reason,
      signer_id: options.signer_id,
    }),
    { era: 0 },
  );
}

interface RotationState {
  schema: string;
  plan_id: string;
  old_commitment: string;
  new_commitment: string;
  items: Record<string, { old_blob: string; new_blob: string; habitat: string }>;
  expected_items: string[];
  expected_mac: string;
  finalized: boolean;
  retired: boolean;
}

const STATE_KEYS = [
  "expected_items",
  "expected_mac",
  "finalized",
  "items",
  "new_commitment",
  "old_commitment",
  "plan_id",
  "retired",
  "schema",
];

export interface RotationManagerOptions {
  old_shards: Uint8Array[];
  old_metadata: unknown;
  new_shards: Uint8Array[];
  new_metadata: unknown;
  germline_public: HybridPublicKey;
  revocation_policy?: RevocationPolicy | null;
  state_path: string;
  new_vault_path?: string | null;
}

export class RotationManager {
  readonly #plan: RotationPlan;
  readonly #oldShards: Uint8Array[];
  readonly #oldMetadata: unknown;
  readonly #newShards: Uint8Array[];
  readonly #newMetadata: unknown;
  readonly #germlinePublic: HybridPublicKey;
  readonly #revocationPolicy: RevocationPolicy | null;
  readonly #statePath: string;
  readonly #newVaultPath: string;
  #stateMacOk = true;
  #finalizeChecked = false;
  #state: RotationState;

  constructor(plan: RotationPlan, options: RotationManagerOptions) {
    if (!(plan instanceof RotationPlan)) {
      throw new RotationError("plan must be a RotationPlan");
    }
    if (!(options.germline_public instanceof HybridPublicKey)) {
      throw new RotationError("germline_public is required");
    }
    if (
      options.revocation_policy !== undefined &&
      options.revocation_policy !== null &&
      !(options.revocation_policy instanceof RevocationPolicy)
    ) {
      throw new RotationError("revocation_policy must be a RevocationPolicy");
    }
    this.#plan = plan;
    this.#oldShards = options.old_shards.map((shard) => new Uint8Array(shard));
    this.#oldMetadata = structuredClone(options.old_metadata);
    this.#newShards = options.new_shards.map((shard) => new Uint8Array(shard));
    this.#newMetadata = structuredClone(options.new_metadata);
    try {
      const oldRoot = EC.reconstructRoot(this.#oldShards, { metadata: this.#oldMetadata });
      if (sha256Hex(oldRoot) !== plan.old_commitment) {
        throw new RotationError("rotation old shards do not match the plan");
      }
      const newRoot = EC.reconstructRoot(this.#newShards, { metadata: this.#newMetadata });
      if (sha256Hex(newRoot) !== plan.new_commitment) {
        throw new RotationError("rotation new shards do not match the approved root");
      }
    } catch (error) {
      if (error instanceof RotationError) throw error;
      throw new RotationError("rotation shards do not match the plan");
    }
    this.#germlinePublic = options.germline_public;
    this.#revocationPolicy = options.revocation_policy ?? null;
    this.#statePath = path.resolve(options.state_path);
    this.#newVaultPath =
      options.new_vault_path != null
        ? path.resolve(options.new_vault_path)
        : `${this.#statePath}.vault`;
    this.#state = this.#load();
  }

  toString(): string {
    return "RotationManager(<roots hidden>)";
  }

  #initialState(): RotationState {
    return {
      schema: STATE_SCHEMA,
      plan_id: this.#plan.action_digest,
      old_commitment: this.#plan.old_commitment,
      new_commitment: this.#plan.new_commitment,
      items: {},
      expected_items: [],
      expected_mac: "",
      finalized: false,
      retired: false,
    };
  }

  #expectedMac(
    expectedItems: string[],
    items: Record<string, { old_blob: string; new_blob: string; habitat: string }> = {},
  ): string {
    const prefix = utf8("bubble-production-rotation-expected-v1|");
    const joined: number[] = [...prefix];
    this.#newShards.forEach((shard, index) => {
      if (index > 0) joined.push(0x7c);
      for (const b of shard) joined.push(b);
    });
    const key = createHash("sha256").update(Uint8Array.from(joined)).digest();
    const boundItems: Record<string, { habitat: string; new_blob: string; old_blob: string }> =
      Object.create(null);
    for (const id of Object.keys(items).sort()) {
      const entry = items[id]!;
      boundItems[id] = {
        habitat: entry.habitat,
        new_blob: entry.new_blob,
        old_blob: entry.old_blob,
      };
    }
    const payload = JSON.stringify({
      expected_items: [...expectedItems].sort(),
      items: boundItems,
      plan_id: this.#plan.action_digest,
    });
    return createHmac("sha256", key).update(payload, "utf8").digest("hex");
  }

  #load(): RotationState {
    if (!fs.existsSync(this.#statePath)) {
      return this.#initialState();
    }
    let raw: unknown;
    try {
      raw = JSON.parse(fs.readFileSync(this.#statePath, "utf8"));
    } catch {
      throw new RotationError("rotation state is unreadable");
    }
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
      throw new RotationError("rotation state is malformed or for another plan");
    }
    const record = raw as Record<string, unknown>;
    const rawKeys = Object.keys(record).sort();
    const eq = (a: string[], b: string[]) => JSON.stringify(a) === JSON.stringify(b);
    // Legacy states without expected_items/expected_mac are refused: accepting
    // them would let an attacker strip the MAC and hidden item ids, then have
    // the surviving subset re-MACed by reseal_batch.
    const expectedItems = record.expected_items;
    if (
      !eq(rawKeys, STATE_KEYS) ||
      record.schema !== STATE_SCHEMA ||
      record.plan_id !== this.#plan.action_digest ||
      record.old_commitment !== this.#plan.old_commitment ||
      record.new_commitment !== this.#plan.new_commitment ||
      typeof record.items !== "object" ||
      record.items === null ||
      Array.isArray(record.items) ||
      !Array.isArray(expectedItems) ||
      expectedItems.some((item) => typeof item !== "string") ||
      new Set(expectedItems).size !== expectedItems.length ||
      typeof record.expected_mac !== "string" ||
      typeof record.finalized !== "boolean" ||
      typeof record.retired !== "boolean"
    ) {
      throw new RotationError("rotation state is malformed or for another plan");
    }
    const items = record.items as Record<string, { old_blob: string; new_blob: string; habitat: string }>;
    for (const [itemId, entry] of Object.entries(items)) {
      if (
        typeof itemId !== "string" ||
        typeof entry !== "object" ||
        entry === null ||
        Array.isArray(entry)
      ) {
        throw new RotationError("rotation state item is malformed");
      }
      const e = entry as Record<string, unknown>;
      const keys = Object.keys(e).sort();
      if (
        !eq(keys, ["habitat", "new_blob", "old_blob"]) ||
        !isHex(e.old_blob) ||
        !isHex(e.new_blob) ||
        !isHex(e.habitat)
      ) {
        throw new RotationError("rotation state item is malformed");
      }
    }
    if (record.expected_mac !== this.#expectedMac(expectedItems as string[], items)) {
      this.#stateMacOk = false;
    }
    return record as unknown as RotationState;
  }

  #save(state: RotationState): void {
    state.expected_mac = this.#expectedMac(state.expected_items, state.items);
    this.#stateMacOk = true;
    fs.mkdirSync(path.dirname(this.#statePath), { recursive: true });
    const temp = `${this.#statePath}.${randomUUID()}.tmp`;
    const data = Buffer.from(sortKeysJson(state), "utf8");
    const fd = fs.openSync(
      temp,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC,
      0o600,
    );
    try {
      writeAllSync(fd, data);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(temp, this.#statePath);
    fsyncDirectory(path.dirname(this.#statePath));
    try {
      fs.chmodSync(this.#statePath, 0o600);
    } catch {
      // ignore
    }
  }

  reseal_batch(data: Record<string, unknown>, options: { batch_size?: number } = {}): string[] {
    const batchSize = options.batch_size ?? 1;
    if (typeof data !== "object" || data === null || Array.isArray(data)) {
      throw new RotationError("data must be a mapping");
    }
    if (!isInt(batchSize) || batchSize < 1) {
      throw new RotationError("batch_size must be a positive int");
    }
    if (this.#state.finalized) {
      throw new RotationError("rotation is already finalized");
    }
    if (this.#state.retired) {
      throw new RotationError("rotation is already retired");
    }
    if (!this.#stateMacOk) {
      throw new RotationError("rotation expected item set is unauthenticated");
    }
    const expectedItems = Object.keys(data).sort();
    for (const itemId of expectedItems) {
      const entry = data[itemId];
      if (
        typeof entry !== "object" ||
        entry === null ||
        Array.isArray(entry)
      ) {
        throw new RotationError("rotation item is malformed");
      }
      const e = entry as Record<string, unknown>;
      const keys = Object.keys(e).sort();
      if (
        JSON.stringify(keys) !== JSON.stringify(["habitat", "old_blob"]) ||
        !(e.old_blob instanceof Uint8Array) ||
        !(e.habitat instanceof Uint8Array)
      ) {
        throw new RotationError("rotation item is malformed");
      }
    }
    const merged = [...new Set([...this.#state.expected_items, ...expectedItems])].sort();
    if (JSON.stringify(merged) !== JSON.stringify(this.#state.expected_items)) {
      this.#state.expected_items = merged;
      this.#save(this.#state);
    }
    const done: string[] = [];
    for (const itemId of expectedItems) {
      if (done.length >= batchSize) break;
      if (Object.prototype.hasOwnProperty.call(this.#state.items, itemId)) {
        const existing = this.#state.items[itemId]!;
        const supplied = data[itemId] as { old_blob: Uint8Array; habitat: Uint8Array };
        if (
          existing.old_blob !== bytesToHex(supplied.old_blob) ||
          existing.habitat !== bytesToHex(supplied.habitat)
        ) {
          throw new RotationError("rotation existing item does not match supplied data");
        }
        continue;
      }
      const entry = data[itemId] as { old_blob: Uint8Array; habitat: Uint8Array };
      let newBlob: Uint8Array;
      try {
        const plaintext = EC.openWithShares(entry.old_blob, {
          shards: this.#oldShards,
          metadata: this.#oldMetadata,
          era: this.#plan.old_soma.era,
          habitat: entry.habitat,
        });
        newBlob = EVLT.sealWithShares(plaintext, {
          store_path: this.#newVaultPath,
          shards: this.#newShards,
          metadata: this.#newMetadata,
          era: this.#plan.old_soma.era + 1,
          habitat: entry.habitat,
        });
      } catch {
        throw new RotationError("rotation re-seal failed");
      }
      Object.defineProperty(this.#state.items, itemId, {
        value: {
          old_blob: bytesToHex(entry.old_blob),
          new_blob: bytesToHex(newBlob),
          habitat: bytesToHex(entry.habitat),
        },
        enumerable: true,
        writable: true,
        configurable: true,
      });
      this.#save(this.#state);
      done.push(itemId);
    }
    return done;
  }

  verify_reseal(): { verified: number } {
    if (!this.#stateMacOk) {
      throw new RotationError("rotation expected item set is unauthenticated");
    }
    const items = this.#state.items;
    const itemIds = Object.keys(items);
    if (itemIds.length === 0) {
      throw new RotationError("no re-sealed items to verify");
    }
    const expected = new Set(this.#state.expected_items);
    if (expected.size === 0 || expected.size !== itemIds.length || itemIds.some((id) => !expected.has(id))) {
      throw new RotationError("rotation item set is incomplete or unexpected");
    }
    const seenEntries = new Set<string>();
    for (const entry of Object.values(items)) {
      const key = `${entry.old_blob}|${entry.new_blob}|${entry.habitat}`;
      if (seenEntries.has(key)) {
        throw new RotationError("rotation item entries are duplicated");
      }
      seenEntries.add(key);
    }
    for (const entry of Object.values(items)) {
      let oldPlain: Uint8Array;
      let newPlain: Uint8Array;
      try {
        oldPlain = EC.openWithShares(hexToBytes(entry.old_blob), {
          shards: this.#oldShards,
          metadata: this.#oldMetadata,
          era: this.#plan.old_soma.era,
          habitat: hexToBytes(entry.habitat),
        });
        newPlain = EVLT.openWithShares(hexToBytes(entry.new_blob), {
          store_path: this.#newVaultPath,
          shards: this.#newShards,
          metadata: this.#newMetadata,
          era: this.#plan.old_soma.era + 1,
          habitat: hexToBytes(entry.habitat),
        });
      } catch {
        throw new RotationError("rotation verification failed");
      }
      if (!sameBytes(oldPlain, newPlain)) {
        throw new RotationError("rotation plaintext mismatch");
      }
    }
    return { verified: itemIds.length };
  }

  #verifyRevocationStatement(
    statement: unknown,
    publicKey: HybridPublicKey,
    options: { statement_type: string; signer_id?: string },
  ): boolean {
    if (!verifySignedStatement(statement as SignedStatement, publicKey, { expected_era: 0 })) {
      return false;
    }
    const payload = (statement as { payload?: unknown }).payload;
    if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
      return false;
    }
    const p = payload as Record<string, unknown>;
    const expectedKeys = [
      "schema",
      "type",
      "action_digest",
      "old_commitment",
      "new_commitment",
      "mode",
      "reason",
    ];
    if (options.signer_id !== undefined) expectedKeys.push("signer_id");
    if (JSON.stringify(Object.keys(p).sort()) !== JSON.stringify([...expectedKeys].sort())) {
      return false;
    }
    return (
      p.schema === REVOCATION_SCHEMA &&
      p.type === options.statement_type &&
      p.action_digest === this.#plan.action_digest &&
      p.old_commitment === this.#plan.old_commitment &&
      p.new_commitment === this.#plan.new_commitment &&
      p.mode === "revocation" &&
      (options.signer_id === undefined || p.signer_id === options.signer_id)
    );
  }

  #checkRevocationAuthorization(ownerAuthorization: unknown, quorumAuthorizations: unknown): void {
    const policy = this.#revocationPolicy;
    if (policy === null) {
      throw new RotationError("revocation policy is not configured");
    }
    if (
      !this.#verifyRevocationStatement(ownerAuthorization, policy.owner_public, {
        statement_type: REVOCATION_OWNER_TYPE,
      })
    ) {
      throw new RotationError("revocation owner authorization is invalid");
    }
    if (!Array.isArray(quorumAuthorizations)) {
      throw new RotationError("revocation quorum authorizations must be a sequence");
    }
    const seen = new Set<string>();
    for (const statement of quorumAuthorizations) {
      const payload =
        typeof statement === "object" && statement !== null && !Array.isArray(statement)
          ? (statement as { payload?: unknown }).payload
          : undefined;
      const signerId =
        typeof payload === "object" && payload !== null && !Array.isArray(payload)
          ? (payload as { signer_id?: unknown }).signer_id
          : undefined;
      if (
        typeof signerId !== "string" ||
        !policy.quorum_publics.has(signerId)
      ) {
        throw new RotationError("revocation quorum authorization signer is invalid");
      }
      if (seen.has(signerId)) {
        throw new RotationError("revocation quorum authorization duplicates a signer");
      }
      if (
        !this.#verifyRevocationStatement(statement, policy.quorum_publics.get(signerId)!, {
          statement_type: REVOCATION_QUORUM_TYPE,
          signer_id: signerId,
        })
      ) {
        throw new RotationError("revocation quorum authorization is invalid");
      }
      seen.add(signerId);
    }
    if (seen.size < policy.quorum_threshold) {
      throw new RotationError("revocation quorum authorization threshold not met");
    }
  }

  #checkVetoes(
    vetoes: unknown,
    options: {
      owner_authorization: unknown;
      quorum_authorizations: unknown;
      owner_approval: boolean;
      revocation_quorum: boolean;
    },
  ): void {
    if (!Array.isArray(vetoes)) {
      throw new RotationError("vetoes must be a sequence");
    }
    let validVetoes = 0;
    for (const veto of vetoes) {
      if (
        !GS.verifyVeto(veto, this.#germlinePublic, {
          expected_action_digest: this.#plan.action_digest,
          expected_era: this.#plan.old_soma.era,
        })
      ) {
        throw new RotationError("veto signature or binding is invalid");
      }
      validVetoes += 1;
    }
    if (this.#plan.mode === "revocation") {
      if (options.owner_approval || options.revocation_quorum) {
        throw new RotationError(
          "revocation requires signed owner and quorum proof, not caller booleans",
        );
      }
      if (options.owner_authorization === null || options.owner_authorization === undefined) {
        throw new RotationError("revocation requires signed owner authorization");
      }
      const quorum = options.quorum_authorizations;
      const empty = quorum === undefined || quorum === null || (Array.isArray(quorum) && quorum.length === 0);
      if (empty) {
        throw new RotationError("revocation requires signed quorum authorizations");
      }
      this.#checkRevocationAuthorization(options.owner_authorization, quorum);
      return;
    }
    if (validVetoes > 0) {
      throw new RotationError("rotation vetoed by governance");
    }
  }

  finalize(options: {
    vetoes?: unknown[];
    owner_authorization?: unknown;
    quorum_authorizations?: unknown;
    owner_approval?: boolean;
    revocation_quorum?: boolean;
  } = {}): GS.SomaState {
    const vetoOptions = {
      owner_authorization: options.owner_authorization ?? null,
      quorum_authorizations: options.quorum_authorizations ?? [],
      owner_approval: options.owner_approval ?? false,
      revocation_quorum: options.revocation_quorum ?? false,
    };
    if (this.#state.finalized) {
      if (!this.#stateMacOk) {
        throw new RotationError("rotation expected item set is unauthenticated");
      }
      this.#checkVetoes(options.vetoes ?? [], vetoOptions);
      this.verify_reseal();
      let newSoma: GS.SomaState;
      try {
        newSoma = GS.applyRotation(
          this.#plan.old_soma,
          this.#plan.approval,
          this.#plan.new_root,
          this.#germlinePublic,
        );
      } catch (error) {
        if (error instanceof GS.GermlineSomaError) {
          throw new RotationError(error.message);
        }
        throw error;
      }
      this.#finalizeChecked = true;
      return newSoma;
    }
    if (this.#state.retired) {
      throw new RotationError("rotation is already retired");
    }
    if (Object.keys(this.#state.items).length === 0) {
      throw new RotationError("rotation has no re-sealed items");
    }
    this.#checkVetoes(options.vetoes ?? [], vetoOptions);
    this.verify_reseal();
    let newSoma: GS.SomaState;
    try {
      newSoma = GS.applyRotation(
        this.#plan.old_soma,
        this.#plan.approval,
        this.#plan.new_root,
        this.#germlinePublic,
      );
    } catch (error) {
      if (error instanceof GS.GermlineSomaError) {
        throw new RotationError(error.message);
      }
      throw error;
    }
    this.#state.finalized = true;
    this.#finalizeChecked = true;
    this.#save(this.#state);
    return newSoma;
  }

  retire_old_root(): Record<string, unknown> {
    if (!this.#state.finalized || !this.#finalizeChecked) {
      throw new RotationError("old root cannot be retired before finalize verification");
    }
    this.verify_reseal();
    this.#state.retired = true;
    this.#save(this.#state);
    return {
      retired: true,
      old_shards_destroyed: false,
      old_commitment: this.#plan.old_commitment,
    };
  }
}

function sortKeysJson(value: unknown): string {
  return JSON.stringify(sortKeys(value));
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = Object.create(null);
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = sortKeys((value as Record<string, unknown>)[key]);
    }
    return out;
  }
  return value;
}
