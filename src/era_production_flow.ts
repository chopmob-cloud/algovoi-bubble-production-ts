// SPDX-License-Identifier: Apache-2.0
// Port of era_production_flow.py (algovoi-bubble-production 0.1.0).
//
// Complete ERA flow wired through the production overlays: profile gate ->
// threshold root split -> custodians and surfacing -> amphibious quorum ->
// ERA key derivation and seal/open -> germline-approved rotation -> new split
// and re-seal -> old/new domain separation -> ERA store shred refusal.

// Pass options.terminalCustodian to additionally exercise the custodian-bound
// TerminalEraVault path on the rotated era: seal/open, terminal destroy,
// refusal after destroy, and refusal after restoring a pre-destroy index backup.

import { sha256 } from "@noble/hashes/sha2.js";
import * as fs from "node:fs";
import * as os from "node:os";
import path from "node:path";
import * as AQ from "./amphibious_quorum.js";
import { bytesToHex, concatBytes, utf8 } from "./core/bytes.js";
import * as BL from "./core/bubble_life.js";
import * as EC from "./core/era_custody.js";
import * as ED from "./core/era_destroy.js";
import * as EK from "./core/era_kdf.js";
import * as EV from "./core/era_verify.js";
import * as GS from "./germline_soma.js";
import * as EVLT from "./era_vault.js";
import * as PP from "./production_profile.js";
import * as SF from "./surfacing.js";

export class EraFlowError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EraFlowError";
  }
}

export interface EraFlowReport {
  ok: boolean;
  checks: [string, boolean][];
  initial_generation: number;
  rotated_generation: number;
  initial_era: number;
  rotated_era: number;
  threshold: number;
  shares: number;
  profile_refusals: string[];
}

export function reportToDict(report: EraFlowReport): Record<string, unknown> {
  return {
    ok: report.ok,
    checks: report.checks.map(([name, ok]) => ({ name, ok })),
    initial_generation: report.initial_generation,
    rotated_generation: report.rotated_generation,
    initial_era: report.initial_era,
    rotated_era: report.rotated_era,
    threshold: report.threshold,
    shares: report.shares,
    profile_refusals: [...report.profile_refusals],
  };
}

function anchor(digest: string): Record<string, string> {
  return { anchor_id: "flow-anchor", digest };
}

function check(checks: [string, boolean][], name: string, condition: boolean): void {
  checks.push([name, Boolean(condition)]);
}

function raises(errorTypes: Array<new (...args: never[]) => Error> | (new (...args: never[]) => Error), action: () => unknown): boolean {
  const types = Array.isArray(errorTypes) ? errorTypes : [errorTypes];
  try {
    action();
  } catch (error) {
    return error instanceof Error && types.some((type) => error instanceof type);
  }
  return false;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function parseProfile(profile: unknown): PP.ProductionProfile {
  try {
    return profile instanceof PP.ProductionProfile
      ? profile
      : PP.ProductionProfile.fromMapping(profile);
  } catch (error) {
    if (error instanceof PP.ProductionPolicyError) {
      throw new EraFlowError(`production profile refused: ${error.message}`);
    }
    throw error;
  }
}

function buildTopology(profile: PP.ProductionProfile, split: EC.SplitRootResult): Record<string, unknown> {
  const n = profile.threshold.n;
  const providers = profile.providers.map((provider) => provider.id);
  const commitments = split.commitments;
  const shares: Record<string, unknown>[] = [];
  for (let index = 0; index < n; index++) {
    const commitment = commitments[index]!;
    const salt = bytesToHex(sha256(utf8(`flow-salt-${index}-${commitment}`)));
    const nonce = bytesToHex(sha256(utf8(`flow-nonce-${index}-${commitment}`))).slice(0, 24);
    shares.push({
      share_id: `s${index + 1}`,
      custodian_id: `c${index + 1}`,
      domain: `d${index + 1}`,
      host: `h${index + 1}`,
      provider: providers[index % providers.length]!,
      unlock_factor_id: `u${index + 1}`,
      envelope: {
        version: 1,
        kdf: "argon2id",
        kdf_floor: 19,
        kdf_ceiling: 21,
        salt,
        nonce,
      },
    });
  }
  return {
    schema: PP.TOPOLOGY_SCHEMA,
    version: 1,
    domain_aliases: {},
    shares,
  };
}

function custodians(commitments: string[]): Array<{ custodian: SF.Custodian; keypair: ReturnType<typeof SF.registerCustodian>["keypair"] }> {
  const entries: Array<{ custodian: SF.Custodian; keypair: ReturnType<typeof SF.registerCustodian>["keypair"] }> = [];
  commitments.forEach((commitment, index) => {
    const { custodian, keypair } = SF.registerCustodian(
      `c${index + 1}`,
      `d${index + 1}`,
      commitment,
    );
    entries.push({ custodian, keypair });
  });
  return entries;
}

function surface(
  entries: Array<{ custodian: SF.Custodian; keypair: ReturnType<typeof SF.registerCustodian>["keypair"] }>,
  era: number,
): SF.SurfacingMonitor {
  const registry = new Map(entries.map(({ custodian }) => [custodian.custodian_id, custodian]));
  const monitor = new SF.SurfacingMonitor(registry);
  for (const { custodian, keypair } of entries) {
    monitor.submit(SF.makeSurfacingRecord(custodian, keypair, { era, counter: 1 }), {
      anchor,
    });
  }
  return monitor;
}

function quorum(options: {
  action_digest: string;
  era: number;
  threshold: number;
  count: number;
  request_id: string;
  nonce: string;
}): {
  request: unknown;
  registry: Map<string, AQ.Approver>;
  positive_ok: boolean;
  phases_bind: boolean;
} {
  const entries: Array<{ approver: AQ.Approver; keypair: ReturnType<typeof AQ.registerApprover>["keypair"] }> = [];
  for (let index = 0; index < options.count; index++) {
    const phase = index % 2 === 0 ? "water" : "air";
    const { approver, keypair } = AQ.registerApprover(`ap${index + 1}`, `d${index + 1}`, phase);
    entries.push({ approver, keypair });
  }
  const registry = new Map(entries.map(({ approver }) => [approver.approver_id, approver]));
  const request = AQ.createRequest({
    request_id: options.request_id,
    action_digest: options.action_digest,
    era: options.era,
    nonce: options.nonce,
  });
  const approvals = entries.map(({ approver, keypair }) => AQ.signApproval(approver, keypair, request));
  const positive = AQ.evaluateQuorum(request, approvals, registry, {
    threshold: options.threshold,
    min_domains: options.threshold,
  });
  const waterEntries = entries.filter(({ approver }) => approver.phase === "water");
  const waterRegistry = new Map(waterEntries.map(({ approver }) => [approver.approver_id, approver]));
  const waterApprovals = waterEntries.map(({ approver, keypair }) =>
    AQ.signApproval(approver, keypair, request),
  );
  const negative = AQ.evaluateQuorum(request, waterApprovals, waterRegistry, {
    threshold: 1,
    min_domains: 1,
  });
  const phasesBind = negative.ok === false && negative.reasons.includes("missing_phase:air");
  return { request, registry, positive_ok: positive.ok, phases_bind: phasesBind };
}

function tempStore(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function runEraFlow(
  profile: unknown,
  options: {
    habitat?: Uint8Array;
    payload?: Uint8Array;
    era?: number;
    terminalCustodian?: ED.EraDestroyCustodian;
  } = {},
): EraFlowReport {
  let habitat = options.habitat ?? utf8("flow-habitat");
  let payload = options.payload ?? utf8("complete ERA production flow payload");
  const eraValue = options.era ?? 1;
  if (!(habitat instanceof Uint8Array) || habitat.length === 0) {
    throw new EraFlowError("habitat must be non-empty bytes");
  }
  if (!(payload instanceof Uint8Array) || payload.length === 0) {
    throw new EraFlowError("payload must be non-empty bytes");
  }
  habitat = new Uint8Array(habitat);
  payload = new Uint8Array(payload);
  const parsed = parseProfile(profile);
  if (parsed.threshold.k < 2 || parsed.threshold.n < 2) {
    throw new EraFlowError("complete flow requires threshold and share count >= 2");
  }
  if (!Number.isInteger(eraValue) || eraValue < 1) {
    throw new EraFlowError("era must be an integer >= 1");
  }
  if (eraValue > BL.MAX_EPOCH) {
    throw new EraFlowError("era exceeds supported maximum");
  }
  const era = eraValue;
  let vaultDir: string | null = null;
  let rotatedVaultDir: string | null = null;
  let terminalDir: string | null = null;
  try {
    const checks: [string, boolean][] = [];
    const germline = GS.createGermline();
    const soma = GS.createSoma({ era });
    const k = parsed.threshold.k;
    const n = parsed.threshold.n;
    const split = EC.splitRoot(soma.root, { threshold: k, shares: n });
    const topology = buildTopology(parsed, split);
    const profileReport = PP.validateProductionProfile(parsed, topology);
    if (!profileReport.ok) {
      throw new EraFlowError("production profile refused: " + profileReport.refusals.join(", "));
    }
    check(checks, "production_profile_ready", true);

    const commitments = split.commitments;
    const shards = split.shards;
    const metadata = split.metadata;
    check(
      checks,
      "root_split_matches_metadata",
      split.k === k &&
        split.n === n &&
        shards.length === n &&
        commitments.length === n &&
        metadata.k === k &&
        metadata.n === n &&
        metadata.root_commitment === split.root_commitment,
    );
    check(
      checks,
      "below_threshold_refused",
      raises(EC.CustodyValidationError, () =>
        EC.reconstructRoot(shards.slice(0, k - 1), { metadata }),
      ),
    );
    const tampered = new Uint8Array(shards[0]!);
    tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 1;
    check(
      checks,
      "tampered_shard_refused",
      raises(EC.CustodyValidationError, () =>
        EC.reconstructRoot([tampered, ...shards.slice(1, k)], { metadata }),
      ),
    );
    const reconstructed = EC.reconstructRoot(shards.slice(0, k), { metadata });
    check(checks, "reconstruct_matches_soma_root", bytesEqual(reconstructed, soma.root));

    const kwargs = {
      suite_id: "bubble-production-flow-v1",
      era,
      habitat_digest: sha256(habitat),
      mlkem_ct_digest: sha256(utf8("flow-ct")),
      purpose: "era",
    };
    const alteredBase = [
      { ...kwargs, suite_id: "other-suite" },
      { ...kwargs, era: era + 1 },
      { ...kwargs, habitat_digest: sha256(utf8("other-habitat")) },
      { ...kwargs, mlkem_ct_digest: sha256(utf8("other-ct")) },
      { ...kwargs, purpose: "other-purpose" },
    ];
    EC.withCustody(shards.slice(0, k), metadata, (custody) => {
      const eraKey = custody.keyAt(era);
      check(
        checks,
        "era_key_matches_soma_and_bubble_life",
        bytesEqual(eraKey, soma.eraKey(era)) && bytesEqual(eraKey, BL.keyAt(soma.root, era)),
      );
      const derived = custody.deriveEraKey(kwargs);
      const expectedDerived = EK.deriveEraKey(soma.root, kwargs);
      const allDiffer = alteredBase.every((change) => !bytesEqual(custody.deriveEraKey(change), derived));
      check(
        checks,
        "era_kdf_fields_bound",
        bytesEqual(derived, expectedDerived) && allDiffer,
      );
    });

    vaultDir = tempStore("bubble-era-flow-vault-");
    const vaultStore = vaultDir;
    const sealed = EVLT.sealWithShares(payload, {
      store_path: vaultStore,
      shards: shards.slice(0, k),
      metadata,
      era,
      habitat,
    });
    const opened = EVLT.openWithShares(sealed, {
      store_path: vaultStore,
      shards: shards.slice(0, k),
      metadata,
      era,
      habitat,
    });
    check(checks, "era_seal_open_round_trip", bytesEqual(opened, payload));
    check(
      checks,
      "wrong_era_and_habitat_refused",
      raises([BL.LifeError, EVLT.EraVaultError], () =>
        EVLT.openWithShares(sealed, {
          store_path: vaultStore,
          shards: shards.slice(0, k),
          metadata,
          era: era + 1,
          habitat,
        }),
      ) &&
        raises([BL.LifeError, EVLT.EraVaultError], () =>
          EVLT.openWithShares(sealed, {
            store_path: vaultStore,
            shards: shards.slice(0, k),
            metadata,
            era,
            habitat: utf8("wrong-habitat"),
          }),
        ),
    );
    const other = EC.splitRoot(GS.createSomaRoot(), { threshold: k, shares: n });
    check(
      checks,
      "cross_root_open_refused",
      raises([BL.LifeError, EVLT.EraVaultError], () =>
        EVLT.openWithShares(sealed, {
          store_path: vaultStore,
          shards: other.shards.slice(0, k),
          metadata: other.metadata,
          era,
          habitat,
        }),
      ),
    );

    const quorumResult = quorum({
      action_digest: bytesToHex(sha256(payload)),
      era,
      threshold: k,
      count: n,
      request_id: "flow-action",
      nonce: "flow-action-nonce",
    });
    if (!(quorumResult.positive_ok && quorumResult.phases_bind)) {
      throw new EraFlowError("action quorum refused");
    }
    check(
      checks,
      "quorum_requires_both_phases",
      quorumResult.positive_ok && quorumResult.phases_bind && quorumResult.registry.size === n,
    );

    const entries = custodians(commitments);
    const monitor = surface(entries, era);
    const surfacingReport = monitor.evaluate({ era });
    check(
      checks,
      "surfacing_complete_for_era",
      surfacingReport.ok === true && surfacingReport.missing.length === 0,
    );
    const partialEntries = entries.slice(0, -1);
    const partialMonitor = new SF.SurfacingMonitor(
      new Map(entries.map(({ custodian }) => [custodian.custodian_id, custodian])),
    );
    for (const { custodian, keypair } of partialEntries) {
      partialMonitor.submit(SF.makeSurfacingRecord(custodian, keypair, { era, counter: 1 }), {
        anchor,
      });
    }
    const partialReport = partialMonitor.evaluate({ era });
    check(
      checks,
      "missing_surfacing_quarantines_without_destroying",
      partialReport.ok === false &&
        partialReport.missing.length === 1 &&
        partialReport.missing[0] === `d${n}` &&
        partialReport.quarantined.length === partialReport.missing.length &&
        partialReport.quarantined.every((value, i) => value === partialReport.missing[i]) &&
        partialReport.requires_rotation === true &&
        partialReport.shares_destroyed === false &&
        partialReport.destruction_independent === true &&
        typeof (partialMonitor as unknown as Record<string, unknown>).destroy === "undefined",
    );

    const newRoot = GS.createSomaRoot();
    const approval = GS.approveRotation(germline, soma, newRoot, { reason: "complete flow rotation" });
    const rotationQuorum = quorum({
      action_digest: bytesToHex(sha256(concatBytes(utf8("rotation:"), newRoot))),
      era: soma.era,
      threshold: k,
      count: n,
      request_id: "flow-rotation",
      nonce: "flow-rotation-nonce",
    });
    if (!(rotationQuorum.positive_ok && rotationQuorum.phases_bind)) {
      throw new EraFlowError("rotation quorum refused");
    }
    check(
      checks,
      "rotation_requires_quorum",
      rotationQuorum.positive_ok && rotationQuorum.phases_bind,
    );
    check(
      checks,
      "rotation_approved_by_germline",
      raises(GS.RotationError, () =>
        GS.applyRotation(soma, approval, GS.createSomaRoot(), germline.public),
      ) &&
        raises(GS.RotationError, () =>
          GS.applyRotation(soma, approval, newRoot, GS.createGermline().public),
        ),
    );
    const rotated = GS.applyRotation(soma, approval, newRoot, germline.public);
    check(
      checks,
      "rotation_advances_lineage",
      rotated.generation === soma.generation + 1 &&
        rotated.era === soma.era + 1 &&
        rotated.commitment !== soma.commitment &&
        bytesEqual(rotated.eraKey(rotated.era), BL.keyAt(rotated.root, rotated.era)),
    );

    const rotatedSplit = EC.splitRoot(rotated.root, { threshold: k, shares: n });
    rotatedVaultDir = tempStore("bubble-era-flow-rotated-vault-");
    const rotatedVaultStore = rotatedVaultDir;
    const rotatedTopology = buildTopology(parsed, rotatedSplit);
    const rotatedProfileReport = PP.validateProductionProfile(parsed, rotatedTopology);
    check(checks, "production_profile_ready_after_rotation", rotatedProfileReport.ok === true);
    const rotatedEntries = custodians(rotatedSplit.commitments);
    const rotatedMonitor = surface(rotatedEntries, rotated.era);
    const rotatedSurfacing = rotatedMonitor.evaluate({ era: rotated.era });
    const rotatedPayload = concatBytes(payload, utf8("|rotated"));
    const rotatedBlob = EVLT.sealWithShares(rotatedPayload, {
      store_path: rotatedVaultStore,
      shards: rotatedSplit.shards.slice(0, k),
      metadata: rotatedSplit.metadata,
      era: rotated.era,
      habitat,
    });
    const rotatedOpen = EVLT.openWithShares(rotatedBlob, {
      store_path: rotatedVaultStore,
      shards: rotatedSplit.shards.slice(0, k),
      metadata: rotatedSplit.metadata,
      era: rotated.era,
      habitat,
    });
    check(
      checks,
      "rotated_split_and_seal_round_trip",
      rotatedSurfacing.ok === true &&
        bytesEqual(rotatedOpen, rotatedPayload) &&
        rotatedSplit.root_commitment !== split.root_commitment,
    );
    const oldOpensNew = raises([BL.LifeError, EVLT.EraVaultError], () =>
      EVLT.openWithShares(rotatedBlob, {
        store_path: rotatedVaultStore,
        shards: shards.slice(0, k),
        metadata,
        era: rotated.era,
        habitat,
      }),
    );
    const newOpensOld = raises([BL.LifeError, EVLT.EraVaultError], () =>
      EVLT.openWithShares(sealed, {
        store_path: vaultStore,
        shards: rotatedSplit.shards.slice(0, k),
        metadata: rotatedSplit.metadata,
        era,
        habitat,
      }),
    );
    const oldOpensOld = bytesEqual(
      EVLT.openWithShares(sealed, {
        store_path: vaultStore,
        shards: shards.slice(0, k),
        metadata,
        era,
        habitat,
      }),
      payload,
    );
    check(checks, "old_and_new_roots_are_domain_separated", oldOpensNew && newOpensOld);
    check(checks, "old_ciphertext_old_root_limit", oldOpensOld);

    const rotatedQuorum = quorum({
      action_digest: bytesToHex(sha256(rotatedPayload)),
      era: rotated.era,
      threshold: k,
      count: n,
      request_id: "flow-action-rotated",
      nonce: "flow-action-rotated-nonce",
    });
    check(checks, "rotated_era_quorum_ok", rotatedQuorum.positive_ok);

    const vaultKey = EVLT.vaultKeyFromShares({
      shards: rotatedSplit.shards.slice(0, k),
      metadata: rotatedSplit.metadata,
      habitat,
    });
    const record = {
      format: EV.FORMAT,
      era: rotated.era,
      epoch: rotated.era,
      habitat: bytesToHex(habitat),
      blob: Buffer.from(rotatedBlob).toString("base64"),
      plaintext_sha256: bytesToHex(sha256(rotatedPayload)),
    };
    const before = EV.verifySeal(record, rotatedVaultStore, {
      vault_key: vaultKey,
      window: EVLT.VAULT_WINDOW,
    });
    const destroyed = EV.shredEra(rotatedVaultStore, rotated.era, {
      vault_key: vaultKey,
      window: EVLT.VAULT_WINDOW,
    });
    const after = EV.verifySeal(record, rotatedVaultStore, {
      vault_key: vaultKey,
      window: EVLT.VAULT_WINDOW,
    });
    check(
      checks,
      "era_store_shred_refuses_open",
      before.status === "OPENED" &&
        destroyed.includes(rotated.era) &&
        after.status === "REFUSED" &&
        after.reason.toLowerCase().includes("destroyed"),
    );
    const afterShredRefused = raises([BL.LifeError, EVLT.EraVaultError], () =>
      EVLT.openWithShares(rotatedBlob, {
        store_path: rotatedVaultStore,
        shards: rotatedSplit.shards.slice(0, k),
        metadata: rotatedSplit.metadata,
        era: rotated.era,
        habitat,
      }),
    );
    check(checks, "shred_removes_store_copy_and_shares_cannot_rederive", afterShredRefused);

    if (options.terminalCustodian !== undefined) {
      terminalDir = tempStore("bubble-era-flow-terminal-vault-");
      try {
        const terminalVault = new EVLT.TerminalEraVault(terminalDir, {
          custodian: options.terminalCustodian,
          window: EVLT.VAULT_WINDOW,
        });
        const terminalBlob = terminalVault.seal(rotatedPayload, {
          era: rotated.era,
          habitat,
        });
        check(
          checks,
          "terminal_era_custodian_round_trip",
          bytesEqual(terminalVault.open(terminalBlob, { era: rotated.era, habitat }), rotatedPayload),
        );
        const indexPath = path.join(terminalDir, "index.json");
        const indexBackup = fs.readFileSync(indexPath);
        const destroyedTerminal = terminalVault.destroy(rotated.era);
        const refusedAfterDestroy = raises([EVLT.EraVaultError], () =>
          terminalVault.open(terminalBlob, { era: rotated.era, habitat }),
        );
        check(
          checks,
          "terminal_era_destroy_refused",
          destroyedTerminal === true &&
            terminalVault.destroy(rotated.era) === false &&
            refusedAfterDestroy,
        );
        fs.writeFileSync(indexPath, indexBackup);
        const restoredTerminal = new EVLT.TerminalEraVault(terminalDir, {
          custodian: options.terminalCustodian,
          window: EVLT.VAULT_WINDOW,
        });
        check(
          checks,
          "terminal_era_backup_cannot_resurrect",
          raises([EVLT.EraVaultError], () =>
            restoredTerminal.open(terminalBlob, { era: rotated.era, habitat }),
          ) && restoredTerminal.status(rotated.era) === ED.STATUS_DESTROYED,
        );
      } catch (error) {
        if (
          error instanceof EVLT.EraVaultError ||
          error instanceof ED.EraDestroyError ||
          error instanceof ED.CustodianError
        ) {
          throw new EraFlowError(`terminal era flow refused: ${error.message}`);
        }
        throw error;
      }
    }

    return {
      ok: checks.every(([, ok]) => ok),
      checks,
      initial_generation: soma.generation,
      rotated_generation: rotated.generation,
      initial_era: era,
      rotated_era: rotated.era,
      threshold: k,
      shares: n,
      profile_refusals: [],
    };
  } finally {
    if (vaultDir !== null) fs.rmSync(vaultDir, { recursive: true, force: true });
    if (rotatedVaultDir !== null) fs.rmSync(rotatedVaultDir, { recursive: true, force: true });
    if (terminalDir !== null) fs.rmSync(terminalDir, { recursive: true, force: true });
  }
}

export function assertEraFlow(report: unknown): void {
  const isReport =
    typeof report === "object" &&
    report !== null &&
    "ok" in report &&
    "checks" in report &&
    Array.isArray((report as { checks: unknown }).checks);
  if (!isReport || !(report as EraFlowReport).ok) {
    const failed = isReport
      ? (report as EraFlowReport).checks
          .filter(([, ok]) => !ok)
          .map(([name]) => name)
          .join(", ")
      : "invalid report";
    throw new EraFlowError(`ERA production flow refused: ${failed || "not ok"}`);
  }
}
