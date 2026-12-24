// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as R from "../dist/rotation.js";
import * as GS from "../dist/germline_soma.js";
import * as BL from "../dist/core/bubble_life.js";
import * as EC from "../dist/core/era_custody.js";
import { hexToBytes } from "../dist/core/bytes.js";
import { HybridKeyPair } from "../dist/production_common.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIXDIR = path.join(HERE, "fixtures");
const FIX = JSON.parse(readFileSync(path.join(FIXDIR, "core_vectors.json"), "utf8"));
const F = FIX.rotation;

function kp(seeds) {
  return HybridKeyPair.fromPrivateSeeds(hexToBytes(seeds[0]), hexToBytes(seeds[1]));
}

function setup(dir, mode = "routine") {
  const germline = GS.createGermline(kp(F.germline_seeds));
  const oldSoma = new GS.SomaState({
    root: hexToBytes(F.old_root),
    generation: F.generation,
    era: F.era,
  });
  const newRoot = hexToBytes(F.new_root);
  const approval = GS.approveRotation(germline, oldSoma, newRoot, { reason: "rotate" });
  const plan = new R.RotationPlan({
    old_soma: oldSoma,
    new_root: newRoot,
    approval,
    mode,
    action_digest: GS.approvalDigest(approval),
  });
  const ownerKp = kp(F.owner_seeds);
  const quorumKps = Object.fromEntries(
    Object.entries(F.quorum_seeds).map(([name, seeds]) => [name, kp(seeds)]),
  );
  const policy = new R.RevocationPolicy({
    owner_public: ownerKp.public,
    quorum_publics: Object.fromEntries(
      Object.entries(quorumKps).map(([name, key]) => [name, key.public]),
    ),
    quorum_threshold: 2,
  });
  const options = {
    old_shards: F.old_split.shards.map(hexToBytes),
    old_metadata: F.old_split.metadata,
    new_shards: F.new_split.shards.map(hexToBytes),
    new_metadata: F.new_split.metadata,
    germline_public: germline.public,
    revocation_policy: policy,
    state_path: path.join(dir, "state.json"),
  };
  return { germline, oldSoma, newRoot, plan, ownerKp, quorumKps, policy, options };
}

test("rotation: resumes the Python state, verifies, finalizes and retires", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-rot-"));
  try {
    const work = path.join(dir, "rotation");
    cpSync(path.join(FIXDIR, "rotation"), work, { recursive: true });
    const s = setup(work);
    assert.equal(s.plan.action_digest, F.plan.action_digest);
    assert.equal(s.plan.old_commitment, s.oldSoma.commitment);
    assert.equal(
      s.plan.new_commitment,
      createHash("sha256").update(s.newRoot).digest("hex"),
    );
    assert.match(s.plan.toString(), /new_root=<redacted>/);
    assert.match(s.plan.toString(), /mode="routine"/);
    // the Python-issued veto is bound to this plan's action digest and era
    assert.equal(
      GS.verifyVeto(F.veto, s.germline.public, {
        expected_action_digest: s.plan.action_digest,
        expected_era: F.era,
      }),
      true,
    );

    const manager = new R.RotationManager(s.plan, s.options);
    assert.equal(manager.toString(), "RotationManager(<roots hidden>)");
    assert.deepEqual(manager.verify_reseal(), F.verified);
    assert.deepEqual(FIX.rotation.second_batch, ["item-1"]);
    assert.deepEqual(FIX.rotation.first_batch, ["item-0"]);
    assert.deepEqual(FIX.rotation.state_after_first.expected_items, ["item-0", "item-1"]);
    assert.equal(Object.keys(FIX.rotation.state_after_first.items).length, 1);

    assert.throws(() => manager.finalize({ vetoes: [F.veto] }), /rotation vetoed by governance/);
    const newSoma = manager.finalize();
    assert.equal(newSoma.era, F.era + 1);
    assert.equal(newSoma.generation, F.generation + 1);
    assert.equal(newSoma.commitment, s.plan.new_commitment);
    const retired = manager.retire_old_root();
    assert.deepEqual(retired, {
      retired: true,
      old_shards_destroyed: false,
      old_commitment: s.plan.old_commitment,
    });
    // finalized is idempotent and returns the same lineage
    assert.equal(manager.finalize().commitment, newSoma.commitment);
    assert.throws(
      () =>
        manager.reseal_batch(
          { extra: { old_blob: new Uint8Array([1]), habitat: hexToBytes(F.habitat) } },
          { batch_size: 1 },
        ),
      /rotation is already finalized/,
    );

    const text = readFileSync(path.join(work, "state.json"), "utf8");
    assert.ok(!text.includes(F.old_root));
    assert.ok(!text.includes(F.new_root));
    const state = JSON.parse(text);
    assert.deepEqual(state.items, F.state_final.items);
    assert.deepEqual(state.expected_items, F.state_final.expected_items);
    assert.equal(state.expected_mac, F.state_final.expected_mac);
    assert.equal(state.finalized, true);
    assert.equal(state.retired, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rotation: an empty expected_mac with no expected_items is refused", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-rot-empty-mac-"));
  try {
    const work = path.join(dir, "rotation");
    cpSync(path.join(FIXDIR, "rotation"), work, { recursive: true });
    const statePath = path.join(work, "state.json");
    const s = setup(work);
    const forged = JSON.parse(readFileSync(statePath, "utf8"));
    forged.expected_items = [];
    forged.expected_mac = "";
    writeFileSync(statePath, JSON.stringify(forged));
    const manager = new R.RotationManager(s.plan, s.options);
    assert.throws(() => manager.verify_reseal(), /unauthenticated/);
    assert.throws(() => manager.finalize(), /unauthenticated/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rotation: a legacy-schema downgrade that strips expected_items and MAC is refused", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-rot-downgrade-"));
  try {
    const work = path.join(dir, "rotation");
    cpSync(path.join(FIXDIR, "rotation"), work, { recursive: true });
    const statePath = path.join(work, "state.json");
    const s = setup(work);
    const forged = JSON.parse(readFileSync(statePath, "utf8"));
    delete forged.expected_items;
    delete forged.expected_mac;
    delete forged.items["item-1"];
    writeFileSync(statePath, JSON.stringify(forged));
    assert.throws(
      () => new R.RotationManager(s.plan, s.options),
      /rotation state is malformed or for another plan/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rotation: a copied item entry is refused", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-rot-dup-"));
  try {
    const work = path.join(dir, "rotation");
    cpSync(path.join(FIXDIR, "rotation"), work, { recursive: true });
    const statePath = path.join(work, "state.json");
    const s = setup(work);
    const state = JSON.parse(readFileSync(statePath, "utf8"));
    state.items["item-1"] = state.items["item-0"];
    writeFileSync(statePath, JSON.stringify(state));
    const manager = new R.RotationManager(s.plan, s.options);
    assert.throws(() => manager.verify_reseal(), /unauthenticated|duplicated/);
    assert.throws(() => manager.finalize(), /unauthenticated|duplicated/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rotation: a forged finalized flag still checks MAC, vetoes and retirement", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-rot-fin-"));
  try {
    const work = path.join(dir, "rotation");
    cpSync(path.join(FIXDIR, "rotation"), work, { recursive: true });
    const statePath = path.join(work, "state.json");
    const s = setup(work);
    const badMac = JSON.parse(readFileSync(statePath, "utf8"));
    badMac.finalized = true;
    badMac.expected_mac = "0".repeat(64);
    writeFileSync(statePath, JSON.stringify(badMac));
    const forgedMac = new R.RotationManager(s.plan, s.options);
    assert.throws(() => forgedMac.finalize(), /unauthenticated/);
    assert.throws(() => forgedMac.retire_old_root(), R.RotationError);

    cpSync(path.join(FIXDIR, "rotation"), work, { recursive: true });
    const forgedFlag = JSON.parse(readFileSync(statePath, "utf8"));
    forgedFlag.finalized = true;
    writeFileSync(statePath, JSON.stringify(forgedFlag));
    const vetoed = new R.RotationManager(s.plan, s.options);
    assert.throws(() => vetoed.finalize({ vetoes: [F.veto] }), /vetoed/);
    assert.throws(() => vetoed.retire_old_root(), R.RotationError);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rotation: forged or tampered state is refused", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-rot-bad-"));
  try {
    const work = path.join(dir, "rotation");
    cpSync(path.join(FIXDIR, "rotation"), work, { recursive: true });
    const statePath = path.join(work, "state.json");
    const s = setup(work);
    // forge expected_items: MAC no longer matches
    const forged = JSON.parse(readFileSync(statePath, "utf8"));
    forged.expected_items = ["item-0"];
    writeFileSync(statePath, JSON.stringify(forged));
    const bad = new R.RotationManager(s.plan, s.options);
    assert.throws(() => bad.verify_reseal(), /rotation expected item set is unauthenticated/);
    assert.throws(() => bad.finalize(), /rotation expected item set is unauthenticated/);
    assert.throws(() => bad.retire_old_root(), R.RotationError);
    // reseal_batch must not launder a forged expected_items set: it refuses
    // before merging caller data and never rewrites the state MAC, so
    // verify_reseal stays refused afterwards.
    assert.throws(
      () =>
        bad.reseal_batch(
          {
            "item-1": {
              old_blob: hexToBytes(forged.items["item-1"].old_blob),
              habitat: hexToBytes(forged.items["item-1"].habitat),
            },
          },
          { batch_size: 1 },
        ),
      /rotation expected item set is unauthenticated/,
    );
    assert.deepEqual(JSON.parse(readFileSync(statePath, "utf8")).expected_items, ["item-0"]);
    assert.throws(() => bad.verify_reseal(), /rotation expected item set is unauthenticated/);

    // tamper the stored new ciphertext while keeping expected_items intact
    cpSync(path.join(FIXDIR, "rotation"), work, { recursive: true });
    const state = JSON.parse(readFileSync(statePath, "utf8"));
    const blob = Buffer.from(state.items["item-0"].new_blob, "hex");
    blob[blob.length - 1] ^= 1;
    state.items["item-0"].new_blob = blob.toString("hex");
    writeFileSync(statePath, JSON.stringify(state));
    const tampered = new R.RotationManager(s.plan, s.options);
    assert.throws(() => tampered.verify_reseal(), /unauthenticated|verification failed/);
    assert.throws(() => tampered.finalize(), /unauthenticated|verification failed/);
    assert.throws(() => tampered.retire_old_root(), R.RotationError);

    // state for another plan is refused on load
    const otherRoot = new Uint8Array(32).fill(9);
    const otherPlan = R.planRotation(s.oldSoma, otherRoot, s.germline, {
      reason: "rotate",
    });
    const otherSplit = EC.splitRoot(otherRoot, { threshold: 2, shares: 3 });
    assert.throws(
      () =>
        new R.RotationManager(otherPlan, {
          ...s.options,
          new_shards: otherSplit.shards,
          new_metadata: otherSplit.metadata,
        }),
      /rotation state is malformed or for another plan/,
    );
    // new shards that do not reconstruct to the approved new root are refused
    assert.throws(
      () =>
        new R.RotationManager(s.plan, {
          ...s.options,
          new_shards: otherSplit.shards,
          new_metadata: otherSplit.metadata,
        }),
      /rotation new shards do not match the approved root/,
    );
    // unreadable state
    writeFileSync(statePath, "{not json");
    assert.throws(() => new R.RotationManager(s.plan, s.options), /rotation state is unreadable/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rotation: finalized branch rechecks approval and reseal data matches", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-rot-branch-"));
  try {
    const work = path.join(dir, "rotation");
    const s = setup(work);
    const otherGermline = GS.createGermline(HybridKeyPair.generate());
    const otherApproval = GS.approveRotation(otherGermline, s.oldSoma, s.newRoot, {
      reason: "rotate",
    });
    const badPlan = new R.RotationPlan({
      old_soma: s.oldSoma,
      new_root: s.newRoot,
      approval: otherApproval,
      mode: "routine",
      action_digest: GS.approvalDigest(otherApproval),
    });
    const rec = F.state_final.items["item-0"];
    const oldBlob = hexToBytes(rec.old_blob);
    const habitat = hexToBytes(rec.habitat);
    const manager = new R.RotationManager(badPlan, s.options);
    const data = { "item-0": { old_blob: oldBlob, habitat } };
    assert.deepEqual(manager.reseal_batch(data, { batch_size: 1 }), ["item-0"]);
    const statePath = path.join(work, "state.json");
    const forged = JSON.parse(readFileSync(statePath, "utf8"));
    forged.finalized = true;
    writeFileSync(statePath, JSON.stringify(forged));
    const reloaded = new R.RotationManager(badPlan, s.options);
    assert.throws(() => reloaded.finalize(), /approval signature is invalid/);
    assert.throws(() => reloaded.retire_old_root(), R.RotationError);

    const goodOptions = { ...s.options, state_path: path.join(dir, "good-state.json") };
    const good = new R.RotationManager(s.plan, goodOptions);
    assert.deepEqual(good.reseal_batch(data, { batch_size: 1 }), ["item-0"]);
    const flipped = new Uint8Array(oldBlob);
    flipped[flipped.length - 1] ^= 1;
    assert.throws(
      () =>
        good.reseal_batch(
          { "item-0": { old_blob: flipped, habitat } },
          { batch_size: 1 },
        ),
      /rotation existing item does not match supplied data/,
    );

    const otherRoot = new Uint8Array(32).fill(9);
    const otherSplit = EC.splitRoot(otherRoot, { threshold: 2, shares: 3 });
    assert.throws(
      () =>
        new R.RotationManager(s.plan, {
          ...s.options,
          old_shards: otherSplit.shards,
          old_metadata: otherSplit.metadata,
        }),
      /rotation old shards do not match the plan/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rotation: a __proto__ item id persists, reloads and verifies", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-rot-proto-"));
  try {
    const s = setup(dir, "revocation");
    const manager = new R.RotationManager(s.plan, s.options);
    const plaintext = new TextEncoder().encode("payload-proto");
    const habitat = hexToBytes(F.habitat);
    const oldBlob = BL.seal(BL.keyAt(hexToBytes(F.old_root), F.era), plaintext, {
      epoch: F.era,
      habitat,
    });
    const data = Object.create(null);
    data["__proto__"] = { old_blob: oldBlob, habitat };
    assert.deepEqual(manager.reseal_batch(data, { batch_size: 1 }), ["__proto__"]);
    assert.deepEqual(manager.verify_reseal(), { verified: 1 });
    const state = JSON.parse(readFileSync(path.join(dir, "state.json"), "utf8"));
    assert.ok(Object.prototype.hasOwnProperty.call(state.items, "__proto__"));
    const reloaded = new R.RotationManager(s.plan, s.options);
    assert.deepEqual(reloaded.verify_reseal(), { verified: 1 });
    const statePath = path.join(dir, "state.json");
    const tampered = JSON.parse(readFileSync(statePath, "utf8"));
    const blob = Buffer.from(tampered.items["__proto__"].new_blob, "hex");
    blob[blob.length - 1] ^= 1;
    tampered.items["__proto__"].new_blob = blob.toString("hex");
    writeFileSync(statePath, JSON.stringify(tampered));
    const bad = new R.RotationManager(s.plan, s.options);
    assert.throws(() => bad.verify_reseal(), /unauthenticated/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rotation: revocation needs signed owner and quorum proofs", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-rot-rev-"));
  try {
    const s = setup(dir, "revocation");
    assert.equal(s.plan.action_digest, F.resumed_plan.action_digest);
    const manager = new R.RotationManager(s.plan, s.options);
    // build a legacy root-derived old blob with the old era key (opens only)
    const plaintext = new TextEncoder().encode("payload-rev");
    const oldBlob = BL.seal(BL.keyAt(hexToBytes(F.old_root), F.era), plaintext, {
      epoch: F.era,
      habitat: hexToBytes(F.habitat),
    });
    assert.throws(
      () =>
        manager.reseal_batch(
          { "item-0": { old_blob: oldBlob, habitat: hexToBytes(F.habitat) } },
          { batch_size: 0 },
        ),
      /batch_size must be a positive int/,
    );
    assert.throws(
      () => manager.reseal_batch({ "item-0": { old_blob: "not-bytes", habitat: hexToBytes(F.habitat) } }),
      /rotation item is malformed/,
    );
    assert.deepEqual(manager.reseal_batch({}, { batch_size: 1 }), []);
    assert.deepEqual(
      manager.reseal_batch(
        { "item-0": { old_blob: oldBlob, habitat: hexToBytes(F.habitat) } },
        { batch_size: 1 },
      ),
      ["item-0"],
    );
    assert.deepEqual(manager.verify_reseal(), { verified: 1 });
    assert.throws(() => manager.retire_old_root(), /old root cannot be retired before finalize/);
    assert.throws(() => manager.finalize(), /revocation requires signed owner authorization/);
    const veto = GS.signVeto(s.germline, {
      action_digest: s.plan.action_digest,
      era: F.era,
      reason: "cannot block revocation",
    });
    assert.throws(
      () => manager.finalize({ vetoes: [veto], owner_approval: true, revocation_quorum: true }),
      /not caller booleans/,
    );
    const ownerProof = R.signOwnerAuthorization(s.ownerKp, s.plan, { reason: "owner approves" });
    const quorumProofs = ["q1", "q2"].map((signer) =>
      R.signQuorumAuthorization(s.quorumKps[signer], s.plan, {
        signer_id: signer,
        reason: "quorum approves",
      }),
    );
    assert.throws(
      () => manager.finalize({ vetoes: [veto], owner_authorization: ownerProof }),
      /revocation requires signed quorum authorizations/,
    );
    const forgedOwner = R.signOwnerAuthorization(HybridKeyPair.generate(), s.plan, {
      reason: "forged",
    });
    assert.throws(
      () =>
        manager.finalize({
          vetoes: [veto],
          owner_authorization: forgedOwner,
          quorum_authorizations: quorumProofs,
        }),
      /revocation owner authorization is invalid/,
    );
    assert.throws(
      () =>
        manager.finalize({
          vetoes: [veto],
          owner_authorization: ownerProof,
          quorum_authorizations: quorumProofs.slice(0, 1),
        }),
      /revocation quorum authorization threshold not met/,
    );
    assert.throws(
      () =>
        manager.finalize({
          vetoes: [veto],
          owner_authorization: ownerProof,
          quorum_authorizations: [quorumProofs[0], quorumProofs[0]],
        }),
      /revocation quorum authorization duplicates a signer/,
    );
    assert.throws(
      () =>
        manager.finalize({
          vetoes: [veto],
          owner_authorization: ownerProof,
          quorum_authorizations: "not-a-sequence",
        }),
      /revocation quorum authorizations must be a sequence/,
    );
    const newSoma = manager.finalize({
      vetoes: [veto],
      owner_authorization: ownerProof,
      quorum_authorizations: quorumProofs,
    });
    assert.equal(newSoma.commitment, s.plan.new_commitment);
    assert.equal(newSoma.era, F.era + 1);
    assert.deepEqual(manager.retire_old_root().retired, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rotation: policy and constructor validation", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-rot-val-"));
  try {
    const s = setup(dir);
    const ownerPub = s.ownerKp.public;
    assert.throws(
      () => new R.RevocationPolicy({ owner_public: {}, quorum_publics: { q1: ownerPub }, quorum_threshold: 1 }),
      /owner_public must be a HybridPublicKey/,
    );
    assert.throws(
      () => new R.RevocationPolicy({ owner_public: ownerPub, quorum_publics: {}, quorum_threshold: 1 }),
      /quorum_publics must be a non-empty map/,
    );
    assert.throws(
      () => new R.RevocationPolicy({ owner_public: ownerPub, quorum_publics: { "bad id": ownerPub }, quorum_threshold: 1 }),
      /signer id is invalid/,
    );
    assert.throws(
      () => new R.RevocationPolicy({ owner_public: ownerPub, quorum_publics: { q1: "x" }, quorum_threshold: 1 }),
      /quorum public key is invalid/,
    );
    assert.throws(
      () => new R.RevocationPolicy({ owner_public: ownerPub, quorum_publics: { q1: ownerPub }, quorum_threshold: 2 }),
      /threshold is invalid/,
    );
    assert.throws(
      () =>
        new R.RevocationPolicy({
          owner_public: ownerPub,
          quorum_publics: { q1: ownerPub, q2: ownerPub },
          quorum_threshold: 1,
        }),
      /must be distinct/,
    );
    assert.throws(() => R.planRotation({}, s.newRoot, s.germline, { reason: "x" }), /old_soma must be a SomaState/);
    assert.throws(() => R.planRotation(s.oldSoma, new Uint8Array(31), s.germline, { reason: "x" }), /new_root must be exactly 32 bytes/);
    assert.throws(() => R.planRotation(s.oldSoma, s.newRoot, {}, { reason: "x" }), /germline must be a GermlineAuthority/);
    assert.throws(() => R.planRotation(s.oldSoma, s.newRoot, s.germline, { reason: "x", mode: "bogus" }), /mode must be routine or revocation/);
    assert.throws(() => new R.RotationManager({}, s.options), /plan must be a RotationPlan/);
    assert.throws(
      () => new R.RotationManager(s.plan, { ...s.options, germline_public: "nope" }),
      /germline_public is required/,
    );
    assert.throws(
      () => new R.RotationManager(s.plan, { ...s.options, revocation_policy: {} }),
      /revocation_policy must be a RevocationPolicy/,
    );
    const routineManager = new R.RotationManager(s.plan, s.options);
    assert.throws(() => routineManager.finalize(), /rotation has no re-sealed items/);
    assert.throws(() => routineManager.retire_old_root(), /old root cannot be retired before finalize/);
    assert.throws(
      () => R.signOwnerAuthorization({}, s.plan, { reason: "x" }),
      /owner signer must be a HybridKeyPair/,
    );
    assert.throws(
      () => R.signOwnerAuthorization(s.ownerKp, s.plan, { reason: "x" }),
      /revocation authorization requires a revocation plan/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
