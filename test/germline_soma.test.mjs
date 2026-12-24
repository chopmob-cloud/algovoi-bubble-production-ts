// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as GS from "../dist/germline_soma.js";
import * as BL from "../dist/core/bubble_life.js";
import { bytesToHex, hexToBytes } from "../dist/core/bytes.js";
import {
  HybridKeyPair,
  HybridPublicKey,
  PRODUCTION_SUITE,
  verifySignedStatement,
} from "../dist/production_common.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX = JSON.parse(readFileSync(path.join(HERE, "fixtures", "core_vectors.json"), "utf8"));
const G = FIX.germline_soma;

function germKeypair() {
  return HybridKeyPair.fromPrivateSeeds(hexToBytes(FIX.production_common.classical_seed), hexToBytes(FIX.production_common.pqc_seed));
}

test("germline_soma: authority opens the Python-signed approval and rotation matches", () => {
  const germline = GS.createGermline(germKeypair());
  assert.deepEqual(germline.public.toDict(), G.germline_public);
  assert.equal(germline.toString(), "GermlineAuthority(<governance key hidden>)");
  assert.equal(germline.root, undefined);

  const soma = GS.createSoma({ root: hexToBytes(G.soma_root), generation: G.generation, era: G.era });
  assert.equal(soma.commitment, G.commitment);
  assert.equal(bytesToHex(soma.eraKey()), G.era_key);

  const approval = GS.approveRotation(germline, soma, hexToBytes(G.new_root), { reason: "rotating the soma" });
  // ML-DSA-65 signatures are not byte-identical across libraries (hedged vs
  // deterministic rnd); the classical Ed25519 signature is deterministic and
  // the signed payload digest is identical.
  assert.equal(approval.classical_signature, G.approval.classical_signature);
  assert.equal(GS.approvalDigest(approval), G.approval_digest);
  assert.equal(approval.suite_id, PRODUCTION_SUITE);
  assert.equal(
    verifySignedStatement(G.approval, germline.public, { expected_suite: PRODUCTION_SUITE, expected_era: G.era }),
    true,
  );
  assert.equal(
    verifySignedStatement(approval, germline.public, { expected_suite: PRODUCTION_SUITE, expected_era: G.era }),
    true,
  );
  assert.equal(GS.applyRotation(soma, approval, hexToBytes(G.new_root), germline.public).era, G.rotated.era);

  const rotated = GS.applyRotation(soma, G.approval, hexToBytes(G.new_root), new HybridPublicKey(hexToBytes(G.germline_public.classical), hexToBytes(G.germline_public.pqc)));
  assert.equal(rotated.generation, G.rotated.generation);
  assert.equal(rotated.era, G.rotated.era);
  assert.equal(rotated.commitment, G.rotated.commitment);
  assert.equal(bytesToHex(rotated.eraKey()), G.rotated.era_key);
  assert.equal(bytesToHex(rotated.root), G.new_root);
  assert.equal(bytesToHex(rotated.eraKey(G.rotated.era)), G.rotated.era_key);
  assert.equal(bytesToHex(BL.keyAt(hexToBytes(G.soma_root), G.era)), G.era_key);
});

test("germline_soma: rotation refusals fail closed", () => {
  const germline = GS.createGermline(germKeypair());
  const soma = GS.createSoma({ root: hexToBytes(G.soma_root), generation: G.generation, era: G.era });
  const pub = germline.public;
  const newRoot = hexToBytes(G.new_root);
  const approval = G.approval;

  assert.throws(() => GS.applyRotation(soma, approval, hexToBytes(G.soma_root), pub), /new soma root does not match/);
  assert.throws(() => GS.applyRotation(soma, approval, new Uint8Array(31), pub), GS.GermlineSomaError);
  assert.throws(
    () => GS.applyRotation(soma, approval, newRoot, pub, { expected_type: "other" }),
    /unsupported approval type/,
  );
  const otherGerm = GS.createGermline(HybridKeyPair.generate());
  assert.throws(() => GS.applyRotation(soma, approval, newRoot, otherGerm.public), /signature is invalid/);
  // era mismatch
  const older = GS.createSoma({ root: hexToBytes(G.soma_root), generation: G.generation, era: G.era - 1 });
  assert.throws(() => GS.applyRotation(older, approval, newRoot, pub), /signature is invalid/);
  // payload tamper (signature still checked first)
  const tampered = { ...approval, payload: { ...approval.payload, generation: 99 } };
  assert.throws(() => GS.applyRotation(soma, tampered, newRoot, pub), /signature is invalid/);

  assert.throws(() => GS.approveRotation(germline, soma, newRoot, { reason: "   " }), GS.GermlineSomaError);
  assert.throws(() => GS.approveRotation(germline, soma, newRoot, { reason: "x".repeat(257) }), GS.GermlineSomaError);
  assert.throws(() => GS.approveRotation(germline, soma, new Uint8Array(33), { reason: "ok" }), GS.GermlineSomaError);
  assert.throws(() => GS.approveRotation(null, soma, newRoot, { reason: "ok" }), GS.GermlineSomaError);
});

test("germline_soma: veto signing and verification", () => {
  const germline = GS.createGermline(germKeypair());
  const veto = GS.signVeto(germline, { action_digest: G.veto_action_digest, era: G.era, reason: "veto action" });
  assert.equal(veto.classical_signature, G.veto.classical_signature);
  assert.equal(GS.verifyVeto(G.veto, germline.public), true);
  assert.equal(GS.verifyVeto(veto, germline.public), true);
  assert.equal(GS.verifyVeto(veto, germline.public, { expected_action_digest: G.veto_action_digest }), true);
  assert.equal(GS.verifyVeto(veto, germline.public, { expected_era: G.era }), true);
  assert.equal(GS.verifyVeto(veto, germline.public, { expected_action_digest: "00".repeat(32) }), false);
  assert.equal(GS.verifyVeto(veto, germline.public, { expected_era: G.era + 1 }), false);
  assert.equal(GS.verifyVeto({ ...veto, payload: { ...veto.payload, reason: "changed" } }, germline.public), false);
  assert.equal(GS.verifyVeto({ ...veto, payload: { ...veto.payload, extra: 1 } }, germline.public), false);
  assert.equal(GS.verifyVeto({ ...veto, era: G.era + 1 }, germline.public), false);
  assert.equal(GS.verifyVeto("nope", germline.public), false);
  assert.equal(GS.verifyVeto(veto, "nope"), false);
  assert.throws(() => GS.signVeto(germline, { action_digest: "AB".repeat(32), era: 1, reason: "x" }), GS.GermlineSomaError);
  assert.throws(() => GS.signVeto(germline, { action_digest: "aa".repeat(32), era: 0, reason: "x" }), GS.GermlineSomaError);
  assert.throws(() => GS.signVeto(germline, { action_digest: "aa".repeat(32), era: 1, reason: "" }), GS.GermlineSomaError);
});

test("germline_soma: SomaState validates its fields", () => {
  assert.throws(() => GS.createSoma({ root: new Uint8Array(31) }), GS.GermlineSomaError);
  assert.throws(() => GS.createSoma({ root: hexToBytes(G.soma_root), generation: -1 }), GS.GermlineSomaError);
  assert.throws(() => GS.createSoma({ root: hexToBytes(G.soma_root), era: 0 }), GS.GermlineSomaError);
  const soma = GS.createSoma({ root: hexToBytes(G.soma_root), era: 2 });
  assert.throws(() => soma.eraKey(0), GS.GermlineSomaError);
  assert.throws(() => soma.eraKey(1.5), GS.GermlineSomaError);
  const fresh = GS.createSoma();
  assert.equal(fresh.root.length, 32);
  assert.notEqual(bytesToHex(fresh.root), bytesToHex(GS.createSomaRoot()));
  const input = new Uint8Array(hexToBytes(G.soma_root));
  const copied = GS.createSoma({ root: input, generation: G.generation, era: G.era });
  const before = copied.commitment;
  input[0] ^= 0xff;
  assert.equal(copied.commitment, before);
  const exposed = copied.root;
  exposed[0] ^= 0xff;
  assert.equal(copied.commitment, before);
  assert.notEqual(bytesToHex(exposed), bytesToHex(copied.root));
});

test("germline_soma: TS approval verifies in the Python construction shape", () => {
  // structural check: the signed statement verifies with the shared verifier.
  const germline = GS.createGermline(germKeypair());
  const soma = GS.createSoma({ root: hexToBytes(G.soma_root), generation: G.generation, era: G.era });
  const approval = GS.approveRotation(germline, soma, hexToBytes(G.new_root), { reason: "rotating the soma" });
  assert.equal(
    verifySignedStatement(approval, germline.public, { expected_suite: PRODUCTION_SUITE, expected_era: G.era }),
    true,
  );
  assert.deepEqual(Object.keys(approval).sort(), [
    "classical_signature",
    "era",
    "payload",
    "pqc_signature",
    "suite_id",
  ]);
});
