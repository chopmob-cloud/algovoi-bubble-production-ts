// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as AQ from "../dist/amphibious_quorum.js";
import { hexToBytes } from "../dist/core/bytes.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX = JSON.parse(readFileSync(path.join(HERE, "fixtures", "core_vectors.json"), "utf8"));
const A = FIX.amphibious_quorum;

function keypairFor(name) {
  const k = A.keys[name];
  return { ...k };
}

test("amphibious_quorum: evaluates the Python approvals and decisions", () => {
  const registry = new Map();
  for (const a of A.approvers) {
    registry.set(
      a.approver_id,
      new AQ.Approver({
        approver_id: a.approver_id,
        domain: a.domain,
        phase: a.phase,
        public: AQ_ApproverPublic(a.public),
      }),
    );
  }
  const req = AQ.createRequest({
    request_id: A.request.request_id,
    action_digest: A.request.action_digest,
    era: A.request.era,
    nonce: A.request.nonce,
  });
  assert.deepEqual(req, A.request);
  const decision = AQ.evaluateQuorum(A.request, A.approvals, registry, { threshold: 2 });
  assert.deepEqual(decision, A.decision);
  assert.equal(decision.ok, true);
  const waterOnly = AQ.evaluateQuorum(A.request, [A.approvals[0]], registry, { threshold: 2 });
  assert.deepEqual(waterOnly, A.water_only_decision);
  assert.equal(waterOnly.ok, false);
  assert.deepEqual(waterOnly.reasons, ["missing_phase:air", "insufficient_domains:1<2"]);
});

import { HybridPublicKey } from "../dist/production_common.js";
function AQ_ApproverPublic(dict) {
  return new HybridPublicKey(hexToBytes(dict.classical), hexToBytes(dict.pqc));
}

test("amphibious_quorum: signApproval matches Python-classical signature and verifies", () => {
  const k = A.keys["water-1"];
  const kp = HybridKeyPairFrom(k);
  const approver = new AQ.Approver({
    approver_id: A.approvers[0].approver_id,
    domain: A.approvers[0].domain,
    phase: A.approvers[0].phase,
    public: kp.public,
  });
  const signed = AQ.signApproval(approver, kp, A.request);
  const py = A.approvals[0];
  assert.equal(signed.classical_signature, py.classical_signature);
  assert.deepEqual(signed.payload, py.payload);
  assert.equal(signed.era, py.era);
  const verifyRegistry = new Map([[approver.approver_id, approver]]);
  const decision = AQ.evaluateQuorum(
    A.request,
    [signed],
    verifyRegistry,
    { threshold: 1, min_domains: 1, required_phases: [approver.phase] },
  );
  assert.equal(decision.ok, true);
  // mismatched keypair refused
  const other = HybridKeyPairFrom(A.keys["air-1"]);
  assert.throws(() => AQ.signApproval(approver, other, A.request), AQ.AmphibiousError);
  assert.throws(() => AQ.signApproval(approver, kp, { ...A.request, nonce: "bad nonce!" }), AQ.AmphibiousError);
  assert.throws(() => AQ.signApproval("x", kp, A.request), AQ.AmphibiousError);
});

import { HybridKeyPair } from "../dist/production_common.js";
function HybridKeyPairFrom(k) {
  return HybridKeyPair.fromPrivateSeeds(hexToBytes(k.classical_seed), hexToBytes(k.pqc_seed));
}

test("amphibious_quorum: evaluation rejections fail closed", () => {
  const reg = new Map();
  for (const a of A.approvers) {
    reg.set(
      a.approver_id,
      new AQ.Approver({
        approver_id: a.approver_id,
        domain: a.domain,
        phase: a.phase,
        public: AQ_ApproverPublic(a.public),
      }),
    );
  }
  // malformed request
  let d = AQ.evaluateQuorum({ ...A.request, extra: 1 }, A.approvals, reg, { threshold: 2 });
  assert.deepEqual(d.reasons, ["malformed_request"]);
  // malformed registry (array duplicate)
  d = AQ.evaluateQuorum(A.request, A.approvals, [reg.get("air-1"), reg.get("air-1")], { threshold: 2 });
  assert.deepEqual(d.reasons, ["malformed_registry"]);
  // malformed approvals
  d = AQ.evaluateQuorum(A.request, "nope", reg, { threshold: 2 });
  assert.deepEqual(d.reasons, ["malformed_approvals"]);
  d = AQ.evaluateQuorum(A.request, { 0: A.approvals[0] }, reg, { threshold: 2 });
  assert.deepEqual(d.reasons, ["malformed_approvals"]);
  // unregistered approver
  const stranger = { ...A.approvals[0], payload: { ...A.approvals[0].payload, approver_id: "ghost" } };
  d = AQ.evaluateQuorum(A.request, [stranger], reg, { threshold: 2 });
  assert.deepEqual(d.reasons[0], "unregistered_approver:ghost");
  // duplicate approver
  d = AQ.evaluateQuorum(A.request, [A.approvals[0], A.approvals[0]], reg, { threshold: 2 });
  assert.ok(d.reasons.includes("duplicate_approver:water-1"));
  // invalid approval (tampered payload)
  const tampered = { ...A.approvals[0], payload: { ...A.approvals[0].payload, nonce: "other" } };
  d = AQ.evaluateQuorum(A.request, [tampered], reg, { threshold: 2 });
  assert.ok(d.reasons.includes("invalid_approval:water-1"));
  // threshold validation
  assert.throws(() => AQ.evaluateQuorum(A.request, A.approvals, reg, { threshold: 0 }), AQ.AmphibiousError);
  assert.throws(
    () => AQ.evaluateQuorum(A.request, A.approvals, reg, { threshold: 1, required_phases: [] }),
    AQ.AmphibiousError,
  );
  assert.throws(
    () => AQ.evaluateQuorum(A.request, A.approvals, reg, { threshold: 1, required_phases: ["water", "water"] }),
    AQ.AmphibiousError,
  );
});

test("amphibious_quorum: foam margin reports match Python", () => {
  const ok = AQ.assessFoamMargin({ "dom-a": 0.4, "dom-b": 0.35, "dom-c": 0.25 }, { threshold: 0.6 });
  assert.deepEqual(ok, A.foam_ok);
  assert.equal(ok.ok, true);
  AQ.assertFoamMargin(ok);
  const coarse = AQ.assessFoamMargin({ "dom-a": 0.7, "dom-b": 0.3 }, { threshold: 0.6 });
  assert.deepEqual(coarse, A.foam_coarse);
  assert.equal(coarse.ok, false);
  assert.throws(() => AQ.assertFoamMargin(coarse), AQ.FoamPolicyError);
  try {
    AQ.assertFoamMargin(coarse);
  } catch (err) {
    assert.match(err.message, /foam margin refused: thin_margin, coarsened/);
  }
  const short = AQ.assessFoamMargin({ "dom-a": 0.2, "dom-b": 0.2 }, { threshold: 0.6 });
  assert.deepEqual(short, A.foam_short);
  assert.deepEqual(short.reasons, ["insufficient_shares"]);
  assert.throws(() => AQ.assertFoamMargin({ nope: true }), AQ.FoamPolicyError);
  assert.throws(() => AQ.assertFoamMargin(null), AQ.FoamPolicyError);
  assert.throws(() => AQ.assessFoamMargin({}, { threshold: 0.6 }), AQ.AmphibiousError);
  assert.throws(() => AQ.assessFoamMargin({ a: 1 }, { threshold: 0 }), AQ.AmphibiousError);
  assert.throws(() => AQ.assessFoamMargin({ a: 1 }, { threshold: 0.5, max_domain_weight: 0 }), AQ.AmphibiousError);
  assert.throws(() => AQ.assessFoamMargin({ a: 0 }, { threshold: 0.5 }), AQ.AmphibiousError);
  assert.throws(() => AQ.assessFoamMargin({ "bad domain": 1 }, { threshold: 0.5 }), AQ.AmphibiousError);
});

test("amphibious_quorum: registerApprover returns an approver bound to a fresh keypair", () => {
  const { approver, keypair } = AQ.registerApprover("air-9", "dom-z", "air");
  assert.equal(approver.phase, "air");
  assert.equal(approver.domain, "dom-z");
  assert.equal(approver.approver_id, "air-9");
  assert.deepEqual(approver.public.toDict(), keypair.public.toDict());
  assert.throws(() => AQ.registerApprover("x", "dom", "fire"), AQ.AmphibiousError);
  assert.throws(() => AQ.registerApprover("-bad", "dom", "air"), AQ.AmphibiousError);
});
