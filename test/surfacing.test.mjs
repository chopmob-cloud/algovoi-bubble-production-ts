// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as SF from "../dist/surfacing.js";
import { hexToBytes } from "../dist/core/bytes.js";
import { HybridKeyPair, HybridPublicKey } from "../dist/production_common.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX = JSON.parse(readFileSync(path.join(HERE, "fixtures", "core_vectors.json"), "utf8"));
const S = FIX.surfacing;

function keypair() {
  return HybridKeyPair.fromPrivateSeeds(hexToBytes(S.key.classical_seed), hexToBytes(S.key.pqc_seed));
}

function custodianFromFixture() {
  return new SF.Custodian({
    custodian_id: S.custodian.custodian_id,
    domain: S.custodian.domain,
    share_commitment: S.custodian.share_commitment,
    public: new HybridPublicKey(hexToBytes(S.custodian.public.classical), hexToBytes(S.custodian.public.pqc)),
  });
}

test("surfacing: monitor accepts the Python surfacing record with a bound anchor", () => {
  const cust = custodianFromFixture();
  const monitor = new SF.SurfacingMonitor([cust]);
  const seen = [];
  const anchor = (digest) => {
    seen.push(digest);
    return { digest, anchor_id: "anchor-1" };
  };
  const digest = monitor.submit(S.record, { anchor });
  assert.equal(digest, S.digest);
  assert.deepEqual(seen, S.anchor_calls);
  const report = monitor.evaluate({ era: 5 });
  assert.deepEqual(report, S.report);
  assert.equal(report.ok, true);
  assert.equal(report.shares_destroyed, false);
  assert.equal(report.destruction_independent, true);
  const later = monitor.evaluate({ era: 6 });
  assert.deepEqual(later, S.report_later);
  assert.equal(later.ok, false);
  assert.equal(later.requires_rotation, true);
});

test("surfacing: counter must be strictly increasing and anchor must bind", () => {
  const cust = custodianFromFixture();
  const monitor = new SF.SurfacingMonitor([cust]);
  const okAnchor = (digest) => ({ digest, anchor_id: "a" });
  monitor.submit(S.record, { anchor: okAnchor });
  assert.throws(() => monitor.submit(S.record, { anchor: okAnchor }), /strictly increasing/);
  const d2 = monitor.submit(S.record2, { anchor: okAnchor });
  assert.notEqual(d2, S.digest);
  assert.throws(() => monitor.submit(S.record2, { anchor: okAnchor }), /strictly increasing/);

  const breaking = new SF.SurfacingMonitor([cust]);
  assert.throws(() => breaking.submit(S.record), /external anchor is required/);
  assert.throws(() => breaking.submit(S.record, { anchor: "x" }), /anchor must be callable/);
  assert.throws(() => breaking.submit(S.record, { anchor: () => "nope" }), /anchor receipt must be a mapping/);
  assert.throws(() => breaking.submit(S.record, { anchor: (d) => ({ digest: "00".repeat(32), anchor_id: "a" }) }), /does not bind this record/);
  assert.throws(() => breaking.submit(S.record, { anchor: (d) => ({ digest: d, anchor_id: "  " }) }), /must identify its anchor/);
  assert.throws(() => breaking.submit(S.record, { anchor: () => { throw new Error("down"); } }), /anchor failed/);
  const relaxed = new SF.SurfacingMonitor([cust], { require_anchor: false });
  assert.equal(relaxed.submit(S.record), S.digest);
});

test("surfacing: malformed records and registries fail closed", () => {
  const cust = custodianFromFixture();
  const monitor = new SF.SurfacingMonitor([cust]);
  const anchor = (digest) => ({ digest, anchor_id: "a" });
  assert.throws(() => monitor.submit("nope", { anchor }), /signed statement/);
  assert.throws(
    () => monitor.submit({ ...S.record, payload: { ...S.record.payload, extra: 1 } }, { anchor }),
    /malformed surfacing record payload/,
  );
  assert.throws(
    () => monitor.submit({ ...S.record, payload: { ...S.record.payload, custodian_id: "other" } }, { anchor }),
    /unregistered custodian/,
  );
  assert.throws(
    () => monitor.submit({ ...S.record, payload: { ...S.record.payload, era: 0 } }, { anchor }),
    /era must be/,
  );
  assert.throws(
    () => monitor.submit({ ...S.record, payload: { ...S.record.payload, type: "x" } }, { anchor }),
    /wrong surfacing schema or type/,
  );
  assert.throws(
    () => monitor.submit({ ...S.record, payload: { ...S.record.payload, domain: "dom-b" } }, { anchor }),
    /does not match registered custodian/,
  );
  assert.throws(
    () => monitor.submit({ ...S.record, payload: { ...S.record.payload, counter: 2 } }, { anchor }),
    /surfacing signature is invalid/,
  );
  assert.throws(() => monitor.evaluate({ era: 0 }), /era must be/);

  // registry validation
  assert.throws(() => new SF.SurfacingMonitor([]), /must not be empty/);
  assert.throws(() => new SF.SurfacingMonitor("x"), /mapping or iterable/);
  assert.throws(() => new SF.SurfacingMonitor([cust, cust]), /duplicate custodian: cust-1/);
  const other = new SF.Custodian({
    custodian_id: "cust-2",
    domain: "dom-b",
    share_commitment: S.custodian.share_commitment,
    public: cust.public,
  });
  assert.throws(
    () => new SF.SurfacingMonitor([cust, other]),
    /duplicate custodian public key across registry entries/,
  );
  const sameDomain = new SF.Custodian({
    custodian_id: "cust-3",
    domain: S.custodian.domain,
    share_commitment: "ab".repeat(32),
    public: HybridKeyPair.generate().public,
  });
  assert.throws(() => new SF.SurfacingMonitor([cust, sameDomain]), /duplicate custodian domain/);
  assert.throws(() => new SF.SurfacingMonitor(new Map([["k", cust]])), /registry keys must match/);
  assert.throws(() => new SF.SurfacingMonitor([{ not: "custodian" }]), /Custodian objects/);
});

test("surfacing: TS records and burst receipts match Python construction", () => {
  const kp = keypair();
  const cust = new SF.Custodian({
    custodian_id: S.custodian.custodian_id,
    domain: S.custodian.domain,
    share_commitment: S.custodian.share_commitment,
    public: kp.public,
  });
  const rec = SF.makeSurfacingRecord(cust, kp, { era: 5, counter: 1 });
  assert.equal(rec.classical_signature, S.record.classical_signature);
  assert.deepEqual(rec.payload, S.record.payload);
  const burst = SF.makeBurstReceipt(cust, kp, { era: 5, last_counter: 2, reason: "authority ended" });
  assert.equal(burst.classical_signature, S.burst.classical_signature);
  assert.deepEqual(burst.payload, S.burst.payload);
  assert.equal(SF.verifyBurstReceipt(S.burst, cust), true);
  assert.equal(SF.verifyBurstReceipt(S.burst, cust, { expected_era: 5 }), true);
  assert.equal(SF.verifyBurstReceipt(S.burst, cust, { expected_era: 4 }), false);
  assert.equal(SF.verifyBurstReceipt(burst, cust), true);
  assert.equal(SF.verifyBurstReceipt({ ...S.burst, payload: { ...S.burst.payload, reason: "x" } }, cust), false);
  assert.equal(SF.verifyBurstReceipt(S.burst, "x"), false);
  assert.equal(SF.verifyBurstReceipt("x", cust), false);
  assert.throws(() => SF.makeSurfacingRecord(cust, kp, { era: 0, counter: 1 }), SF.SurfacingError);
  assert.throws(() => SF.makeSurfacingRecord(cust, kp, { era: 1, counter: 0 }), SF.SurfacingError);
  assert.throws(() => SF.makeBurstReceipt(cust, kp, { era: 1, last_counter: -1, reason: "x" }), SF.SurfacingError);
  assert.throws(() => SF.makeBurstReceipt(cust, kp, { era: 1, last_counter: 1, reason: " " }), SF.SurfacingError);
  assert.throws(() => SF.makeSurfacingRecord(cust, HybridKeyPair.generate(), { era: 1, counter: 1 }), /does not match custodian/);

  const { custodian: fresh, keypair: fkp } = SF.registerCustodian("c-9", "dom-9", "cd".repeat(32));
  assert.equal(fresh.domain, "dom-9");
  assert.deepEqual(fresh.public.toDict(), fkp.public.toDict());
  assert.throws(() => SF.registerCustodian("c-9", "dom-9", "short"), SF.SurfacingError);
});
