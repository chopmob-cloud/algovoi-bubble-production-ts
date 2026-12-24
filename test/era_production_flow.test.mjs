// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as EF from "../dist/era_production_flow.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX = JSON.parse(readFileSync(path.join(HERE, "fixtures", "core_vectors.json"), "utf8"));
const F = FIX.era_production_flow;
const PROFILE = FIX.production_profile.profile;

function clone(v) {
  return JSON.parse(JSON.stringify(v));
}

test("era_production_flow: 23-check flow matches the Python report", () => {
  const report = EF.runEraFlow(PROFILE);
  assert.deepEqual(EF.reportToDict(report), F.report);
  assert.equal(report.ok, true);
  assert.equal(report.checks.length, 23);
  EF.assertEraFlow(report);
});

test("era_production_flow: input refusals match Python messages", () => {
  const cases = [
    ["empty_habitat", { habitat: new Uint8Array(0) }],
    ["empty_payload", { payload: new Uint8Array(0) }],
    ["era_zero", { era: 0 }],
  ];
  for (const [name, options] of cases) {
    assert.throws(
      () => EF.runEraFlow(PROFILE, options),
      (error) => {
        assert.ok(error instanceof EF.EraFlowError, name);
        assert.equal(error.message, F.errors[name], name);
        return true;
      },
    );
  }
  const low = clone(PROFILE);
  low.threshold = { k: 1, n: 2, min_domains: 1 };
  assert.throws(
    () => EF.runEraFlow(low),
    (error) => error instanceof EF.EraFlowError && error.message === F.errors.threshold_below_two,
  );
  const refused = clone(PROFILE);
  refused.audit.reachable = false;
  assert.throws(
    () => EF.runEraFlow(refused),
    (error) => error instanceof EF.EraFlowError && error.message.startsWith("production profile refused: "),
  );
  const malformed = clone(PROFILE);
  malformed.extra = 1;
  assert.throws(
    () => EF.runEraFlow(malformed),
    (error) => error instanceof EF.EraFlowError && error.message.startsWith("production profile refused: profile must have exactly"),
  );
  assert.throws(() => EF.runEraFlow(PROFILE, { era: 100_001 }), /era exceeds supported maximum/);
});

test("era_production_flow: assertEraFlow fails closed", () => {
  assert.throws(
    () => EF.assertEraFlow(null),
    (error) => error instanceof EF.EraFlowError && error.message === F.errors.assert_invalid,
  );
  const report = EF.runEraFlow(PROFILE, { era: 2 });
  assert.equal(report.initial_era, 2);
  assert.equal(report.rotated_era, 3);
  assert.equal(report.ok, true);
  const broken = { ...report, ok: false, checks: report.checks.map(([n, ok], i) => [n, i === 0 ? false : ok]) };
  assert.throws(
    () => EF.assertEraFlow(broken),
    /ERA production flow refused: production_profile_ready/,
  );
});

test("era_production_flow: optional terminal custodian path is proven", async () => {
  const ED = await import("../dist/core/era_destroy.js");
  const report = EF.runEraFlow(PROFILE, {
    terminalCustodian: new ED.ReferenceCustodian({ allowInsecureSandbox: true }),
  });
  assert.equal(report.ok, true);
  assert.equal(report.checks.length, 26);
  const checks = new Map(report.checks);
  for (const name of [
    "terminal_era_custodian_round_trip",
    "terminal_era_destroy_refused",
    "terminal_era_backup_cannot_resurrect",
  ]) {
    assert.equal(checks.get(name), true, name);
  }
  EF.assertEraFlow(report);
  assert.throws(
    () => EF.runEraFlow(PROFILE, { terminalCustodian: {} }),
    (error) => error instanceof EF.EraFlowError && /terminal era flow refused/.test(error.message),
  );
});
