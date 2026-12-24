// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as PP from "../dist/production_profile.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX = JSON.parse(readFileSync(path.join(HERE, "fixtures", "core_vectors.json"), "utf8"));
const P = FIX.production_profile;

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

test("production_profile: every Python scenario matches its report", () => {
  for (const [name, scenario] of Object.entries(P.scenarios)) {
    const report = PP.validateProductionProfile(scenario.profile, scenario.topology);
    assert.deepEqual(report, { ok: scenario.ok, refusals: scenario.refusals }, name);
    // deterministic across repeated runs
    const again = PP.validateProductionProfile(scenario.profile, scenario.topology);
    assert.deepEqual(again, report, name);
    // refusal list sorted
    assert.deepEqual(report.refusals, [...report.refusals].sort(), name);
  }
  assert.deepEqual(PP.reportToDict(PP.validateProductionProfile(P.profile, P.topology)), {
    ok: true,
    refusals: [],
  });
});

test("production_profile: parsed objects are accepted and raw inputs are coerced", () => {
  const parsedProfile = PP.ProductionProfile.fromMapping(P.profile);
  const parsedTopology = PP.Topology.fromMapping(P.topology);
  const report = PP.validateProductionProfile(parsedProfile, parsedTopology);
  assert.deepEqual(report, { ok: true, refusals: [] });
  const broker = PP.BrokerConfig.fromMapping(P.profile.broker);
  const deployment = PP.DeploymentConfig.fromMapping(P.profile.deployment);
  assert.deepEqual(PP.validateProductionProfile(parsedProfile, parsedTopology, broker, deployment), {
    ok: true,
    refusals: [],
  });
  // broker/deployment overrides via plain mappings
  const badBroker = clone(P.profile.broker);
  badBroker.host = "h1";
  assert.ok(
    PP.validateProductionProfile(P.profile, P.topology, badBroker).refusals.includes(
      "broker_on_custodian_host:h1",
    ),
  );
  const badDeployment = clone(P.profile.deployment);
  badDeployment.platform = "windows";
  assert.ok(
    PP.validateProductionProfile(P.profile, P.topology, null, badDeployment).refusals.includes(
      "unsupported_platform",
    ),
  );
});

test("production_profile: assertProductionReady reports the refusals", () => {
  const scenario = P.scenarios.audit_unreachable;
  assert.throws(
    () => PP.assertProductionReady(scenario.profile, scenario.topology),
    (error) => {
      assert.ok(error instanceof PP.ProductionPolicyError);
      assert.equal(error.message, P.assert_message_example);
      for (const refusal of scenario.refusals) {
        assert.ok(error.message.includes(refusal));
      }
      return true;
    },
  );
  PP.assertProductionReady(P.profile, P.topology);
});

test("production_profile: malformed inputs throw ProductionPolicyError", () => {
  const bad = (mutateProfile, mutateTopology) => {
    const profile = clone(P.profile);
    const topology = clone(P.topology);
    if (mutateProfile) mutateProfile(profile);
    if (mutateTopology) mutateTopology(topology);
    return () => PP.validateProductionProfile(profile, topology);
  };
  for (const fn of [
    bad((p) => { p.unexpected = 1; }),
    bad((p) => { p.schema = "wrong"; }),
    bad((p) => { p.version = true; }),
    bad((p) => { p.threshold.extra = 1; }),
    bad((p) => { p.threshold.k = 0; }),
    bad((p) => { p.threshold.k = 4; }),
    bad((p) => { p.threshold.n = 65; }),
    bad((p) => { p.threshold.k = true; }),
    bad((p) => { p.broker.caller_allowlist = ["x".repeat(65)]; }),
    bad((p) => { p.broker.extra = "x"; }),
    bad((p) => { p.providers = []; }),
  ]) {
    assert.throws(fn, PP.ProductionPolicyError);
  }
  // topology envelope validation
  for (const mutateTopology of [
    (t) => { t.shares[0].envelope.version = 0; },
    (t) => { t.shares[0].envelope.kdf = "md5"; },
    (t) => { t.shares[0].envelope.kdf_floor = 22; },
    (t) => { t.shares[0].envelope.kdf_ceiling = 10_000_001; },
    (t) => { t.shares[0].envelope.salt = "11".repeat(31); },
    (t) => { t.shares[0].envelope.nonce = "a1".repeat(11); },
    (t) => { t.shares[0].envelope.salt = "AA".repeat(32); },
  ]) {
    assert.throws(bad(null, mutateTopology), PP.ProductionPolicyError);
  }
  // private file paths
  for (const badPath of ["relative/key", "/etc/../key", "/etc//key"]) {
    assert.throws(bad((p) => { p.files[0].path = badPath; }), PP.ProductionPolicyError);
  }
  assert.throws(bad((p) => { p.files.push(clone(p.files[0])); }), PP.ProductionPolicyError);
  // deployment mode must be a string
  for (const badMode of [[], {}, ["production"]]) {
    assert.throws(bad((p) => { p.deployment.mode = badMode; }), PP.ProductionPolicyError);
  }
  // anchor key shapes
  for (const badKey of ["   ", "\n", "a\u0000b", "x".repeat(65)]) {
    assert.throws(bad((p) => { p.anchor.key_id = badKey; }), PP.ProductionPolicyError);
  }
  // optional controls
  assert.throws(bad((p) => { p.optional_controls = ["tpm", "tpm"]; }), PP.ProductionPolicyError);
  assert.throws(bad((p) => { p.optional_controls = "tpm"; }), PP.ProductionPolicyError);
  // hardware verifier without hardware
  assert.throws(
    bad((p) => { p.providers[0].hardware_verifier = "attestor-without-hardware"; }),
    PP.ProductionPolicyError,
  );
});

test("production_profile: optional controls are recorded but never required", () => {
  const profile = clone(P.profile);
  profile.optional_controls = ["os_keystore", "tpm"];
  const report = PP.validateProductionProfile(profile, P.topology);
  assert.deepEqual(report, { ok: true, refusals: [] });
  const parsed = PP.ProductionProfile.fromMapping(profile);
  assert.deepEqual(parsed.optional_controls, ["os_keystore", "tpm"]);
});

test("production_profile: endpoint shapes are validated like Python", () => {
  const auditOk = (sink) => {
    const profile = clone(P.profile);
    profile.audit.sink = sink;
    return PP.validateProductionProfile(profile, P.topology);
  };
  for (const badSink of ["https://", "tls://", "https:///path", "unix://relative", "unix:///"]) {
    const report = auditOk(badSink);
    assert.equal(report.ok, false, badSink);
    assert.ok(report.refusals.includes("audit_sink_invalid"), badSink);
  }
  assert.equal(auditOk("unix:///run/audit.sock").ok, true);
  assert.equal(auditOk("tls://audit.example:8443/sink").ok, true);
});

test("production_profile: CLI main exit codes and payloads", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-pp-cli-"));
  const profileFile = path.join(dir, "profile.json");
  const topologyFile = path.join(dir, "topology.json");
  const write = (file, value) => writeFileSync(file, typeof value === "string" ? value : JSON.stringify(value, null, 2));
  write(profileFile, P.profile);
  write(topologyFile, P.topology);
  const captured = [];
  const originalWrite = process.stdout.write;
  process.stdout.write = (chunk) => {
    captured.push(String(chunk));
    return true;
  };
  try {
    assert.equal(PP.main(["--profile", profileFile, "--topology", topologyFile, "--json"]), 0);
    let payload = JSON.parse(captured.splice(0).join(""));
    assert.deepEqual(payload, { ok: true, refusals: [] });

    const badProfile = clone(P.profile);
    badProfile.audit.reachable = false;
    write(profileFile, badProfile);
    assert.equal(PP.main(["--profile", profileFile, "--topology", topologyFile, "--json"]), 1);
    payload = JSON.parse(captured.splice(0).join(""));
    assert.equal(payload.ok, false);
    assert.ok(payload.refusals.includes("audit_unreachable"));

    write(profileFile, "{not json");
    assert.equal(PP.main(["--profile", profileFile, "--topology", topologyFile, "--json"]), 2);
    payload = JSON.parse(captured.splice(0).join(""));
    assert.equal(payload.ok, false);
    assert.ok(payload.refusals.length > 0);

    write(
      profileFile,
      JSON.stringify(P.profile).replace(
        '"schema":"bubble-production-profile-v1"',
        '"schema":"bubble-production-profile-v1","schema":"bubble-production-profile-v1"',
      ),
    );
    assert.equal(PP.main(["--profile", profileFile, "--topology", topologyFile, "--json"]), 2);
    payload = JSON.parse(captured.splice(0).join(""));
    assert.equal(payload.ok, false);
    assert.ok(payload.refusals.some((r) => r.includes("duplicate JSON key")));

    assert.equal(PP.main(["--json"]), 2);
    assert.equal(JSON.parse(captured.splice(0).join("")).ok, false);
  } finally {
    process.stdout.write = originalWrite;
    rmSync(dir, { recursive: true, force: true });
  }
});
