// SPDX-License-Identifier: Apache-2.0
// Port of tests/test_ceremony_launcher.py. The Python tests monkeypatch
// `build`/`run`; ES modules cannot be patched, so the same paths are exercised
// through a real on-disk policy and a real ceremony request instead.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { sha256 } from "@noble/hashes/sha2.js";
import * as BL from "../dist/core/bubble_life.js";
import * as EC from "../dist/core/era_custody.js";
import * as CE from "../dist/ceremony.js";
import * as CL from "../dist/ceremony_launcher.js";
import * as GS from "../dist/germline_soma.js";
import * as PM from "../dist/production_metrics.js";
import { HybridKeyPair } from "../dist/production_common.js";
import { bytesToHex, utf8 } from "../dist/core/bytes.js";

const SUITE = "bubble-production-ceremony-v1";

function withDir(fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-cl-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function policyDict() {
  const keys = [0, 1, 2].map(() => HybridKeyPair.generate());
  const domains = {};
  for (let i = 0; i < 3; i += 1) {
    domains[`d${i + 1}`] = keys[i].public.toDict();
  }
  return {
    keys,
    dict: {
      k: 2,
      n: 3,
      domain_keys: domains,
      allowed_actions: ["derive_era_key", "seal"],
    },
  };
}

function writeJson(file, value) {
  fs.writeFileSync(file, JSON.stringify(value), "utf8");
  return file;
}

function ceremonyInputs(dir, policy, opts = {}) {
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const root = GS.createSomaRoot();
  const split = EC.splitRoot(root, { threshold: 2, shares: 3 });
  const request = CE.makeCeremonyRequest({
    action: "derive_era_key",
    root_commitment: split.metadata.root_commitment,
    target_era: 4,
    purpose: "era-use",
    suite_id: SUITE,
    certificate_id: "cert-launch-1",
    topology: { k: 2, n: 3, domains: ["d1", "d2", "d3"] },
    nonce: crypto.randomBytes(32).toString("hex"),
    created_at: now,
  });
  const approvals = ["d1", "d2"].map((domain, index) =>
    CE.signCeremonyApproval(policy.keys[index], request, domain),
  );
  const habitat = utf8("ceremony-habitat");
  const operation = {
    shards: split.shards.map((shard) => Buffer.from(shard).toString("base64")),
    metadata: split.metadata,
    habitat: bytesToHex(habitat),
    habitat_digest: bytesToHex(sha256(habitat)),
    mlkem_ct_digest: bytesToHex(sha256(utf8("ct"))),
    purpose: "era-use",
    plaintext: bytesToHex(utf8("ceremony-secret")),
    blob: "",
  };
  return {
    requestFile: writeJson(path.join(dir, "request.json"), request),
    approvalsFile: writeJson(path.join(dir, "approvals.json"), { approvals }),
    operationFile: writeJson(path.join(dir, "operation.json"), operation),
    statePath: path.join(dir, "state.json"),
  };
}

test("ceremony launcher: load_policy accepts a valid policy", () =>
  withDir((dir) => {
    const { dict } = policyDict();
    const policy = CL.loadPolicy(writeJson(path.join(dir, "policy.json"), dict));
    assert.equal(policy.k, 2);
    assert.equal(policy.n, 3);
    assert.deepEqual([...policy.allowed_actions].sort(), ["derive_era_key", "seal"]);
  }));

test("ceremony launcher: load_policy refuses unknown fields, missing keys and root", () =>
  withDir((dir) => {
    const file = path.join(dir, "policy.json");
    const { dict } = policyDict();
    assert.throws(
      () => CL.loadPolicy(writeJson(file, { ...dict, unexpected: 1 })),
      /policy contains unknown fields/,
    );
    const missing = { ...dict };
    delete missing.allowed_actions;
    assert.throws(
      () => CL.loadPolicy(writeJson(file, missing)),
      /policy is missing required fields/,
    );
    assert.throws(
      () => CL.loadPolicy(writeJson(file, { ...dict, allowed_actions: ["root"] })),
      /root-return actions are never allowed/,
    );
    assert.throws(
      () => CL.loadPolicy(writeJson(file, { ...dict, domain_keys: [] })),
      /policy domain_keys must be an object/,
    );
    assert.throws(
      () => CL.loadPolicy(writeJson(file, { ...dict, domain_keys: { d1: {}, d2: {}, d3: {} } })),
      /policy domain key is invalid/,
    );
    assert.throws(
      () => CL.loadPolicy(writeJson(file, { ...dict, allowed_actions: "derive_era_key" })),
      /policy allowed_actions must be a list of strings/,
    );
    assert.throws(
      () => CL.loadPolicy(path.join(dir, "missing-policy.json")),
      /policy is unreadable/,
    );
    fs.writeFileSync(file, "[]", "utf8");
    assert.throws(() => CL.loadPolicy(file), /policy must be a JSON object/);
    fs.writeFileSync(file, "not json", "utf8");
    assert.throws(() => CL.loadPolicy(file), /policy is not JSON/);
    fs.writeFileSync(file, "x".repeat(CL.MAX_INPUT_BYTES + 1), "utf8");
    assert.throws(() => CL.loadPolicy(file), /policy is too large/);
  }));

test("ceremony launcher: run executes one request, writes snapshot and result file", () =>
  withDir((dir) => {
    const policy = policyDict();
    const policyFile = writeJson(path.join(dir, "policy.json"), policy.dict);
    const good = ceremonyInputs(dir, policy, {});
    const snapshot = path.join(dir, "metrics.prom");
    const resultFile = path.join(dir, "result.json");
    const result = CL.run({
      policy_path: policyFile,
      state_path: good.statePath,
      request_path: good.requestFile,
      approvals_path: good.approvalsFile,
      operation_path: good.operationFile,
      metrics_snapshot: snapshot,
      result_file: resultFile,
    });
    assert.ok(typeof result.era_key === "string" && result.era_key.length === 64);
    const snapshotText = fs.readFileSync(snapshot, "utf8");
    assert.match(snapshotText, /ceremony_latency_seconds \d/);
    const written = JSON.parse(fs.readFileSync(resultFile, "utf8"));
    assert.equal(written.ok, true);
    assert.equal(written.result.era_key, result.era_key);
    // The certificate and nonce were consumed: a replay is refused.
    assert.throws(
      () =>
        CL.run({
          policy_path: policyFile,
          state_path: good.statePath,
          request_path: good.requestFile,
          approvals_path: good.approvalsFile,
          operation_path: good.operationFile,
        }),
      CE.CeremonyError,
    );
  }));

test("ceremony launcher: destination failures are refused before execution", () =>
  withDir((dir) => {
    const policy = policyDict();
    const policyFile = writeJson(path.join(dir, "policy.json"), policy.dict);
    const request = writeJson(path.join(dir, "request.json"), {});
    const approvals = writeJson(path.join(dir, "approvals.json"), { approvals: [] });
    const operation = writeJson(path.join(dir, "operation.json"), {});
    const base = {
      policy_path: policyFile,
      state_path: path.join(dir, "state.json"),
      request_path: request,
      approvals_path: approvals,
      operation_path: operation,
    };
    const existing = path.join(dir, "existing.json");
    fs.writeFileSync(existing, "x", "utf8");
    assert.throws(
      () => CL.run({ ...base, result_file: existing }),
      /result file is not writable/,
    );
    assert.throws(
      () => CL.run({ ...base, metrics_snapshot: path.join(dir, "missing", "metrics.prom") }),
      /metrics snapshot is not writable/,
    );
    assert.throws(
      () => CL.run({ ...base, metrics_snapshot: dir }),
      /metrics snapshot is not writable/,
    );
    const same = path.join(dir, "same.out");
    assert.throws(
      () => CL.run({ ...base, metrics_snapshot: same, result_file: same }),
      /result and snapshot destinations must differ/,
    );
    if (process.platform !== "win32") {
      const real = path.join(dir, "real-parent");
      const link = path.join(dir, "link-parent");
      fs.mkdirSync(real);
      let linked = false;
      try {
        fs.symlinkSync(real, link);
        linked = true;
      } catch (error) {
        const code = error && typeof error === "object" ? error.code : null;
        if (process.platform !== "win32" || !["EPERM", "EACCES", "ENOSYS"].includes(code)) {
          throw error;
        }
      }
      if (linked) {
        assert.throws(
          () =>
            CL.run({
              ...base,
              metrics_snapshot: path.join(link, "out"),
              result_file: path.join(real, "out"),
            }),
          /result and snapshot destinations must differ/,
        );
      }
    }
    // None of the refusals executed anything: the state file was never created.
    assert.equal(fs.existsSync(base.state_path), false);
  }));

test("ceremony launcher: run refuses a bad approvals shape", () =>
  withDir((dir) => {
    const policy = policyDict();
    const policyFile = writeJson(path.join(dir, "policy.json"), policy.dict);
    assert.throws(
      () =>
        CL.run({
          policy_path: policyFile,
          state_path: path.join(dir, "state.json"),
          request_path: writeJson(path.join(dir, "request.json"), {}),
          approvals_path: writeJson(path.join(dir, "approvals.json"), { approvals: "bad" }),
          operation_path: writeJson(path.join(dir, "operation.json"), {}),
        }),
      /approvals file must contain an approvals list/,
    );
  }));

test("ceremony launcher: main never prints secret result values and reports usage errors", () =>
  withDir((dir) => {
    const policy = policyDict();
    const policyFile = writeJson(path.join(dir, "policy.json"), policy.dict);
    const inputs = ceremonyInputs(dir, policy, {});
    const logs = [];
    const originalLog = console.log;
    const originalErr = process.stderr.write.bind(process.stderr);
    const errors = [];
    console.log = (...args) => logs.push(args.join(" "));
    process.stderr.write = (chunk, ...rest) => {
      errors.push(String(chunk));
      return originalErr(chunk, ...rest);
    };
    try {
      const rc = CL.main([
        "--policy", policyFile,
        "--state", inputs.statePath,
        "--request", inputs.requestFile,
        "--approvals", inputs.approvalsFile,
        "--operation", inputs.operationFile,
      ]);
      assert.equal(rc, 0);
      const out = logs.join("\n");
      assert.deepEqual(JSON.parse(out), { ok: true, result_keys: ["era_key"] });
      assert.ok(!/[0-9a-f]{64}/.test(out), "no result hex may be printed");
      // Replay through main: exit code 1 and no secret in the error payload.
      logs.length = 0;
      const replay = CL.main([
        "--policy", policyFile,
        "--state", inputs.statePath,
        "--request", inputs.requestFile,
        "--approvals", inputs.approvalsFile,
        "--operation", inputs.operationFile,
      ]);
      assert.equal(replay, 1);
      const replayOut = JSON.parse(logs.join("\n"));
      assert.equal(replayOut.ok, false);
      assert.ok(typeof replayOut.error === "string" && replayOut.error.length > 0);
      assert.ok(!/[0-9a-f]{64}/.test(logs.join("\n")), "no secret hex in replay error");
      // Usage error: missing required flag.
      const usage = CL.main(["--policy", policyFile]);
      assert.equal(usage, 2);
      assert.match(errors.join(""), /the following arguments are required/);
      // Unknown flag.
      assert.equal(CL.main(["--bogus", "1"]), 2);
    } finally {
      console.log = originalLog;
      process.stderr.write = originalErr;
    }
  }));

test("ceremony launcher: build validates metrics and returns a coordinator", () =>
  withDir((dir) => {
    const policy = policyDict();
    const policyFile = writeJson(path.join(dir, "policy.json"), policy.dict);
    const statePath = path.join(dir, "state.json");
    assert.throws(
      () => CL.build(policyFile, statePath, { metrics: {} }),
      /metrics must be a ProductionMetrics/,
    );
    const built = CL.build(policyFile, statePath, { metrics: new PM.ProductionMetrics() });
    assert.ok(built.coordinator instanceof CE.CeremonyCoordinator);
    assert.ok(built.metrics instanceof PM.ProductionMetrics);
    assert.equal(built.coordinator.vault_store_path, statePath + ".vault");
    void BL.MAX_EPOCH;
  }));

test(
  "ceremony worker: a symlinked entrypoint resolves and processes input",
  { skip: process.platform === "win32" },
  () => {
    const dir = mkdtempSync(path.join(tmpdir(), "algovoi-worker-link-"));
    try {
      const root = new Uint8Array(32).fill(5);
      const split = EC.splitRoot(root, { threshold: 2, shares: 3 });
      const habitat = utf8("worker-habitat");
      const payload = {
        request: {
          schema: "bubble-production-ceremony-request-v1",
          action: "derive_era_key",
          root_commitment: split.metadata.root_commitment,
          target_era: 1,
          suite_id: "worker-suite",
          purpose: "worker-test",
        },
        operation: {
          shards: split.shards.map((shard) => Buffer.from(shard).toString("base64")),
          metadata: split.metadata,
          habitat: bytesToHex(habitat),
          habitat_digest: bytesToHex(sha256(habitat)),
          mlkem_ct_digest: bytesToHex(sha256(utf8("worker-ct"))),
          purpose: "worker-test",
        },
      };
      const real = fileURLToPath(new URL("../dist/ceremony_worker.js", import.meta.url));
      const link = path.join(dir, "ceremony_worker_link.js");
      fs.symlinkSync(real, link);
      const run = (entry) =>
        spawnSync(process.execPath, [entry], {
          input: JSON.stringify(payload),
          encoding: "utf8",
          timeout: 10000,
        });
      const direct = run(real);
      const viaLink = run(link);
      assert.equal(direct.status, 0, direct.stdout + direct.stderr);
      assert.equal(JSON.parse(direct.stdout.trim()).ok, true);
      assert.equal(viaLink.status, 0, viaLink.stdout + viaLink.stderr);
      assert.equal(JSON.parse(viaLink.stdout.trim()).ok, true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);
