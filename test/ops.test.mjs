// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import NodeFS from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as PM from "../dist/production_metrics.js";
import * as W from "../dist/witness.js";
import * as AL from "../dist/audit_log.js";
import { hexToBytes } from "../dist/core/bytes.js";
import { HybridKeyPair } from "../dist/production_common.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIXDIR = path.join(HERE, "fixtures");
const FIX = JSON.parse(readFileSync(path.join(FIXDIR, "core_vectors.json"), "utf8"));
const M = FIX.production_metrics;
const WF = FIX.witness;
const AF = FIX.audit_log;

function keypair() {
  return HybridKeyPair.fromPrivateSeeds(hexToBytes(WF.classical_seed), hexToBytes(WF.pqc_seed));
}

test("production_metrics: bounded renderer output and refusals match Python", () => {
  const pm = new PM.ProductionMetrics();
  pm.inc("broker_refusals_total", 2, { reason: "bad_auth" });
  pm.inc("broker_refusals_total", 1);
  pm.inc("anchor_failures_total", 1, { reason: "anchor_failure" });
  pm.setValue("clock_skew_seconds", 1.5);
  pm.setValue("ceremony_latency_seconds", 2.0);
  pm.setValue("audit_backlog_records", 3, { reason: "rate_limit" });
  assert.equal(pm.renderPrometheus(), M.render);
  const cases = [
    ["unknown", () => pm.inc("nope")],
    ["counter_set", () => pm.setValue("broker_refusals_total", 1)],
    ["gauge_inc", () => pm.inc("clock_skew_seconds")],
    ["bad_reason", () => pm.inc("broker_refusals_total", 1, { reason: "secret" })],
    ["negative", () => pm.inc("broker_refusals_total", -1)],
    ["bad_value", () => pm.setValue("clock_skew_seconds", NaN)],
  ];
  for (const [name, fn] of cases) {
    assert.throws(fn, (error) => {
      assert.ok(error instanceof PM.MetricsError, name);
      assert.equal(error.message, M.errors[name], name);
      return true;
    });
  }
  assert.throws(() => pm.inc("broker_refusals_total", 1.5), PM.MetricsError);
  assert.throws(() => pm.inc("broker_refusals_total", 1_000_000_000_001), PM.MetricsError);
});

test("witness: inherited object names are not stream entries", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-witness-proto-"));
  try {
    const w = new W.Witness(keypair(), path.join(dir, "state.json"), {
      host: "h-witness",
      broker_host: "h-broker",
    });
    assert.equal(w.head("constructor"), null);
    w.anchor("constructor", 1, "2".repeat(64));
    assert.equal(w.head("constructor").sequence, 1);
    assert.equal(w.head("toString"), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("witness: a live lock is never stolen because of age", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-witness-lock-age-"));
  const w = new W.Witness(keypair(), path.join(dir, "state.json"), {
    host: "h-witness",
    broker_host: "h-broker",
  });
  const lockPath = path.join(dir, "state.json.lock.ts");
  const realNow = Date.now;
  const realKill = process.kill;
  try {
    writeFileSync(lockPath, JSON.stringify({ pid: 424242, ts: 1, token: "foreign" }));
    let now = 1_000_000;
    Date.now = () => {
      now += 20_000;
      return now;
    };
    process.kill = () => true;
    assert.throws(
      () => w.anchor("s1", 1, "3".repeat(64)),
      (error) =>
        error instanceof W.WitnessError &&
        /witness state lock could not be acquired/.test(error.message),
    );
  } finally {
    Date.now = realNow;
    process.kill = realKill;
    rmSync(lockPath, { force: true });
    rmSync(dir, { recursive: true, force: true });
  }
});

test("witness: EPERM from process.kill keeps a live lock protected", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-witness-lock-eperm-"));
  const w = new W.Witness(keypair(), path.join(dir, "state.json"), {
    host: "h-witness",
    broker_host: "h-broker",
  });
  const lockPath = path.join(dir, "state.json.lock.ts");
  const realNow = Date.now;
  const realKill = process.kill;
  try {
    writeFileSync(lockPath, JSON.stringify({ pid: 424243, ts: 1, token: "foreign" }));
    let now = 1_000_000;
    Date.now = () => {
      now += 20_000;
      return now;
    };
    process.kill = () => {
      const error = new Error("EPERM");
      error.code = "EPERM";
      throw error;
    };
    assert.throws(
      () => w.anchor("s2", 1, "4".repeat(64)),
      (error) =>
        error instanceof W.WitnessError &&
        /witness state lock could not be acquired/.test(error.message),
    );
  } finally {
    Date.now = realNow;
    process.kill = realKill;
    rmSync(lockPath, { force: true });
    rmSync(dir, { recursive: true, force: true });
  }
});

test("witness: a lock left by a previous process with the same PID is stale", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-witness-lock-pid-reuse-"));
  const w = new W.Witness(keypair(), path.join(dir, "state.json"), {
    host: "h-witness",
    broker_host: "h-broker",
  });
  const lockPath = path.join(dir, "state.json.lock.ts");
  try {
    writeFileSync(
      lockPath,
      JSON.stringify({ pid: process.pid, ts: 0, token: "old", proc: "another-instance" }),
    );
    const receipt = w.anchor("s3", 1, "5".repeat(64));
    assert.equal(receipt.sequence, 1);
    assert.equal(existsSync(lockPath), false);
  } finally {
    rmSync(lockPath, { force: true });
    rmSync(dir, { recursive: true, force: true });
  }
});

test("witness: loads Python state, verifies receipts and enforces monotonic heads", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-witness-"));
  try {
    cpSync(path.join(FIXDIR, "witness"), path.join(dir, "witness"), { recursive: true });
    const kp = keypair();
    const w = new W.Witness(kp, path.join(dir, "witness", "state.json"), {
      host: "h-witness",
      broker_host: "h-broker",
    });
    assert.equal(w.toString(), "Witness(<private key hidden>)");
    assert.equal(w.anchor_id, "witness-1");
    assert.deepEqual(w.head(WF.stream), WF.head);
    assert.equal(W.verifyReceipt(WF.first_receipt, w.public), true);
    assert.equal(WF.verify_first, true);
    assert.equal(w.head("no-such-stream"), null);

    const d1 = "1".repeat(64);
    const d2 = "2".repeat(64);
    const d3 = "3".repeat(64);
    const d4 = "4".repeat(64);
    const expectError = (cls, message, fn) =>
      assert.throws(fn, (error) => {
        assert.ok(error instanceof cls, message);
        assert.equal(error.message, message);
        return true;
      });
    expectError(W.WitnessRollbackError, "witness head rollback refused", () => w.anchor("s1", 1, d2));
    expectError(W.WitnessRollbackError, WF.errors.gap, () => w.anchor("s1", 4, d2));
    expectError(W.WitnessError, WF.errors.bad_seq, () => w.anchor("s1", 0, d1));
    expectError(W.WitnessError, WF.errors.bad_digest, () => w.anchor("s1", 2, "zz".repeat(32)));
    expectError(W.WitnessRollbackError, WF.errors.genesis, () => w.anchor("s2", 2, d1));

    // A torn lock file left by a crashed writer must not wedge the witness.
    const lockPath = path.join(dir, "witness", "state.json.lock.ts");
    writeFileSync(lockPath, "{partial");
    const r3 = w.anchor("s1", 3, d3);
    assert.equal(existsSync(lockPath), false);
    assert.equal(W.verifyReceipt(r3, w.public), true);
    assert.deepEqual(w.anchor("s1", 3, d3), r3);
    expectError(W.WitnessConflictError, WF.errors.conflict, () => w.anchor("s1", 3, d4));
    assert.equal(w.head("s1").sequence, 3);

    // tampered receipt is refused
    const bad = JSON.parse(JSON.stringify(r3));
    bad.digest = "9".repeat(64);
    assert.equal(W.verifyReceipt(bad, w.public), false);
    const bad2 = JSON.parse(JSON.stringify(r3));
    bad2.statement.payload.sequence = 4;
    assert.equal(W.verifyReceipt(bad2, w.public), false);
    assert.throws(
      () => new W.Witness(kp, path.join(dir, "x.json"), { host: "h-broker", broker_host: "h-broker." }),
      /separate host from the broker/,
    );
    assert.throws(
      () => new W.Witness(kp, path.join(dir, "x.json"), { host: "h!w", broker_host: "h-broker" }),
      /witness host must be a bounded token/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("audit_log: loads the Python chain, verifies it and extends it with TS anchoring", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-audit-"));
  try {
    cpSync(path.join(FIXDIR, "audit"), path.join(dir, "audit"), { recursive: true });
    const kp = keypair();
    const witness = new W.Witness(kp, path.join(dir, "audit", "witness.json"), {
      host: "h-witness",
      broker_host: "h-broker",
    });
    const log = new AL.AuditLog(path.join(dir, "audit", "audit.jsonl"), kp, {
      anchor: (s, q, d) => witness.anchor(s, q, d),
      anchor_verifier: (r) => W.verifyReceipt(r, witness.public),
      stream_id: AF.stream_id,
      clock: () => 1002,
    });
    assert.equal(log.stream_id, AF.stream_id);
    assert.deepEqual(log.head(), [AF.head[0], AF.head[1]]);
    assert.deepEqual(log.verify(), AF.records);

    const third = log.append({
      record_type: "broker_request",
      caller: "app-c",
      operation: "sign",
      key_id: "key-1",
      algorithm: AF.records[0].payload.algorithm,
      request_digest: "d".repeat(64),
      outcome: "ok",
    });
    const records = log.verify();
    assert.equal(records.length, 3);
    const payload = records[2].payload;
    assert.equal(payload.sequence, 3);
    assert.equal(payload.previous_hash, AF.head[1]);
    assert.equal(payload.timestamp, 1002);
    assert.equal(records[2].record_hash, third.record_hash);
    assert.equal(witness.head(AF.stream_id).sequence, 3);
    assert.equal(witness.head(AF.stream_id).digest, third.record_hash);

    // bad record type
    assert.throws(
      () =>
        log.append({
          record_type: "Bad-Type",
          caller: "app-a",
          operation: "sign",
          key_id: "key-1",
          algorithm: AF.records[0].payload.algorithm,
          request_digest: "a".repeat(64),
          outcome: "ok",
        }),
      (error) => error instanceof AL.AuditError && error.message === AF.errors.bad_record_type,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("audit_log: refuses a rolled-back local log when anchored to a witness", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-audit-rollback-"));
  try {
    const kp = keypair();
    const witnessPath = path.join(dir, "witness.json");
    const logPath = path.join(dir, "audit.jsonl");
    const witness = new W.Witness(kp, witnessPath, {
      host: "h-witness",
      broker_host: "h-broker",
    });
    const opts = {
      anchor: (s, q, d) => witness.anchor(s, q, d),
      anchor_verifier: (r) => W.verifyReceipt(r, witness.public),
      anchor_owner: witness,
      stream_id: AF.stream_id,
      clock: () => 1002,
    };
    let log = new AL.AuditLog(logPath, kp, opts);
    for (const caller of ["app-a", "app-b", "app-c"]) {
      log.append({
        record_type: "broker_request",
        caller,
        operation: "sign",
        key_id: "key-1",
        algorithm: AF.records[0].payload.algorithm,
        request_digest: "e".repeat(64),
        outcome: "ok",
      });
    }
    assert.equal(witness.head(AF.stream_id).sequence, 3);
    log = new AL.AuditLog(logPath, kp, opts);
    assert.equal(log.verify().length, 3);

    const lines = readFileSync(logPath, "utf8").split("\n").filter((line) => line.length > 0);
    writeFileSync(logPath, lines[0] + "\n");
    assert.throws(
      () => new AL.AuditLog(logPath, kp, opts),
      /audit anchor head does not match local audit head/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("audit_log: a missing local log behind an anchored witness head is refused", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-audit-missing-"));
  try {
    const kp = keypair();
    const witness = new W.Witness(kp, path.join(dir, "witness.json"), {
      host: "h-witness",
      broker_host: "h-broker",
    });
    const logPath = path.join(dir, "audit.jsonl");
    const opts = {
      anchor: (s, q, d) => witness.anchor(s, q, d),
      anchor_verifier: (r) => W.verifyReceipt(r, witness.public),
      anchor_owner: witness,
      stream_id: AF.stream_id,
      clock: () => 1002,
    };
    const log = new AL.AuditLog(logPath, kp, opts);
    log.append({
      record_type: "broker_request",
      caller: "app-a",
      operation: "sign",
      key_id: "key-1",
      algorithm: AF.records[0].payload.algorithm,
      request_digest: "a".repeat(64),
      outcome: "ok",
    });
    unlinkSync(logPath);
    assert.throws(
      () => new AL.AuditLog(logPath, kp, opts),
      /audit anchor head does not match local audit head/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("witness: a valid-JSON null lock file is treated as dead and reclaimed", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-witness-null-lock-"));
  try {
    const statePath = path.join(dir, "state.json");
    const w = new W.Witness(keypair(), statePath, {
      host: "h-witness",
      broker_host: "h-broker",
    });
    const lockPath = `${statePath}.lock.ts`;
    writeFileSync(lockPath, "null");
    const receipt = w.anchor("stream-1", 1, "2".repeat(64));
    assert.equal(receipt.sequence, 1);
    assert.equal(existsSync(lockPath), false);
    assert.equal(w.head("stream-1").sequence, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("audit_log: pending-file cleanup failure after commit does not lose the head", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-audit-pending-"));
  try {
    const kp = keypair();
    const witness = new W.Witness(kp, path.join(dir, "witness.json"), {
      host: "h-witness",
      broker_host: "h-broker",
    });
    const logPath = path.join(dir, "audit.jsonl");
    const log = new AL.AuditLog(logPath, kp, {
      anchor: (s, q, d) => witness.anchor(s, q, d),
      anchor_verifier: (r) => W.verifyReceipt(r, witness.public),
      anchor_owner: witness,
      stream_id: AF.stream_id,
      clock: () => 1002,
    });
    const entry = (caller) => ({
      record_type: "broker_request",
      caller,
      operation: "sign",
      key_id: "key-1",
      algorithm: AF.records[0].payload.algorithm,
      request_digest: "f".repeat(64),
      outcome: "ok",
    });
    const originalUnlink = NodeFS.unlinkSync;
    let failPending = true;
    NodeFS.unlinkSync = (p) => {
      if (failPending && String(p).endsWith(".pending")) {
        failPending = false;
        const error = new Error("simulated EPERM");
        error.code = "EPERM";
        throw error;
      }
      return originalUnlink(p);
    };
    try {
      assert.throws(
        () => log.append(entry("app-a")),
        /audit pending anchor file could not be cleared/,
      );
      assert.equal(log.head()[0], 1);
    } finally {
      NodeFS.unlinkSync = originalUnlink;
    }
    log.append(entry("app-b"));
    const lines = readFileSync(logPath, "utf8").split("\n").filter((line) => line.length > 0);
    assert.equal(lines.length, 2);
    assert.equal(log.verify().length, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("audit_log: anchor failure rolls the record back and tampering is detected", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-audit-err-"));
  try {
    const kp = keypair();
    const logPath = path.join(dir, "fail.jsonl");
    const log = new AL.AuditLog(logPath, kp, {
      anchor: () => {
        throw new Error("anchor down");
      },
      anchor_verifier: () => true,
      stream_id: "broker-audit",
      clock: () => 1234,
    });
    assert.throws(
      () =>
        log.append({
          record_type: "broker_request",
          caller: "app-a",
          operation: "sign",
          key_id: "key-1",
          algorithm: "bubble-production-v1",
          request_digest: "a".repeat(64),
          outcome: "ok",
        }),
      (error) => {
        assert.ok(error instanceof AL.AuditAnchorError);
        assert.equal(error.message, AF.errors.anchor_failed);
        return true;
      },
    );
    assert.equal(log.verify().length, 0);
    assert.deepEqual(log.head(), [AF.errors.anchor_fail_head, "0".repeat(64)]);
    assert.equal(AF.errors.anchor_fail_size, 0);

    // tampered chain copy is refused with Python's message
    const tampered = path.join(dir, "tampered.jsonl");
    const raw = readFileSync(path.join(FIXDIR, "audit", "audit.jsonl"), "utf8");
    writeFileSync(tampered, raw.replace('"sequence": 2', '"sequence": 3'));
    assert.throws(
      () =>
        new AL.AuditLog(tampered, kp, {
          anchor: () => ({}),
          anchor_verifier: () => true,
          stream_id: "broker-audit",
        }),
      (error) => error instanceof AL.AuditError && error.message === AF.errors.tampered,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
