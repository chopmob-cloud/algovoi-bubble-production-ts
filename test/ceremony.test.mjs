// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { sha256 } from "@noble/hashes/sha2.js";
import * as BL from "../dist/core/bubble_life.js";
import * as EC from "../dist/core/era_custody.js";
import * as EK from "../dist/core/era_kdf.js";
import * as EV from "../dist/era_vault.js";
import * as CE from "../dist/ceremony.js";
import * as GS from "../dist/germline_soma.js";
import * as PM from "../dist/production_metrics.js";
import { HybridKeyPair } from "../dist/production_common.js";
import { bytesToHex, utf8 } from "../dist/core/bytes.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WORKER = path.join(HERE, "..", "dist", "ceremony_worker.js");
const NOW = 1700000000;
const NONCE = "ab".repeat(32);
const SUITE = "bubble-production-ceremony-v1";

function withDir(fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-ceremony-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function _domains() {
  const keys = [0, 1, 2].map(() => HybridKeyPair.generate());
  return { keys, domainKeys: { d1: keys[0].public, d2: keys[1].public, d3: keys[2].public } };
}

function _policy(domainKeys, opts = {}) {
  return new CE.CeremonyPolicy({
    k: opts.k ?? 2,
    n: 3,
    domain_keys: domainKeys,
    allowed_actions: ["derive_era_key", "seal", "open"],
    max_clock_skew: 60,
    max_era: BL.MAX_EPOCH,
  });
}

function _request(overrides = {}) {
  const values = {
    action: "derive_era_key",
    root_commitment: "11".repeat(32),
    target_era: 4,
    purpose: "era-use",
    suite_id: SUITE,
    certificate_id: "cert-1",
    topology: { k: 2, n: 3, domains: ["d1", "d2", "d3"] },
    nonce: NONCE,
    created_at: NOW,
    ...overrides,
  };
  return CE.makeCeremonyRequest(values);
}

function _approvals(request, keys, domains = ["d1", "d2"]) {
  return domains.map((domain, index) => CE.signCeremonyApproval(keys[index], request, domain));
}

function _split() {
  const root = GS.createSomaRoot();
  const split = EC.splitRoot(root, { threshold: 2, shares: 3 });
  return { root, split };
}

function _operation(split, request, opts = {}) {
  const habitat = utf8("ceremony-habitat");
  const plaintext = opts.plaintext ?? utf8("ceremony-secret");
  const blob = opts.blob;
  return {
    shards: split.shards.map((shard) => Buffer.from(shard).toString("base64")),
    metadata: split.metadata,
    habitat: bytesToHex(habitat),
    habitat_digest: bytesToHex(sha256(habitat)),
    mlkem_ct_digest: bytesToHex(sha256(utf8("ct"))),
    purpose: request.purpose,
    plaintext: bytesToHex(plaintext),
    blob: blob === undefined ? "" : bytesToHex(blob),
    vault_store: path.join(tmpdir(), "bubble-ceremony-vault-" + request.root_commitment.slice(0, 16)),
  };
}

function _coordinator(dir, domainKeys, opts = {}) {
  return new CE.CeremonyCoordinator(
    _policy(domainKeys, { k: opts.k ?? 2 }),
    path.join(dir, "ceremony-state.json"),
    { clock: opts.clock ?? (() => NOW), metrics: opts.metrics ?? null },
  );
}

test("ceremony: open reads legacy root-derived blob", () =>
  withDir((dir) => {
    const { root, split } = _split();
    const { keys, domainKeys } = _domains();
    const request = _request({
      action: "open",
      root_commitment: split.metadata.root_commitment,
      certificate_id: "cert-legacy-open",
      nonce: "cd".repeat(32),
    });
    const habitat = utf8("ceremony-habitat");
    const legacyBlob = BL.seal(
      BL.keyAt(root, request.target_era),
      utf8("legacy-ceremony-secret"),
      { epoch: request.target_era, habitat },
    );
    const coordinator = _coordinator(dir, domainKeys);
    const operation = _operation(split, request, { blob: legacyBlob });
    const opened = coordinator.execute(request, _approvals(request, keys), { operation });
    assert.deepEqual(Buffer.from(opened.plaintext, "hex"), Buffer.from("legacy-ceremony-secret"));
  }));

test("ceremony: derives era key in subprocess without returning root", () =>
  withDir((dir) => {
    const { root, split } = _split();
    const { keys, domainKeys } = _domains();
    const request = _request({ root_commitment: split.metadata.root_commitment });
    const metrics = new PM.ProductionMetrics();
    const coordinator = _coordinator(dir, domainKeys, { metrics });
    const result = coordinator.execute(request, _approvals(request, keys), {
      operation: _operation(split, request),
    });
    const expected = EK.deriveEraKey(root, {
      suite_id: SUITE,
      era: request.target_era,
      habitat_digest: sha256(utf8("ceremony-habitat")),
      mlkem_ct_digest: sha256(utf8("ct")),
      purpose: request.purpose,
    });
    assert.deepEqual(Buffer.from(result.era_key, "hex"), Buffer.from(expected));
    const serialized = JSON.stringify(result);
    assert.ok(!serialized.includes(bytesToHex(root)));
    const rendered = metrics.renderPrometheus();
    assert.ok(rendered.includes("ceremony_latency_seconds "));
    assert.ok(!("root" in result));
  }));

test("ceremony: seal and open are scoped and round trip", () =>
  withDir((dir) => {
    const { root, split } = _split();
    const { keys, domainKeys } = _domains();
    const request = _request({
      action: "seal",
      root_commitment: split.metadata.root_commitment,
      certificate_id: "cert-seal",
    });
    const coordinator = _coordinator(dir, domainKeys);
    const operation = _operation(split, request, { plaintext: utf8("sealed-by-ceremony") });
    const sealed = coordinator.execute(request, _approvals(request, keys), { operation });
    const opened = EV.openWithShares(Buffer.from(sealed.blob, "hex"), {
      store_path: coordinator.vault_store_path,
      shards: split.shards,
      metadata: split.metadata,
      era: request.target_era,
      habitat: Buffer.from(operation.habitat, "hex"),
    });
    assert.deepEqual(Buffer.from(opened), Buffer.from("sealed-by-ceremony"));
    assert.ok(!JSON.stringify(sealed).includes(bytesToHex(root)));

    const openRequest = _request({
      action: "open",
      root_commitment: split.metadata.root_commitment,
      certificate_id: "cert-open",
      nonce: "cd".repeat(32),
    });
    const openOperation = _operation(split, openRequest, {
      blob: Buffer.from(sealed.blob, "hex"),
    });
    const openedResult = coordinator.execute(openRequest, _approvals(openRequest, keys), {
      operation: openOperation,
    });
    assert.deepEqual(
      Buffer.from(openedResult.plaintext, "hex"),
      Buffer.from("sealed-by-ceremony"),
    );
  }));

test("ceremony: refuses duplicate certificate, nonce, bad topology and stale", () =>
  withDir((dir) => {
    const { split } = _split();
    const { keys, domainKeys } = _domains();
    const coordinator = _coordinator(dir, domainKeys);
    const root = split.metadata.root_commitment;
    const request = _request({ root_commitment: root });
    coordinator.execute(request, _approvals(request, keys), {
      operation: _operation(split, request),
    });
    const duplicateCert = _request({ root_commitment: root, nonce: "cd".repeat(32) });
    assert.throws(
      () =>
        coordinator.execute(duplicateCert, _approvals(duplicateCert, keys), {
          operation: _operation(split, duplicateCert),
        }),
      (error) => error instanceof CE.CeremonyReplayError,
    );
    const duplicateNonce = _request({ root_commitment: root, certificate_id: "cert-2" });
    assert.throws(
      () =>
        coordinator.execute(duplicateNonce, _approvals(duplicateNonce, keys), {
          operation: _operation(split, duplicateNonce),
        }),
      (error) => error instanceof CE.CeremonyReplayError,
    );
    const badTopology = _request({
      root_commitment: root,
      certificate_id: "cert-3",
      nonce: "ef".repeat(32),
    });
    badTopology.topology = { k: 1, n: 3, domains: ["d1", "d2", "d3"] };
    assert.throws(
      () =>
        coordinator.execute(badTopology, _approvals(badTopology, keys), {
          operation: _operation(split, badTopology),
        }),
      (error) => error instanceof CE.CeremonyPolicyError,
    );
    const stale = _request({
      root_commitment: root,
      certificate_id: "cert-4",
      nonce: "12".repeat(32),
      created_at: NOW - 61,
    });
    assert.throws(
      () =>
        coordinator.execute(stale, _approvals(stale, keys), {
          operation: _operation(split, stale),
        }),
      (error) => error instanceof CE.CeremonyPolicyError,
    );
  }));

test("ceremony: requires distinct registered domains and valid approvals", () =>
  withDir((dir) => {
    const { split } = _split();
    const { keys, domainKeys } = _domains();
    const coordinator = _coordinator(dir, domainKeys, { k: 2 });
    const request = _request({ root_commitment: split.metadata.root_commitment });
    assert.throws(
      () =>
        coordinator.execute(request, [CE.signCeremonyApproval(keys[0], request, "d1")], {
          operation: _operation(split, request),
        }),
      (error) => error instanceof CE.CeremonyPolicyError,
    );
    const duplicateDomain = [
      CE.signCeremonyApproval(keys[0], request, "d1"),
      CE.signCeremonyApproval(keys[0], request, "d1"),
    ];
    assert.throws(
      () =>
        coordinator.execute(request, duplicateDomain, {
          operation: _operation(split, request),
        }),
      (error) => error instanceof CE.CeremonyPolicyError,
    );
    const unregistered = [
      CE.signCeremonyApproval(keys[0], request, "d1"),
      CE.signCeremonyApproval(keys[1], request, "d9"),
    ];
    assert.throws(
      () =>
        coordinator.execute(request, unregistered, {
          operation: _operation(split, request),
        }),
      (error) => error instanceof CE.CeremonyPolicyError,
    );
    const wrongRequest = _request({
      root_commitment: split.metadata.root_commitment,
      certificate_id: "cert-other",
    });
    const wrongApproval = [
      CE.signCeremonyApproval(keys[0], wrongRequest, "d1"),
      CE.signCeremonyApproval(keys[1], request, "d2"),
    ];
    assert.throws(
      () =>
        coordinator.execute(request, wrongApproval, {
          operation: _operation(split, request),
        }),
      (error) => error instanceof CE.CeremonyPolicyError,
    );
  }));

test("ceremony: refuses below threshold, bad root and root-return action", () =>
  withDir((dir) => {
    const { split } = _split();
    const { keys, domainKeys } = _domains();
    const coordinator = _coordinator(dir, domainKeys, { k: 2 });
    const request = _request({ root_commitment: split.metadata.root_commitment });
    const below = _operation(split, request);
    below.shards = below.shards.slice(0, 1);
    assert.throws(
      () => coordinator.execute(request, _approvals(request, keys), { operation: below }),
      (error) => error instanceof CE.CeremonyWorkerError,
    );
    const wrongRoot = _request({
      root_commitment: "00".repeat(32),
      certificate_id: "cert-wrong-root",
      nonce: "22".repeat(32),
    });
    assert.throws(
      () =>
        coordinator.execute(wrongRoot, _approvals(wrongRoot, keys), {
          operation: _operation(split, wrongRoot),
        }),
      (error) => error instanceof CE.CeremonyWorkerError,
    );
    const rootRequest = _request({
      action: "root",
      root_commitment: split.metadata.root_commitment,
      certificate_id: "cert-root",
      nonce: "33".repeat(32),
    });
    assert.throws(
      () =>
        coordinator.execute(rootRequest, _approvals(rootRequest, keys), {
          operation: _operation(split, rootRequest),
        }),
      (error) => error instanceof CE.CeremonyPolicyError,
    );
  }));

test("ceremony worker refuses root operation and invalid payload", () => {
  const payload = { request: { action: "root" }, operation: {} };
  const completed = spawnSync(process.execPath, [WORKER], {
    input: JSON.stringify(payload),
    encoding: "utf8",
    env: CE.workerEnvironment(),
    timeout: 30000,
  });
  const lines = completed.stdout.trim().split(/\r?\n/);
  const output = JSON.parse(lines[lines.length - 1]);
  assert.equal(output.ok, false);
  assert.ok(output.error.includes("action"));
});

test("ceremony: cross coordinator replay is refused", () =>
  withDir((dir) => {
    const { split } = _split();
    const { keys, domainKeys } = _domains();
    const request = _request({
      root_commitment: split.metadata.root_commitment,
      certificate_id: "cert-race",
      nonce: "cd".repeat(32),
    });
    const approvals = _approvals(request, keys);
    const operation = _operation(split, request);
    const first = _coordinator(dir, domainKeys);
    const second = _coordinator(dir, domainKeys);
    first.execute(request, approvals, { operation });
    assert.throws(
      () => second.execute(request, approvals, { operation }),
      (error) => error instanceof CE.CeremonyReplayError,
    );
  }));

test("ceremony: deleted state after use is refused", () =>
  withDir((dir) => {
    const { split } = _split();
    const { keys, domainKeys } = _domains();
    const request = _request({
      root_commitment: split.metadata.root_commitment,
      certificate_id: "cert-deleted",
      nonce: "ef".repeat(32),
    });
    const approvals = _approvals(request, keys);
    const operation = _operation(split, request);
    const coordinator = _coordinator(dir, domainKeys);
    coordinator.execute(request, approvals, { operation });
    unlinkSync(path.join(dir, "ceremony-state.json"));
    assert.throws(
      () => coordinator.execute(request, approvals, { operation }),
      (error) => error instanceof CE.CeremonyError,
    );
  }));

test("ceremony: relative state path resolves against construction cwd", () =>
  withDir((dir) => {
    const previous = process.cwd();
    const { domainKeys } = _domains();
    process.chdir(dir);
    try {
      const coordinator = new CE.CeremonyCoordinator(
        _policy(domainKeys),
        "relative-state.json",
        { clock: () => NOW },
      );
      assert.equal(
        coordinator.vault_store_path,
        path.resolve(dir, "relative-state.json.vault"),
      );
    } finally {
      process.chdir(previous);
    }
  }));

test("ceremony worker environment is allowlisted", () => {
  process.env.BUBBLE_TEST_SECRET = "must-not-leak";
  try {
    const env = CE.workerEnvironment();
    assert.ok(!("BUBBLE_TEST_SECRET" in env));
    assert.ok(!("PYTHONPATH" in env));
  } finally {
    delete process.env.BUBBLE_TEST_SECRET;
  }
});
