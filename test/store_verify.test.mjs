// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as CC from "../dist/core/chain_context.js";
import * as ES from "../dist/core/epoch_store.js";
import * as EV from "../dist/core/era_verify.js";
import { bytesToHex, hexToBytes } from "../dist/core/bytes.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIXDIR = path.join(HERE, "fixtures");
const FIX = JSON.parse(readFileSync(path.join(FIXDIR, "core_vectors.json"), "utf8"));

function tempDir() {
  return mkdtempSync(path.join(tmpdir(), "algovoi-bp-ts-"));
}

test("chain_context: EVM and named habitat digests match Python", () => {
  const cc = FIX.chain_context;
  assert.equal(bytesToHex(CC.makeHabitatDigestEvm(11155111, "sepolia")), cc.evm_sepolia);
  assert.equal(bytesToHex(CC.makeHabitatDigestEvm(1, "ethereum")), cc.evm_ethereum);
  assert.equal(bytesToHex(CC.makeHabitatDigestNamed("near:mainnet")), cc.named_near);
  assert.throws(() => CC.makeHabitatDigestEvm(0, "x"));
  assert.throws(() => CC.makeHabitatDigestEvm(1, "bad\u0000name"));
  assert.throws(() => CC.makeHabitatDigestNamed(""));
});

test("epoch_store: opens the Python-created fixture store", () => {
  const f = FIX.epoch_store;
  const vaultKey = hexToBytes(f.vault_key);
  const store = new ES.EpochStore(path.join(FIXDIR, f.dir), f.window);
  assert.deepEqual(store.eras(), f.eras);
  assert.equal(bytesToHex(store.get(2, { vault_key: vaultKey })), f.keys["2"]);
  assert.equal(bytesToHex(store.get(4, { vault_key: vaultKey, current: 6 })), f.keys["4"]);
  assert.throws(() => store.get(1, { vault_key: vaultKey }), /destroyed/);
  assert.throws(() => store.get(2, { vault_key: hexToBytes("ff".repeat(32)) }), ES.StoreError);
  assert.throws(() => store.get(4, { vault_key: vaultKey, current: 8 }), /outside retained window/);
});

test("epoch_store: put, get, refuse duplicate, destroy and prune on a fresh store", () => {
  const dir = tempDir();
  try {
    const vaultKey = hexToBytes(FIX.epoch_store.vault_key);
    const store = new ES.EpochStore(dir, 3);
    const key = new Uint8Array(32).fill(7);
    store.put(5, key, { vault_key: vaultKey });
    assert.equal(bytesToHex(store.get(5, { vault_key: vaultKey })), bytesToHex(key));
    assert.throws(() => store.put(5, key, { vault_key: vaultKey }), /already stored/);
    assert.throws(() => store.put(0, key, { vault_key: vaultKey }), ES.StoreError);
    assert.throws(() => store.put(5, new Uint8Array(31), { vault_key: vaultKey }), ES.StoreError);

    for (let era = 1; era <= 6; era++) {
      if (era !== 5) store.put(era, new Uint8Array(32).fill(era), { vault_key: vaultKey });
    }
    assert.deepEqual(store.eras(), [1, 2, 3, 4, 5, 6]);
    assert.deepEqual(store.prune(5, { vault_key: vaultKey }), [1]);
    assert.equal(existsSync(path.join(dir, "000000000001")), false);
    assert.throws(() => store.get(1, { vault_key: vaultKey }), /destroyed/);
    assert.throws(() => store.put(1, key, { vault_key: vaultKey }), /resurrect/);
    assert.deepEqual(store.eras(), [2, 3, 4, 5, 6]);

    assert.equal(store.destroy(2, { vault_key: vaultKey }), true);
    assert.equal(store.destroy(2, { vault_key: vaultKey }), false);
    assert.throws(() => store.get(2, { vault_key: vaultKey }), /destroyed/);

    // wrong vault key destroys nothing and refuses reads
    assert.throws(() => store.prune(7, { vault_key: hexToBytes("ab".repeat(32)) }), ES.StoreError);
    assert.deepEqual(store.eras(), [3, 4, 5, 6]);
    assert.equal(bytesToHex(store.get(5, { vault_key: vaultKey })), bytesToHex(key));

    // state survives reopen
    const reopened = new ES.EpochStore(dir, 3);
    assert.deepEqual(reopened.eras(), [3, 4, 5, 6]);
    assert.equal(bytesToHex(reopened.get(5, { vault_key: vaultKey })), bytesToHex(key));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("epoch_store: create returns an independent random key and it round-trips", () => {
  const dir = tempDir();
  try {
    const vaultKey = hexToBytes(FIX.epoch_store.vault_key);
    const store = new ES.EpochStore(dir, 2);
    const a = store.create(1, { vault_key: vaultKey });
    const b = store.create(2, { vault_key: vaultKey });
    assert.equal(a.length, 32);
    assert.notEqual(bytesToHex(a), bytesToHex(b));
    assert.equal(bytesToHex(store.get(1, { vault_key: vaultKey })), bytesToHex(a));
    assert.equal(store.eras().length, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("era_verify: opens the Python-created demo seal then refuses it after shredding", () => {
  const f = FIX.era_verify;
  const work = tempDir();
  try {
    cpSync(path.join(FIXDIR, f.store_dir), work, { recursive: true });
    const record = f.record;
    assert.equal(record.format, EV.FORMAT);
    const before = EV.verifySeal(record, work);
    assert.equal(before.status, "OPENED");
    assert.equal(bytesToHex(EV.DEMO_HABITAT), f.demo_habitat);
    assert.equal(bytesToHex(EV.DEMO_VAULT_KEY), f.demo_vault_key);

    const wrongKey = EV.verifySeal(record, work, { vault_key: hexToBytes("00".repeat(32)) });
    assert.equal(wrongKey.status, "REFUSED");

    const destroyed = EV.shredEra(work, record.era);
    assert.deepEqual(destroyed, [record.era]);
    const after = EV.verifySeal(record, work);
    assert.equal(after.status, "REFUSED");
    assert.match(after.reason, /destroyed/);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("era_verify: runDemo passes all four lifecycle checks", () => {
  const work = tempDir();
  try {
    const result = EV.runDemo(work);
    for (const [label, ok] of result.checks) {
      assert.equal(ok, true, label);
    }
    assert.equal(result.checks.length, 4);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("era_verify: record validation fails closed", () => {
  const rec = FIX.era_verify.record;
  assert.throws(() => EV.parseRecord({ ...rec, format: "other" }), EV.EraVerifyError);
  assert.throws(() => EV.parseRecord({ ...rec, era: 0 }), EV.EraVerifyError);
  assert.throws(() => EV.parseRecord({ ...rec, habitat: "zz" }), EV.EraVerifyError);
  assert.throws(() => EV.parseRecord({ ...rec, blob: "!!!" }), EV.EraVerifyError);
  assert.throws(() => EV.parseRecord({ ...rec, plaintext_sha256: "00" }), EV.EraVerifyError);
  assert.throws(() => EV.parseRecord([]), EV.EraVerifyError);
  assert.throws(() => EV.loadVaultKey(path.join(FIXDIR, "core_vectors.json")), EV.EraVerifyError);
});
