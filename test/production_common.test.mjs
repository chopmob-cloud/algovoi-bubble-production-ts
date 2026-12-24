// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

import * as PC from "../dist/production_common.js";
import { hexToBytes } from "../dist/core/bytes.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX = JSON.parse(readFileSync(path.join(HERE, "fixtures", "core_vectors.json"), "utf8"));

test("production_common: verifies the Python-signed statement", () => {
  const pc = FIX.production_common;
  const pub = PC.HybridPublicKey.fromDict(pc.public);
  assert.equal(
    PC.verifySignedStatement(pc.statement, pub, { expected_era: 7 }),
    true,
  );
  assert.equal(
    PC.verifySignedStatement(pc.statement, pub, { expected_era: 8 }),
    false,
  );
  assert.equal(
    PC.verifySignedStatement(pc.statement, pub, { expected_era: 7, expected_suite: "other" }),
    false,
  );
});

test("production_common: round trips a fresh signature and rejects tampering", () => {
  const kp = PC.HybridKeyPair.fromPrivateSeeds(hexToBytes(FIX.production_common.classical_seed), hexToBytes(FIX.production_common.pqc_seed));
  const payload = { action: "rotate", era: 3, note: "hi" };
  const statement = PC.signPayload(kp, payload, { era: 3 });
  assert.equal(PC.verifySignedStatement(statement, kp.public, { expected_era: 3 }), true);
  assert.equal(PC.verifySignedStatement({ ...statement, era: 4 }, kp.public, { expected_era: 4 }), false);
  assert.equal(
    PC.verifySignedStatement({ ...statement, payload: { ...payload, era: 4 } }, kp.public, { expected_era: 3 }),
    false,
  );
  assert.equal(PC.verifySignedStatement({ ...statement, extra: 1 }, kp.public, { expected_era: 3 }), false);
  assert.equal(PC.verifySignedStatement(statement, kp.public, { expected_era: -1 }), false);
});

test("production_common: payload digest matches Python", () => {
  const pc = FIX.production_common;
  assert.equal(PC.payloadDigest(pc.statement.payload), pc.payload_digest);
});

test("production_common: key and public key validation", () => {
  assert.throws(() => new PC.HybridPublicKey(new Uint8Array(31), new Uint8Array(1952)), PC.CryptoError);
  assert.throws(() => new PC.HybridPublicKey(new Uint8Array(32), new Uint8Array(1951)), PC.CryptoError);
  assert.throws(() => PC.HybridPublicKey.fromDict({ classical: "zz" }), PC.CryptoError);
  assert.throws(() => PC.HybridKeyPair.fromPrivateSeeds(new Uint8Array(31), new Uint8Array(32)), PC.CryptoError);
  assert.throws(() => PC.HybridKeyPair.fromPrivateSeeds(new Uint8Array(32), new Uint8Array(31)), PC.CryptoError);
  assert.throws(() => PC.signPayload({}, {}, { era: 0 }), PC.CryptoError);
  const kp = PC.HybridKeyPair.generate();
  assert.ok(kp.public.classical.length === 32 && kp.public.pqc.length === 1952);
});
