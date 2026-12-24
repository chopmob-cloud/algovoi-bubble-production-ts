// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

import * as canon from "../dist/core/canon.js";
import * as EK from "../dist/core/era_kdf.js";
import * as BL from "../dist/core/bubble_life.js";
import * as SS from "../dist/core/shamir_split.js";
import * as EC from "../dist/core/era_custody.js";
import * as SB from "../dist/core/sign_binding.js";
import { bytesToHex, hexToBytes, utf8 } from "../dist/core/bytes.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX = JSON.parse(readFileSync(path.join(HERE, "fixtures", "core_vectors.json"), "utf8"));

test("canon: dumps matches Python json.dumps(sort_keys=True, ensure_ascii=True)", () => {
  for (const sample of FIX.canon) {
    assert.equal(canon.dumps(sample.input), sample.dumps);
  }
});

test("canon: non-integral floats match Python repr and reject NaN/Infinity", () => {
  const cases = [
    [1.5, "1.5"],
    [1e-4, "0.0001"],
    [1e-5, "1e-05"],
    [1e-7, "1e-07"],
    [0.1, "0.1"],
    [-0.0, "-0.0"],
    [123.456, "123.456"],
  ];
  for (const [value, expected] of cases) {
    assert.equal(canon.dumps(value), expected, `float ${value}`);
  }
  // JS numbers are doubles: an integer-valued number serialises as an integer.
  assert.equal(canon.dumps(1), "1");
  assert.equal(canon.dumps(1e15), "1000000000000000");
  assert.throws(() => canon.dumps(NaN), canon.CanonError);
  assert.throws(() => canon.dumps(Infinity), canon.CanonError);
});

test("canon: rejects lone surrogates and sorts by code point", () => {
  assert.throws(() => canon.dumps("\ud800"), canon.CanonError);
  assert.throws(() => canon.dumps({ "\udc00": 1 }), canon.CanonError);
  const keyed = { "\u00e9": 1, e: 2, "\u{1F600}": 3, "\ue000": 4 };
  assert.equal(canon.dumps(keyed), '{"e": 2, "\\u00e9": 1, "\\ue000": 4, "\\ud83d\\ude00": 3}');
});

test("canon: canonicalBytes is UTF-8 of dumps", () => {
  const sample = { a: 1, "é": "x" };
  assert.deepEqual(Array.from(canon.canonicalBytes(sample)), Array.from(utf8(canon.dumps(sample))));
});

test("canon: Python float identity survives through PyFloat and loads", () => {
  assert.equal(canon.dumps(new canon.PyFloat(1.0)), "1.0");
  assert.equal(canon.dumps(new canon.PyFloat(1e16)), "1e+16");
  assert.equal(canon.dumps(new canon.PyFloat(123.456)), "123.456");
  assert.equal(canon.dumps(new canon.PyFloat(-0)), "-0.0");
  assert.equal(canon.dumps({ x: new canon.PyFloat(1.0) }), '{"x": 1.0}');
  assert.equal(canon.dumps({ x: new canon.PyFloat(1e16) }), '{"x": 1e+16}');
  assert.equal(canon.roundtrips('{"x": 1.0}'), true);
  assert.equal(canon.roundtrips('{"x": 1e16}'), false);
  const exp = canon.loads('{"x": 1e16}');
  assert.ok(exp.x instanceof canon.PyFloat);
  assert.equal(canon.dumps(exp), '{"x": 1e+16}');
  // Integer-token -0 is Python int 0; -0.0 stays a float.
  assert.equal(canon.dumps(canon.loads('{"a": -0}')), '{"a": 0}');
  assert.equal(Object.is(canon.loads('{"a": -0}').a, 0), true);
  assert.equal(canon.dumps(canon.loads('{"a": -0.0}')), '{"a": -0.0}');
  const parsed = canon.loads('{"x": 1.0, "y": 1}');
  assert.ok(parsed.x instanceof canon.PyFloat);
  assert.equal(parsed.x.valueOf(), 1.0);
  assert.equal(parsed.y, 1);
  assert.equal(canon.dumps(parsed), '{"x": 1.0, "y": 1}');
  assert.throws(() => canon.dumps(new canon.PyFloat(NaN)), canon.CanonError);
  assert.throws(() => new canon.PyFloat("1"), TypeError);
});

test("canon: strict loads refuses duplicate keys and non-object top level", () => {
  assert.throws(() => canon.loads('{"a":1,"a":2}'), /duplicate key: a/);
  assert.throws(() => canon.loads("[1,2]"), canon.CanonError);
  assert.throws(() => canon.loads('{"a": NaN}'), /invalid constant: NaN/);
  const ok = canon.loads('{"a": [1, 2], "b": "x"}');
  assert.deepEqual(Object.keys(ok), ["a", "b"]);
  assert.equal(canon.roundtrips('{"a": [1, 2], "b": "x"}'), true);
  assert.equal(canon.roundtrips('{"b": "x", "a": [1, 2]}'), false);
});

test("canon: __proto__ keys keep Python dict semantics and duplicate detection", () => {
  const parsed = canon.loads('{"__proto__": {"polluted": true}, "b": 2}');
  assert.equal(Object.getPrototypeOf(parsed), null);
  assert.equal(Object.prototype.hasOwnProperty.call(parsed, "__proto__"), true);
  assert.equal(parsed["__proto__"].polluted, true);
  assert.equal({}.polluted, undefined);
  assert.equal(canon.dumps(parsed), '{"__proto__": {"polluted": true}, "b": 2}');
  assert.throws(() => canon.loads('{"__proto__": 1, "__proto__": 2}'), /duplicate key: __proto__/);
});

test("era_kdf: derive and ratchet match Python golden outputs", () => {
  const kdf = FIX.era_kdf;
  const out = EK.deriveEraKey(hexToBytes(kdf.secret), {
    suite_id: kdf.derive.suite_id,
    era: kdf.derive.era,
    habitat_digest: hexToBytes(kdf.habitat_digest),
    mlkem_ct_digest: hexToBytes(kdf.mlkem_ct_digest),
    purpose: kdf.derive.purpose,
  });
  assert.equal(bytesToHex(out), kdf.derive.out);
  const step = EK.ratchetStep(hexToBytes(kdf.ratchet_step.prev), kdf.ratchet_step.era, kdf.ratchet_step.purpose);
  assert.equal(bytesToHex(step), kdf.ratchet_step.out);
  assert.throws(() => EK.deriveEraKey(hexToBytes(kdf.secret), {
    suite_id: kdf.derive.suite_id, era: kdf.derive.era, habitat_digest: new Uint8Array(),
    mlkem_ct_digest: hexToBytes(kdf.mlkem_ct_digest), purpose: kdf.derive.purpose,
  }));
  assert.throws(() => EK.deriveEraKey(hexToBytes(kdf.secret), {
    suite_id: kdf.derive.suite_id, era: 1025, habitat_digest: hexToBytes(kdf.habitat_digest),
    mlkem_ct_digest: hexToBytes(kdf.mlkem_ct_digest), purpose: kdf.derive.purpose,
  }));
});

test("bubble_life: key_at matches Python golden and seal/open opens the Python blob", () => {
  const life = FIX.bubble_life;
  const seed = hexToBytes(life.seed);
  assert.equal(bytesToHex(BL.keyAt(seed, 3)), life.key_at["3"]);
  const sealKey = BL.keyAt(seed, 7);
  assert.equal(bytesToHex(sealKey), life.seal.key);
  const opened = BL.open_(sealKey, hexToBytes(life.seal.blob), {
    epoch: life.seal.epoch,
    habitat: hexToBytes(life.seal.habitat),
  });
  assert.equal(bytesToHex(opened), life.seal.plaintext);
  assert.throws(
    () => BL.open_(sealKey, hexToBytes(life.seal.blob), { epoch: 8, habitat: hexToBytes(life.seal.habitat) }),
    BL.LifeError,
  );
  const roundTrip = BL.seal(sealKey, utf8("fresh"), { epoch: 7, habitat: utf8("h") });
  assert.equal(Buffer.from(BL.open_(sealKey, roundTrip, { epoch: 7, habitat: utf8("h") })).toString(), "fresh");
  const tampered = new Uint8Array(roundTrip);
  tampered[tampered.length - 1] ^= 1;
  assert.throws(() => BL.open_(sealKey, tampered, { epoch: 7, habitat: utf8("h") }), BL.LifeError);
});

test("bubble_life: policies and helpers", () => {
  const p = BL.death({ stale_after_days: 2 });
  assert.equal(BL.health(p, { days_idle: 2 }), "alive");
  assert.equal(BL.health(p, { days_idle: 3 }), "dead");
  const d = BL.dormancy({ stale_after_days: 1, destroy_after_days: 3 });
  assert.equal(BL.openable(d, { blob_epoch: 2, current_epoch: 5, days_idle: 2 }), true);
  assert.equal(BL.openable(d, { blob_epoch: 1, current_epoch: 5, days_idle: 2 }), false);
  assert.equal(BL.advance(1), 2);
});

test("shamir_split: commitment, split and combine round trip", () => {
  const custody = FIX.era_custody;
  assert.equal(SS.commitment(hexToBytes(custody.shards[0])), FIX.shamir_commitment);
  const parts = SS.split(hexToBytes("00112233445566778899aabbccddeeff"), { threshold: 2, shares: 3 });
  const recovered = SS.combine(parts.shards.slice(0, 2), { threshold: 2 });
  assert.equal(bytesToHex(recovered), "00112233445566778899aabbccddeeff");
  assert.throws(
    () => SS.combineVerified(parts.shards.slice(0, 2), { threshold: 2, commitments: [parts.commitments[1], parts.commitments[0]] }),
    SS.ShamirValidationError,
  );
  const verified = SS.combineVerified(parts.shards.slice(0, 2), { threshold: 2, commitments: parts.commitments });
  assert.equal(bytesToHex(verified), "00112233445566778899aabbccddeeff");
});

test("era_custody: reconstructs the Python split and refuses wrong metadata", () => {
  const custody = FIX.era_custody;
  const shards = custody.shards.map((s) => hexToBytes(s));
  const root = EC.reconstructRoot(shards.slice(0, 2), { metadata: custody.metadata });
  assert.equal(bytesToHex(root), custody.root);
  const bad = { ...custody.metadata, root_commitment: "00".repeat(32) };
  assert.throws(() => EC.reconstructRoot(shards.slice(0, 2), { metadata: bad }), EC.CustodyValidationError);
  const nonHexCommitments = {
    ...custody.metadata,
    commitments: ["zz".repeat(32), ...custody.metadata.commitments.slice(1)],
  };
  assert.throws(() => EC.validateMetadata(nonHexCommitments), /64-character hex strings/);
  assert.throws(
    () => EC.validateMetadata({ ...custody.metadata, root_commitment: "gg".repeat(32) }),
    /64-character hex string/,
  );

  const fresh = EC.splitRoot(hexToBytes("aa".repeat(32)), { threshold: 2, shares: 3 });
  assert.equal(bytesToHex(EC.reconstructRoot(fresh.shards.slice(1), { metadata: fresh.metadata })), "aa".repeat(32));
});

test("era_custody: RootCustody wipes, closes and refuses seal", () => {
  const custody = FIX.era_custody;
  const shards = custody.shards.map((s) => hexToBytes(s));
  const ctx = new EC.RootCustody(shards, { metadata: custody.metadata });
  ctx.enter();
  assert.equal(bytesToHex(ctx.keyAt(1)), custody.root);
  assert.throws(() => ctx.seal(new Uint8Array([1]), { era: 1, habitat: utf8("h") }), EC.CustodyValidationError);
  ctx.exit();
  assert.throws(() => ctx.keyAt(1), EC.CustodyClosedError);
  assert.throws(() => ctx.enter(), EC.CustodyClosedError);
});

test("sign_binding: context string and Python-signed bundle verify", () => {
  const sb = FIX.sign_binding;
  assert.equal(SB.contextString({ suite_id: "bubble-production-v1", era: 7 }), sb.context);
  assert.throws(() => SB.contextString({ suite_id: "bad|suite", era: 0 }));

  const edPriv = SB.Ed25519PrivateKey.fromPrivateBytes(hexToBytes(sb.classical_seed));
  const pqcPriv = SB.pqcKeyFromSeed(hexToBytes(sb.pqc_seed));
  assert.equal(bytesToHex(edPriv.publicKey().publicBytesRaw()), sb.classical_public);
  assert.equal(bytesToHex(pqcPriv.publicKey().publicBytesRaw()), sb.pqc_public);

  const payload = utf8("hello payload");
  const bundle = SB.bundleFor({
    classical_key: edPriv,
    pqc_key: pqcPriv,
    suite_id: "bubble-production-v1",
    era: 7,
    payload,
  });
  const edPub = SB.Ed25519PublicKey.fromPublicBytes(hexToBytes(sb.classical_public));
  const pqcPub = SB.MLDSA65PublicKey.fromPublicBytes(hexToBytes(sb.pqc_public));
  assert.equal(
    bundle.verify({
      classical_public_key: edPub,
      pqc_public_key: pqcPub,
      suite_id: "bubble-production-v1",
      era: 7,
      payload,
    }),
    true,
  );
  assert.equal(
    bundle.verify({
      classical_public_key: edPub,
      pqc_public_key: pqcPub,
      suite_id: "bubble-production-v1",
      era: 8,
      payload,
    }),
    false,
  );
  assert.throws(
    () => SB.bundleFor({ classical_key: edPriv, pqc_key: edPriv, suite_id: "x", era: 0, payload }),
    /distinct/,
  );
});
