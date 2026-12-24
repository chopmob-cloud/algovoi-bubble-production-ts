// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";

import * as PB from "../dist/pkcs11_backend.js";
import * as CS from "../dist/composite_signer.js";
import * as SA from "../dist/signer_adapter.js";
import { bytesToHex, hexToBytes } from "../dist/core/bytes.js";
import {
  HybridKeyPair,
  PRODUCTION_SUITE,
  verifySignedStatement,
} from "../dist/production_common.js";

const API = {
  Attribute: { CLASS: "class", LABEL: "label", ID: "id", EC_POINT: "point" },
  ObjectClass: { PUBLIC_KEY: "PUBLIC_KEY", PRIVATE_KEY: "PRIVATE_KEY" },
  mechanism: (value) => ({ value }),
};

function makeFake(point = new Uint8Array([0x04, 0x20, ...new Array(32).fill(0x11)])) {
  const fake = {
    mechanisms: ["EDDSA"],
    objects: new Map(),
    signer: null,
    noToken: false,
    signFail: false,
    signature: new Uint8Array([1, 2, 3]),
    signCalls: 0,
    opened: 0,
    point,
    signMessage(message) {
      fake.signCalls += 1;
      if (fake.signFail) throw new Error("PIN=1234 TOP-SECRET");
      if (fake.signer !== null) return fake.signer.sign(message);
      return fake.signature;
    },
  };
  const key = (cls, label, id) => `${cls}|${label}|${bytesToHex(id)}`;
  const fakeLib = {
    getTokens({ token_label }) {
      if (fake.noToken || token_label !== "bubble") return [];
      return [
        {
          slot: { getMechanisms: () => fake.mechanisms },
          open({ user_pin, rw }) {
            if (user_pin !== "1234") throw new Error("bad pin");
            fake.opened += 1;
            return {
              token: this,
              getObjects(attrs) {
                const obj = fake.objects.get(
                  key(attrs[API.Attribute.CLASS], attrs[API.Attribute.LABEL], attrs[API.Attribute.ID]),
                );
                return obj ? [obj] : [];
              },
              close() {},
            };
          },
        },
      ];
    },
  };
  return { fake, fakeLib };
}

function backendWith(point, options = {}) {
  const { fake, fakeLib } = makeFake(point);
  const spec = new PB.PKCS11KeySpec("ed", new Uint8Array([1]), "classical", 4183);
  const backend = new PB.PKCS11TokenBackend({
    module_path: "/fake.so",
    token_label: "bubble",
    user_pin: "1234",
    key_specs: new Map([[new SA.KeyRef("ed-k1", "1"), spec]]),
    lib_loader: () => fakeLib,
    api: API,
  });
  fake.objects.set("PUBLIC_KEY|ed|01", {
    getAttribute: (attr) => {
      if (attr === API.Attribute.EC_POINT) return fake.point;
      throw new Error("no attr");
    },
    sign: () => fake.signMessage(),
  });
  fake.objects.set("PRIVATE_KEY|ed|01", {
    getAttribute: () => null,
    sign: (message, { mechanism }) => {
      assert.equal(mechanism.value, 4183);
      return fake.signMessage(message);
    },
  });
  return { backend, fake, ...options };
}

test("pkcs11_backend: capability, health and public point decoding", () => {
  const { backend } = backendWith();
  const ref = new SA.KeyRef("ed-k1", "1");
  assert.equal(backend.capability(ref, "classical"), true);
  assert.equal(backend.capability(ref, "pqc"), false);
  assert.equal(backend.health(), true);
  assert.deepEqual(backend.publicBytes(ref), new Uint8Array(32).fill(0x11));
  assert.equal(backend.toString(), "PKCS11TokenBackend(<PIN, session and private objects hidden>)");
  assert.ok(!backend.toString().includes("1234"));

  // raw 32-byte point is accepted too
  const raw = backendWith(new Uint8Array(32).fill(0x22));
  assert.deepEqual(raw.backend.publicBytes(ref), new Uint8Array(32).fill(0x22));

  const missing = backendWith();
  missing.fake.noToken = true;
  assert.equal(missing.backend.health(), false);
  assert.equal(missing.backend.capability(ref, "classical"), false);

  const noObjects = backendWith();
  noObjects.fake.objects.clear();
  assert.equal(noObjects.backend.capability(ref, "classical"), false);

  const noMech = backendWith();
  noMech.fake.mechanisms = [];
  assert.equal(noMech.backend.capability(ref, "classical"), false);
});

test("pkcs11_backend: signs through CompositeHybridSigner", () => {
  const kp = HybridKeyPair.fromPrivateSeeds(hexToBytes("00".repeat(32)), hexToBytes("11".repeat(32)));
  const classicalPoint = new Uint8Array([0x04, 0x20, ...kp.classicalKey.publicKey().publicBytesRaw()]);
  const { fake, fakeLib } = makeFake(classicalPoint);
  fake.signer = { sign: (message) => kp.classicalKey.sign(message) };
  const spec = new PB.PKCS11KeySpec("ed", new Uint8Array([1]), "classical", 4183);
  const pk = new PB.PKCS11TokenBackend({
    module_path: "/fake.so",
    token_label: "bubble",
    user_pin: "1234",
    key_specs: [[new SA.KeyRef("ed-k1", "1"), spec]],
    lib_loader: () => fakeLib,
    api: API,
  });
  fake.objects.set("PUBLIC_KEY|ed|01", {
    getAttribute: () => fake.point,
    sign: () => undefined,
  });
  fake.objects.set("PRIVATE_KEY|ed|01", {
    getAttribute: () => null,
    sign: (message) => fake.signMessage(message),
  });
  const classical = new CS.PKCS11SigningHalf(pk, new SA.KeyRef("ed-k1", "1"), { role: "classical" });
  const pqcBackend = {
    capability: (ref, role) => role === "pqc",
    health: () => true,
    publicBytes: () => kp.pqcKey.publicKey().publicBytesRaw(),
    sign: (_ref, message) => kp.pqcKey.sign(message),
  };
  const plc = new CS.KmsSigningHalf(pqcBackend, new SA.KeyRef("pqc-k1", "1"), { role: "pqc" });
  const signer = new CS.CompositeHybridSigner("hybrid-k1", classical, plc);
  const statement = signer.sign(new TextEncoder().encode("hello"));
  assert.equal(statement.suite_id, PRODUCTION_SUITE);
  assert.equal(verifySignedStatement(statement, signer.public, { expected_era: 0 }), true);
  assert.equal(fake.signCalls, 1);
});

test("pkcs11_backend: failures fail closed without leaking secrets", () => {
  const { backend, fake } = backendWith();
  const ref = new SA.KeyRef("ed-k1", "1");
  fake.signFail = true;
  assert.throws(
    () => backend.sign(ref, new TextEncoder().encode("message")),
    (error) => {
      assert.ok(error instanceof SA.SignerAdapterError);
      assert.match(error.message, /PKCS#11 signing failed/);
      assert.ok(!error.message.includes("TOP-SECRET"));
      assert.ok(!error.message.includes("1234"));
      return true;
    },
  );
  assert.throws(() => backend.sign(ref, new Uint8Array(0)), /PKCS#11 signing message must be non-empty/);
  assert.throws(() => backend.sign(new SA.KeyRef("other", "1"), new Uint8Array([1])), /not provisioned/);

  const malformed = backendWith(new Uint8Array([0x01, 0x02]));
  assert.throws(() => malformed.backend.publicBytes(ref), /PKCS#11 public key unavailable/);
  assert.equal(malformed.backend.capability(new SA.KeyRef("other", "1"), "classical"), false);
});

test("pkcs11_backend: constructor and key spec validation", () => {
  assert.throws(() => new PB.PKCS11KeySpec("", new Uint8Array([1]), "classical", 4183), /label must be non-empty/);
  assert.throws(() => new PB.PKCS11KeySpec("lbl", new Uint8Array(0), "classical", 4183), /key id must be non-empty/);
  assert.throws(() => new PB.PKCS11KeySpec("lbl", new Uint8Array([1]), "other", 4183), /role must be classical or pqc/);
  assert.throws(() => new PB.PKCS11KeySpec("lbl", new Uint8Array([1]), "classical", "eddsa"), /mechanism must be an int/);
  const spec = new PB.PKCS11KeySpec("lbl", new Uint8Array([1]), "classical", 4183);
  const map = new Map([[new SA.KeyRef("k", "1"), spec]]);
  const base = {
    module_path: "/m.so",
    token_label: "bubble",
    user_pin: "1234",
    key_specs: map,
    lib_loader: () => ({ getTokens: () => [] }),
    api: API,
  };
  assert.throws(() => new PB.PKCS11TokenBackend({ ...base, module_path: "" }), /module path must be non-empty/);
  assert.throws(() => new PB.PKCS11TokenBackend({ ...base, token_label: "" }), /token label must be non-empty/);
  assert.throws(() => new PB.PKCS11TokenBackend({ ...base, user_pin: "" }), /user PIN must be non-empty/);
  assert.throws(() => new PB.PKCS11TokenBackend({ ...base, key_specs: new Map() }), /key specs must be a mapping/);
  assert.throws(() => new PB.PKCS11TokenBackend({ ...base, key_specs: [["not-a-ref", spec]] }), /invalid PKCS#11 key spec entry/);
  const { lib_loader: _l, ...noLoader } = base;
  assert.throws(() => new PB.PKCS11TokenBackend(noLoader), /native binding is not installed/);
  const { api: _a, ...noApi } = base;
  assert.throws(() => new PB.PKCS11TokenBackend(noApi), /binding API is required/);
});
