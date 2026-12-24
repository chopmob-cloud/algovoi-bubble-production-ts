// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as SA from "../dist/signer_adapter.js";
import * as CS from "../dist/composite_signer.js";
import * as KS from "../dist/key_store.js";
import { bytesToHex, hexToBytes } from "../dist/core/bytes.js";
import { HybridKeyPair, HybridPublicKey, verifySignedStatement } from "../dist/production_common.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIXDIR = path.join(HERE, "fixtures");
const FIX = JSON.parse(readFileSync(path.join(FIXDIR, "core_vectors.json"), "utf8"));
const S = FIX.signer_adapter;
const C = FIX.composite_signer;
const K = FIX.key_store;

function publicFrom(dict) {
  return new HybridPublicKey(hexToBytes(dict.classical), hexToBytes(dict.pqc));
}

function trySymlink(target, link, type) {
  try {
    symlinkSync(target, link, type);
    return link;
  } catch (error) {
    const code = error && typeof error === "object" ? error.code : null;
    if (process.platform !== "win32" || !["EPERM", "EACCES", "ENOSYS"].includes(code)) {
      throw error;
    }
    return null;
  }
}

test("signer_adapter: SoftwareSigner matches Python and verifies", () => {
  const kp = HybridKeyPair.fromPrivateSeeds(hexToBytes(S.classical_seed), hexToBytes(S.pqc_seed));
  const signer = new SA.SoftwareSigner(S.key_id, kp, { key_version: S.key_version });
  assert.equal(signer.key_id, S.key_id);
  assert.equal(signer.key_ref.key_id, S.key_id);
  assert.equal(signer.key_ref.version, S.key_version);
  assert.equal(signer.algorithm_id, S.algorithm_id);
  assert.deepEqual(signer.public.toDict(), S.public);
  assert.equal(signer.health(), true);
  assert.equal(signer.toString(), "SoftwareSigner(<private material hidden>)");

  const message = hexToBytes(S.message);
  const statement = signer.sign(message);
  assert.equal(statement.classical_signature, S.statement.classical_signature);
  assert.deepEqual(statement.payload, S.statement.payload);
  assert.equal(statement.era, 0);
  assert.equal(verifySignedStatement(S.statement, signer.public, { expected_era: 0 }), true);
  assert.equal(verifySignedStatement(statement, signer.public, { expected_era: 0 }), true);
  assert.throws(() => signer.sign(new Uint8Array(0)), /message must be non-empty bytes/);
  assert.throws(() => new SA.SoftwareSigner("bad id!", kp), SA.SignerAdapterError);
  assert.throws(() => new SA.SoftwareSigner("key-1", {}), /signer keypair must be a HybridKeyPair/);
  assert.throws(() => new SA.SoftwareSigner("key-1", kp, { key_version: "x".repeat(33) }), SA.SignerAdapterError);
  assert.throws(() => new SA.KeyRef("-bad"), SA.SignerAdapterError);
});

function backendFor(kp, half, overrides = {}) {
  return {
    capability: (ref, role) => (overrides.capability ? overrides.capability(ref, role) : ref instanceof SA.KeyRef && role === half),
    health: () => (overrides.health ? overrides.health() : true),
    publicBytes: (ref) =>
      overrides.publicBytes
        ? overrides.publicBytes(ref)
        : half === "classical"
          ? kp.classicalKey.publicKey().publicBytesRaw()
          : kp.pqcKey.publicKey().publicBytesRaw(),
    sign: (ref, message) => (overrides.sign ? overrides.sign(ref, message) : half === "classical" ? kp.classicalKey.sign(message) : kp.pqcKey.sign(message)),
  };
}

test("composite_signer: signs a verified hybrid statement and reads Python's", () => {
  const kp = HybridKeyPair.fromPrivateSeeds(hexToBytes(C.classical_seed), hexToBytes(C.pqc_seed));
  const ref = new SA.KeyRef("comp-1", "1");
  const classical = new CS.PKCS11SigningHalf(backendFor(kp, "classical"), ref);
  const pqc = new CS.KmsSigningHalf(backendFor(kp, "pqc"), ref);
  const composite = new CS.CompositeHybridSigner("comp-1", classical, pqc);
  assert.deepEqual(composite.public.toDict(), C.public);
  assert.equal(composite.health(), true);
  assert.equal(composite.toString(), "CompositeHybridSigner(<provider handles and private material hidden>)");

  const message = hexToBytes(C.message);
  const statement = composite.sign(message);
  assert.equal(statement.era, 0);
  assert.equal(statement.payload.message_hex, bytesToHex(message));
  assert.equal(verifySignedStatement(statement, composite.public, { expected_era: 0 }), true);
  assert.equal(C.statement_valid, true);
  assert.equal(verifySignedStatement(C.statement, publicFrom(C.public), { expected_era: 0 }), true);
  // Ed25519 half is deterministic across implementations
  assert.equal(statement.classical_signature, C.statement.classical_signature);
});

test("composite_signer: role, key and provider refusals", () => {
  const kp = HybridKeyPair.fromPrivateSeeds(hexToBytes(C.classical_seed), hexToBytes(C.pqc_seed));
  const ref = new SA.KeyRef("comp-1", "1");
  const classical = new CS.PKCS11SigningHalf(backendFor(kp, "classical"), ref);
  const pqc = new CS.KmsSigningHalf(backendFor(kp, "pqc"), ref);

  assert.throws(() => new CS.PKCS11SigningHalf(backendFor(kp, "classical"), ref, { role: "bogus" }), /PKCS#11 half role must be/);
  assert.throws(() => new CS.KmsSigningHalf(backendFor(kp, "pqc"), ref, { role: "bogus" }), /KMS half role must be/);
  assert.throws(() => new CS.CompositeHybridSigner("comp-1", pqc, classical), /classical half has the wrong role/);
  assert.throws(() => new CS.CompositeHybridSigner("comp-1", classical, classical), /PQC half has the wrong role/);
  assert.throws(() => new CS.CompositeHybridSigner("comp-1", classical, "nope"), /both halves must be SigningHalf instances/);

  // invalid half public material makes the hybrid public key invalid
  class FakeHalf extends CS.SigningHalf {
    constructor(role, bytes) {
      super();
      this.role = role;
      this._bytes = bytes;
    }
    get key_ref() {
      return ref;
    }
    get public_bytes() {
      return this._bytes;
    }
    health() {
      return true;
    }
    sign() {
      return new Uint8Array(1);
    }
  }
  assert.throws(
    () =>
      new CS.CompositeHybridSigner(
        "comp-1",
        new FakeHalf("classical", new Uint8Array(32)),
        new FakeHalf("pqc", new Uint8Array(32)),
      ),
    /hybrid public key is invalid/,
  );

  // capability false
  assert.throws(
    () => new CS.PKCS11SigningHalf(backendFor(kp, "classical", { capability: () => false }), ref),
    /does not support the required half/,
  );
  assert.throws(
    () => new CS.PKCS11SigningHalf(backendFor(kp, "classical", { capability: () => { throw new Error("boom"); } }), ref),
    /capability check failed/,
  );
  // wrong public length
  assert.throws(
    () => new CS.PKCS11SigningHalf(backendFor(kp, "classical", { publicBytes: () => new Uint8Array(31) }), ref),
    /public key has wrong length/,
  );
  // secret key not a KeyRef
  assert.throws(() => new CS.PKCS11SigningHalf(backendFor(kp, "classical"), { key_id: "x" }), /key_ref must be a KeyRef/);

  // unhealthy composite refuses to sign
  const sick = new CS.CompositeHybridSigner(
    "comp-1",
    new CS.PKCS11SigningHalf(backendFor(kp, "classical", { health: () => false }), ref),
    pqc,
  );
  assert.equal(sick.health(), false);
  assert.throws(() => sick.sign(new Uint8Array([1])), /sign provider unavailable/);
  const healthy = new CS.CompositeHybridSigner("comp-1", classical, pqc);
  assert.throws(() => healthy.sign(new Uint8Array(0)), /message must be non-empty bytes/);
});

test("key_store: loads the Python-saved key file and round-trips a saved key", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-ks-"));
  try {
    const fromPython = path.join(dir, "python-key.json");
    writeFileSync(fromPython, readFileSync(path.join(FIXDIR, K.file)));
    if (process.platform !== "win32") chmodSync(fromPython, 0o600);
    const loaded = KS.loadHybridKeypair(fromPython);
    assert.deepEqual(loaded.public.toDict(), K.public);
    assert.equal(bytesToHex(loaded.classicalKey.privateBytesRaw()), K.classical_seed);
    assert.equal(bytesToHex(loaded.pqcKey.privateBytesRaw()), K.pqc_seed);

    KS.saveHybridKeypair(loaded, path.join(dir, "fresh-key.json"));
    const freshPath = path.join(dir, "fresh-key.json");
    const freshText = readFileSync(freshPath, "utf8").replace(/\r\n/g, "\n");
    assert.equal(freshText, K.bytes.replace(/\r\n/g, "\n"));
    if (process.platform !== "win32") {
      assert.equal(statSync(freshPath).mode & 0o777, 0o600);
      // A group/world-readable key file must be refused on load.
      const loosePath = path.join(dir, "loose-key.json");
      writeFileSync(loosePath, freshText);
      chmodSync(loosePath, 0o644);
      assert.throws(() => KS.loadHybridKeypair(loosePath), /key file must be owner-only \(0600\)/);
    }
    assert.equal(KS.keyRepr(loaded), "<hybrid key pair: private material hidden>");

    // no overwrite
    assert.throws(() => KS.saveHybridKeypair(loaded, freshPath), /refusing to overwrite existing key file/);
    // inside project
    const inside = path.join(KS.PROJECT_ROOT, "test", "should-not-write.json");
    assert.throws(() => KS.saveHybridKeypair(loaded, inside), /outside the project tree and not a symlink/);
    assert.throws(() => KS.loadHybridKeypair(inside), /outside the project tree and not a symlink/);
    // A symlinked parent that points into the project must not let a new key
    // file be created there.
    const linkDir = trySymlink(
      path.join(KS.PROJECT_ROOT, "test"),
      path.join(dir, "project-link"),
      process.platform === "win32" ? "junction" : "dir",
    );
    if (linkDir !== null) {
      const escaped = path.join(linkDir, "rt-written-key.json");
      rmSync(path.join(KS.PROJECT_ROOT, "test", "rt-written-key.json"), { force: true });
      assert.throws(
        () => KS.saveHybridKeypair(loaded, escaped),
        /outside the project tree and not a symlink/,
      );
      assert.equal(existsSync(path.join(KS.PROJECT_ROOT, "test", "rt-written-key.json")), false);
    }
    assert.throws(() => KS.saveHybridKeypair({}, freshPath + "x"), /keypair must be a HybridKeyPair/);
    assert.throws(() => KS.loadHybridKeypair(path.join(dir, "missing.json")), /key file is missing or unsafe/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("key_store: malformed key files are refused", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-ks-bad-"));
  try {
    const write = (name, text) => {
      const p = path.join(dir, name);
      writeFileSync(p, text);
      if (process.platform !== "win32") chmodSync(p, 0o600);
      return p;
    };
    const seeds = { classical_seed: K.classical_seed, pqc_seed: K.pqc_seed };
    assert.throws(() => KS.loadHybridKeypair(write("a.json", "{not json")), /key file is unreadable or malformed/);
    assert.throws(
      () => KS.loadHybridKeypair(write("b.json", JSON.stringify({ ...seeds, schema: "wrong" }))),
      /key file schema is not supported/,
    );
    assert.throws(
      () => KS.loadHybridKeypair(write("c.json", JSON.stringify({ ...seeds }))),
      /key file has unexpected fields/,
    );
    assert.throws(
      () => KS.loadHybridKeypair(write("d.json", JSON.stringify({ ...seeds, schema: KS.SCHEMA, extra: 1 }))),
      /key file has unexpected fields/,
    );
    assert.throws(
      () => KS.loadHybridKeypair(write("e.json", JSON.stringify({ schema: KS.SCHEMA, classical_seed: "zz", pqc_seed: K.pqc_seed }))),
      /key seeds must be hex/,
    );
    assert.throws(
      () => KS.loadHybridKeypair(write("f.json", JSON.stringify({ schema: KS.SCHEMA, classical_seed: "00".repeat(16), pqc_seed: K.pqc_seed }))),
      /key seeds must be 32 bytes each/,
    );
    assert.throws(
      () =>
        KS.loadHybridKeypair(
          write("g.json", JSON.stringify({ ...seeds, schema: KS.SCHEMA }) + " ".repeat(70000)),
        ),
      /key file is too large/,
    );
    // symlink refusal (may be unavailable on unprivileged Windows): a link in
    // temp to a file outside the project fails the exact symlink-guard message
    // (without the guard O_NOFOLLOW reports "missing or unsafe"), and a link to
    // a file inside the project is also refused.
    const linkTarget = write("h.json", JSON.stringify({ ...seeds, schema: KS.SCHEMA }));
    const link = trySymlink(linkTarget, path.join(dir, "link.json"));
    if (link !== null) {
      assert.throws(() => KS.loadHybridKeypair(link), /outside the project tree and not a symlink/);
    }
    const insideTarget = path.join(KS.PROJECT_ROOT, "test", "fixtures", "tls", "server.key");
    const linkInside = trySymlink(insideTarget, path.join(dir, "link-inside.json"));
    if (linkInside !== null) {
      assert.throws(
        () => KS.loadHybridKeypair(linkInside),
        /outside the project tree and not a symlink/,
      );
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test(
  "key_store: a filesystem-root cwd still treats descendants as inside the project",
  { skip: process.platform === "win32" },
  () => {
    const dir = mkdtempSync(path.join(tmpdir(), "algovoi-ks-root-"));
    const before = process.cwd();
    const target = path.join(dir, "root-cwd.json");
    try {
      process.chdir("/");
      assert.throws(
        () => KS.saveHybridKeypair(HybridKeyPair.generate(), target),
        /outside the project tree and not a symlink/,
      );
    } finally {
      process.chdir(before);
      rmSync(dir, { recursive: true, force: true });
    }
  },
);

test("key_store: an in-project name beginning with two dots is still refused", () => {
  const target = path.join(KS.PROJECT_ROOT, `..test-key-${process.pid}.json`);
  try {
    assert.throws(
      () => KS.saveHybridKeypair(HybridKeyPair.generate(), target),
      /outside the project tree and not a symlink/,
    );
    assert.equal(existsSync(target), false);
  } finally {
    rmSync(target, { force: true });
  }
});
