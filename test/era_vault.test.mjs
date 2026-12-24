// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as EV from "../dist/era_vault.js";
import { bytesToHex, hexToBytes } from "../dist/core/bytes.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIXDIR = path.join(HERE, "fixtures");
const FIX = JSON.parse(readFileSync(path.join(FIXDIR, "core_vectors.json"), "utf8"));
const V = FIX.era_vault;
const C = FIX.era_custody;

function shares() {
  return C.shards.map((item) => hexToBytes(item));
}

function tempDir(prefix = "algovoi-ev-") {
  return mkdtempSync(path.join(tmpdir(), prefix));
}

test("era_vault: derives the same vault key and opens the Python-sealed blob", () => {
  const key = EV.vaultKeyFromShares({
    shards: shares(),
    metadata: C.metadata,
    habitat: hexToBytes(V.habitat),
  });
  assert.equal(bytesToHex(key), V.vault_key);

  // Python destroyed era 4 in the fixture store, so opening the recorded blob
  // must fail with the same message Python recorded.
  const blob = hexToBytes(V.blob);
  assert.throws(
    () =>
      EV.openWithShares(blob, {
        store_path: path.join(FIXDIR, V.dir),
        shards: shares(),
        metadata: C.metadata,
        era: V.era,
        habitat: hexToBytes(V.habitat),
      }),
    (error) => {
      assert.ok(error instanceof EV.EraVaultError);
      assert.equal(error.message, V.open_after_destroy);
      return true;
    },
  );
});

test("era_vault: TS seal, open and destroy lifecycle on a fresh store", () => {
  const dir = tempDir();
  try {
    const storePath = path.join(dir, "store");
    const habitat = hexToBytes(V.habitat);
    const plaintext = new TextEncoder().encode("ts vault secret");
    const blob = EV.sealWithShares(plaintext, {
      store_path: storePath,
      shards: shares(),
      metadata: C.metadata,
      era: 3,
      habitat,
    });
    const opened = EV.openWithShares(blob, {
      store_path: storePath,
      shards: shares(),
      metadata: C.metadata,
      era: 3,
      habitat,
    });
    assert.deepEqual(opened, plaintext);

    // wrong habitat derives a different vault key
    const otherHabitat = new Uint8Array(32).fill(9);
    assert.throws(
      () =>
        EV.openWithShares(blob, {
          store_path: storePath,
          shards: shares(),
          metadata: C.metadata,
          era: 3,
          habitat: otherHabitat,
        }),
      EV.EraVaultError,
    );

    assert.equal(
      EV.destroyEra({
        store_path: storePath,
        shards: shares(),
        metadata: C.metadata,
        era: 3,
        habitat,
      }),
      true,
    );
    assert.equal(
      EV.destroyEra({
        store_path: storePath,
        shards: shares(),
        metadata: C.metadata,
        era: 3,
        habitat,
      }),
      false,
    );
    assert.throws(
      () =>
        EV.openWithShares(blob, {
          store_path: storePath,
          shards: shares(),
          metadata: C.metadata,
          era: 3,
          habitat,
        }),
      /era vault open failed: era has been destroyed/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("era_vault: refusals fail closed", () => {
  assert.throws(
    () => EV.sealWithShares("not-bytes", {
      store_path: "unused",
      shards: shares(),
      metadata: C.metadata,
      era: 1,
      habitat: hexToBytes(V.habitat),
    }),
    /plaintext must be bytes/,
  );
  assert.throws(
    () =>
      EV.vaultKeyFromShares({ shards: [hexToBytes("00".repeat(8))], metadata: C.metadata, habitat: hexToBytes(V.habitat) }),
    function (error) {
      assert.ok(error instanceof EV.EraVaultError);
      assert.equal(error.message, "era vault key derivation failed");
      return true;
    },
  );
  const dir = tempDir();
  try {
    writeFileSync(path.join(dir, "notadir"), "x");
    assert.throws(
      () =>
        EV.openWithShares(hexToBytes(V.blob), {
          store_path: path.join(dir, "notadir"),
          shards: shares(),
          metadata: C.metadata,
          era: V.era,
          habitat: hexToBytes(V.habitat),
        }),
      /era vault store refused/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("era_vault: TS opens a Python-sealed instance from a copied fixture store", () => {
  const dir = tempDir();
  try {
    const work = path.join(dir, "store");
    cpSync(path.join(FIXDIR, V.dir), work, { recursive: true });
    const opened = EV.openWithShares(hexToBytes(V.blob_keep), {
      store_path: work,
      shards: shares(),
      metadata: C.metadata,
      era: V.era_keep,
      habitat: hexToBytes(V.habitat),
    });
    assert.equal(bytesToHex(opened), V.plaintext_keep);
    // destroyed era 4 stays refused on the copy
    assert.throws(
      () =>
        EV.openWithShares(hexToBytes(V.blob), {
          store_path: work,
          shards: shares(),
          metadata: C.metadata,
          era: V.era,
          habitat: hexToBytes(V.habitat),
        }),
      /era vault open failed: era has been destroyed/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
