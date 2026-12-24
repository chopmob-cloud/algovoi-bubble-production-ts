// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import * as EV from "../dist/era_vault.js";
import * as ED from "../dist/core/era_destroy.js";

function sandbox() {
  return new ED.ReferenceCustodian({ allowInsecureSandbox: true });
}

function tempDir(prefix = "algovoi-terminal-") {
  return mkdtempSync(path.join(tmpdir(), prefix));
}

test("terminal era vault: seal, open, destroy and refuse", () => {
  const dir = tempDir();
  const custodian = sandbox();
  const habitat = new TextEncoder().encode("terminal-habitat");
  try {
    const vault = new EV.TerminalEraVault(dir, { custodian, window: 3 });
    const plaintext = new TextEncoder().encode("terminal vault secret");
    const blob = vault.seal(plaintext, { era: 1, habitat });
    assert.deepEqual(vault.open(blob, { era: 1, habitat }), plaintext);
    assert.deepEqual(vault.eras(), [1]);
    assert.equal(vault.status(1), ED.STATUS_ALIVE);
    assert.equal(vault.storeId().length, 32);

    assert.throws(
      () => vault.open(blob, { era: 1, habitat: new TextEncoder().encode("wrong") }),
      EV.EraVaultError,
    );
    assert.throws(
      () => vault.open(blob, { era: 2, habitat }),
      (error) => error instanceof EV.EraVaultError && /unknown era/.test(error.message),
    );
    assert.throws(() => vault.seal("not-bytes", { era: 1, habitat }), /plaintext must be bytes/);

    assert.equal(vault.destroy(1), true);
    assert.equal(vault.destroy(1), false);
    assert.equal(vault.status(1), ED.STATUS_DESTROYED);
    assert.throws(
      () => vault.open(blob, { era: 1, habitat }),
      (error) => error instanceof EV.EraVaultError && /destroyed/.test(error.message),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("terminal era vault: storeId wraps index errors as EraVaultError", () => {
  const dir = tempDir();
  try {
    const vault = new EV.TerminalEraVault(dir, { custodian: sandbox() });
    writeFileSync(path.join(dir, "index.json"), "{not-json");
    assert.throws(() => vault.storeId(), EV.EraVaultError);
    assert.throws(() => vault.eras(), EV.EraVaultError);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("terminal era vault: restoring an index backup cannot reopen a destroyed era", () => {
  const dir = tempDir();
  const backup = tempDir();
  const custodian = sandbox();
  const habitat = new TextEncoder().encode("terminal-habitat");
  try {
    const vault = new EV.TerminalEraVault(dir, { custodian, window: 3 });
    const plaintext = new TextEncoder().encode("backup protected");
    const blob = vault.seal(plaintext, { era: 2, habitat });
    cpSync(path.join(dir, "index.json"), path.join(backup, "index.json"));
    assert.equal(vault.destroy(2), true);

    cpSync(path.join(backup, "index.json"), path.join(dir, "index.json"));
    const restored = new EV.TerminalEraVault(dir, { custodian, window: 3 });
    assert.throws(
      () => restored.open(blob, { era: 2, habitat }),
      (error) => error instanceof EV.EraVaultError && /destroyed/.test(error.message),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(backup, { recursive: true, force: true });
  }
});

test("terminal era vault: wrong custodian does not tombstone the live era", () => {
  const dir = tempDir();
  const owner = sandbox();
  const other = sandbox();
  const habitat = new TextEncoder().encode("terminal-habitat");
  try {
    const vault = new EV.TerminalEraVault(dir, { custodian: owner, window: 3 });
    const plaintext = new TextEncoder().encode("owned");
    const blob = vault.seal(plaintext, { era: 3, habitat });

    const wrong = new EV.TerminalEraVault(dir, { custodian: other, window: 3 });
    assert.equal(wrong.status(3), ED.STATUS_UNKNOWN);
    assert.deepEqual(wrong.eras(), []);
    const raw = JSON.parse(readFileSync(path.join(dir, "index.json"), "utf8"));
    assert.ok(!raw.destroyed.includes(3));

    assert.deepEqual(vault.open(blob, { era: 3, habitat }), plaintext);
    assert.equal(vault.destroy(3), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("terminal era vault: constructor refuses an invalid custodian or window", () => {
  const dir = tempDir();
  try {
    assert.throws(
      () => new EV.TerminalEraVault(dir, { custodian: {} }),
      (error) => error instanceof EV.EraVaultError && /store refused/.test(error.message),
    );
    assert.throws(
      () => new EV.TerminalEraVault(dir, { custodian: sandbox(), window: 0 }),
      (error) => error instanceof EV.EraVaultError && /store refused/.test(error.message),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
