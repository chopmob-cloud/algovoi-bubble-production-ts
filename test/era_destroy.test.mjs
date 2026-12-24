// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import * as ED from "../dist/core/era_destroy.js";

function tempDir() {
  return mkdtempSync(path.join(tmpdir(), "algovoi-ed-"));
}

function sandbox() {
  return new ED.ReferenceCustodian({ allowInsecureSandbox: true });
}

test("era_destroy: reference custodian requires the sandbox flag", () => {
  assert.throws(() => new ED.ReferenceCustodian(), ED.CustodianError);
  assert.throws(() => new ED.ReferenceCustodian({ allowInsecureSandbox: false }), ED.CustodianError);
  const custodian = sandbox();
  const caps = custodian.capabilities();
  assert.ok(caps.has("terminal-destroy"));
  assert.ok(caps.has("era-bound-key"));
  custodian.close();
});

test("era_destroy: store refuses a custodian without the required capabilities", () => {
  const dir = tempDir();
  try {
    class MissingCapability extends ED.EraDestroyCustodian {
      capabilities() {
        return new Set(["era-bound-key"]);
      }
      create() {}
      seal() {
        return new Uint8Array();
      }
      open_() {
        return new Uint8Array();
      }
      destroy() {
        return false;
      }
      status() {
        return ED.STATUS_UNKNOWN;
      }
      close() {}
    }
    assert.throws(
      () => new ED.DestroyableEraStore(dir, { custodian: {} }),
      ED.CustodianUnsupported,
    );
    assert.throws(
      () => new ED.DestroyableEraStore(dir, { custodian: new MissingCapability() }),
      (error) => error instanceof ED.CustodianUnsupported && /terminal-destroy/.test(error.message),
    );
    assert.throws(
      () => new ED.DestroyableEraStore(dir, { custodian: sandbox(), window: 0 }),
      ED.EraDestroyError,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("era_destroy: failed destroy stays pending and can be retried", () => {
  const dir = tempDir();
  const habitat = new TextEncoder().encode("habitat-a");

  class FlakyCustodian extends ED.ReferenceCustodian {
    constructor(options) {
      super(options);
      this.failDestroy = true;
    }
    destroy(store_id, era) {
      if (this.failDestroy) throw new ED.CustodianError("custodian refused");
      return super.destroy(store_id, era);
    }
  }

  const custodian = new FlakyCustodian({ allowInsecureSandbox: true });
  try {
    const store = new ED.DestroyableEraStore(dir, { custodian, window: 3 });
    store.create(7);
    const blob = store.seal(7, new TextEncoder().encode("pending guard"), { epoch: 7, habitat });
    assert.throws(() => store.destroy(7), (error) => error instanceof ED.CustodianError);
    assert.equal(store.status(7), ED.STATUS_PENDING);
    assert.throws(() => store.open_(7, blob, { epoch: 7, habitat }), ED.EraDestroyPendingError);
    custodian.failDestroy = false;
    assert.equal(store.destroy(7), true);
    assert.equal(store.status(7), ED.STATUS_DESTROYED);
    assert.throws(() => store.open_(7, blob, { epoch: 7, habitat }), ED.EraDestroyedError);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("era_destroy: unconfirmed destroy with unknown status stays pending", () => {
  const dir = tempDir();
  const habitat = new TextEncoder().encode("habitat-a");

  class UnconfirmedCustodian extends ED.ReferenceCustodian {
    destroy() {
      return false;
    }
    status() {
      return ED.STATUS_UNKNOWN;
    }
  }

  const custodian = new UnconfirmedCustodian({ allowInsecureSandbox: true });
  try {
    const store = new ED.DestroyableEraStore(dir, { custodian, window: 3 });
    store.create(8);
    store.seal(8, new TextEncoder().encode("unconfirmed"), { epoch: 8, habitat });
    assert.throws(
      () => store.destroy(8),
      (error) => error instanceof ED.CustodianError && /did not confirm destruction/.test(error.message),
    );
    assert.equal(store.status(8), ED.STATUS_PENDING);
    assert.deepEqual(store.eras(), []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("era_destroy: seal, open, destroy and idempotent destroy", () => {
  const dir = tempDir();
  const custodian = sandbox();
  const habitat = new TextEncoder().encode("habitat-a");
  try {
    const store = new ED.DestroyableEraStore(dir, { custodian, window: 3 });
    assert.equal(store.storeId.length, 32);
    store.create(1);
    const plaintext = new TextEncoder().encode("terminal secret");
    const blob = store.seal(1, plaintext, { epoch: 1, habitat });
    assert.deepEqual(store.open_(1, blob, { epoch: 1, habitat }), plaintext);
    assert.equal(store.status(1), ED.STATUS_ALIVE);
    assert.deepEqual(store.eras(), [1]);

    assert.throws(
      () => store.open_(1, blob, { epoch: 1, habitat: new TextEncoder().encode("other") }),
      ED.CustodianError,
    );
    assert.throws(() => store.open_(1, blob, { epoch: 2, habitat }), ED.CustodianError);

    const raw = readFileSync(path.join(dir, "index.json"), "utf8");
    assert.ok(!raw.includes("terminal secret"));
    assert.equal(store.destroy(1), true);
    assert.equal(store.destroy(1), false);
    assert.equal(store.status(1), ED.STATUS_DESTROYED);
    assert.throws(() => store.open_(1, blob, { epoch: 1, habitat }), ED.EraDestroyedError);
    assert.throws(() => store.create(1), ED.EraDestroyedError);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("era_destroy: restoring a store index backup cannot resurrect a destroyed era", () => {
  const dir = tempDir();
  const backup = tempDir();
  const custodian = sandbox();
  const habitat = new TextEncoder().encode("habitat-a");
  try {
    const store = new ED.DestroyableEraStore(dir, { custodian, window: 3 });
    store.create(2);
    const plaintext = new TextEncoder().encode("backup secret");
    const blob = store.seal(2, plaintext, { epoch: 2, habitat });
    cpSync(path.join(dir, "index.json"), path.join(backup, "index.json"));
    assert.equal(store.destroy(2), true);

    cpSync(path.join(backup, "index.json"), path.join(dir, "index.json"));
    const restored = new ED.DestroyableEraStore(dir, { custodian, window: 3 });
    assert.throws(() => restored.open_(2, blob, { epoch: 2, habitat }), ED.EraDestroyedError);
    assert.equal(restored.status(2), ED.STATUS_DESTROYED);
    assert.equal(restored.destroy(2), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(backup, { recursive: true, force: true });
  }
});

test("era_destroy: wrong custodian reports unknown and does not brick the era", () => {
  const dir = tempDir();
  const owner = sandbox();
  const other = sandbox();
  const habitat = new TextEncoder().encode("habitat-a");
  try {
    const store = new ED.DestroyableEraStore(dir, { custodian: owner, window: 3 });
    store.create(3);
    const plaintext = new TextEncoder().encode("still alive");
    const blob = store.seal(3, plaintext, { epoch: 3, habitat });

    const wrong = new ED.DestroyableEraStore(dir, { custodian: other, window: 3 });
    assert.equal(wrong.status(3), ED.STATUS_UNKNOWN);
    assert.deepEqual(wrong.eras(), []);
    const raw = JSON.parse(readFileSync(path.join(dir, "index.json"), "utf8"));
    assert.ok(!raw.destroyed.includes(3));

    assert.deepEqual(store.open_(3, blob, { epoch: 3, habitat }), plaintext);
    assert.equal(store.destroy(3), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("era_destroy: rolled-back index hides a live era that destroy still reaches", () => {
  const dir = tempDir();
  const backup = tempDir();
  const custodian = sandbox();
  const habitat = new TextEncoder().encode("habitat-a");
  try {
    const store = new ED.DestroyableEraStore(dir, { custodian, window: 3 });
    store.create(4);
    cpSync(path.join(dir, "index.json"), path.join(backup, "index.json"));
    store.create(5);
    const blob = store.seal(5, new TextEncoder().encode("hidden"), { epoch: 5, habitat });

    cpSync(path.join(backup, "index.json"), path.join(dir, "index.json"));
    const restored = new ED.DestroyableEraStore(dir, { custodian, window: 3 });
    assert.equal(restored.status(5), ED.STATUS_UNKNOWN);
    assert.equal(restored.destroy(5), true);
    assert.equal(restored.status(5), ED.STATUS_DESTROYED);
    assert.throws(() => restored.open_(5, blob, { epoch: 5, habitat }), ED.EraDestroyedError);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(backup, { recursive: true, force: true });
  }
});

test("era_destroy: prune destroys old eras and validates current", () => {
  const dir = tempDir();
  const custodian = sandbox();
  const habitat = new TextEncoder().encode("habitat-a");
  try {
    const store = new ED.DestroyableEraStore(dir, { custodian, window: 2 });
    for (const era of [1, 2, 3]) {
      store.create(era);
      store.seal(era, new TextEncoder().encode(`era-${era}`), { epoch: era, habitat });
    }
    assert.deepEqual(store.prune(3), []);
    assert.deepEqual(store.prune(10), [1, 2, 3]);
    assert.throws(() => store.prune(-1), ED.EraDestroyError);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("era_destroy: index corruption and pending state are fail-closed", () => {
  const dir = tempDir();
  const custodian = sandbox();
  try {
    const store = new ED.DestroyableEraStore(dir, { custodian, window: 2 });
    store.create(1);
    const indexPath = path.join(dir, "index.json");
    const good = readFileSync(indexPath, "utf8");
    const bad = JSON.parse(good);
    bad.pending = [9];
    writeFileSync(indexPath, JSON.stringify(bad));
    assert.throws(() => new ED.DestroyableEraStore(dir, { custodian, window: 2 }), ED.EraDestroyError);
    writeFileSync(indexPath, good);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
