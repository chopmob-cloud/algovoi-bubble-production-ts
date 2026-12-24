// SPDX-License-Identifier: Apache-2.0
// Port of tests/test_broker_launcher.py.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { inspect } from "node:util";
import { fileURLToPath } from "node:url";

import * as BL from "../dist/broker_launcher.js";
import { HybridKeyPair } from "../dist/production_common.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));

const BASE = {
  BUBBLE_BROKER_KEY_FILE: "/etc/bubble-broker/broker.key",
  BUBBLE_BROKER_STATE: "/var/lib/bubble-broker/broker-state.json",
  BUBBLE_BROKER_AUDIT: "/var/lib/bubble-broker/audit.jsonl",
  BUBBLE_BROKER_SOCKET: "/run/bubble-broker/broker.sock",
  BUBBLE_BROKER_ALLOWED_UID: "983",
  BUBBLE_BROKER_CALLERS_FILE: "/etc/bubble-broker/callers.json",
  BUBBLE_WITNESS_ENDPOINT: "witness.example:8443",
  BUBBLE_WITNESS_SERVER_NAME: "witness.example",
  BUBBLE_WITNESS_CA_FILE: "/etc/bubble-broker/tls/witness-ca.pem",
  BUBBLE_WITNESS_CERTFILE: "/etc/bubble-broker/tls/broker-client.pem",
  BUBBLE_WITNESS_KEYFILE: "/etc/bubble-broker/tls/broker-client.key",
  BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE: "/etc/bubble-broker/tls/witness-anchor.json",
};

function withDir(fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-bl-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("broker launcher: parse_config defaults and refusals", () => {
  const cfg = BL.parseConfig({ ...BASE });
  assert.equal(cfg.allowed_uid, 983);
  assert.equal(cfg.max_request_bytes, 65536);
  assert.equal(cfg.memlock, true);
  assert.ok(inspect(cfg).includes("hidden"));
  for (const key of Object.keys(BASE)) {
    if (key === "BUBBLE_WITNESS_SERVER_NAME") continue;
    const bad = { ...BASE, [key]: "" };
    assert.throws(() => BL.parseConfig(bad), BL.LauncherError, key);
  }
  assert.throws(
    () => BL.parseConfig({ ...BASE, BUBBLE_BROKER_ALLOWED_UID: "-1" }),
    BL.LauncherError,
  );
  assert.throws(
    () => BL.parseConfig({ ...BASE, BUBBLE_BROKER_MAX_REQUEST_BYTES: "0" }),
    BL.LauncherError,
  );
  assert.throws(
    () => BL.parseConfig({ ...BASE, BUBBLE_BROKER_MAX_REQUEST_BYTES: "65537" }),
    BL.LauncherError,
  );
  assert.throws(
    () => BL.parseConfig({ ...BASE, BUBBLE_BROKER_ALLOWED_UID: "abc" }),
    BL.LauncherError,
  );
  assert.throws(
    () => BL.parseConfig({ ...BASE, BUBBLE_BROKER_PKCS11_MODULE: "/usr/lib/pkcs11.so" }),
    /signer backend configuration is not wired in this launcher/,
  );
  assert.throws(
    () => BL.parseConfig({ ...BASE, BUBBLE_BROKER_SIGNER_BACKEND: "pkcs11" }),
    /signer backend configuration is not wired in this launcher/,
  );
  // Empty signer-backend values are ignored, as in the reference.
  const cfg2 = BL.parseConfig({ ...BASE, BUBBLE_BROKER_SIGNER_BACKEND: "  " });
  assert.equal(cfg2.allowed_uid, 983);
});

test("broker launcher: load_callers round trip and refusals", () =>
  withDir((dir) => {
    const kp = HybridKeyPair.generate();
    const entry = {
      schema: "bubble-production-callers-v1",
      callers: [
        {
          caller_id: "app-a",
          classical_public_hex: Buffer.from(kp.public.classical).toString("hex"),
          pqc_public_hex: Buffer.from(kp.public.pqc).toString("hex"),
          operations: ["health", "sign"],
          algorithms: ["bubble-production-hybrid-v1"],
          key_ids: ["k1"],
        },
      ],
    };
    const file = path.join(dir, "callers.json");
    fs.writeFileSync(file, JSON.stringify(entry), "utf8");
    const loaded = BL.loadCallers(file);
    assert.deepEqual([...loaded.keys()], ["app-a"]);
    assert.deepEqual([...loaded.get("app-a").operations], ["health", "sign"]);
    fs.writeFileSync(file, JSON.stringify({ ...entry, extra: 1 }), "utf8");
    assert.throws(() => BL.loadCallers(file), BL.LauncherError);
    for (const mutation of [
      { operations: { sign: 1 } },
      { algorithms: { a: 1 } },
      { algorithms: "a" },
    ]) {
      const bad = JSON.parse(JSON.stringify(entry));
      Object.assign(bad.callers[0], mutation);
      fs.writeFileSync(file, JSON.stringify(bad), "utf8");
      assert.throws(() => BL.loadCallers(file), BL.LauncherError, JSON.stringify(mutation));
    }
    assert.throws(
      () => BL.loadCallers(path.join(dir, "missing.json")),
      BL.LauncherError,
    );
    const duplicate = JSON.parse(JSON.stringify(entry));
    duplicate.callers.push(JSON.parse(JSON.stringify(duplicate.callers[0])));
    fs.writeFileSync(file, JSON.stringify(duplicate), "utf8");
    assert.throws(() => BL.loadCallers(file), /duplicate caller_id/);
    const wrongSchema = { ...entry, schema: "other" };
    fs.writeFileSync(file, JSON.stringify(wrongSchema), "utf8");
    assert.throws(() => BL.loadCallers(file), /schema is not supported/);
    fs.writeFileSync(file, "not json", "utf8");
    assert.throws(() => BL.loadCallers(file), /unreadable or malformed/);
  }));

test("broker launcher: anchor loader and endpoint validation", () =>
  withDir((dir) => {
    const kp = HybridKeyPair.generate();
    const anchor = path.join(dir, "anchor.json");
    fs.writeFileSync(
      anchor,
      JSON.stringify({
        schema: "bubble-production-anchor-public-v1",
        classical_public_hex: Buffer.from(kp.public.classical).toString("hex"),
        pqc_public_hex: Buffer.from(kp.public.pqc).toString("hex"),
      }),
      "utf8",
    );
    const loaded = BL.loadAnchorPublic(anchor);
    assert.deepEqual(loaded.classical, kp.public.classical);
    assert.deepEqual(loaded.pqc, kp.public.pqc);
    for (const bad of ["not json", JSON.stringify({ schema: "wrong" }), "{}"]) {
      fs.writeFileSync(anchor, bad, "utf8");
      assert.throws(() => BL.loadAnchorPublic(anchor), BL.LauncherError, bad);
    }
    assert.throws(
      () => BL.loadAnchorPublic(path.join(dir, "missing.json")),
      BL.LauncherError,
    );
    // A symlinked anchor file is refused.
    if (process.platform !== "win32") {
      const link = path.join(dir, "anchor-link.json");
      try {
        fs.symlinkSync(anchor, link);
        assert.throws(() => BL.loadAnchorPublic(link), BL.LauncherError);
      } catch (error) {
        if (error.code !== "EPERM" && error.code !== "EACCES") throw error;
      }
    }
    for (const endpoint of [
      "no-port",
      "host:0",
      "host:70000",
      ":8443",
      "host:abc",
      "host:²",
      "*:8443",
      "0.0.0.0:8443",
      "[::]:8443",
      "[0:0:0:0:0:0:0:0]:8443",
      "[::ffff:0.0.0.0]:8443",
      "host:1:2",
      "::1",
      "host :8443",
    ]) {
      const bad = { ...BASE, BUBBLE_WITNESS_ENDPOINT: endpoint };
      assert.throws(() => BL.parseConfig(bad), BL.LauncherError, endpoint);
    }
    // Surrounding whitespace is stripped before validation, as in the reference.
    assert.equal(
      BL.parseConfig({ ...BASE, BUBBLE_WITNESS_ENDPOINT: "  host:8443  " }).witness_port,
      8443,
    );
    const good = { ...BASE, BUBBLE_WITNESS_ENDPOINT: "[::1]:8443" };
    delete good.BUBBLE_WITNESS_SERVER_NAME;
    const cfg = BL.parseConfig(good);
    assert.equal(cfg.witness_host, "::1");
    assert.equal(cfg.witness_server_name, "::1");
    const canonical = BL.parseConfig({
      ...BASE,
      BUBBLE_WITNESS_ENDPOINT: "[0:0:0:0:0:0:0:1]:8443",
    });
    assert.equal(canonical.witness_host, "::1");
    const named = BL.parseConfig({
      ...BASE,
      BUBBLE_WITNESS_ENDPOINT: "witness.example:8443",
    });
    assert.equal(named.witness_host, "witness.example");
    assert.equal(named.witness_server_name, "witness.example");
    assert.equal(named.witness_port, 8443);
  }));

test("broker launcher: example env is accepted", () => {
  const text = fs.readFileSync(
    path.join(HERE, "..", "deploy", "reference", "bubble-broker.env.example"),
    "utf8",
  );
  const env = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line && !line.startsWith("#")) {
      const eq = line.indexOf("=");
      env[line.slice(0, eq)] = line.slice(eq + 1);
    }
  }
  const cfg = BL.parseConfig(env);
  assert.equal(cfg.allowed_uid, 983);
  assert.ok(cfg.key_file.endsWith("broker.key"));
});
