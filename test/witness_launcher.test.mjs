// SPDX-License-Identifier: Apache-2.0
// Port of tests/test_witness_launcher.py.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as net from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import path from "node:path";
import { inspect } from "node:util";
import { fileURLToPath } from "node:url";
import { f } from "./helpers/tls_fixtures.mjs";

import * as KS from "../dist/key_store.js";
import * as PM from "../dist/production_metrics.js";
import { HybridKeyPair } from "../dist/production_common.js";
import * as WL from "../dist/witness_launcher.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TLS = path.join(HERE, "fixtures", "tls");

const BASE = {
  BUBBLE_WITNESS_KEY_FILE: "/etc/bubble-witness/witness.key",
  BUBBLE_WITNESS_STATE_PATH: "/var/lib/bubble-witness/witness.json",
  BUBBLE_WITNESS_HOST: "witness-host",
  BUBBLE_WITNESS_BROKER_HOST: "broker-host",
  BUBBLE_WITNESS_BIND_HOST: "0.0.0.0",
  BUBBLE_WITNESS_PORT: "8443",
  BUBBLE_WITNESS_CERTFILE: "/etc/bubble-witness/tls/server.pem",
  BUBBLE_WITNESS_KEYFILE: "/etc/bubble-witness/tls/server.key",
  BUBBLE_WITNESS_CLIENT_CA_FILE: "/etc/bubble-witness/tls/client-ca.pem",
  BUBBLE_WITNESS_ALLOWED_CALLERS: "app-a, app-b",
  BUBBLE_WITNESS_STREAM_GRANTS: "app-a:broker-audit, app-b:broker-audit",
};

test("witness launcher: parse_config parses callers and defaults", () => {
  const cfg = WL.parseConfig({ ...BASE });
  assert.equal(cfg.port, 8443);
  assert.deepEqual([...cfg.allowed_callers], ["app-a", "app-b"]);
  assert.equal(cfg.request_timeout, 5.0);
  assert.equal(cfg.max_connections, 16);
  assert.equal(cfg.memlock, true);
  assert.ok(inspect(cfg).includes("hidden"));
  assert.deepEqual(
    cfg.stream_grants.map(([caller, streams]) => [caller, [...streams]]),
    [
      ["app-a", ["broker-audit"]],
      ["app-b", ["broker-audit"]],
    ],
  );
});

test("witness launcher: parse_config refuses missing and bad values", () => {
  for (const key of Object.keys(BASE)) {
    const bad = { ...BASE, [key]: "" };
    assert.throws(() => WL.parseConfig(bad), WL.LauncherError, key);
  }
  assert.throws(
    () => WL.parseConfig({ ...BASE, BUBBLE_WITNESS_PORT: "not-a-port" }),
    WL.LauncherError,
  );
  assert.throws(
    () => WL.parseConfig({ ...BASE, BUBBLE_WITNESS_PORT: "-1" }),
    /witness port out of range/,
  );
  assert.throws(
    () => WL.parseConfig({ ...BASE, BUBBLE_WITNESS_PORT: "65536" }),
    /witness port out of range/,
  );
  assert.throws(
    () => WL.parseConfig({ ...BASE, BUBBLE_WITNESS_REQUEST_TIMEOUT: "0" }),
    /request timeout must be a positive finite number/,
  );
  assert.throws(
    () => WL.parseConfig({ ...BASE, BUBBLE_WITNESS_REQUEST_TIMEOUT: "inf" }),
    /request timeout must be a positive finite number/,
  );
  assert.throws(
    () => WL.parseConfig({ ...BASE, BUBBLE_WITNESS_MAX_CONNECTIONS: "0" }),
    /max connections out of range/,
  );
  assert.throws(
    () => WL.parseConfig({ ...BASE, BUBBLE_WITNESS_MAX_CONNECTIONS: "129" }),
    /max connections out of range/,
  );
  assert.throws(
    () => WL.parseConfig({ ...BASE, BUBBLE_WITNESS_ALLOWED_CALLERS: " , " }),
    WL.LauncherError,
  );
  assert.throws(() => WL.parseConfig([]), WL.LauncherError);
  assert.throws(
    () => WL.parseConfig({ ...BASE, BUBBLE_WITNESS_STREAM_GRANTS: "ghost:broker-audit" }),
    WL.LauncherError,
  );
  assert.throws(
    () => WL.parseConfig({ ...BASE, BUBBLE_WITNESS_STREAM_GRANTS: "app-a-broker-audit" }),
    WL.LauncherError,
  );
  assert.throws(
    () => WL.parseConfig({ ...BASE, BUBBLE_WITNESS_METRICS_HOST: "127.0.0.1" }),
    WL.LauncherError,
  );
  assert.equal(
    WL.parseConfig({
      ...BASE,
      BUBBLE_WITNESS_METRICS_HOST: "127.0.0.1",
      BUBBLE_WITNESS_METRICS_PORT: "9102",
    }).metrics_port,
    9102,
  );
  assert.throws(
    () =>
      WL.parseConfig({
        ...BASE,
        BUBBLE_WITNESS_METRICS_HOST: "127.0.0.1",
        BUBBLE_WITNESS_METRICS_PORT: "0",
      }),
    /metrics port out of range/,
  );
});

test("witness launcher: example env is accepted", () => {
  const text = fs.readFileSync(
    path.join(HERE, "..", "deploy", "witness", "witness.env.example"),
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
  const cfg = WL.parseConfig(env);
  assert.equal(cfg.port, 8443);
  assert.ok(cfg.key_file.endsWith("witness.key"));
  assert.ok(cfg.allowed_callers.length > 0);
});

test("witness launcher: main stops the metrics exporter when server start fails", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-wl-"));
  const blocked = net.createServer();
  await new Promise((resolve) => blocked.listen(0, "127.0.0.1", resolve));
  const busyPort = blocked.address().port;
  // Pick a free metrics port, then release it for the launcher to claim.
  const probe = net.createServer();
  await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const metricsPort = probe.address().port;
  await new Promise((resolve) => probe.close(resolve));
  const logs = [];
  const originalLog = console.log;
  console.log = (...args) => logs.push(args.join(" "));
  try {
    KS.saveHybridKeypair(HybridKeyPair.generate(), path.join(dir, "witness.key"));
    const env = {
      ...BASE,
      BUBBLE_WITNESS_KEY_FILE: path.join(dir, "witness.key"),
      BUBBLE_WITNESS_STATE_PATH: path.join(dir, "witness.json"),
      BUBBLE_WITNESS_HOST: "witness.test",
      BUBBLE_WITNESS_BROKER_HOST: "broker.test",
      BUBBLE_WITNESS_BIND_HOST: "127.0.0.1",
      BUBBLE_WITNESS_PORT: String(busyPort),
      BUBBLE_WITNESS_CERTFILE: f("server.pem"),
      BUBBLE_WITNESS_KEYFILE: f("server.key"),
      BUBBLE_WITNESS_CLIENT_CA_FILE: f("ca.pem"),
      BUBBLE_WITNESS_ALLOWED_CALLERS: "app-a",
      BUBBLE_WITNESS_STREAM_GRANTS: "app-a:broker-audit",
      BUBBLE_WITNESS_MEMLOCK: "0",
      BUBBLE_WITNESS_METRICS_HOST: "127.0.0.1",
      BUBBLE_WITNESS_METRICS_PORT: String(metricsPort),
    };
    const code = await WL.main(env);
    assert.equal(code, 3);
    assert.deepEqual(JSON.parse(logs.at(-1)), {
      error: "witness startup failed",
      ok: false,
    });
    // The metrics exporter was stopped: its port is free again.
    const rebind = net.createServer();
    await new Promise((resolve, reject) => {
      rebind.once("error", reject);
      rebind.listen(metricsPort, "127.0.0.1", resolve);
    });
    await new Promise((resolve) => rebind.close(resolve));
  } finally {
    console.log = originalLog;
    await new Promise((resolve) => blocked.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("witness launcher: lock_memory refuses on POSIX and is a no-op on Windows", () => {
  if (process.platform === "win32") {
    assert.doesNotThrow(() => WL.lockMemory());
  } else {
    assert.throws(() => WL.lockMemory(), WL.LauncherError);
  }
});

test("witness launcher: runs when invoked through a symlinked path", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-witness-launcher-link-"));
  try {
    const link = path.join(dir, "witness_launcher_link.js");
    try {
      fs.symlinkSync(path.join(HERE, "..", "dist", "witness_launcher.js"), link, "file");
    } catch (error) {
      if (process.platform === "win32" && ["EPERM", "EACCES", "ENOSYS"].includes(error.code)) {
        return;
      }
      throw error;
    }
    const result = spawnSync(process.execPath, [link], { encoding: "utf8" });
    assert.equal(result.status, 2);
    assert.match(result.stdout, /missing configuration/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("witness launcher: build validates the metrics object", () => {
  const cfg = WL.parseConfig({ ...BASE });
  assert.throws(() => WL.build(cfg, {}), /metrics must be a ProductionMetrics/);
  assert.throws(
    () => WL.build(cfg, new PM.ProductionMetrics()),
    /key file is missing or unsafe/,
  );
});
