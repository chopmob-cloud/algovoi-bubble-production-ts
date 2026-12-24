// SPDX-License-Identifier: Apache-2.0
// Port of tests/test_witness_transport.py behaviours. The TypeScript client is
// synchronous (its TLS exchange runs in a helper process), so every peer it
// talks to runs in its own child process (see helpers/witness_server_proc.mjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as tls from "node:tls";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { f } from "./helpers/tls_fixtures.mjs";

import * as AL from "../dist/audit_log.js";
import * as W from "../dist/witness.js";
import * as WC from "../dist/witness_client.js";
import * as WS from "../dist/witness_service.js";
import * as TR from "../dist/tls_revocation.js";
import { canonicalBytes } from "../dist/core/canon.js";
import { hexToBytes, bytesToHex } from "../dist/core/bytes.js";
import { HybridKeyPair, HybridPublicKey } from "../dist/production_common.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TLS = path.join(HERE, "fixtures", "tls");
const RESPONDER = path.join(HERE, "helpers", "ocsp_responder.mjs");
const SERVER_PROC = path.join(HERE, "helpers", "witness_server_proc.mjs");
const manifest = JSON.parse(fs.readFileSync(path.join(TLS, "manifest.json"), "utf8"));
const CLOCK_MS = manifest.generated_at_epoch * 1000;
const D1 = "11".repeat(32);
const D2 = "22".repeat(32);
const NOW = 1700000000;
const sha256Hex = (text) => crypto.createHash("sha256").update(text).digest("hex");
const SEED_C = sha256Hex("algovoi-witness-transport-test-classical");
const SEED_P = sha256Hex("algovoi-witness-transport-test-pqc");
const witnessKeypair = () => HybridKeyPair.fromPrivateSeeds(hexToBytes(SEED_C), hexToBytes(SEED_P));
const GRANTS = {
  "app-a": ["broker-audit", "stream-" + "a".repeat(40), "other-stream"],
};
const RPC = WC.WITNESS_RPC_SCHEMA;

function revConfig(overrides = {}) {
  return {
    crl_file: f("crl-good.pem"),
    issuer_cert_file: f("ca.pem"),
    ocsp_url: null,
    ocsp_timeout: 2.0,
    clock_ms: CLOCK_MS,
    ...overrides,
  };
}

function policy(overrides = {}) {
  return new TR.TLSRevocationPolicy({
    crl_file: overrides.crl_file ?? f("crl-good.pem"),
    issuer_cert_file: overrides.issuer_cert_file ?? f("ca.pem"),
    ocsp_url: overrides.ocsp_url ?? null,
    ocsp_timeout: overrides.ocsp_timeout ?? 2.0,
    max_ocsp_response_bytes: overrides.max_ocsp_response_bytes,
    clock: overrides.clock ?? (() => new Date(CLOCK_MS)),
  });
}

function startChild(script, job, timeoutMs = 10000) {
  const child = spawn(process.execPath, [script], {
    stdio: ["pipe", "pipe", "inherit"],
  });
  // A helper that dies before reading its job would otherwise emit an
  // unhandled EPIPE error and crash the test worker.
  child.stdin.on("error", () => undefined);
  child.stdin.write(JSON.stringify(job) + "\n");
  return new Promise((resolve, reject) => {
    let buffer = "";
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error("child did not report ready"));
    }, timeoutMs);
    child.stdout.on("data", (chunk) => {
      buffer += chunk.toString();
      const newline = buffer.indexOf("\n");
      if (newline >= 0) {
        clearTimeout(timer);
        const info = JSON.parse(buffer.slice(0, newline));
        resolve({
          child,
          info,
          stop: () =>
            new Promise((done) => {
              if (child.exitCode !== null) {
                done();
                return;
              }
              const killTimer = setTimeout(() => {
                child.kill();
              }, 2500);
              child.once("exit", () => {
                clearTimeout(killTimer);
                done();
              });
              try {
                child.stdin.write("STOP\n");
                child.stdin.end();
              } catch {
                child.kill();
              }
            }),
        });
      }
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`child exited early (${code})`));
    });
  });
}

async function withWitnessServer(dir, jobOverrides, fn) {
  const job = {
    mode: "witness",
    witness_path: path.join(dir, "witness.json"),
    seeds: { classical: SEED_C, pqc: SEED_P },
    certfile: f("server.pem"),
    keyfile: f("server.key"),
    client_ca_file: f("ca.pem"),
    allowed_callers: ["app-a"],
    stream_grants: GRANTS,
    revocation: revConfig(),
    ...jobOverrides,
  };
  const server = await startChild(SERVER_PROC, job);
  try {
    return await fn({
      port: server.info.port,
      publicKey: HybridPublicKey.fromDict(server.info.public),
      stop: server.stop,
    });
  } finally {
    await server.stop();
  }
}

async function withOneshot(response, options, fn) {
  const job = {
    mode: "oneshot",
    response_hex: Buffer.from(response).toString("hex"),
    certfile: f(options.certfile ?? "server.pem"),
    keyfile: f(options.keyfile ?? "server.key"),
    require_client: options.require_client ?? true,
    ca_file: f("ca.pem"),
    min_version: options.min_version,
    max_version: options.max_version,
    silent_ms: options.silent_ms,
  };
  const server = await startChild(SERVER_PROC, job);
  try {
    return await fn(server.info.port);
  } finally {
    await server.stop();
  }
}

function startResponder(mode, source = "", status = 200) {
  const child = spawn(process.execPath, [RESPONDER, mode, source, String(status)], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  return new Promise((resolve, reject) => {
    let buffer = "";
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error("responder did not start"));
    }, 10000);
    child.stdout.on("data", (chunk) => {
      buffer += chunk.toString();
      const match = /PORT (\d+)/.exec(buffer);
      if (match) {
        clearTimeout(timer);
        resolve({
          url: `http://127.0.0.1:${match[1]}/ocsp`,
          stop: () =>
            new Promise((done) => {
              if (child.exitCode !== null) {
                done();
                return;
              }
              child.once("exit", () => done());
              child.kill();
            }),
        });
      }
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`responder exited ${code}`));
    });
  });
}

function makeClient(port, anchorPublic, overrides = {}) {
  return new WC.WitnessClient("127.0.0.1", port, {
    ca_file: f("ca.pem"),
    certfile: f("client.pem"),
    keyfile: f("client.key"),
    anchor_public: anchorPublic,
    caller_id: "app-a",
    revocation: policy(),
    ...overrides,
  });
}

function withDir(fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-witness-"));
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(() => rmSync(dir, { recursive: true, force: true }));
}

// Raw TLS attempt used to probe the server without the client helper.
function tlsAttempt(port, payload, options = {}) {
  const rawPayload = Buffer.from(payload);
  const wire =
    options.terminate === false || rawPayload[rawPayload.length - 1] === 0x0a
      ? rawPayload
      : Buffer.concat([rawPayload, Buffer.from("\n")]);
  return new Promise((resolve) => {
    let settled = false;
    const chunks = [];
    const finish = () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString("latin1"));
    };
    const socket = tls.connect({
      host: "127.0.0.1",
      port,
      ca: fs.readFileSync(f(options.ca_file ?? "ca.pem")),
      cert: options.client_cert === null ? undefined : fs.readFileSync(f(options.client_cert ?? "client.pem")),
      key: options.client_key === null ? undefined : fs.readFileSync(f(options.client_key ?? "client.key")),
      servername: options.server_name,
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      rejectUnauthorized: true,
      checkServerIdentity: (_h, cert) =>
        tls.checkServerIdentity(options.server_name ?? "127.0.0.1", cert),
    });
    let trickle = null;
    const stopTrickle = () => {
      if (trickle !== null) {
        clearInterval(trickle);
        trickle = null;
      }
    };
    const timer = setTimeout(() => {
      stopTrickle();
      socket.destroy();
      finish();
    }, options.timeout_ms ?? 4000);
    socket.once("secureConnect", () => {
      if (options.trickle_ms) {
        socket.write(wire);
        trickle = setInterval(() => {
          if (!settled && !socket.destroyed) socket.write(wire);
        }, options.trickle_ms);
        return;
      }
      if (options.send !== false) {
        socket.write(wire);
      }
    });
    socket.on("data", (chunk) => chunks.push(chunk));
    socket.once("end", () => {
      stopTrickle();
      clearTimeout(timer);
      finish();
    });
    socket.once("close", () => {
      stopTrickle();
      clearTimeout(timer);
      finish();
    });
    socket.once("error", () => {
      stopTrickle();
      clearTimeout(timer);
      finish();
    });
  });
}

function rawRequest(op, overrides = {}) {
  const payload = {
    schema: RPC,
    operation: op,
    caller_id: overrides.caller_id ?? "app-a",
    stream_id: overrides.stream_id ?? "broker-audit",
  };
  if (op === "anchor") {
    payload.sequence = overrides.sequence ?? 1;
    payload.digest = overrides.digest ?? D1;
  }
  return payload;
}

test("witness transport: round trip anchors and checks checkpoint", () =>
  withDir(async (dir) => {
    await withWitnessServer(dir, {}, async ({ port, publicKey }) => {
      const client = makeClient(port, publicKey);
      assert.equal(client.checkpoint("broker-audit"), null);
      const receipt = client.anchor("broker-audit", 1, D1);
      assert.equal(receipt.digest, D1);
      assert.equal(W.verifyReceipt(receipt, publicKey), true);
      const head = client.checkpoint("broker-audit");
      assert.equal(head.sequence, 1);
      assert.equal(head.digest, D1);
      const store = new W.Witness(witnessKeypair(), path.join(dir, "witness.json"), {
        host: "witness.test",
        broker_host: "broker.test",
      });
      assert.deepEqual(store.head("broker-audit").receipt, receipt);
      // A server_name that matches the certificate DNS SAN also verifies.
      const named = makeClient(port, publicKey, { server_name: "broker.test" });
      assert.equal(named.checkpoint("broker-audit").sequence, 1);
    });
  }));

test("witness transport: client is an audit log anchor", () =>
  withDir(async (dir) => {
    await withWitnessServer(dir, {}, async ({ port, publicKey }) => {
      const client = makeClient(port, publicKey);
      const audit = new AL.AuditLog(
        path.join(dir, "audit.jsonl"),
        HybridKeyPair.generate(),
        {
          anchor: (streamId, sequence, digest) => client.anchor(streamId, sequence, digest),
          anchor_public: publicKey,
          clock: () => NOW,
        },
      );
      audit.append({
        record_type: "sign",
        caller: "app-a",
        operation: "health",
        key_id: "k1",
        algorithm: "bubble-production-hybrid-v1",
        request_digest: "ab".repeat(32),
        outcome: "authorized",
      });
      assert.equal(audit.verify().length, 1);
      const store = new W.Witness(witnessKeypair(), path.join(dir, "witness.json"), {
        host: "witness.test",
        broker_host: "broker.test",
      });
      assert.equal(store.head("broker-audit").sequence, 1);
    });
  }));

test("witness transport: server refuses a plaintext request", () =>
  withDir(async (dir) => {
    await withWitnessServer(dir, {}, async ({ port }) => {
      const payload = Buffer.from(canonicalBytes(rawRequest("anchor")));
      const answer = await new Promise((resolve) => {
        const chunks = [];
        const socket = net.connect(port, "127.0.0.1", () => {
          socket.write(Buffer.concat([payload, Buffer.from("\n")]));
        });
        socket.setTimeout(3000, () => socket.destroy());
        socket.on("data", (chunk) => chunks.push(chunk));
        socket.once("close", () => resolve(Buffer.concat(chunks)));
        socket.once("error", () => resolve(Buffer.concat(chunks)));
      });
      assert.ok(
        answer.length === 0 || answer[0] === 0x15,
        "only a TLS alert (0x15) or nothing may come back",
      );
      const store = new W.Witness(witnessKeypair(), path.join(dir, "witness.json"), {
        host: "witness.test",
        broker_host: "broker.test",
      });
      assert.equal(store.head("broker-audit"), null);
    });
  }));

test("witness transport: server requires a trusted client certificate", () =>
  withDir(async (dir) => {
    await withWitnessServer(dir, {}, async ({ port }) => {
      const payload = canonicalBytes(rawRequest("anchor"));
      const noCert = await tlsAttempt(port, payload, {
        client_cert: null,
        client_key: null,
      });
      assert.equal(noCert, "");
      const untrusted = await tlsAttempt(port, payload, {
        client_cert: "wrong-client.pem",
        client_key: "wrong-client.key",
      });
      assert.equal(untrusted, "");
      const store = new W.Witness(witnessKeypair(), path.join(dir, "witness.json"), {
        host: "witness.test",
        broker_host: "broker.test",
      });
      assert.equal(store.head("broker-audit"), null);
    });
  }));

test("witness transport: server refuses clients outside the allowlist and caller_id mismatches", () =>
  withDir(async (dir) => {
    await withWitnessServer(dir, {}, async ({ port }) => {
      // A certificate whose CN is app-b is not in the allowlist ("app-a").
      const payload = canonicalBytes(rawRequest("anchor", { caller_id: "app-b" }));
      const answer = await tlsAttempt(port, payload, {
        client_cert: "client-wrong-cn.pem",
        client_key: "client-wrong-cn.key",
      });
      assert.equal(answer, "");
    });
    await withWitnessServer(
      dir,
      {
        allowed_callers: ["app-a", "app-b"],
        stream_grants: {
          "app-a": ["broker-audit"],
          "app-b": ["broker-audit"],
        },
      },
      async ({ port, publicKey }) => {
        // The peer certificate says app-a but the request claims app-b.
        const client = makeClient(port, publicKey, { caller_id: "app-b" });
        assert.throws(
          () => client.checkpoint("broker-audit"),
          (error) => error instanceof WC.WitnessClientError,
        );
      },
    );
  })
);

test("witness transport: server refuses malformed requests", () =>
  withDir(async (dir) => {
    await withWitnessServer(dir, {}, async ({ port }) => {
      const payloads = [
        "not json",
        canonicalBytes([]),
        canonicalBytes({ schema: "wrong", operation: "anchor", caller_id: "app-a", stream_id: "broker-audit", sequence: 1, digest: D1 }),
        canonicalBytes(rawRequest("bogus")),
        canonicalBytes(rawRequest("anchor", { sequence: 0 })),
        canonicalBytes({ ...rawRequest("anchor"), sequence: true }),
        canonicalBytes(rawRequest("anchor", { digest: "zz" })),
        canonicalBytes({ ...rawRequest("anchor"), extra: 1 }),
        canonicalBytes({ schema: RPC, operation: "checkpoint", caller_id: "app-a" }),
        "{" + " ".repeat(5000) + "}",
      ];
      for (const bad of payloads) {
        const answer = await tlsAttempt(port, bad);
        assert.equal(answer, "", bad.slice(0, 80));
      }
    });
    await withWitnessServer(dir, { max_request_bytes: 64 }, async ({ port }) => {
      const request = canonicalBytes(
        rawRequest("anchor", { stream_id: "stream-" + "a".repeat(40) }),
      );
      assert.ok(request.length > 64);
      const big = Buffer.concat([Buffer.from(request), Buffer.from("\n")]);
      const answer = await tlsAttempt(port, big);
      assert.equal(answer, "");
      const store = new W.Witness(witnessKeypair(), path.join(dir, "witness.json"), {
        host: "witness.test",
        broker_host: "broker.test",
      });
      assert.equal(store.head("stream-" + "a".repeat(40)), null);
    });
  }));

test("witness transport: server refuses wrong EKU, expired, no CN and duplicate CN client certificates", () =>
  withDir(async (dir) => {
    await withWitnessServer(dir, {}, async ({ port, publicKey }) => {
      for (const [cert, key] of [
        ["client-wrong-eku.pem", "client-wrong-eku.key"],
        ["client-expired.pem", "client-expired.key"],
        ["client-no-cn.pem", "client-no-cn.key"],
        ["client-dup-cn.pem", "client-dup-cn.key"],
        ["client-wrong-cn.pem", "client-wrong-cn.key"],
      ]) {
        const client = makeClient(port, publicKey, {
          certfile: f(cert),
          keyfile: f(key),
        });
        assert.throws(
          () => client.anchor("broker-audit", 1, D1),
          (error) => error instanceof WC.WitnessClientError,
          cert,
        );
      }
      const store = new W.Witness(witnessKeypair(), path.join(dir, "witness.json"), {
        host: "witness.test",
        broker_host: "broker.test",
      });
      assert.equal(store.head("broker-audit"), null);
    });
  }));

test("witness transport: client refuses substituted witness key and unbound receipts", () =>
  withDir(async (dir) => {
    const store = new W.Witness(witnessKeypair(), path.join(dir, "witness.json"), {
      host: "witness.test",
      broker_host: "broker.test",
    });
    const receiptSeq1 = store.anchor("broker-audit", 1, D1);
    const receiptSeq2 = store.anchor("broker-audit", 2, D2);
    const receiptOtherStream = store.anchor("other-stream", 1, D1);
    const reply = (receipt) =>
      JSON.stringify({ schema: RPC, ok: true, receipt });

    await withOneshot(reply(receiptSeq2), {}, async (port) => {
      const client = makeClient(port, store.public);
      assert.throws(
        () => client.anchor("broker-audit", 1, D1),
        /witness receipt does not bind request/,
      );
    });
    await withOneshot(reply(receiptSeq1), {}, async (port) => {
      const client = makeClient(port, store.public);
      assert.throws(
        () => client.anchor("broker-audit", 1, D2),
        /witness receipt does not bind request/,
      );
    });
    await withOneshot(reply(receiptOtherStream), {}, async (port) => {
      const client = makeClient(port, store.public);
      assert.throws(
        () => client.checkpoint("broker-audit"),
        /witness receipt does not bind request/,
      );
    });
    await withOneshot(reply(receiptSeq1), {}, async (port) => {
      const substituted = HybridKeyPair.generate();
      const client = makeClient(port, substituted.public);
      assert.throws(
        () => client.anchor("broker-audit", 1, D1),
        /witness receipt is invalid/,
      );
    });
  }));

test("witness transport: client refuses wrong reply shapes and oversized responses", () =>
  withDir(async (dir) => {
    const cases = [
      ["", /witness returned no response/],
      ["not json", /witness response is not JSON/],
      ["[1,2]", /witness response is not an object/],
      [JSON.stringify({ schema: "wrong", ok: true, receipt: null }), /witness response schema is invalid/],
      [JSON.stringify({ schema: RPC, ok: "yes", receipt: null }), /witness response outcome is invalid/],
      [JSON.stringify({ schema: RPC, ok: true, receipt: null, extra: 1 }), /witness response has an unexpected shape/],
      [JSON.stringify({ schema: RPC, ok: true, receipt: 5 }), /witness receipt is not an object/],
      [JSON.stringify({ schema: RPC, ok: false, error: "x", extra: 1 }), /witness response has an unexpected shape/],
      [JSON.stringify({ schema: RPC, ok: false, error: "" }), /witness error is invalid/],
      [JSON.stringify({ schema: RPC, ok: false, error: "no" }), /witness refused request/],
      ["[".repeat(2000), /witness response is not JSON/],
      ["a".repeat(32769), /witness response is too large/],
    ];
    const anchorPublic = witnessKeypair().public;
    for (const [body, pattern] of cases) {
      await withOneshot(body, {}, async (port) => {
        const client = makeClient(port, anchorPublic);
        assert.throws(
          () => client.anchor("broker-audit", 1, D1),
          pattern,
          body.slice(0, 60),
        );
      });
    }
  }));

test("witness transport: server refuses rollback, gap and conflict", () =>
  withDir(async (dir) => {
    await withWitnessServer(dir, {}, async ({ port, publicKey }) => {
      const client = makeClient(port, publicKey);
      assert.equal(client.anchor("broker-audit", 1, D1).sequence, 1);
      assert.throws(
        () => client.anchor("broker-audit", 3, D2),
        /witness refused request/,
      );
      assert.throws(
        () => client.anchor("broker-audit", 1, D2),
        /witness refused request/,
      );
      assert.equal(client.anchor("broker-audit", 2, D2).sequence, 2);
    });
  }));

test("witness transport: server persists across restart", () =>
  withDir(async (dir) => {
    const storePath = path.join(dir, "witness.json");
    let publicKey;
    await withWitnessServer(dir, {}, async ({ port, publicKey: pub }) => {
      publicKey = pub;
      makeClient(port, pub).anchor("broker-audit", 1, D1);
    });
    await withWitnessServer(dir, {}, async ({ port }) => {
      const client = makeClient(port, publicKey);
      const head = client.checkpoint("broker-audit");
      assert.equal(head.sequence, 1);
      assert.equal(head.digest, D1);
      assert.equal(client.anchor("broker-audit", 2, D2).sequence, 2);
    });
    const store = new W.Witness(witnessKeypair(), storePath, {
      host: "witness.test",
      broker_host: "broker.test",
    });
    assert.equal(store.head("broker-audit").sequence, 2);
  }));

test("witness transport: client enforces the total exchange deadline", () =>
  withDir(async (dir) => {
    const anchorPublic = witnessKeypair().public;
    await withOneshot("", { silent_ms: 8000 }, async (port) => {
      const client = makeClient(port, anchorPublic, { timeout: 0.6 });
      const started = Date.now();
      assert.throws(
        () => client.anchor("broker-audit", 1, D1),
        /witness TLS transport failed/,
      );
      assert.ok(Date.now() - started < 5000);
    });
  }));

test("witness transport: server enforces the request deadline", () =>
  withDir(async (dir) => {
    await withWitnessServer(dir, { request_timeout: 0.5 }, async ({ port }) => {
      const started = Date.now();
      const answer = await tlsAttempt(port, Buffer.from("x"), {
        send: true,
        timeout_ms: 5000,
        terminate: false,
      });
      assert.equal(answer, "");
      assert.ok(Date.now() - started < 4000);
      // A client that trickles one byte at a time cannot reset the deadline.
      const trickleStarted = Date.now();
      const trickled = await tlsAttempt(port, Buffer.from("x"), {
        trickle_ms: 50,
        timeout_ms: 2500,
        terminate: false,
      });
      assert.equal(trickled, "");
      assert.ok(Date.now() - trickleStarted < 1500);
    });
  }));

test("witness transport: client refuses TLS 1.2-only servers and bad peer certificates", () =>
  withDir(async (dir) => {
    const anchorPublic = witnessKeypair().public;
    await withOneshot("", { min_version: "TLSv1.2", max_version: "TLSv1.2" }, async (port) => {
      assert.throws(
        () => makeClient(port, anchorPublic).anchor("broker-audit", 1, D1),
        /witness TLS transport failed/,
      );
    });
    for (const [cert, key] of [
      ["server-wrong-san.pem", "server-wrong-san.key"],
      ["server-wrong-eku.pem", "server-wrong-eku.key"],
      ["server-expired.pem", "server-expired.key"],
    ]) {
      await withOneshot("", { certfile: cert, keyfile: key }, async (port) => {
        assert.throws(
          () => makeClient(port, anchorPublic).anchor("broker-audit", 1, D1),
          /witness TLS transport failed/,
          cert,
        );
      });
    }
  }));

test("witness transport: revoked server and client certificates are refused", () =>
  withDir(async (dir) => {
    await withWitnessServer(dir, {}, async ({ port, publicKey }) => {
      const revokedServer = makeClient(port, publicKey, {
        revocation: policy({ crl_file: f("crl-revoked.pem") }),
      });
      assert.throws(
        () => revokedServer.anchor("broker-audit", 1, D1),
        (error) => error instanceof WC.WitnessClientError,
      );
    });
    await withWitnessServer(
      dir,
      { revocation: revConfig({ crl_file: f("crl-revoked-client.pem") }) },
      async ({ port, publicKey }) => {
        assert.throws(
          () => makeClient(port, publicKey).anchor("broker-audit", 1, D1),
          (error) => error instanceof WC.WitnessClientError,
        );
      },
    );
    const store = new W.Witness(witnessKeypair(), path.join(dir, "witness.json"), {
      host: "witness.test",
      broker_host: "broker.test",
    });
    assert.equal(store.head("broker-audit"), null);
  }));

test("witness transport: deadlines bound a slow OCSP lookup", () =>
  withDir(async (dir) => {
    const responder = await startResponder("hang");
    try {
      await withWitnessServer(dir, {}, async ({ port, publicKey }) => {
        const slowClient = makeClient(port, publicKey, {
          timeout: 0.8,
          revocation: policy({ ocsp_url: responder.url, ocsp_timeout: 5.0 }),
        });
        const started = Date.now();
        assert.throws(
          () => slowClient.anchor("broker-audit", 1, D1),
          (error) => error instanceof WC.WitnessClientError,
        );
        assert.ok(Date.now() - started < 2000);
      });
      await withWitnessServer(
        dir,
        {
          request_timeout: 0.8,
          revocation: revConfig({ ocsp_url: responder.url, ocsp_timeout: 5.0 }),
        },
        async ({ port, publicKey }) => {
          const client = makeClient(port, publicKey);
          const started = Date.now();
          assert.throws(
            () => client.anchor("broker-audit", 1, D1),
            (error) => error instanceof WC.WitnessClientError,
          );
          assert.ok(Date.now() - started < 2000);
        },
      );
    } finally {
      await responder.stop();
    }
  }));

test("witness transport: hostile configuration values are refused", () =>
  withDir(async (dir) => {
    const kp = witnessKeypair();
    const store = new W.Witness(kp, path.join(dir, "witness.json"), {
      host: "witness.test",
      broker_host: "broker.test",
    });
    const clientBase = {
      ca_file: f("ca.pem"),
      certfile: f("client.pem"),
      keyfile: f("client.key"),
      anchor_public: kp.public,
      caller_id: "app-a",
      revocation: policy(),
    };
    const clientError = (host, port, init, pattern) =>
      assert.throws(
        () => new WC.WitnessClient(host, port, init),
        (error) => error instanceof WC.WitnessClientError && pattern.test(error.message),
      );
    clientError("", 443, clientBase, /host must be a bounded string without control characters/);
    clientError("bad\thost", 443, clientBase, /host must be a bounded string without control characters/);
    clientError(" padded", 443, clientBase, /host must be a bounded string without control characters/);
    clientError("a".repeat(256), 443, clientBase, /host must be a bounded string without control characters/);
    clientError("127.0.0.1", 0, clientBase, /port is out of range/);
    clientError("127.0.0.1", 70000, clientBase, /port is out of range/);
    clientError("127.0.0.1", "443", clientBase, /port must be an integer/);
    clientError("127.0.0.1", 443, { ...clientBase, server_name: " bad" }, /server_name must be a bounded string/);
    clientError("127.0.0.1", 443, { ...clientBase, ca_file: f("missing.pem") }, /ca_file must name an existing file/);
    clientError("127.0.0.1", 443, { ...clientBase, certfile: f("missing.pem") }, /certfile must name an existing file/);
    clientError("127.0.0.1", 443, { ...clientBase, keyfile: f("missing.pem") }, /keyfile must name an existing file/);
    clientError("127.0.0.1", 443, { ...clientBase, anchor_public: "nope" }, /anchor_public must be a HybridPublicKey/);
    clientError("127.0.0.1", 443, { ...clientBase, caller_id: "bad caller" }, /caller_id must be a bounded token/);
    clientError("127.0.0.1", 443, { ...clientBase, timeout: 0 }, /timeout must be a positive finite number/);
    clientError("127.0.0.1", 443, { ...clientBase, timeout: Infinity }, /timeout must be a positive finite number/);
    clientError("127.0.0.1", 443, { ...clientBase, revocation: {} }, /witness TLS client revocation configuration failed/);
    clientError("127.0.0.1", 443, { ...clientBase, revocation: undefined }, /witness TLS client revocation configuration failed/);
    // The certificate chain must load: a key that does not match the cert.
    clientError(
      "127.0.0.1",
      443,
      { ...clientBase, keyfile: f("server.key"), revocation: policy() },
      /witness TLS client configuration failed/,
    );

    const serverInit = {
      certfile: f("server.pem"),
      keyfile: f("server.key"),
      client_ca_file: f("ca.pem"),
      allowed_callers: ["app-a"],
      revocation: policy(),
    };
    const serverError = (witness, host, port, init, pattern) =>
      assert.throws(
        () => new WS.WitnessTLSServer(witness, host, port, init),
        (error) => error instanceof WS.WitnessServiceError && pattern.test(error.message),
      );
    serverError({}, "127.0.0.1", 0, serverInit, /witness must be a Witness/);
    serverError(store, "bad\thost", 0, serverInit, /host must be a bounded string/);
    serverError(store, "127.0.0.1", -1, serverInit, /port is out of range/);
    serverError(store, "127.0.0.1", 70000, serverInit, /port is out of range/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, certfile: f("missing.pem") }, /certfile must name an existing file/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, keyfile: f("missing.pem") }, /keyfile must name an existing file/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, client_ca_file: f("missing.pem") }, /client_ca_file must name an existing file/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, allowed_callers: "app-a" }, /allowed_callers must be a collection of tokens/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, allowed_callers: [] }, /allowed_callers must not be empty/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, allowed_callers: [123] }, /allowed_callers must be a bounded token/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, stream_grants: [] }, /stream_grants must be a mapping/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, stream_grants: { "app-a": "broker-audit" } }, /stream_grants values must be collections/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, stream_grants: { unknown: ["x"] } }, /stream_grants caller is not allowed/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, max_request_bytes: 0 }, /max_request_bytes is out of range/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, max_request_bytes: 4097 }, /max_request_bytes is out of range/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, request_timeout: 0 }, /request_timeout must be a positive finite number/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, max_connections: 0 }, /max_connections is out of range/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, max_connections: 129 }, /max_connections is out of range/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, revocation: {} }, /witness TLS server revocation configuration failed/);
    serverError(store, "127.0.0.1", 0, { ...serverInit, revocation: undefined }, /witness TLS server revocation configuration failed/);
    // A key that does not match the server certificate.
    serverError(store, "127.0.0.1", 0, { ...serverInit, keyfile: f("client.key") }, /witness TLS server configuration failed/);
    if (process.platform !== "win32") {
      const looseKey = path.join(dir, "loose-server.key");
      fs.copyFileSync(f("server.key"), looseKey);
      fs.chmodSync(looseKey, 0o644);
      serverError(store, "127.0.0.1", 0, { ...serverInit, keyfile: looseKey }, /keyfile must be owner-only/);
      clientError("127.0.0.1", 443, { ...clientBase, keyfile: looseKey }, /keyfile must be owner-only/);
      const clientKeyLink = path.join(dir, "client-key-link.pem");
      fs.symlinkSync(f("client.key"), clientKeyLink);
      clientError("127.0.0.1", 443, { ...clientBase, keyfile: clientKeyLink }, /keyfile must name an existing file/);
      const clientCertLink = path.join(dir, "client-cert-link.pem");
      fs.symlinkSync(f("client.pem"), clientCertLink);
      clientError("127.0.0.1", 443, { ...clientBase, certfile: clientCertLink }, /certfile must name an existing file/);
      const serverKeyLink = path.join(dir, "server-key-link.pem");
      fs.symlinkSync(f("server.key"), serverKeyLink);
      serverError(store, "127.0.0.1", 0, { ...serverInit, keyfile: serverKeyLink }, /keyfile must name an existing file/);
    }
  }));

test("witness transport: releases max_connections slots after completed, failed and timed-out connections", () =>
  withDir(async (dir) => {
    await withWitnessServer(
      dir,
      { max_connections: 1, request_timeout: 0.3 },
      async ({ port, publicKey }) => {
        const ok = await tlsAttempt(port, canonicalBytes(rawRequest("anchor")), {
          timeout_ms: 4000,
        });
        assert.ok(ok.length > 0);
        const bad = await tlsAttempt(port, Buffer.from("not json"), { timeout_ms: 3000 });
        assert.equal(bad, "");
        const idle = await tlsAttempt(port, Buffer.from("x"), {
          terminate: false,
          timeout_ms: 2000,
        });
        assert.equal(idle, "");
        const client = makeClient(port, publicKey);
        const receipt = client.anchor("broker-audit", 2, D1);
        assert.equal(receipt.sequence, 2);
      },
    );
  }));

test("witness transport: refused connections do not free max_connections slots", () =>
  withDir(async (dir) => {
    const kp = witnessKeypair();
    const store = new W.Witness(kp, path.join(dir, "witness.json"), {
      host: "witness.test",
      broker_host: "broker.test",
    });
    const server = new WS.WitnessTLSServer(store, "127.0.0.1", 0, {
      certfile: f("server.pem"),
      keyfile: f("server.key"),
      client_ca_file: f("ca.pem"),
      allowed_callers: ["app-a"],
      stream_grants: GRANTS,
      revocation: policy(),
      max_connections: 1,
      request_timeout: 2.0,
    });
    await server.start();
    const sockets = [];
    const connectRaw = () =>
      new Promise((resolve, reject) => {
        const socket = net.connect(server.port, "127.0.0.1");
        const onConnectError = (error) => reject(error);
        socket.once("error", onConnectError);
        socket.once("connect", () => {
          socket.off("error", onConnectError);
          socket.on("error", () => undefined);
          resolve(socket);
        });
        sockets.push(socket);
      });
    const waitClosed = (socket) =>
      new Promise((resolve) => {
        if (socket.destroyed) return resolve(true);
        const timer = setTimeout(() => resolve(socket.destroyed), 1000);
        socket.once("close", () => {
          clearTimeout(timer);
          resolve(true);
        });
      });
    try {
      const first = await connectRaw();
      await new Promise((resolve) => setTimeout(resolve, 50));
      assert.equal(first.destroyed, false);
      const second = await connectRaw();
      assert.equal(await waitClosed(second), true);
      await new Promise((resolve) => setTimeout(resolve, 50));
      const third = await connectRaw();
      assert.equal(await waitClosed(third), true);
    } finally {
      for (const socket of sockets) socket.destroy();
      await server.stop();
    }
  }));

test("witness transport: server stop is idempotent and ports are ephemeral", () =>
  withDir(async (dir) => {
    const kp = witnessKeypair();
    const store = new W.Witness(kp, path.join(dir, "witness.json"), {
      host: "witness.test",
      broker_host: "broker.test",
    });
    const server = new WS.WitnessTLSServer(store, "127.0.0.1", 0, {
      certfile: f("server.pem"),
      keyfile: f("server.key"),
      client_ca_file: f("ca.pem"),
      allowed_callers: ["app-a"],
      stream_grants: GRANTS,
      revocation: policy(),
    });
    assert.throws(() => server.port, /witness TLS server is not started/);
    await server.start();
    const firstPort = server.port;
    assert.ok(firstPort > 0);
    await assert.rejects(() => server.start(), /witness TLS server already started/);
    await server.stop();
    await server.stop();
    assert.throws(() => server.port, /witness TLS server is not started/);
    await server.start();
    assert.ok(server.port > 0);
    await server.stop();
  }));

test("witness transport: server pins TLS 1.3 and disables session tickets", () =>
  withDir(async (dir) => {
    const kp = witnessKeypair();
    const store = new W.Witness(kp, path.join(dir, "witness.json"), {
      host: "witness.test",
      broker_host: "broker.test",
    });
    const server = new WS.WitnessTLSServer(store, "127.0.0.1", 0, {
      certfile: f("server.pem"),
      keyfile: f("server.key"),
      client_ca_file: f("ca.pem"),
      allowed_callers: ["app-a"],
      stream_grants: GRANTS,
      revocation: policy(),
    });
    await server.start();
    try {
      const connect = (session) =>
        new Promise((resolve, reject) => {
          const socket = tls.connect({
            host: "127.0.0.1",
            port: server.port,
            ca: fs.readFileSync(f("ca.pem")),
            cert: fs.readFileSync(f("client.pem")),
            key: fs.readFileSync(f("client.key")),
            minVersion: "TLSv1.3",
            maxVersion: "TLSv1.3",
            session,
          });
          socket.once("secureConnect", () => {
            const protocol = socket.getProtocol();
            const reused = socket.isSessionReused();
            setTimeout(() => {
              const sessionBytes = socket.getSession();
              socket.destroy();
              resolve({ protocol, reused, session: sessionBytes });
            }, 150);
          });
          socket.once("error", reject);
        });
      const first = await connect();
      assert.equal(first.protocol, "TLSv1.3");
      assert.equal(first.reused, false);
      // SSL_OP_NO_TICKET is the OpenSSL equivalent of num_tickets = 0: a
      // second handshake presenting the first connection's session must not
      // resume. (Node may still surface a session blob; what matters, and what
      // is asserted, is that the ticket is not accepted.)
      if (first.session && first.session.length > 0) {
        const second = await connect(first.session);
        assert.equal(second.protocol, "TLSv1.3");
        assert.equal(second.reused, false);
      } else {
        assert.fail("TLS 1.3 session blob expected before the resumption probe");
      }
    } finally {
      await server.stop();
    }
  }));

test("witness transport: per-caller stream grants are enforced", () =>
  withDir(async (dir) => {
    await withWitnessServer(
      dir,
      { stream_grants: { "app-a": ["other-stream"] } },
      async ({ port, publicKey }) => {
        const client = makeClient(port, publicKey);
        assert.throws(
          () => client.anchor("broker-audit", 1, D1),
          /witness refused request/,
        );
        assert.throws(
          () => client.checkpoint("broker-audit"),
          /witness refused request/,
        );
        assert.equal(client.anchor("other-stream", 1, D1).sequence, 1);
      },
    );
  }));
