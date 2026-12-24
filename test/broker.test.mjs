// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import net from "node:net";

import { sha256 } from "@noble/hashes/sha2.js";
import * as AL from "../dist/audit_log.js";
import * as BC from "../dist/broker_client.js";
import * as BS from "../dist/broker_service.js";
import * as PC from "../dist/production_common.js";
import * as PM from "../dist/production_metrics.js";
import * as W from "../dist/witness.js";
import * as canon from "../dist/core/canon.js";
import { bytesToHex } from "../dist/core/bytes.js";

const NOW = 1700000000;
const NONCE = "ab".repeat(32);

function withDir(fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-broker-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function withDirAsync(fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-broker-"));
  try {
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function _witness(dir, keypair = PC.HybridKeyPair.generate()) {
  return new W.Witness(keypair, path.join(dir, "witness.json"), {
    host: "h-witness",
    broker_host: "h-broker",
    key_id: "witness-1",
  });
}

function _setup(dir, opts = {}) {
  const rateLimit = opts.rateLimit ?? 10;
  const clock = opts.clock ?? (() => NOW);
  const brokerKey = PC.HybridKeyPair.generate();
  const callerKey = PC.HybridKeyPair.generate();
  const signer = new BS.SoftwareSigner("k1", PC.HybridKeyPair.generate());
  const witness = _witness(dir);
  const auditPath = path.join(dir, "audit.jsonl");
  const anchor = opts.anchor ?? ((s, q, d) => witness.anchor(s, q, d));
  const audit = new AL.AuditLog(auditPath, PC.HybridKeyPair.generate(), {
    anchor,
    anchor_public: witness.public,
    clock,
  });
  const caller = new BS.CallerPolicy({
    caller_id: "app-a",
    public_key: callerKey.public,
    operations: ["public_key", "sign", "health"],
    algorithms: [BS.SIGN_ALGORITHM],
    key_ids: ["k1"],
  });
  const engine = new BS.BrokerEngine(brokerKey, [caller], {
    audit,
    statePath: opts.statePath ?? path.join(dir, "state.json"),
    signers: { k1: signer },
    rateLimit,
    rateWindow: 60,
    maxClockSkew: 30,
    clock,
    metrics: opts.metrics ?? null,
  });
  const client = new BC.BrokerClient({
    callerId: "app-a",
    callerKeypair: callerKey,
    brokerPublic: brokerKey.public,
    pinnedFingerprint: BS.keyFingerprint(brokerKey.public),
    transport: new BC.DirectTransport(engine),
    clock,
  });
  return { engine, client, audit, callerKey, signer, brokerKey, witness };
}

function _request(callerKey, opts = {}) {
  const callerId = opts.caller_id ?? "app-a";
  const operation = opts.operation ?? "sign";
  const keyId = opts.key_id ?? "k1";
  const algorithm = opts.algorithm ?? BS.SIGN_ALGORITHM;
  const nonce = opts.nonce ?? NONCE;
  const createdAt = opts.created_at ?? NOW;
  const body = opts.body ?? { message_hex: Buffer.from("hello").toString("hex") };
  const payload = {
    protocol: BS.PROTOCOL,
    caller_id: callerId,
    operation,
    key_id: keyId,
    algorithm,
    nonce,
    created_at: createdAt,
    body,
    body_digest: bytesToHex(sha256(canon.canonicalBytes(body))),
  };
  return PC.signPayload(callerKey, payload, { era: 0 });
}

test("broker: signed sign request verifies response and audits before authority", () =>
  withDirAsync(async (dir) => {
    const { client, audit, signer, witness } = _setup(dir);
    const response = await client.request("sign", {
      keyId: "k1",
      body: { message_hex: Buffer.from("hello").toString("hex") },
    });
    assert.equal(response.ok, true);
    assert.equal(response.error, "");
    const statement = response.result.statement;
    assert.ok(PC.verifySignedStatement(statement, signer.public, { expected_era: 0 }));
    assert.equal(statement.payload.message_hex, Buffer.from("hello").toString("hex"));
    const records = audit.verify();
    assert.equal(records.length, 1);
    const payload = records[0].payload;
    assert.equal(payload.record_type, "sign");
    assert.equal(payload.outcome, "authorized");
    assert.equal(payload.caller, "app-a");
    assert.equal(witness.head("broker-audit").sequence, 1);
  }));

test("broker: public_key and health operations are signed and audited", () =>
  withDirAsync(async (dir) => {
    const { client, audit, signer } = _setup(dir);
    const publicResp = await client.request("public_key", { keyId: "k1", body: {} });
    assert.equal(publicResp.ok, true);
    assert.deepEqual(publicResp.result.public_key, signer.public.toDict());
    const health = await client.request("health", { keyId: "k1", body: {} });
    assert.equal(health.ok, true);
    assert.equal(health.result.status, "ok");
    assert.deepEqual(
      audit.verify().map((r) => r.payload.record_type),
      ["public_key", "capability_request"],
    );
  }));

test("broker: auth and policy refusals fail closed and are audited", () =>
  withDir((dir) => {
    const { engine, audit, callerKey, brokerKey } = _setup(dir);
    const otherKey = PC.HybridKeyPair.generate();
    const cases = [
      [_request(callerKey, { caller_id: "ghost" }), "unknown caller"],
      [_request(otherKey), "invalid request signature"],
      [_request(callerKey, { operation: "ceremony" }), "operation not allowed"],
      [_request(callerKey, { algorithm: "other-alg" }), "algorithm not allowed"],
      [_request(callerKey, { key_id: "missing" }), "unknown key"],
      [_request(callerKey, { body: { message_hex: "zz" } }), "invalid sign body"],
      [_request(callerKey, { nonce: "bad" }), "nonce"],
      [_request(callerKey, { created_at: NOW - 31 }), "stale request"],
      [_request(callerKey, { body: { x: "a".repeat(40000) } }), "request body too large"],
    ];
    for (const [request, fragment] of cases) {
      const response = engine.handleRequest(request);
      assert.equal(response.payload.ok, false, fragment);
      assert.ok(
        response.payload.error.includes(fragment),
        `${fragment}: ${response.payload.error}`,
      );
      assert.ok(PC.verifySignedStatement(response, brokerKey.public, { expected_era: 0 }));
    }
    const records = audit.verify();
    assert.ok(records.length > 0);
    assert.ok(records.every((r) => r.payload.outcome === "refused"));
  }));

test("broker: replay nonce and rate limit persist across restart", () =>
  withDir((dir) => {
    const { engine, audit, callerKey, signer, brokerKey } = _setup(dir, { rateLimit: 2 });
    const statePath = path.join(dir, "state.json");
    const first = _request(callerKey, { nonce: "11".repeat(32), created_at: NOW });
    assert.equal(engine.handleRequest(first).payload.ok, true);
    const replay = engine.handleRequest(first);
    assert.equal(replay.payload.ok, false);
    assert.ok(replay.payload.error.includes("replayed nonce"));
    const second = _request(callerKey, { nonce: "22".repeat(32), created_at: NOW });
    const third = _request(callerKey, { nonce: "33".repeat(32), created_at: NOW });
    assert.equal(engine.handleRequest(second).payload.ok, true);
    const limited = engine.handleRequest(third);
    assert.equal(limited.payload.ok, false);
    assert.ok(limited.payload.error.includes("rate limit exceeded"));

    const makeEngine = (rateLimit) =>
      new BS.BrokerEngine(
        brokerKey,
        [
          new BS.CallerPolicy({
            caller_id: "app-a",
            public_key: callerKey.public,
            operations: ["public_key", "sign", "health"],
            algorithms: [BS.SIGN_ALGORITHM],
            key_ids: ["k1"],
          }),
        ],
        {
          audit,
          statePath,
          signers: { k1: signer },
          rateLimit,
          rateWindow: 60,
          maxClockSkew: 30,
          clock: () => NOW,
        },
      );
    // A generous rate limit after restart isolates nonce replay persistence.
    const engine2 = makeEngine(10);
    const replayAfter = engine2.handleRequest(first);
    assert.equal(replayAfter.payload.ok, false);
    assert.equal(replayAfter.payload.error, "replayed nonce");
    // A fresh nonce under the persisted rate limit proves rate-limit persistence.
    const engine3 = makeEngine(2);
    const fourth = _request(callerKey, { nonce: "44".repeat(32), created_at: NOW });
    const limitedAfter = engine3.handleRequest(fourth);
    assert.equal(limitedAfter.payload.ok, false);
    assert.equal(limitedAfter.payload.error, "rate limit exceeded");
  }));

test("broker: audit or anchor failure blocks authority", () =>
  withDir((dir) => {
    const failingAnchor = () => {
      throw new Error("anchor down");
    };
    const { engine, audit, callerKey } = _setup(dir, { anchor: failingAnchor });
    const request = _request(callerKey);
    assert.throws(
      () => engine.handleRequest(request),
      (error) => error instanceof AL.AuditAnchorError,
    );
    assert.deepEqual(audit.head(), [0, AL.GENESIS_HASH]);
    const auditPath = path.join(dir, "audit.jsonl");
    assert.ok(!existsSync(auditPath) || statSync(auditPath).size === 0);
  }));

test("broker: caller key_ids are enforced and non-string body digest refused", () =>
  withDir((dir) => {
    const { audit, callerKey, signer, brokerKey } = _setup(dir);
    const extraSigner = new BS.SoftwareSigner("k2", PC.HybridKeyPair.generate());
    const restricted = new BS.BrokerEngine(
      brokerKey,
      [
        new BS.CallerPolicy({
          caller_id: "app-a",
          public_key: callerKey.public,
          operations: ["public_key", "sign"],
          algorithms: [BS.SIGN_ALGORITHM],
          key_ids: ["k1"],
        }),
      ],
      {
        audit,
        statePath: path.join(dir, "restricted-state.json"),
        signers: { k1: signer, k2: extraSigner },
        clock: () => NOW,
      },
    );
    const response = restricted.handleRequest(
      _request(callerKey, { key_id: "k2", nonce: "aa".repeat(32) }),
    );
    assert.equal(response.payload.ok, false);
    assert.equal(response.payload.error, "key not allowed");

    const body = { message_hex: Buffer.from("hello").toString("hex") };
    const payload = {
      protocol: BS.PROTOCOL,
      caller_id: "app-a",
      operation: "sign",
      key_id: "k1",
      algorithm: BS.SIGN_ALGORITHM,
      nonce: "bb".repeat(32),
      created_at: NOW,
      body,
      body_digest: 123,
    };
    const bad = restricted.handleRequest(PC.signPayload(callerKey, payload, { era: 0 }));
    assert.equal(bad.payload.ok, false);
    assert.equal(bad.payload.error, "body digest mismatch");
  }));

test("broker: refusal increments metrics", () =>
  withDir((dir) => {
    const metrics = new PM.ProductionMetrics();
    const { engine } = _setup(dir, { metrics });
    const response = engine.handleRequest("not-an-object");
    assert.equal(typeof response, "object");
    const rendered = metrics.renderPrometheus();
    assert.ok(rendered.includes('broker_refusals_total{reason="bad_policy"} 1'), rendered);
  }));

test("broker client: wrong pin, rogue response, misdirected and broken transports refused", () =>
  withDirAsync(async (dir) => {
    const { engine, brokerKey, callerKey } = _setup(dir);
    const wrongPin = BS.keyFingerprint(PC.HybridKeyPair.generate().public);
    assert.throws(
      () =>
        new BC.BrokerClient({
          callerId: "app-a",
          callerKeypair: callerKey,
          brokerPublic: brokerKey.public,
          pinnedFingerprint: wrongPin,
          transport: new BC.DirectTransport(engine),
          clock: () => NOW,
        }),
      (error) => error instanceof BC.BrokerClientError,
    );

    const rogue = {
      exchange(request) {
        const response = engine.handleRequest(request);
        const rogueKey = PC.HybridKeyPair.generate();
        return PC.signPayload(rogueKey, response.payload, { era: 0 });
      },
    };
    const rogueClient = new BC.BrokerClient({
      callerId: "app-a",
      callerKeypair: callerKey,
      brokerPublic: brokerKey.public,
      pinnedFingerprint: BS.keyFingerprint(brokerKey.public),
      transport: rogue,
      clock: () => NOW,
    });
    await assert.rejects(
      rogueClient.request("sign", {
        keyId: "k1",
        body: { message_hex: Buffer.from("x").toString("hex") },
      }),
      (error) => error instanceof BC.BrokerAuthError,
    );

    const misdirecting = {
      exchange(request) {
        return engine.handleRequest({
          ...request,
          payload: { ...request.payload, nonce: "cc".repeat(32) },
        });
      },
    };
    const misdirectClient = new BC.BrokerClient({
      callerId: "app-a",
      callerKeypair: callerKey,
      brokerPublic: brokerKey.public,
      pinnedFingerprint: BS.keyFingerprint(brokerKey.public),
      transport: misdirecting,
      clock: () => NOW,
    });
    await assert.rejects(
      misdirectClient.request("sign", {
        keyId: "k1",
        body: { message_hex: Buffer.from("x").toString("hex") },
      }),
      (error) => error instanceof BC.BrokerAuthError,
    );

    const broken = { exchange: () => ({ not: "a-statement" }) };
    const brokenClient = new BC.BrokerClient({
      callerId: "app-a",
      callerKeypair: callerKey,
      brokerPublic: brokerKey.public,
      pinnedFingerprint: BS.keyFingerprint(brokerKey.public),
      transport: broken,
      clock: () => NOW,
    });
    await assert.rejects(
      brokenClient.request("health", { keyId: "k1", body: {} }),
      (error) => error instanceof BC.BrokerAuthError,
    );
  }));

test("broker: state persistence failures are wrapped as BrokerStateError", () =>
  withDir((dir) => {
    const statePath = path.join(dir, "state.json");
    const state = new BS.BrokerState(statePath);
    assert.equal(
      state.checkAndRecord({
        callerId: "app-a",
        nonce: "c1".repeat(32),
        now: NOW,
        limit: 10,
        window: 60,
        nonceTtl: 100,
      }),
      "",
    );
    rmSync(statePath);
    mkdirSync(statePath);
    const isStateError = (error) =>
      error instanceof BS.BrokerStateError &&
      error.message === "broker state could not be persisted";
    assert.throws(
      () =>
        state.checkAndRecord({
          callerId: "app-a",
          nonce: "c1".repeat(32),
          now: NOW,
          limit: 10,
          window: 60,
          nonceTtl: 100,
        }),
      isStateError,
    );
    assert.throws(
      () =>
        state.checkAndRecord({
          callerId: "app-a",
          nonce: "c2".repeat(32),
          now: NOW,
          limit: 1,
          window: 60,
          nonceTtl: 100,
        }),
      isStateError,
    );
    assert.throws(
      () =>
        state.checkAndRecord({
          callerId: "app-a",
          nonce: "ff".repeat(32),
          now: NOW,
          limit: 10,
          window: 60,
          nonceTtl: 100,
        }),
      isStateError,
    );
  }));

test(
  "broker: allowedUids is refused at construction when SO_PEERCRED is unavailable",
  { skip: process.platform === "win32" },
  () =>
    withDir((dir) => {
      const { engine } = _setup(dir);
      assert.throws(
        () =>
          new BS.BrokerUnixServer(engine, path.join(dir, "uid.sock"), {
            allowedUids: new Set([process.getuid()]),
          }),
        (error) => error instanceof BS.BrokerPolicyError && /SO_PEERCRED/.test(error.message),
      );
      assert.throws(
        () =>
          new BS.BrokerUnixServer(engine, path.join(dir, "uid.sock"), {
            allowedUids: "bad",
          }),
        (error) =>
          error instanceof BS.BrokerPolicyError &&
          /allowed_uids must be a frozenset or None/.test(error.message),
      );
      for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, BS.MAX_REQUEST_BYTES + 1]) {
        assert.throws(
          () =>
            new BS.BrokerUnixServer(engine, path.join(dir, "uid.sock"), {
              maxRequestBytes: bad,
            }),
          (error) =>
            error instanceof BS.BrokerPolicyError &&
            /max_request_bytes is out of range/.test(error.message),
        );
      }
    }),
);

test("broker: unix socket server refuses on Windows or runs end to end on POSIX", () =>
  withDirAsync(async (dir) => {
    const { engine, callerKey, signer, brokerKey } = _setup(dir);
    const socketPath = path.join(dir, "broker.sock");
    if (process.platform === "win32") {
      assert.throws(
        () => new BS.BrokerUnixServer(engine, socketPath),
        (error) => error instanceof BS.BrokerError && /AF_UNIX is unavailable/.test(error.message),
      );
      return;
    }
    const server = new BS.BrokerUnixServer(engine, socketPath);
    await server.start();
    try {
      const sockClient = new BC.BrokerClient({
        callerId: "app-a",
        callerKeypair: callerKey,
        brokerPublic: brokerKey.public,
        pinnedFingerprint: BS.keyFingerprint(brokerKey.public),
        endpoint: `unix://${socketPath}`,
        clock: () => NOW,
      });
      const response = await sockClient.request("sign", {
        keyId: "k1",
        body: { message_hex: Buffer.from("socket").toString("hex") },
      });
      assert.equal(response.ok, true);
      const statement = response.result.statement;
      assert.ok(PC.verifySignedStatement(statement, signer.public, { expected_era: 0 }));
    } finally {
      await server.stop();
    }
  }));

test(
  "broker: unix socket server survives aborting and half-closing clients",
  { skip: process.platform === "win32" },
  () =>
    withDirAsync(async (dir) => {
      const { engine, callerKey, brokerKey } = _setup(dir);
      const socketPath = path.join(dir, "broker.sock");
      const server = new BS.BrokerUnixServer(engine, socketPath);
      await server.start();
      try {
        const payload = Buffer.concat([
          Buffer.from(canon.canonicalBytes(_request(callerKey, { nonce: "01".repeat(32) }))),
          Buffer.from("\n"),
        ]);
        await new Promise((resolve) => {
          const socket = net.connect(socketPath, () => {
            socket.write(payload);
            socket.destroy();
          });
          socket.once("close", resolve);
          socket.once("error", resolve);
        });
        await new Promise((resolve) => {
          const socket = net.connect({ path: socketPath, allowHalfOpen: false });
          socket.once("connect", () => socket.end("{}"));
          socket.once("close", resolve);
          socket.once("error", resolve);
        });
        const client = new BC.BrokerClient({
          callerId: "app-a",
          callerKeypair: callerKey,
          brokerPublic: brokerKey.public,
          pinnedFingerprint: BS.keyFingerprint(brokerKey.public),
          endpoint: `unix://${socketPath}`,
          clock: () => NOW,
        });
        const response = await client.request("sign", {
          keyId: "k1",
          body: { message_hex: Buffer.from("after abort").toString("hex") },
        });
        assert.equal(response.ok, true);
      } finally {
        await server.stop();
      }
    }),
);

test(
  "broker: unix socket server closes sockets it has answered",
  { skip: process.platform !== "linux" },
  () =>
    withDirAsync(async (dir) => {
      const { engine, callerKey } = _setup(dir);
      const socketPath = path.join(dir, "broker.sock");
      const server = new BS.BrokerUnixServer(engine, socketPath, {
        maxConnections: 2,
        maxConnectionSeconds: 5.0,
      });
      await server.start();
      const held = [];
      try {
        const before = readdirSync("/proc/self/fd").length;
        for (let i = 0; i < 10; i += 1) {
          const nonce = (i + 1).toString(16).padStart(2, "0").repeat(32);
          const payload = Buffer.concat([
            Buffer.from(canon.canonicalBytes(_request(callerKey, { nonce }))),
            Buffer.from("\n"),
          ]);
          const socket = net.connect({ path: socketPath, allowHalfOpen: true });
          held.push(socket);
          socket.on("error", () => undefined);
          await new Promise((resolve) => {
            socket.once("connect", () => socket.write(payload));
            socket.once("data", resolve);
          });
        }
        await new Promise((resolve) => setTimeout(resolve, 300));
        const after = readdirSync("/proc/self/fd").length;
        // Each client keeps its own fd; the server must not leak a second set.
        assert.ok(after - before <= 14, `fds before=${before} after=${after}`);
      } finally {
        for (const socket of held) socket.destroy();
        await server.stop();
      }
    }),
);
