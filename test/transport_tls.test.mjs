// SPDX-License-Identifier: Apache-2.0
// Port of tests/test_transport_tls.py behaviours for the broker TLS transport.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as tls from "node:tls";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { f } from "./helpers/tls_fixtures.mjs";

import { sha256 } from "@noble/hashes/sha2.js";
import * as AL from "../dist/audit_log.js";
import * as BC from "../dist/broker_client.js";
import * as BS from "../dist/broker_service.js";
import * as PC from "../dist/production_common.js";
import * as TR from "../dist/tls_revocation.js";
import * as TT from "../dist/transport_tls.js";
import * as TC from "../dist/tls_channel.js";
import * as W from "../dist/witness.js";
import * as canon from "../dist/core/canon.js";
import { bytesToHex } from "../dist/core/bytes.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TLS = path.join(HERE, "fixtures", "tls");
const manifest = JSON.parse(fs.readFileSync(path.join(TLS, "manifest.json"), "utf8"));
const CLOCK_MS = manifest.generated_at_epoch * 1000;
const NOW = 1700000000;
const NONCE = "ab".repeat(32);

function assertTransportRefused(error) {
  assert.ok(error instanceof BC.BrokerClientError, `expected BrokerClientError, got ${error}`);
  return true;
}

async function withDir(fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-brokertls-"));
  try {
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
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

function setupEngine(dir, opts = {}) {
  const clock = opts.clock ?? (() => NOW);
  const brokerKey = PC.HybridKeyPair.generate();
  const callerKey = PC.HybridKeyPair.generate();
  const signer = new BS.SoftwareSigner("k1", PC.HybridKeyPair.generate());
  const witness = new W.Witness(PC.HybridKeyPair.generate(), path.join(dir, "witness.json"), {
    host: "h-witness",
    broker_host: "h-broker",
    key_id: "witness-1",
  });
  const audit = new AL.AuditLog(path.join(dir, "audit.jsonl"), PC.HybridKeyPair.generate(), {
    anchor: (s, q, d) => witness.anchor(s, q, d),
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
    statePath: path.join(dir, "state.json"),
    signers: { k1: signer },
    rateLimit: 100,
    rateWindow: 60,
    maxClockSkew: 30,
    clock,
  });
  return { engine, audit, callerKey, brokerKey, signer, witness };
}

function makeServer(engine, dir, overrides = {}) {
  return new TT.BrokerTLSServer(engine, "127.0.0.1", 0, {
    certfile: f("server.pem"),
    keyfile: f("server.key"),
    client_ca_file: f("ca.pem"),
    revocation: policy(),
    ...overrides,
  });
}

function makeTransport(port, brokerKey, overrides = {}) {
  return new TT.BrokerTLSClientTransport("127.0.0.1", port, {
    ca_file: f("ca.pem"),
    certfile: f("client.pem"),
    keyfile: f("client.key"),
    revocation: policy(),
    ...overrides,
  });
}

function makeClient(transport, brokerKey, callerKey, clock = () => NOW) {
  return new BC.BrokerClient({
    callerId: "app-a",
    callerKeypair: callerKey,
    brokerPublic: brokerKey.public,
    pinnedFingerprint: BS.keyFingerprint(brokerKey.public),
    transport,
    clock,
    nonceSource: () => NONCE,
  });
}

function signPayload(callerKey, overrides = {}) {
  const payload = {
    protocol: BS.PROTOCOL,
    caller_id: overrides.caller_id ?? "app-a",
    operation: "sign",
    key_id: "k1",
    algorithm: BS.SIGN_ALGORITHM,
    nonce: overrides.nonce ?? NONCE,
    created_at: NOW,
    body: { message_hex: Buffer.from("hello").toString("hex") },
    body_digest: bytesToHex(
      sha256(canon.canonicalBytes({ message_hex: Buffer.from("hello").toString("hex") })),
    ),
  };
  return PC.signPayload(callerKey, payload, { era: 0 });
}

// Raw TLS helper (in-process, async).
function rawTls(port, payload, options = {}) {
  return new Promise((resolve) => {
    const chunks = [];
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    };
    const socket = tls.connect({
      host: "127.0.0.1",
      port,
      ca: fs.readFileSync(f("ca.pem")),
      cert: options.client_cert === null ? undefined : fs.readFileSync(f(options.client_cert ?? "client.pem")),
      key: options.client_key === null ? undefined : fs.readFileSync(f(options.client_key ?? "client.key")),
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      rejectUnauthorized: true,
      checkServerIdentity: (_h, cert) => tls.checkServerIdentity("127.0.0.1", cert),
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
        socket.write(Buffer.from(payload));
        trickle = setInterval(() => {
          if (!settled && !socket.destroyed) socket.write(Buffer.from(payload));
        }, options.trickle_ms);
        return;
      }
      if (options.send !== false) {
        socket.write(Buffer.concat([Buffer.from(payload), Buffer.from("\n")]));
      }
    });
    socket.on("data", (c) => chunks.push(c));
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

test("transport_tls: round trip over TLS anchors with the witness and audits", () =>
  withDir(async (dir) => {
    const { engine, audit, callerKey, brokerKey, witness } = setupEngine(dir);
    const server = makeServer(engine, dir);
    assert.throws(() => server.port, /broker TLS server is not started/);
    await server.start();
    assert.ok(server.port > 0);
    await assert.rejects(() => server.start(), /broker TLS server already started/);
    try {
      const client = makeClient(makeTransport(server.port, brokerKey), brokerKey, callerKey);
      const response = await client.request("sign", {
        keyId: "k1",
        body: { message_hex: Buffer.from("hello").toString("hex") },
      });
      assert.equal(response.ok, true);
      assert.equal(response.error, "");
      assert.equal(audit.verify().length, 1);
      assert.equal(witness.head("broker-audit").sequence, 1);
    } finally {
      await server.stop();
      await server.stop();
    }
    assert.throws(() => server.port, /broker TLS server is not started/);
  }));

test("transport_tls: plaintext, missing client cert and untrusted client CA are refused", () =>
  withDir(async (dir) => {
    const { engine, callerKey, brokerKey, audit } = setupEngine(dir);
    const server = makeServer(engine, dir);
    await server.start();
    try {
      // Plaintext request lands on the TLS listener and yields only an alert or nothing.
      const payload = Buffer.from(canon.canonicalBytes(signPayload(callerKey)));
      const answer = await new Promise((resolve) => {
        const chunks = [];
        const socket = net.connect(server.port, "127.0.0.1", () => {
          socket.write(Buffer.concat([payload, Buffer.from("\n")]));
        });
        socket.setTimeout(3000, () => socket.destroy());
        socket.on("data", (c) => chunks.push(c));
        socket.once("close", () => resolve(Buffer.concat(chunks)));
        socket.once("error", () => resolve(Buffer.concat(chunks)));
      });
      assert.ok(answer.length === 0 || answer[0] === 0x15);
      const noCert = await rawTls(server.port, canon.canonicalBytes(signPayload(callerKey)), {
        client_cert: null,
        client_key: null,
      });
      assert.equal(noCert.length, 0);
      const untrusted = await rawTls(server.port, canon.canonicalBytes(signPayload(callerKey)), {
        client_cert: "wrong-client.pem",
        client_key: "wrong-client.key",
      });
      assert.equal(untrusted.length, 0);
      assert.equal(audit.verify().length, 0);
      const live = await makeClient(makeTransport(server.port, brokerKey), brokerKey, callerKey).request(
        "sign",
        { keyId: "k1", body: { message_hex: Buffer.from("probe").toString("hex") } },
      );
      assert.equal(live.ok, true);
    } finally {
      await server.stop();
    }
  }));

test("transport_tls: wrong client cert CN, EKU, expiry and duplicate CN are refused", () =>
  withDir(async (dir) => {
    const { engine, callerKey, brokerKey, audit } = setupEngine(dir);
    const server = makeServer(engine, dir);
    await server.start();
    try {
      for (const [cert, key] of [
        ["client-wrong-eku.pem", "client-wrong-eku.key"],
        ["client-expired.pem", "client-expired.key"],
        ["client-no-cn.pem", "client-no-cn.key"],
        ["client-dup-cn.pem", "client-dup-cn.key"],
        ["client-wrong-cn.pem", "client-wrong-cn.key"],
      ]) {
        const transport = makeTransport(server.port, brokerKey, {
          certfile: f(cert),
          keyfile: f(key),
        });
        const client = makeClient(transport, brokerKey, callerKey);
        await assert.rejects(
          () =>
            client.request("sign", {
              keyId: "k1",
              body: { message_hex: Buffer.from("hello").toString("hex") },
            }),
          assertTransportRefused,
          cert,
        );
        const raw = await rawTls(server.port, canon.canonicalBytes(signPayload(callerKey)), {
          client_cert: cert,
          client_key: key,
        });
        assert.equal(raw.length, 0, cert);
      }
      assert.equal(audit.verify().length, 0);
      const live = await makeClient(makeTransport(server.port, brokerKey), brokerKey, callerKey).request(
        "sign",
        { keyId: "k1", body: { message_hex: Buffer.from("probe").toString("hex") } },
      );
      assert.equal(live.ok, true);
    } finally {
      await server.stop();
    }
  }));

test("transport_tls: caller_id must match the peer certificate commonName", () =>
  withDir(async (dir) => {
    const { engine, callerKey, brokerKey, audit } = setupEngine(dir);
    const server = makeServer(engine, dir);
    await server.start();
    try {
      // The signed request names app-a but the TLS peer is app-b.
      const raw = await rawTls(server.port, canon.canonicalBytes(signPayload(callerKey)), {
        client_cert: "client-wrong-cn.pem",
        client_key: "client-wrong-cn.key",
      });
      assert.equal(raw.length, 0);
      // Even with the app-a certificate, a payload naming another caller is dropped.
      const spoofed = canon.canonicalBytes(signPayload(callerKey, { caller_id: "app-b" }));
      const answer = await rawTls(server.port, spoofed);
      assert.equal(answer.length, 0);
      assert.equal(audit.verify().length, 0);
      const live = await makeClient(makeTransport(server.port, brokerKey), brokerKey, callerKey).request(
        "sign",
        { keyId: "k1", body: { message_hex: Buffer.from("probe").toString("hex") } },
      );
      assert.equal(live.ok, true);
    } finally {
      await server.stop();
    }
  }));

test("transport_tls: malformed and oversized requests are dropped without an audit record", () =>
  withDir(async (dir) => {
    const { engine, callerKey, brokerKey, audit } = setupEngine(dir);
    const server = makeServer(engine, dir, { max_request_bytes: 256 });
    await server.start();
    try {
      const valid = canon.canonicalBytes(signPayload(callerKey));
      const cases = [
        "not json",
        JSON.stringify([]),
        JSON.stringify({ payload: "not-an-object" }),
        JSON.stringify({ payload: {} }),
        JSON.stringify({ payload: { caller_id: "" } }),
        JSON.stringify({ payload: { caller_id: 5 } }),
        JSON.stringify({ unrelated: true }),
      ];
      for (const bad of cases) {
        const answer = await rawTls(server.port, bad);
        assert.equal(answer.length, 0, bad.slice(0, 60));
      }
      assert.ok(valid.length > 256);
      const oversized = await rawTls(server.port, valid);
      assert.equal(oversized.length, 0);
      assert.equal(audit.verify().length, 0);
    } finally {
      await server.stop();
    }
  }));

test("transport_tls: revoked server and client certificates are refused", () =>
  withDir(async (dir) => {
    const { engine, callerKey, brokerKey, audit } = setupEngine(dir);
    const server = makeServer(engine, dir);
    await server.start();
    try {
      const revokedServer = makeClient(
        makeTransport(server.port, brokerKey, {
          revocation: policy({ crl_file: f("crl-revoked.pem") }),
        }),
        brokerKey,
        callerKey,
      );
      await assert.rejects(() => revokedServer.request("health", { keyId: "k1", body: {} }), assertTransportRefused);
    } finally {
      await server.stop();
    }
    const second = makeServer(engine, dir, {
      revocation: policy({ crl_file: f("crl-revoked-client.pem") }),
    });
    await second.start();
    try {
      const client = makeClient(makeTransport(second.port, brokerKey), brokerKey, callerKey);
      await assert.rejects(() => client.request("health", { keyId: "k1", body: {} }), assertTransportRefused);
      assert.equal(audit.verify().length, 0);
    } finally {
      await second.stop();
    }
  }));

test("transport_tls: bad peer certificates and TLS 1.2-only servers are refused", () =>
  withDir(async (dir) => {
    const { engine, callerKey, brokerKey } = setupEngine(dir);
    for (const [cert, key] of [
      ["server-wrong-san.pem", "server-wrong-san.key"],
      ["server-wrong-eku.pem", "server-wrong-eku.key"],
      ["server-expired.pem", "server-expired.key"],
    ]) {
      const server = makeServer(engine, dir, { certfile: f(cert), keyfile: f(key) });
      await server.start();
      try {
        const client = makeClient(makeTransport(server.port, brokerKey), brokerKey, callerKey);
        await assert.rejects(
          () => client.request("health", { keyId: "k1", body: {} }),
          assertTransportRefused,
          cert,
        );
      } finally {
        await server.stop();
      }
    }
    // TLS 1.2-only listener.
    const legacy = tls.createServer({
      cert: fs.readFileSync(f("server.pem")),
      key: fs.readFileSync(f("server.key")),
      minVersion: "TLSv1.2",
      maxVersion: "TLSv1.2",
    });
    await new Promise((resolve) => legacy.listen(0, "127.0.0.1", resolve));
    try {
      const client = makeClient(
        makeTransport(legacy.address().port, brokerKey),
        brokerKey,
        callerKey,
      );
      await assert.rejects(() => client.request("health", { keyId: "k1", body: {} }), assertTransportRefused);
    } finally {
      await new Promise((resolve) => legacy.close(resolve));
    }
  }));

test("transport_tls: bad broker response shapes are refused", () =>
  withDir(async (dir) => {
    const { callerKey, brokerKey } = setupEngine(dir);
    const respond = async (response, fn) => {
      const server = tls.createServer(
        {
          ca: fs.readFileSync(f("ca.pem")),
          cert: fs.readFileSync(f("server.pem")),
          key: fs.readFileSync(f("server.key")),
          minVersion: "TLSv1.3",
          maxVersion: "TLSv1.3",
          requestCert: true,
          rejectUnauthorized: true,
        },
        (socket) => {
          socket.on("error", () => undefined);
          let buffer = Buffer.alloc(0);
          socket.on("data", (chunk) => {
            buffer = Buffer.concat([buffer, chunk]);
            if (buffer.includes(0x0a)) {
              socket.end(response);
            }
          });
        },
      );
      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      try {
        const transport = makeTransport(server.address().port, brokerKey);
        await fn(transport);
      } finally {
        await new Promise((resolve) => server.close(resolve));
      }
    };
    await respond(Buffer.from("not json\n"), async (transport) => {
      await assert.rejects(() => transport.exchange({ x: 1 }), /broker response is not JSON/);
    });
    await respond(Buffer.from("[1,2]\n"), async (transport) => {
      await assert.rejects(() => transport.exchange({ x: 1 }), /broker response is not an object/);
    });
    await respond(Buffer.from(""), async (transport) => {
      await assert.rejects(() => transport.exchange({ x: 1 }), /broker returned no response/);
    });
    await respond(Buffer.from("a".repeat(BC.MAX_RESPONSE_BYTES + 1)), async (transport) => {
      await assert.rejects(() => transport.exchange({ x: 1 }), /broker response is too large/);
    });
  }));

test("transport_tls: async exchange enforces an absolute deadline against trickled bytes", async () => {
  const sockets = new Set();
  const intervals = new Set();
  const server = tls.createServer(
    {
      key: fs.readFileSync(f("server.key")),
      cert: fs.readFileSync(f("server.pem")),
      ca: fs.readFileSync(f("ca.pem")),
      requestCert: true,
      rejectUnauthorized: true,
    },
    (socket) => {
      sockets.add(socket);
      socket.on("error", () => undefined);
      let sent = 0;
      socket.write("x");
      const iv = setInterval(() => {
        if (sent >= 30 || socket.destroyed) {
          clearInterval(iv);
          intervals.delete(iv);
          return;
        }
        sent += 1;
        socket.write("x");
      }, 50);
      intervals.add(iv);
      socket.once("close", () => {
        clearInterval(iv);
        intervals.delete(iv);
      });
    },
  );
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const port = server.address().port;
  try {
    const cfg = {
      host: "127.0.0.1",
      port,
      server_name: "127.0.0.1",
      ca_file: f("ca.pem"),
      certfile: f("client.pem"),
      keyfile: f("client.key"),
      timeout: 0.5,
      max_response_bytes: 4096,
      stop_at_newline: true,
    };
    const started = Date.now();
    await assert.rejects(
      () => TC.tlsExchangeAsync(cfg, Buffer.from("x"), policy()),
      (error) => error instanceof TC.TlsChannelError && /deadline/.test(error.message),
    );
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 1200, `elapsed ${elapsed}ms`);
  } finally {
    for (const iv of intervals) clearInterval(iv);
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("transport_tls: client and server enforce deadlines", () =>
  withDir(async (dir) => {
    const { engine, callerKey, brokerKey } = setupEngine(dir);
    // Silent TLS server: handshake completes, nothing comes back.
    const silent = tls.createServer(
      {
        ca: fs.readFileSync(f("ca.pem")),
        cert: fs.readFileSync(f("server.pem")),
        key: fs.readFileSync(f("server.key")),
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
        requestCert: true,
        rejectUnauthorized: true,
      },
      (socket) => {
        socket.on("error", () => undefined);
        socket.on("data", () => undefined);
      },
    );
    await new Promise((resolve) => silent.listen(0, "127.0.0.1", resolve));
    try {
      const client = makeClient(
        makeTransport(silent.address().port, brokerKey, { timeout: 0.6 }),
        brokerKey,
        callerKey,
      );
      const started = Date.now();
      await assert.rejects(() => client.request("health", { keyId: "k1", body: {} }), /broker TLS transport failed/);
      assert.ok(Date.now() - started < 5000);
    } finally {
      await new Promise((resolve) => silent.close(resolve));
    }
    // Server request timeout: a client that sends nothing is cut off.
    const server = makeServer(engine, dir, { request_timeout: 0.5 });
    await server.start();
    try {
      const started = Date.now();
      const raw = await rawTls(server.port, "", { send: false, timeout_ms: 5000 });
      assert.ok(Date.now() - started < 4000);
      assert.equal(raw.length, 0);
      // A client that trickles one byte at a time cannot reset the deadline.
      const trickleStarted = Date.now();
      const trickled = await rawTls(server.port, "x", {
        trickle_ms: 50,
        timeout_ms: 2500,
      });
      assert.equal(trickled.length, 0);
      assert.ok(Date.now() - trickleStarted < 1500);
    } finally {
      await server.stop();
    }
  }));

test("transport_tls: hostile configuration values are refused", () =>
  withDir(async (dir) => {
    const { engine, brokerKey, callerKey } = setupEngine(dir);
    const init = {
      ca_file: f("ca.pem"),
      certfile: f("client.pem"),
      keyfile: f("client.key"),
      revocation: policy(),
    };
    const clientError = (host, port, overrides, pattern) =>
      assert.throws(
        () => new TT.BrokerTLSClientTransport(host, port, { ...init, ...overrides }),
        (error) => error instanceof TT.BrokerTLSConfigError && pattern.test(error.message),
      );
    clientError("bad\thost", 443, {}, /host must be a bounded string without control characters/);
    clientError("127.0.0.1", 0, {}, /port is out of range/);
    clientError("127.0.0.1", "443", {}, /port must be an integer/);
    clientError("127.0.0.1", 70000, {}, /port is out of range/);
    clientError("127.0.0.1", 443, { server_name: " bad" }, /server_name must be a bounded string/);
    clientError("127.0.0.1", 443, { ca_file: f("missing.pem") }, /ca_file must name an existing file/);
    clientError("127.0.0.1", 443, { certfile: f("missing.pem") }, /certfile must name an existing file/);
    clientError("127.0.0.1", 443, { keyfile: f("missing.pem") }, /keyfile must name an existing file/);
    clientError("127.0.0.1", 443, { timeout: 0 }, /timeout must be a positive finite number/);
    clientError("127.0.0.1", 443, { revocation: {} }, /TLS client revocation configuration failed/);
    clientError("127.0.0.1", 443, { revocation: undefined }, /TLS client revocation configuration failed/);
    clientError("127.0.0.1", 443, { keyfile: f("server.key") }, /TLS client configuration failed/);

    const serverInit = {
      certfile: f("server.pem"),
      keyfile: f("server.key"),
      client_ca_file: f("ca.pem"),
      revocation: policy(),
    };
    const configError = (serverEngine, host, port, overrides, pattern) =>
      assert.throws(
        () => new TT.BrokerTLSServer(serverEngine, host, port, { ...serverInit, ...overrides }),
        (error) =>
          (error instanceof TT.BrokerTLSConfigError || error instanceof BS.BrokerPolicyError) &&
          pattern.test(error.message),
      );
    configError({}, "127.0.0.1", 0, {}, /engine must be a BrokerEngine/);
    configError(engine, "bad\thost", 0, {}, /host must be a bounded string without control characters/);
    configError(engine, "127.0.0.1", -1, {}, /port is out of range/);
    configError(engine, "127.0.0.1", 70000, {}, /port is out of range/);
    configError(engine, "127.0.0.1", 0, { certfile: f("missing.pem") }, /certfile must name an existing file/);
    configError(engine, "127.0.0.1", 0, { keyfile: f("missing.pem") }, /keyfile must name an existing file/);
    configError(engine, "127.0.0.1", 0, { client_ca_file: f("missing.pem") }, /client_ca_file must name an existing file/);
    configError(engine, "127.0.0.1", 0, { max_request_bytes: 0 }, /max_request_bytes is out of range/);
    configError(engine, "127.0.0.1", 0, { max_request_bytes: BS.MAX_REQUEST_BYTES + 1 }, /max_request_bytes is out of range/);
    configError(engine, "127.0.0.1", 0, { request_timeout: 0 }, /request_timeout must be a positive finite number/);
    configError(engine, "127.0.0.1", 0, { max_connections: 0 }, /max_connections is out of range/);
    configError(engine, "127.0.0.1", 0, { max_connections: 129 }, /max_connections is out of range/);
    configError(engine, "127.0.0.1", 0, { revocation: {} }, /TLS server revocation configuration failed/);
    configError(engine, "127.0.0.1", 0, { revocation: undefined }, /TLS server revocation configuration failed/);
    // A key that does not match the server certificate.
    configError(engine, "127.0.0.1", 0, { keyfile: f("client.key") }, /TLS server configuration failed/);
    if (process.platform !== "win32") {
      const looseKey = path.join(dir, "loose-server.key");
      fs.copyFileSync(f("server.key"), looseKey);
      fs.chmodSync(looseKey, 0o644);
      configError(engine, "127.0.0.1", 0, { keyfile: looseKey }, /keyfile must be owner-only/);
      const caLink = path.join(dir, "ca-link.pem");
      fs.symlinkSync(f("ca.pem"), caLink);
      clientError("127.0.0.1", 443, { ca_file: caLink }, /ca_file must name an existing file/);
      const keyLink = path.join(dir, "key-link.pem");
      fs.symlinkSync(f("client.key"), keyLink);
      clientError("127.0.0.1", 443, { keyfile: keyLink }, /keyfile must name an existing file/);
      const certLink = path.join(dir, "cert-link.pem");
      fs.symlinkSync(f("server.pem"), certLink);
      configError(engine, "127.0.0.1", 0, { certfile: certLink }, /certfile must name an existing file/);
    }
    void brokerKey;
    void callerKey;
  }));

test("transport_tls: releases max_connections slots after completed, failed and timed-out connections", () =>
  withDir(async (dir) => {
    const { engine, callerKey, brokerKey } = setupEngine(dir);
    const server = makeServer(engine, dir, { max_connections: 1, request_timeout: 0.3 });
    await server.start();
    try {
      const ok = await rawTls(
        server.port,
        canon.canonicalBytes(signPayload(callerKey, { nonce: "cd".repeat(32) })),
        { timeout_ms: 4000 },
      );
      assert.equal(JSON.parse(ok.toString("utf8").trim()).payload.ok, true);
      const bad = await rawTls(server.port, "not json", { timeout_ms: 3000 });
      assert.equal(bad.length, 0);
      const idle = await rawTls(server.port, "", { send: false, timeout_ms: 2000 });
      assert.equal(idle.length, 0);
      const client = makeClient(makeTransport(server.port, brokerKey), brokerKey, callerKey);
      const response = await client.request("sign", {
        keyId: "k1",
        body: { message_hex: Buffer.from("slot-release").toString("hex") },
      });
      assert.equal(response.ok, true);
    } finally {
      await server.stop();
    }
  }));

test("transport_tls: refused connections do not free max_connections slots", () =>
  withDir(async (dir) => {
    const { engine } = setupEngine(dir);
    const server = makeServer(engine, dir, { max_connections: 1, request_timeout: 2.0 });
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

test("transport_tls: server pins TLS 1.3 and refuses session resumption", () =>
  withDir(async (dir) => {
    const { engine } = setupEngine(dir);
    const server = makeServer(engine, dir);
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
      assert.ok(first.session && first.session.length > 0, "TLS 1.3 session blob expected");
      const second = await connect(first.session);
      assert.equal(second.protocol, "TLSv1.3");
      assert.equal(second.reused, false);
    } finally {
      await server.stop();
    }
  }));
