// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as http from "node:http";
import * as net from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import * as TR from "../dist/tls_revocation.js";
import * as TD from "../dist/tls_der.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TLS = path.join(HERE, "fixtures", "tls");
const RESPONDER = path.join(HERE, "helpers", "ocsp_responder.mjs");
const manifest = JSON.parse(fs.readFileSync(path.join(TLS, "manifest.json"), "utf8"));
const CLOCK = () => new Date(manifest.generated_at_epoch * 1000);
const f = (name) => path.join(TLS, name);
const certDer = (name) => new Uint8Array(fs.readFileSync(f(name)));

function withDir(fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "algovoi-tlsrev-"));
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(() => rmSync(dir, { recursive: true, force: true }));
}

function policy(crlName, opts = {}) {
  return new TR.TLSRevocationPolicy({
    crl_file: f(crlName),
    issuer_cert_file: opts.issuer_cert_file ?? f("ca.pem"),
    ocsp_url: opts.ocsp_url ?? null,
    ocsp_timeout: opts.ocsp_timeout ?? 2.0,
    max_ocsp_response_bytes: opts.max_ocsp_response_bytes,
    clock: opts.clock ?? CLOCK,
  });
}

// The responder runs in its own process: the synchronous OCSP path blocks this
// process in spawnSync, so an in-process HTTP server could never answer it.
function startResponder(source, status = 200, mode = "http") {
  const child = spawn(
    process.execPath,
    [RESPONDER, mode, source, String(status)],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  return new Promise((resolve, reject) => {
    let buffer = "";
    child.stdout.on("data", (chunk) => {
      buffer += chunk.toString();
      const match = /PORT (\d+)/.exec(buffer);
      if (match) {
        resolve({
          url: `http://127.0.0.1:${match[1]}/ocsp`,
          stop: () =>
            new Promise((done) => {
              child.once("exit", done);
              child.kill();
            }),
        });
      }
    });
    child.once("exit", (code) => reject(new Error(`responder exited ${code}`)));
  });
}

async function withResponder(source, fn, { status = 200, mode = "http" } = {}) {
  const responder = await startResponder(source, status, mode);
  try {
    return await fn(responder.url);
  } finally {
    await responder.stop();
  }
}

test("tls revocation: policy construction refuses bad configuration", () =>
  withDir((dir) => {
    const missing = path.join(dir, "nope.pem");
    const junk = path.join(dir, "junk.pem");
    fs.writeFileSync(junk, "not a certificate");
    const crl = f("crl-good.pem");
    const expect = (init, pattern) =>
      assert.throws(() => new TR.TLSRevocationPolicy(init), (error) =>
        error instanceof TR.TLSRevocationError && pattern.test(error.message),
      );
    expect({ crl_file: missing, issuer_cert_file: f("ca.pem") }, /crl_file must name an existing file/);
    expect({ crl_file: dir, issuer_cert_file: f("ca.pem") }, /crl_file must name an existing file/);
    expect({ crl_file: "", issuer_cert_file: f("ca.pem") }, /crl_file must name an existing file/);
    expect({ crl_file: crl, issuer_cert_file: missing }, /issuer_cert_file must name an existing file/);
    expect({ crl_file: crl, issuer_cert_file: junk }, /issuer certificate file is invalid/);
    expect({ crl_file: crl, issuer_cert_file: f("server.key") }, /issuer certificate file is invalid/);
    expect({ crl_file: crl, issuer_cert_file: f("ca.pem"), ocsp_url: "ftp://x" }, /bounded HTTP\(S\) URL/);
    expect({ crl_file: crl, issuer_cert_file: f("ca.pem"), ocsp_url: "http://" }, /bounded HTTP\(S\) URL/);
    expect({ crl_file: crl, issuer_cert_file: f("ca.pem"), ocsp_url: "http://h/a b" }, /bounded HTTP\(S\) URL/);
    expect(
      { crl_file: crl, issuer_cert_file: f("ca.pem"), ocsp_url: "http://user:pw@127.0.0.1/x" },
      /must not contain credentials/,
    );
    expect({ crl_file: crl, issuer_cert_file: f("ca.pem"), ocsp_timeout: 0 }, /positive finite number/);
    expect({ crl_file: crl, issuer_cert_file: f("ca.pem"), ocsp_timeout: "2" }, /positive finite number/);
    expect({ crl_file: crl, issuer_cert_file: f("ca.pem"), max_ocsp_response_bytes: 0 }, /out of range/);
    expect({ crl_file: crl, issuer_cert_file: f("ca.pem"), max_ocsp_response_bytes: 65537 }, /out of range/);
    expect({ crl_file: crl, issuer_cert_file: f("ca.pem"), clock: "now" }, /clock must be callable/);
  }));

test("tls revocation: DER and PEM issuer files both load", () =>
  withDir((dir) => {
    const derPolicy = new TR.TLSRevocationPolicy({
      crl_file: f("crl-good.pem"),
      issuer_cert_file: f("ca.der"),
      clock: CLOCK,
    });
    derPolicy.checkPeerCertificate(certDer("server.der"));
    const bundle = path.join(dir, "bundle.pem");
    fs.writeFileSync(bundle, fs.readFileSync(f("rogue-ca.pem"), "utf8") + fs.readFileSync(f("ca.pem"), "utf8"));
    const bundlePolicy = new TR.TLSRevocationPolicy({
      crl_file: f("crl-good.pem"),
      issuer_cert_file: bundle,
      clock: CLOCK,
    });
    bundlePolicy.checkPeerCertificate(certDer("server.der"));
  }));

test("tls revocation: for_ca_file reads the sibling crl", () =>
  withDir((dir) => {
    const caCopy = path.join(dir, "ca.pem");
    fs.writeFileSync(caCopy, fs.readFileSync(f("ca.pem")));
    assert.throws(
      () => TR.TLSRevocationPolicy.forCaFile(caCopy, { clock: CLOCK }),
      /crl_file must name an existing file/,
    );
    fs.writeFileSync(`${caCopy}.crl`, fs.readFileSync(f("crl-good.pem")));
    const policy = TR.TLSRevocationPolicy.forCaFile(caCopy, { clock: CLOCK });
    policy.checkPeerCertificate(certDer("server.der"));
  }));

test("tls revocation: certificate input validation", () => {
  const p = policy("crl-good.pem");
  const expect = (value, pattern) =>
    assert.throws(() => p.checkPeerCertificate(value), (error) =>
      error instanceof TR.TLSRevocationError && pattern.test(error.message),
    );
  expect(null, /peer certificate is missing or too large/);
  expect(undefined, /peer certificate is missing or too large/);
  expect(new Uint8Array(0), /peer certificate is missing or too large/);
  expect(new Uint8Array(TR.MAX_CERT_BYTES + 1), /peer certificate is missing or too large/);
  expect(new Uint8Array([1, 2, 3, 4]), /peer certificate is malformed/);
  expect("not bytes", /peer certificate is missing or too large/);
  assert.throws(
    () => p.checkPeerCertificate(certDer("server.der"), { timeout: 0 }),
    /revocation deadline must be positive and finite/,
  );
});

test("tls revocation: good CRL passes and revoked certificate is refused", () => {
  policy("crl-good.pem").checkPeerCertificate(certDer("server.der"));
  assert.throws(
    () => policy("crl-revoked.pem").checkPeerCertificate(certDer("server.der")),
    /peer certificate is revoked/,
  );
  policy("crl-revoked.pem").checkPeerCertificate(certDer("client.der"));
});

test("tls revocation: CRL freshness, issuer and signature failures are refused", () => {
  const expect = (crl, pattern) =>
    assert.throws(
      () => policy(crl).checkPeerCertificate(certDer("server.der")),
      (error) => error instanceof TR.TLSRevocationError && pattern.test(error.message),
    );
  expect("crl-stale.pem", /^CRL is stale$/);
  expect("crl-future.pem", /^CRL is not yet valid$/);
  expect("crl-wrong-issuer.pem", /CRL issuer does not match peer certificate/);
  expect("crl-bad-sig.pem", /CRL signature or issuer is invalid/);
});

test("tls revocation: CRL file and issuer failures are refused", () =>
  withDir((dir) => {
    const garbage = path.join(dir, "garbage.pem");
    fs.writeFileSync(garbage, "definitely not a CRL");
    assert.throws(
      () =>
        new TR.TLSRevocationPolicy({
          crl_file: garbage,
          issuer_cert_file: f("ca.pem"),
          clock: CLOCK,
        }).checkPeerCertificate(certDer("server.der")),
      /CRL is malformed/,
    );
    const wrongIssuer = new TR.TLSRevocationPolicy({
      crl_file: f("crl-good.pem"),
      issuer_cert_file: f("rogue-ca.pem"),
      clock: CLOCK,
    });
    assert.throws(
      () => wrongIssuer.checkPeerCertificate(certDer("server.der")),
      /no trusted issuer for peer certificate/,
    );
    const badClock = new TR.TLSRevocationPolicy({
      crl_file: f("crl-good.pem"),
      issuer_cert_file: f("ca.pem"),
      clock: () => "not a date",
    });
    assert.throws(
      () => badClock.checkPeerCertificate(certDer("server.der")),
      /clock returned a non-datetime value/,
    );
    const invalidDate = new TR.TLSRevocationPolicy({
      crl_file: f("crl-good.pem"),
      issuer_cert_file: f("ca.pem"),
      clock: () => new Date(NaN),
    });
    assert.throws(
      () => invalidDate.checkPeerCertificate(certDer("server.der")),
      /clock returned a non-datetime value/,
    );
  }));

test("tls der: impossible calendar dates are refused", () => {
  const bytes = Buffer.from("20260231000000Z", "latin1");
  const node = {
    tag: 0x18,
    start: 0,
    headerLen: 0,
    contentStart: 0,
    contentLen: bytes.length,
    end: bytes.length,
  };
  assert.throws(() => TD.parseTime(bytes, node), /time out of range/);
});

test("tls revocation: OCSP request matches the Python request bytes", () => {
  const ca = TR.parseCertificate(certDer("ca.der"));
  const server = TR.parseCertificate(certDer("server.der"));
  const request = TR.buildOcspRequest(server, ca);
  assert.equal(
    Buffer.from(request).toString("hex"),
    manifest.ocsp_request_der_hex,
  );
});

test("tls revocation: good OCSP response passes sync and async", async () => {
  await withResponder(f("ocsp-good.der"), async (url) => {
    const p = policy("crl-good.pem", { ocsp_url: url });
    p.checkPeerCertificate(certDer("server.der"));
    await p.checkPeerCertificateAsync(certDer("server.der"));
  });
});

test("tls revocation: OCSP status responses are enforced", async () => {
  const cases = [
    ["ocsp-revoked.der", /peer certificate is revoked/],
    ["ocsp-unknown.der", /OCSP certificate status is unknown/],
    ["ocsp-stale.der", /^OCSP response is stale$/],
    ["ocsp-future.der", /^OCSP response is not yet valid$/],
    ["ocsp-wrong-serial.der", /OCSP response serial does not match/],
    ["ocsp-bad-sig.der", /OCSP responder signature is invalid/],
    ["ocsp-unsuccessful.der", /OCSP response is not successful/],
  ];
  for (const [name, pattern] of cases) {
    await withResponder(f(name), async (url) => {
      const p = policy("crl-good.pem", { ocsp_url: url });
      assert.throws(
        () => p.checkPeerCertificate(certDer("server.der")),
        (error) => error instanceof TR.TLSRevocationError && pattern.test(error.message),
        name,
      );
      await assert.rejects(
        () => p.checkPeerCertificateAsync(certDer("server.der")),
        (error) => error instanceof TR.TLSRevocationError && pattern.test(error.message),
        name,
      );
    });
  }
});

test("tls revocation: OCSP HTTP failures are refused", async () => {
  await withResponder("hex:6e6f7420646572", async (url) => {
    assert.throws(
      () => policy("crl-good.pem", { ocsp_url: url }).checkPeerCertificate(certDer("server.der")),
      /OCSP response is malformed/,
    );
  });
  await withResponder(f("ocsp-good.der"), async (url) => {
    assert.throws(
      () => policy("crl-good.pem", { ocsp_url: url }).checkPeerCertificate(certDer("server.der")),
      /OCSP HTTP status is not 200/,
    );
  }, { status: 500 });
  await withResponder("hex:", async (url) => {
    assert.throws(
      () => policy("crl-good.pem", { ocsp_url: url }).checkPeerCertificate(certDer("server.der")),
      /OCSP response is empty or too large/,
    );
  });
  await withResponder(f("ocsp-good.der"), async (url) => {
    assert.throws(
      () =>
        policy("crl-good.pem", { ocsp_url: url, max_ocsp_response_bytes: 16 }).checkPeerCertificate(
          certDer("server.der"),
        ),
      /OCSP response is empty or too large/,
    );
  });
  await withResponder(
    `hex:${Buffer.from("HTTP/1.1 200 OK\r\n").toString("hex")}`,
    async (url) => {
      assert.throws(
        () => policy("crl-good.pem", { ocsp_url: url }).checkPeerCertificate(certDer("server.der")),
        /OCSP HTTP response is malformed/,
      );
    },
    { mode: "raw" },
  );
  // A closed port fails the request outright.
  const closed = net.createServer();
  await new Promise((resolve) => closed.listen(0, "127.0.0.1", resolve));
  const port = closed.address().port;
  await new Promise((resolve) => closed.close(resolve));
  assert.throws(
    () =>
      policy("crl-good.pem", { ocsp_url: `http://127.0.0.1:${port}/ocsp` }).checkPeerCertificate(
        certDer("server.der"),
      ),
    /OCSP request failed/,
  );
});

test("tls revocation: OCSP timeout covers a stalled TLS handshake", async () => {
  const sockets = new Set();
  const stalled = net.createServer((socket) => {
    socket.on("error", () => undefined);
    sockets.add(socket);
  });
  await new Promise((resolve) => stalled.listen(0, "127.0.0.1", resolve));
  const port = stalled.address().port;
  try {
    const started = Date.now();
    const call = TR.httpPostOcsp(`https://127.0.0.1:${port}/ocsp`, new Uint8Array([1, 2, 3]), 0.3, 16384);
    call.catch(() => undefined);
    const deadline = new Promise((_, reject) => {
      setTimeout(() => reject(new Error("OCSP timeout not enforced")), 1500);
    });
    await assert.rejects(
      () => Promise.race([call, deadline]),
      (error) => error instanceof TR.TLSRevocationError && /OCSP request failed/.test(error.message),
    );
    const elapsed = Date.now() - started;
    assert.ok(elapsed >= 200 && elapsed < 1500, `elapsed ${elapsed}ms`);
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => stalled.close(resolve));
  }
});

test("tls revocation: OCSP budget honours the caller deadline", async () => {
  const sockets = new Set();
  const stalled = net.createServer((socket) => {
    socket.on("error", () => undefined);
    sockets.add(socket);
  });
  await new Promise((resolve) => stalled.listen(0, "127.0.0.1", resolve));
  const port = stalled.address().port;
  try {
    const p = policy("crl-good.pem", {
      ocsp_url: `http://127.0.0.1:${port}/ocsp`,
      ocsp_timeout: 5.0,
    });
    const started = Date.now();
    assert.throws(
      () => p.checkPeerCertificate(certDer("server.der"), { timeout: 0.3 }),
      /OCSP request failed/,
    );
    const elapsed = Date.now() - started;
    assert.ok(elapsed >= 150, `elapsed ${elapsed}ms`);
    assert.ok(elapsed < 1500, `elapsed ${elapsed}ms`);
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => stalled.close(resolve));
  }
});

test("tls revocation: OCSP HTTP accepts IPv6 literal URLs", async (t) => {
  const sockets = new Set();
  const responseBody = fs.readFileSync(f("ocsp-good.der"));
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("error", () => undefined);
    socket.once("data", () => {
      const head = Buffer.from(
        `HTTP/1.1 200 OK\r\nContent-Length: ${responseBody.length}\r\nConnection: close\r\n\r\n`,
      );
      socket.end(Buffer.concat([head, responseBody]));
    });
  });
  try {
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "::1", resolve);
    });
  } catch (error) {
    if (["EADDRNOTAVAIL", "EAFNOSUPPORT"].includes(error.code)) {
      t.skip("IPv6 loopback is unavailable");
      return;
    }
    throw error;
  }
  const port = server.address().port;
  try {
    const raw = await TR.httpPostOcsp(
      `http://[::1]:${port}/ocsp`,
      new Uint8Array([1, 2, 3]),
      2,
      16384,
    );
    assert.deepEqual(raw, new Uint8Array(responseBody));
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("tls revocation: OCSP HTTP decodes chunked responses", async () => {
  const sockets = new Set();
  const responseBody = fs.readFileSync(f("ocsp-good.der"));
  const chunked = Buffer.concat([
    Buffer.from(`${responseBody.length.toString(16)}\r\n`, "latin1"),
    responseBody,
    Buffer.from("\r\n0\r\n\r\n", "latin1"),
  ]);
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("error", () => undefined);
    socket.once("data", () => {
      const head = Buffer.from(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
      );
      socket.end(Buffer.concat([head, chunked]));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  try {
    const raw = await TR.httpPostOcsp(
      `http://127.0.0.1:${port}/ocsp`,
      new Uint8Array([1, 2, 3]),
      2,
      16384,
    );
    assert.deepEqual(raw, new Uint8Array(responseBody));
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("tls revocation: OCSP failure never falls back to a good CRL", async () => {
  await withResponder(f("ocsp-revoked.der"), async (url) => {
    const p = policy("crl-good.pem", { ocsp_url: url });
    assert.throws(
      () => p.checkPeerCertificate(certDer("server.der")),
      /peer certificate is revoked/,
    );
  });
});
