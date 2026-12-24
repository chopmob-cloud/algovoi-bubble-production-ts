// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import * as http from "node:http";
import * as net from "node:net";

import { ProductionMetrics } from "../dist/production_metrics.js";
import { MetricsHTTPServer, MAX_CONNECTIONS, MAX_PATH } from "../dist/metrics_http.js";

function request(port, method, path) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port, method, path, agent: false },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          }),
        );
      },
    );
    req.on("error", reject);
    req.end();
  });
}

test("metrics_http: serves only GET/HEAD /metrics and refuses the rest", async () => {
  const metrics = new ProductionMetrics();
  metrics.inc("broker_refusals_total", 2, { reason: "bad_auth" });
  metrics.setValue("clock_skew_seconds", 1.5);
  const server = new MetricsHTTPServer(metrics, "127.0.0.1", 0);
  await server.start();
  try {
    const [host, port] = server.address;
    assert.equal(host, "127.0.0.1");
    assert.ok(port > 0);

    const ok = await request(port, "GET", "/metrics");
    assert.equal(ok.status, 200);
    assert.equal(ok.headers["content-type"], "text/plain; version=0.0.4; charset=utf-8");
    assert.equal(ok.headers["cache-control"], "no-store");
    assert.equal(ok.headers.server, "bubble-metrics");
    assert.equal(ok.body, metrics.renderPrometheus());

    const head = await request(port, "HEAD", "/metrics");
    assert.equal(head.status, 200);
    assert.equal(head.body, "");
    assert.equal(head.headers["content-length"], String(Buffer.byteLength(ok.body)));

    for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
      const refused = await request(port, method, "/metrics");
      assert.equal(refused.status, 405, method);
      assert.equal(refused.headers.allow, "GET, HEAD", method);
      assert.equal(refused.body, "method not allowed\n", method);
    }
    const options = await request(port, "OPTIONS", "/metrics");
    assert.equal(options.status, 501);

    for (const badPath of ["/", "/metrics?x=1", "/metrics/extra", "/" + "a".repeat(MAX_PATH)]) {
      const missing = await request(port, "GET", badPath);
      assert.equal(missing.status, 404, badPath);
      assert.equal(missing.body, "not found\n", badPath);
    }
    // MAX_PATH + 1 (129 chars) is over the limit as well.
    const longPath = await request(port, "GET", "/" + "a".repeat(MAX_PATH + 5));
    assert.equal(longPath.status, 404);
    assert.equal(longPath.body, "not found\n");

    // connection cap accepts again after stop/start cycle
    await server.stop();
    const again = new MetricsHTTPServer(metrics, "127.0.0.1", 0, { max_connections: MAX_CONNECTIONS });
    try {
      await again.start();
      assert.equal((await request(again.address[1], "GET", "/metrics")).status, 200);
    } finally {
      await again.stop();
    }
    // restart the same server object after stop
    await server.start();
    assert.equal((await request(server.address[1], "GET", "/metrics")).status, 200);
    assert.throws(() => server.start(), /already started/);
    await server.stop();
    await server.stop();
  } finally {
    await server.stop();
  }
});

test("metrics_http: bounds concurrent connections", async () => {
  const server = new MetricsHTTPServer(new ProductionMetrics(), "127.0.0.1", 0, {
    max_connections: 1,
  });
  await server.start();
  try {
    const port = server.address[1];
    const first = net.connect({ host: "127.0.0.1", port });
    first.on("error", () => undefined);
    await new Promise((resolve, reject) => {
      first.once("connect", resolve);
      first.once("error", reject);
    });
    await new Promise((resolve) => setTimeout(resolve, 50));
    const second = net.connect({ host: "127.0.0.1", port });
    second.on("error", () => undefined);
    const closed = await new Promise((resolve) => {
      second.once("close", () => resolve(true));
      const timer = setTimeout(() => resolve(false), 1000);
      timer.unref();
    });
    assert.equal(closed, true);
    assert.equal(first.destroyed, false);
    first.destroy();
  } finally {
    await server.stop();
  }
});

test("metrics_http: constructor validation matches Python messages", () => {
  const metrics = new ProductionMetrics();
  assert.throws(() => new MetricsHTTPServer({}), /metrics must be ProductionMetrics/);
  assert.throws(() => new MetricsHTTPServer(metrics, ""), /host must be a non-empty string/);
  assert.throws(() => new MetricsHTTPServer(metrics, "127.0.0.1", 70000), /port must be 0..65535/);
  assert.throws(() => new MetricsHTTPServer(metrics, "127.0.0.1", -1), /port must be 0..65535/);
  assert.throws(() => new MetricsHTTPServer(metrics, "127.0.0.1", 1.5), /port must be 0..65535/);
  assert.throws(
    () => new MetricsHTTPServer(metrics, "127.0.0.1", 0, { max_connections: 0 }),
    /max_connections must be a positive int/,
  );
  assert.throws(
    () => new MetricsHTTPServer(metrics, "127.0.0.1", 0, { max_connections: 2.5 }),
    /max_connections must be a positive int/,
  );
});
