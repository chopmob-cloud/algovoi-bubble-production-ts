// SPDX-License-Identifier: Apache-2.0
// Port of metrics_http.py (algovoi-bubble-production 0.1.0).
//
// Read-only bounded Prometheus metrics HTTP endpoint. Serves only
// GET /metrics on an operator-supplied address and bounds concurrent
// connections. Node's http server builds the status line and framing;
// the Python reference uses http.server.ThreadingHTTPServer.

import * as http from "node:http";
import type { AddressInfo, Socket } from "node:net";
import { ProductionMetrics } from "./production_metrics.js";

export const MAX_PATH = 128;
export const MAX_CONNECTIONS = 64;
export const SOCKET_TIMEOUT = 5.0;

export interface MetricsHTTPServerOptions {
  max_connections?: number;
}

export class MetricsHTTPServer {
  readonly #metrics: ProductionMetrics;
  readonly #host: string;
  readonly #port: number;
  readonly #server: http.Server;
  readonly #sockets = new Set<Socket>();
  #started = false;

  constructor(
    metrics: ProductionMetrics,
    host = "127.0.0.1",
    port = 0,
    options: MetricsHTTPServerOptions = {},
  ) {
    if (!(metrics instanceof ProductionMetrics)) {
      throw new Error("metrics must be ProductionMetrics");
    }
    if (typeof host !== "string" || host.length === 0) {
      throw new Error("host must be a non-empty string");
    }
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw new Error("port must be 0..65535");
    }
    const maxConnections = options.max_connections ?? MAX_CONNECTIONS;
    if (!Number.isInteger(maxConnections) || maxConnections < 1) {
      throw new Error("max_connections must be a positive int");
    }
    this.#metrics = metrics;
    this.#host = host;
    this.#port = port;
    this.#server = http.createServer((req, res) => this.#handle(req, res));
    this.#server.on("connection", (socket: Socket) => {
      if (this.#sockets.size >= maxConnections) {
        socket.destroy();
        return;
      }
      this.#sockets.add(socket);
      socket.setTimeout(SOCKET_TIMEOUT * 1000, () => socket.destroy());
      socket.on("close", () => this.#sockets.delete(socket));
    });
    this.#server.on("clientError", (_error, socket) => {
      socket.destroy();
    });
  }

  get address(): [string, number] {
    const info = this.#server.address() as AddressInfo | null;
    if (info === null) {
      throw new Error("metrics server is not listening");
    }
    return [info.address, info.port];
  }

  start(): Promise<void> {
    if (this.#started) {
      throw new Error("metrics server already started");
    }
    return new Promise((resolve, reject) => {
      const onError = (error: Error) => {
        this.#server.off("listening", onListening);
        reject(error);
      };
      const onListening = () => {
        this.#server.off("error", onError);
        this.#started = true;
        resolve();
      };
      this.#server.once("error", onError);
      this.#server.once("listening", onListening);
      this.#server.listen(this.#port, this.#host);
    });
  }

  stop(): Promise<void> {
    if (!this.#started) return Promise.resolve();
    this.#started = false;
    for (const socket of this.#sockets) {
      socket.destroy();
    }
    this.#sockets.clear();
    return new Promise((resolve) => {
      this.#server.close(() => resolve());
    });
  }

  #send(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    code: number,
    body: Buffer,
    contentType: string,
    allow = false,
  ): void {
    const headers: Record<string, string> = {
      "Content-Type": contentType,
      "Content-Length": String(body.length),
      "Cache-Control": "no-store",
      Server: "bubble-metrics",
    };
    if (allow) headers.Allow = "GET, HEAD";
    res.writeHead(code, headers);
    if (req.method === "HEAD") {
      res.end();
    } else {
      res.end(body);
    }
  }

  #handle(req: http.IncomingMessage, res: http.ServerResponse): void {
    const method = req.method ?? "GET";
    const requestPath = req.url ?? "/";
    const textPlain = "text/plain; charset=utf-8";
    if (method === "GET" || method === "HEAD") {
      if (requestPath.length > MAX_PATH || requestPath !== "/metrics") {
        this.#send(req, res, 404, Buffer.from("not found\n", "utf8"), textPlain);
        return;
      }
      const body = Buffer.from(this.#metrics.renderPrometheus(), "utf8");
      this.#send(req, res, 200, body, "text/plain; version=0.0.4; charset=utf-8");
      return;
    }
    if (method === "POST" || method === "PUT" || method === "DELETE" || method === "PATCH") {
      this.#send(
        req,
        res,
        405,
        Buffer.from("method not allowed\n", "utf8"),
        textPlain,
        true,
      );
      return;
    }
    this.#send(req, res, 501, Buffer.from("unsupported method\n", "utf8"), textPlain);
  }
}
