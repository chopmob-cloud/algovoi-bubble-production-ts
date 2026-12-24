// Standalone OCSP HTTP responder used by the TypeScript revocation tests.
// Runs in its own process so synchronous (child-process) OCSP checks can talk
// to a live socket while the test process is blocked in spawnSync.
//
// argv: [mode, bodyPathOrHex, status]
//   mode "http": serve body with Content-Type application/ocsp-response
//   mode "raw":  write the hex-decoded bytes to the socket and close
import * as fs from "node:fs";
import * as http from "node:http";
import * as net from "node:net";

const mode = process.argv[2] ?? "http";
const source = process.argv[3] ?? "";
const status = Number(process.argv[4] ?? "200");
let body = Buffer.alloc(0);
if (mode !== "hang") {
  if (source.startsWith("hex:")) body = Buffer.from(source.slice(4), "hex");
  else body = fs.readFileSync(source);
}

if (mode === "hang") {
  // Accept the connection, read the request and never answer: used to prove
  // exchange deadlines bound a slow OCSP responder.
  const server = net.createServer((socket) => {
    socket.on("data", () => undefined);
    socket.on("error", () => undefined);
  });
  server.listen(0, "127.0.0.1", () => {
    process.stdout.write(`PORT ${server.address().port}\n`);
  });
} else if (mode === "raw") {
  const server = net.createServer((socket) => {
    socket.on("error", () => undefined);
    socket.once("data", () => socket.end(body));
  });
  server.listen(0, "127.0.0.1", () => {
    process.stdout.write(`PORT ${server.address().port}\n`);
  });
} else {
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      res.writeHead(status, {
        "Content-Type": "application/ocsp-response",
        "Content-Length": body.length,
        Connection: "close",
      });
      res.end(body);
    });
  });
  server.listen(0, "127.0.0.1", () => {
    process.stdout.write(`PORT ${server.address().port}\n`);
  });
}
process.on("SIGTERM", () => process.exit(0));
// Self-exit backstop: a parent that dies without SIGTERM must not leave a hung
// responder or socket behind. unref() keeps it from holding the process open.
const backstop = setTimeout(() => process.exit(0), 60_000);
backstop.unref();
