// Child-process test servers for the witness transport tests.
//
// The TypeScript WitnessClient is synchronous (its TLS exchange runs an
// internal helper process), so any peer it talks to must live in another
// process or the parent would deadlock in spawnSync.
//
// The job JSON is the first line of stdin (argv would overflow for 32 KiB
// responses):
//   {mode: "witness", dir, witness_path, seeds:{classical,pqc}, port, certfile,
//    keyfile, client_ca_file, allowed_callers, stream_grants, revocation,
//    max_request_bytes?, request_timeout?, max_connections?}
//   {mode: "oneshot", response_hex, certfile, keyfile, require_client,
//    ca_file?, min_version?, max_version?, silent_ms?}
// Further stdin lines are commands (STOP) for witness servers.
// Prints one line of JSON: {port, public?} once listening.
import * as fs from "node:fs";
import * as tls from "node:tls";
import { hexToBytes } from "../../dist/core/bytes.js";
import { HybridKeyPair } from "../../dist/production_common.js";
import { Witness } from "../../dist/witness.js";
import { WitnessTLSServer } from "../../dist/witness_service.js";
import { TLSRevocationPolicy } from "../../dist/tls_revocation.js";

// The job JSON arrives as the first line of stdin (argv would overflow for
// 32 KiB responses). For witness servers, further stdin lines are commands.
function readFirstLine() {
  return new Promise((resolve) => {
    let buffer = "";
    const onData = (chunk) => {
      buffer += chunk.toString();
      const newline = buffer.indexOf("\n");
      if (newline >= 0) {
        process.stdin.off("data", onData);
        resolve(buffer.slice(0, newline));
      }
    };
    process.stdin.on("data", onData);
  });
}

function buildPolicy(config) {
  if (config === undefined || config === null) return undefined;
  return new TLSRevocationPolicy({
    crl_file: config.crl_file,
    issuer_cert_file: config.issuer_cert_file,
    ocsp_url: config.ocsp_url ?? null,
    ocsp_timeout: config.ocsp_timeout ?? 2.0,
    max_ocsp_response_bytes: config.max_ocsp_response_bytes,
    clock:
      typeof config.clock_ms === "number"
        ? () => new Date(config.clock_ms)
        : undefined,
  });
}

async function main() {
  const job = JSON.parse(await readFirstLine());
  if (job.mode === "witness") {
    const keypair = HybridKeyPair.fromPrivateSeeds(
      hexToBytes(job.seeds.classical),
      hexToBytes(job.seeds.pqc),
    );
    const witness = new Witness(keypair, job.witness_path, {
      host: job.host ?? "witness.test",
      broker_host: job.broker_host ?? "broker.test",
    });
    const server = new WitnessTLSServer(witness, "127.0.0.1", job.port ?? 0, {
      certfile: job.certfile,
      keyfile: job.keyfile,
      client_ca_file: job.client_ca_file,
      allowed_callers: job.allowed_callers,
      stream_grants: job.stream_grants,
      max_request_bytes: job.max_request_bytes,
      request_timeout: job.request_timeout,
      max_connections: job.max_connections,
      revocation: buildPolicy(job.revocation),
    });
    await server.start();
    process.stdout.write(
      JSON.stringify({ port: server.port, public: keypair.public.toDict() }) + "\n",
    );
    let stopping = false;
    const shutdown = async (code) => {
      if (stopping) return;
      stopping = true;
      const backstop = setTimeout(() => process.exit(code), 5000);
      backstop.unref();
      try {
        await server.stop();
        clearTimeout(backstop);
        process.exit(code);
      } catch {
        clearTimeout(backstop);
        process.exit(1);
      }
    };
    process.on("SIGTERM", () => {
      void shutdown(0);
    });
    process.stdin.resume();
    process.stdin.on("data", (chunk) => {
      if (chunk.toString().includes("STOP")) void shutdown(0);
    });
    process.stdin.on("end", () => {
      void shutdown(0);
    });
    return;
  }
  if (job.mode === "oneshot") {
    const options = {
      cert: fs.readFileSync(job.certfile),
      key: fs.readFileSync(job.keyfile),
      minVersion: job.min_version ?? "TLSv1.3",
      maxVersion: job.max_version ?? "TLSv1.3",
      requestCert: job.require_client === true,
      rejectUnauthorized: job.require_client === true,
      ca: job.require_client === true ? fs.readFileSync(job.ca_file) : undefined,
    };
    const response = Buffer.from(job.response_hex ?? "", "hex");
    const server = tls.createServer(options, (socket) => {
      socket.on("error", () => undefined);
      const chunks = [];
      socket.on("data", (chunk) => {
        chunks.push(chunk);
        if (Buffer.concat(chunks).includes(0x0a)) {
          if (job.silent_ms && job.silent_ms > 0) {
            setTimeout(() => socket.destroy(), job.silent_ms);
          } else {
            socket.write(response);
            socket.end();
          }
        }
      });
    });
    server.on("tlsClientError", () => undefined);
    server.on("error", () => undefined);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    process.stdout.write(JSON.stringify({ port: server.address().port }) + "\n");
    setTimeout(() => process.exit(0), 60000).unref();
    return;
  }
  throw new Error("unknown mode");
}

main().catch((error) => {
  process.stderr.write(String(error && error.stack ? error.stack : error) + "\n");
  process.exit(1);
});
