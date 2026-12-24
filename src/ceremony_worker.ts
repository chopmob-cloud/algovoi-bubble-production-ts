// SPDX-License-Identifier: Apache-2.0
// Port of ceremony_worker.py (algovoi-bubble-production 0.1.0).
//
// Isolated Phase 3 ceremony worker (stdin JSON, stdout JSON).
//
// The worker reconstructs the root only for the duration of one requested
// operation, never accepts a root-return action, and returns only scoped
// material. Software memory wiping is best effort; this is not HSM
// equivalence.

import * as fs from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as BL from "./core/bubble_life.js";
import { hexToBytes } from "./core/bytes.js";
import * as EC from "./core/era_custody.js";
import * as EV from "./era_vault.js";

export const ALLOWED_ACTIONS: ReadonlySet<string> = new Set([
  "derive_era_key",
  "seal",
  "open",
]);

const HEX_RE = /^[0-9a-f]*$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hex64(value: unknown): boolean {
  return typeof value === "string" && HEX64_RE.test(value);
}

function hexBytes(value: unknown, name: string): Uint8Array {
  if (typeof value !== "string" || value.length % 2 !== 0 || !HEX_RE.test(value)) {
    throw new Error(`${name} must be lowercase hex`);
  }
  return hexToBytes(value);
}

function decodeBase64Strict(encoded: string): Uint8Array {
  if (encoded.length % 4 !== 0 || !BASE64_RE.test(encoded)) {
    throw new Error("invalid base64");
  }
  return new Uint8Array(Buffer.from(encoded, "base64"));
}

export function runWorkerRequest(payload: unknown): {
  ok: boolean;
  result: Record<string, unknown>;
  error: string;
} {
  try {
    if (
      !isPlainObject(payload) ||
      Object.keys(payload).length !== 2 ||
      !("request" in payload) ||
      !("operation" in payload)
    ) {
      throw new Error("worker payload must contain request and operation");
    }
    const request = payload.request;
    const operation = payload.operation;
    if (!isPlainObject(request) || !isPlainObject(operation)) {
      throw new Error("worker request and operation must be objects");
    }
    const action = request.action;
    if (typeof action !== "string" || !ALLOWED_ACTIONS.has(action)) {
      throw new Error("unsupported ceremony action");
    }
    if (request.schema !== "bubble-production-ceremony-request-v1") {
      throw new Error("ceremony request schema mismatch");
    }
    const rootCommitment = request.root_commitment;
    if (!hex64(rootCommitment)) {
      throw new Error("root_commitment must be 64 lowercase hex");
    }
    const targetEra = request.target_era;
    if (!isInt(targetEra) || targetEra < 1 || targetEra > BL.MAX_EPOCH) {
      throw new Error("target_era is out of range");
    }
    const suiteId = request.suite_id;
    const purpose = request.purpose;
    if (
      typeof suiteId !== "string" ||
      suiteId.length === 0 ||
      typeof purpose !== "string" ||
      purpose.length === 0
    ) {
      throw new Error("suite_id and purpose are required");
    }
    const metadata = operation.metadata;
    if (!isPlainObject(metadata)) {
      throw new Error("operation metadata must be an object");
    }
    if (metadata.root_commitment !== rootCommitment) {
      throw new Error("root commitment mismatch");
    }
    const rawShards = operation.shards;
    if (!Array.isArray(rawShards) || rawShards.length === 0) {
      throw new Error("operation shards are required");
    }
    const shards: Uint8Array[] = [];
    for (const encoded of rawShards) {
      if (typeof encoded !== "string") {
        throw new Error("shard encoding must be a string");
      }
      try {
        shards.push(decodeBase64Strict(encoded));
      } catch {
        throw new Error("shard encoding is invalid");
      }
    }
    const habitat = hexBytes(operation.habitat, "habitat");
    const habitatDigest = hexBytes(operation.habitat_digest, "habitat_digest");
    const mlkemCtDigest = hexBytes(operation.mlkem_ct_digest, "mlkem_ct_digest");
    if (habitatDigest.length !== 32 || mlkemCtDigest.length !== 32) {
      throw new Error("ERA KDF digests must be 32 bytes");
    }
    const custody = new EC.RootCustody(shards, { metadata });
    custody.enter();
    try {
      if (action === "derive_era_key") {
        const key = custody.deriveEraKey({
          suite_id: suiteId,
          era: targetEra,
          habitat_digest: habitatDigest,
          mlkem_ct_digest: mlkemCtDigest,
          purpose,
        });
        return {
          error: "",
          ok: true,
          result: { era_key: Buffer.from(key).toString("hex") },
        };
      }
      if (action === "seal") {
        const plaintext = hexBytes(operation.plaintext, "plaintext");
        const storePath = operation.vault_store;
        if (
          typeof storePath !== "string" ||
          storePath.length === 0 ||
          storePath.includes("\u0000")
        ) {
          throw new Error("vault_store is required for seal");
        }
        const blob = EV.sealWithShares(plaintext, {
          store_path: storePath,
          shards,
          metadata,
          era: targetEra,
          habitat,
        });
        return {
          error: "",
          ok: true,
          result: { blob: Buffer.from(blob).toString("hex") },
        };
      }
      if (action === "open") {
        const blob = hexBytes(operation.blob, "blob");
        const storePath = operation.vault_store;
        if (
          typeof storePath !== "string" ||
          storePath.length === 0 ||
          storePath.includes("\u0000")
        ) {
          throw new Error("vault_store is required for open");
        }
        let plaintext: Uint8Array;
        try {
          plaintext = custody.open_(blob, { era: targetEra, habitat });
        } catch (error) {
          if (!(error instanceof BL.LifeError)) throw error;
          plaintext = EV.openWithShares(blob, {
            store_path: storePath,
            shards,
            metadata,
            era: targetEra,
            habitat,
          });
        }
        return {
          error: "",
          ok: true,
          result: { plaintext: Buffer.from(plaintext).toString("hex") },
        };
      }
      throw new Error("unsupported ceremony action");
    } finally {
      custody.exit();
    }
  } catch (error) {
    const message =
      error instanceof Error && error.message
        ? error.message
        : "ceremony worker failed";
    return { error: message, ok: false, result: {} };
  }
}

export function workerOutputJson(output: {
  ok: boolean;
  result: Record<string, unknown>;
  error: string;
}): string {
  return JSON.stringify({
    error: output.error,
    ok: output.ok,
    result: output.result,
  });
}

export function main(): number {
  let payload: unknown;
  try {
    const raw = fs.readFileSync(0, "utf8");
    payload = JSON.parse(raw);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stdout.write(
      workerOutputJson({
        error: `invalid worker input: ${message}`,
        ok: false,
        result: {},
      }) + "\n",
    );
    return 1;
  }
  const output = runWorkerRequest(payload);
  process.stdout.write(workerOutputJson(output) + "\n");
  return output.ok === true ? 0 : 1;
}

const invokedDirectly = (() => {
  if (process.argv[1] === undefined) return false;
  try {
    return fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(process.argv[1]);
  } catch {
    return false;
  }
})();

if (invokedDirectly) {
  process.exitCode = main();
}
