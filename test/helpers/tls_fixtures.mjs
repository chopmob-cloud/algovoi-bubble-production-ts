// SPDX-License-Identifier: Apache-2.0
// TLS fixture lookup. Private key fixtures are copied into a process private
// temp directory with owner-only mode on POSIX, mirroring how the Python
// suite carries chmod'ed keys from tmp_path. Certificate and CRL fixtures are
// read in place.
import * as fs from "node:fs";
import * as os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const TLS_DIR = path.join(HERE, "..", "fixtures", "tls");

let keyDir = null;

function keyCopyDir() {
  if (keyDir !== null) return keyDir;
  keyDir = fs.mkdtempSync(path.join(os.tmpdir(), "algovoi-tls-keys-"));
  for (const entry of fs.readdirSync(TLS_DIR)) {
    if (!entry.endsWith(".key")) continue;
    const dest = path.join(keyDir, entry);
    fs.copyFileSync(path.join(TLS_DIR, entry), dest);
    if (process.platform !== "win32") fs.chmodSync(dest, 0o600);
  }
  process.on("exit", () => {
    try {
      fs.rmSync(keyDir, { recursive: true, force: true });
    } catch {
      /* best effort cleanup */
    }
  });
  return keyDir;
}

export function f(name) {
  if (name.endsWith(".key")) {
    return path.join(keyCopyDir(), name);
  }
  return path.join(TLS_DIR, name);
}
