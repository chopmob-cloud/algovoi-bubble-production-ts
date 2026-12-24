// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import * as pkg from "../dist/index.js";

test("entry: package entry exports every module namespace", () => {
  const modules = [
    "amphibious_quorum",
    "audit_log",
    "broker_client",
    "broker_launcher",
    "broker_service",
    "ceremony",
    "ceremony_launcher",
    "ceremony_worker",
    "composite_signer",
    "core",
    "era_production_flow",
    "era_vault",
    "germline_soma",
    "key_store",
    "metrics_http",
    "pkcs11_backend",
    "production_common",
    "production_metrics",
    "production_profile",
    "rotation",
    "signer_adapter",
    "surfacing",
    "tls_channel",
    "tls_der",
    "tls_revocation",
    "transport_tls",
    "witness",
    "witness_client",
    "witness_launcher",
    "witness_service",
  ];
  for (const name of modules) {
    assert.ok(pkg[name] && typeof pkg[name] === "object", `missing namespace ${name}`);
  }
  const coreModules = [
    "bubble_life",
    "bytes",
    "canon",
    "chain_context",
    "epoch_store",
    "era_custody",
    "era_destroy",
    "era_kdf",
    "era_verify",
    "shamir_split",
    "sign_binding",
  ];
  for (const name of coreModules) {
    assert.ok(pkg.core[name] && typeof pkg.core[name] === "object", `missing core.${name}`);
  }
  assert.equal(pkg.core.canon.dumps({ b: 1, a: "x" }), '{"a": "x", "b": 1}');
  assert.equal(typeof pkg.key_store.saveHybridKeypair, "function");
  assert.equal(typeof pkg.witness.Witness, "function");
});
