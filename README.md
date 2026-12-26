# AlgoVoi Bubble production overlays (TypeScript port)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Node 20.19+](https://img.shields.io/badge/Node-20.19%2B-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![TypeScript 5.6+](https://img.shields.io/badge/TypeScript-5.6%2B-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Bubble core v1.0.1](https://img.shields.io/badge/Bubble%20core-v1.0.1-238636)](https://github.com/chopmob-cloud/algovoi-bubble/releases/tag/v1.0.1)
[![GitHub release](https://img.shields.io/github/v/release/chopmob-cloud/algovoi-bubble-production-ts)](https://github.com/chopmob-cloud/algovoi-bubble-production-ts/releases/tag/v0.1.2)

TypeScript port of the `algovoi-bubble-production` 0.1.2 control overlay. It
consumes the pinned AlgoVoi Bubble v1.0.1 core without changing the ERA KDF,
the seal format, or the independent destruction path. Modules carry the same
names as the Python reference. The TypeScript core ports the ten v1.0.0 modules
and the v1.0.1 `era_destroy` module under `src/core/`, and `era_vault` exports
both the legacy share-derived functions and the custodian-bound
`TerminalEraVault`; `runEraFlow` accepts an optional `terminalCustodian` for
the custodian-bound checks.

**Status:** 0.1.2. Not published to npm.

## Terminal era path

`TerminalEraVault` keeps per-era keys only inside an injected
`EraDestroyCustodian` (`destroy` is terminal only with a real non-exportable
custodian and no restorable key backup). The store directory holds a random
store id, the era numbers and pending/destroyed tombstones, never key
material. `ReferenceCustodian` is an
in-process test double and must be constructed with
`{ allowInsecureSandbox: true }`.

## Binding

- Core source commit `da3bfef5aa67e67dfbf50ac3f0cd66c77f6cc530`
- Core tag point `c6ee5bac64cd466317650e0c80614005a11085db` (v1.0.1)
- Core wheel sha256 `c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147`
- Core `src` digest `b20ffb376701d8adc9f1547c6830799993163932a6dc975dd81231679140c4fc`

## Build and test

Requires Node 20.19 or newer (built and tested on Node 24).

```sh
npm ci
npm run build
npm test
```

Runtime dependencies are the pure JavaScript `@noble/curves`, `@noble/hashes`,
`@noble/ciphers` and `@noble/post-quantum` packages.

## Public entry

The package entry exports one namespace per module:

```js
import { core, key_store, production_profile } from "algovoi-bubble-production";

const text = core.canon.dumps({ b: 1, a: "x" }); // '{"a": "x", "b": 1}'
const kp = key_store.loadHybridKeypair("/etc/bubble-broker/broker.key");
const report = production_profile.validateProductionProfile(profile, topology, broker, deployment);
```

Top-level namespaces: `amphibious_quorum`, `audit_log`, `broker_client`,
`broker_launcher`, `broker_service`, `ceremony`, `ceremony_launcher`,
`ceremony_worker`, `composite_signer`, `core`, `era_production_flow`,
`era_vault`, `germline_soma`, `key_store`, `metrics_http`, `pkcs11_backend`,
`production_common`, `production_metrics`, `production_profile`, `rotation`,
`signer_adapter`, `surfacing`, `tls_channel`, `tls_der`, `tls_revocation`,
`transport_tls`, `witness`, `witness_client`, `witness_launcher`,
`witness_service`.

`core` re-exports `bubble_life`, `bytes`, `canon`, `chain_context`,
`epoch_store`, `era_custody`, `era_destroy`, `era_kdf`, `era_verify`,
`shamir_split` and `sign_binding`.

## Deviations from the Python reference

- **Rotation state MAC binds item records:** the TypeScript `RotationManager`
  authenticates `plan_id`, the sorted `expected_items` list and every item
  record keyed by its id (`habitat`, `new_blob`, `old_blob`). A rotation state
  written by Python 0.1.0, 0.1.1 or 0.1.2 (whose MAC covers only `plan_id` and
  `expected_items`) is therefore refused as `rotation expected item set is
  unauthenticated` and cannot be resumed in TypeScript; there is no automatic
  migration. Python 0.1.0, 0.1.1 and 0.1.2 likewise refuse a state written by this port. `scripts/make_fixtures.py` writes the bound MAC into the rotation
  fixture it generates so the port's fixtures remain loadable. The reference
  broker launcher always passes `allowedUids`, which the Unix-socket broker
  refuses, so that launcher cannot start by design and fails closed.
- **Numbers in canonical JSON:** JavaScript has one number type. Integral
  `number` values serialise as Python integers (the shape production payloads
  carry). JSON float tokens parsed by `core.canon.loads()` are returned as
  `PyFloat`, and callers that need float semantics for an integral value pass
  `new core.canon.PyFloat(value)`. A bare JavaScript literal `1.0` is the same
  runtime value as `1`, so it prints as `1`.
- **Asynchronous surfaces:** `WitnessTLSServer`, `BrokerTLSServer` and the
  other servers are event driven and their `start()`/`stop()` return promises.
  The synchronous clients (`WitnessClient`, `BrokerClient` and
  `httpPostOcspSync`) perform their network exchange in a short lived Node
  helper process so they remain callable synchronously. `witness_launcher.main`
  and `broker_launcher.main` are async; `ceremony_launcher.main(argv)` is
  synchronous and returns an exit code.
- **Memory locking:** Node has no `mlockall` binding. `lock_memory()` is a
  no-op on Windows and fails closed on POSIX with `memory locking failed;
  refusing to start`; set `BUBBLE_WITNESS_MEMLOCK=0` or
  `BUBBLE_BROKER_MEMLOCK=0` to start without memory locking.
- **TLS:** servers pin TLS 1.3 (`minVersion`/`maxVersion`) and disable session
  tickets with `SSL_OP_NO_TICKET`. Socket handling is event driven rather than
  thread based.
- **Locks:** the witness uses an exclusive sidecar `<state>.lock.ts`; the
  ceremony `<state>.lock` marker provides in-process exclusion only. Unix
  socket transport refuses to start on Windows; `BrokerUnixServer` refuses a
  non-null `allowedUids` at construction because Node does not expose
  `SO_PEERCRED`, and `broker_launcher` reports that as a configuration error.
- **Key files:** private key files must be owner-only on POSIX. The test
  helpers copy key fixtures into a temporary directory with mode 0600.

## Related

<!-- related:begin -->
Part of the AlgoVoi **security** category — [browse the security category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Asecurity).

- [`algovoi-bubble`](https://github.com/chopmob-cloud/algovoi-bubble): the Bubble v1.0.1 protocol reference release
- [`algovoi-bubble-production`](https://github.com/chopmob-cloud/algovoi-bubble-production): the Python reference this port is bound to
- [`algovoi-bubble-production-go`](https://github.com/chopmob-cloud/algovoi-bubble-production-go): the completed Go sibling port
- [`algovoi-bubble-production-rust`](https://github.com/chopmob-cloud/algovoi-bubble-production-rust): the completed Rust sibling port
- [`algovoi-agent-trust-bench`](https://github.com/chopmob-cloud/algovoi-agent-trust-bench): the open adversarial x402 security test suite
- [`algovoi-secure-hub`](https://github.com/chopmob-cloud/algovoi-secure-hub): the self-hosted security and trust hub
- [`algovoi-advisories`](https://github.com/chopmob-cloud/algovoi-advisories): Public security advisories for AlgoVoi software and services
- [`algovoi-fabric`](https://github.com/chopmob-cloud/algovoi-fabric): Security composition core for agentic commerce
- [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone): the Keystone L2 SDK
- [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate): the JCS (RFC 8785) canonicalisation substrate underneath

_Foundation: [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone) (Keystone L2 SDK), [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate) (JCS substrate)._
<!-- related:end -->

## License

Apache-2.0. See `LICENSE`.
