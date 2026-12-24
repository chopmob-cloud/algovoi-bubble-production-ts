// SPDX-License-Identifier: Apache-2.0
// Port of production_profile.py (algovoi-bubble-production 0.1.0).
//
// Fail-closed production deployment profile for the Bubble overlays: a
// strict, deterministic validator for the deployment declaration around
// Bubble's threshold custody, broker, audit, anchor and private key storage.

import * as fs from "node:fs";
import * as canon from "./core/canon.js";

export const PROFILE_SCHEMA = "bubble-production-profile-v1";
export const TOPOLOGY_SCHEMA = "bubble-production-topology-v1";
export const SUPPORTED_VERSION = 1;
export const MAX_ITEMS = 64;
export const MAX_TOKEN_LEN = 64;
export const MAX_PATH_LEN = 512;
export const MAX_ENDPOINT_LEN = 512;
export const MAX_KDF_PARAM = 10_000_000;
export const MAX_OPTIONAL_CONTROLS = 16;
export const KDFS = new Set(["argon2id"]);
export const TRANSPORTS = ["unix", "tls"] as const;
export const AUTH_BY_TRANSPORT: Record<string, Set<string>> = {
  unix: new Set(["peer_credentials", "signed_request"]),
  tls: new Set(["mtls", "signed_request"]),
};
export const PRODUCTION_MODE = "production";
export const DIAGNOSTIC_MODE = "read_only_diagnostic";
export const DEPLOYMENT_MODES = new Set([PRODUCTION_MODE, DIAGNOSTIC_MODE]);
export const PRIVATE_FILE_MODES = new Set(["0400", "0600"]);

const TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MODE_RE = /^[0-7]{4}$/;
const SALT_RE = /^[0-9a-f]{64}$/;
const NONCE_RE = /^[0-9a-f]{24}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const PATH_RE = /^\/[A-Za-z0-9._\/-]+$/;
const ENDPOINT_RE = /^[^\s\x00-\x1f\x7f]*$/;

const PROFILE_KEYS = new Set([
  "schema",
  "version",
  "threshold",
  "providers",
  "broker",
  "audit",
  "anchor",
  "files",
  "deployment",
  "optional_controls",
]);
const THRESHOLD_KEYS = new Set(["k", "n", "min_domains"]);
const PROVIDER_KEYS = new Set([
  "id",
  "kind",
  "sandbox_only",
  "in_process",
  "hardware",
  "hardware_verifier",
]);
const BROKER_KEYS = new Set([
  "endpoint",
  "transport",
  "authentication",
  "caller_allowlist",
  "pinned_key_fingerprint",
  "host",
  "envelopes_held",
  "unlock_factors_held",
]);
const AUDIT_KEYS = new Set(["sink", "reachable", "append_only", "signed"]);
const ANCHOR_KEYS = new Set(["endpoint", "host", "reachable", "independent_host", "key_id"]);
const FILE_KEYS = new Set(["path", "mode", "private_material"]);
const DEPLOYMENT_KEYS = new Set(["mode", "platform", "project_root"]);
const TOPOLOGY_KEYS = new Set(["schema", "version", "domain_aliases", "shares"]);
const SHARE_KEYS = new Set([
  "share_id",
  "custodian_id",
  "domain",
  "host",
  "provider",
  "unlock_factor_id",
  "envelope",
]);
const ENVELOPE_KEYS = new Set(["version", "kdf", "kdf_floor", "kdf_ceiling", "salt", "nonce"]);

export class ProductionPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProductionPolicyError";
  }
}

export interface Threshold {
  k: number;
  n: number;
  min_domains: number;
}

export interface Provider {
  id: string;
  kind: string;
  sandbox_only: boolean;
  in_process: boolean;
  hardware: boolean;
  hardware_verifier: string | null;
}

export class BrokerConfig {
  constructor(
    readonly endpoint: string,
    readonly transport: string,
    readonly authentication: string,
    readonly caller_allowlist: string[],
    readonly pinned_key_fingerprint: string,
    readonly host: string,
    readonly envelopes_held: number,
    readonly unlock_factors_held: number,
  ) {}

  static fromMapping(value: unknown): BrokerConfig {
    return parseBroker(value);
  }
}

export interface AuditConfig {
  sink: string;
  reachable: boolean;
  append_only: boolean;
  signed: boolean;
}

export interface AnchorConfig {
  endpoint: string;
  host: string;
  reachable: boolean;
  independent_host: boolean;
  key_id: string;
}

export interface PrivateFile {
  path: string;
  mode: string;
  private_material: boolean;
}

export class DeploymentConfig {
  constructor(
    readonly mode: string,
    readonly platform: string,
    readonly project_root: string,
  ) {}

  static fromMapping(value: unknown): DeploymentConfig {
    return parseDeployment(value);
  }
}

export class ProductionProfile {
  constructor(
    readonly schema: string,
    readonly version: number,
    readonly threshold: Threshold,
    readonly providers: Provider[],
    readonly broker: BrokerConfig,
    readonly audit: AuditConfig,
    readonly anchor: AnchorConfig,
    readonly files: PrivateFile[],
    readonly deployment: DeploymentConfig,
    readonly optional_controls: string[],
  ) {}

  static fromMapping(value: unknown): ProductionProfile {
    const raw = mappingOf(value, PROFILE_KEYS, "profile");
    if (raw.schema !== PROFILE_SCHEMA) {
      throw new ProductionPolicyError("profile schema is not supported");
    }
    checkVersion(raw.version, "profile");
    const threshold = parseThreshold(raw.threshold);
    const providers = parseProviders(raw.providers);
    const broker = BrokerConfig.fromMapping(raw.broker);
    const audit = parseAudit(raw.audit);
    const anchor = parseAnchor(raw.anchor);
    const files = parseFiles(raw.files);
    const deployment = DeploymentConfig.fromMapping(raw.deployment);
    const options = raw.optional_controls;
    if (!Array.isArray(options) || options.length > MAX_OPTIONAL_CONTROLS) {
      throw new ProductionPolicyError("optional_controls must be a bounded list");
    }
    const parsedOptions = options.map((item) => tokenOf(item, "optional_control"));
    if (new Set(parsedOptions).size !== parsedOptions.length) {
      throw new ProductionPolicyError("optional_controls must be unique");
    }
    return new ProductionProfile(
      PROFILE_SCHEMA,
      SUPPORTED_VERSION,
      threshold,
      providers,
      broker,
      audit,
      anchor,
      files,
      deployment,
      parsedOptions,
    );
  }
}

export interface Envelope {
  version: number;
  kdf: string;
  kdf_floor: number;
  kdf_ceiling: number;
  salt: string;
  nonce: string;
}

export interface Share {
  share_id: string;
  custodian_id: string;
  domain: string;
  host: string;
  provider: string;
  unlock_factor_id: string;
  envelope: Envelope;
}

export class Topology {
  constructor(
    readonly schema: string,
    readonly version: number,
    readonly domain_aliases: [string, string][],
    readonly shares: Share[],
  ) {}

  static fromMapping(value: unknown): Topology {
    const raw = mappingOf(value, TOPOLOGY_KEYS, "topology");
    if (raw.schema !== TOPOLOGY_SCHEMA) {
      throw new ProductionPolicyError("topology schema is not supported");
    }
    checkVersion(raw.version, "topology");
    const aliasesRaw = raw.domain_aliases;
    if (!isPlainRecord(aliasesRaw) || Object.keys(aliasesRaw).length > MAX_ITEMS) {
      throw new ProductionPolicyError("domain_aliases must be a bounded mapping");
    }
    const aliases: [string, string][] = [];
    for (const [alias, target] of Object.entries(aliasesRaw)) {
      aliases.push([
        tokenOf(alias, "domain_alias"),
        tokenOf(target, "domain_alias_target"),
      ]);
    }
    const sharesRaw = raw.shares;
    if (!Array.isArray(sharesRaw) || !(sharesRaw.length >= 1 && sharesRaw.length <= MAX_ITEMS)) {
      throw new ProductionPolicyError("shares must be a non-empty bounded list");
    }
    const shares = sharesRaw.map((item) => parseShare(item));
    for (const field of ["share_id", "custodian_id", "unlock_factor_id"] as const) {
      const values = shares.map((share) => share[field]);
      if (new Set(values).size !== values.length) {
        throw new ProductionPolicyError(`duplicate ${field}`);
      }
    }
    return new Topology(TOPOLOGY_SCHEMA, SUPPORTED_VERSION, aliases, shares);
  }
}

export interface ProductionReport {
  ok: boolean;
  refusals: string[];
}

export function reportToDict(report: ProductionReport): { ok: boolean; refusals: string[] } {
  return { ok: report.ok, refusals: [...report.refusals] };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function mappingOf(value: unknown, keys: Set<string>, name: string): Record<string, unknown> {
  if (!isPlainRecord(value)) {
    throw new ProductionPolicyError(`${name} must be a mapping`);
  }
  const actual = new Set(Object.keys(value));
  if (actual.size !== keys.size || ![...actual].every((key) => keys.has(key))) {
    const missing = [...keys].filter((key) => !actual.has(key)).sort().join(",");
    const unknown = [...actual].filter((key) => !keys.has(key)).sort().join(",");
    throw new ProductionPolicyError(
      `${name} must have exactly the allowed fields; missing=${missing} unknown=${unknown}`,
    );
  }
  return { ...value };
}

function checkVersion(value: unknown, name: string): number {
  if (!isInt(value) || value !== SUPPORTED_VERSION) {
    throw new ProductionPolicyError(`${name} version must be ${SUPPORTED_VERSION}`);
  }
  return value;
}

function intOf(value: unknown, name: string, minimum: number, maximum?: number): number {
  if (!isInt(value) || value < minimum || (maximum !== undefined && value > maximum)) {
    throw new ProductionPolicyError(`${name} is outside its integer bounds`);
  }
  return value;
}

function boolOf(value: unknown, name: string): boolean {
  if (typeof value !== "boolean") {
    throw new ProductionPolicyError(`${name} must be a boolean`);
  }
  return value;
}

function tokenOf(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length > MAX_TOKEN_LEN || !TOKEN_RE.test(value)) {
    throw new ProductionPolicyError(`${name} must be a safe token of bounded length`);
  }
  return value;
}

function textOf(value: unknown, name: string, options: { allow_empty: boolean }): string {
  if (typeof value !== "string" || value.length > MAX_ENDPOINT_LEN) {
    throw new ProductionPolicyError(`${name} must be a bounded string`);
  }
  if (!ENDPOINT_RE.test(value)) {
    throw new ProductionPolicyError(`${name} contains control characters or whitespace`);
  }
  if (!options.allow_empty && !value) {
    throw new ProductionPolicyError(`${name} must not be empty`);
  }
  return value;
}

function pathOf(value: unknown, name: string): string {
  if (
    typeof value !== "string" ||
    !value ||
    value.length > MAX_PATH_LEN ||
    !PATH_RE.test(value) ||
    value.includes("//")
  ) {
    throw new ProductionPolicyError(`${name} must be a normalized absolute path`);
  }
  const parts = value.split("/").slice(1);
  if (parts.length === 0 || parts.some((part) => part === "" || part === "." || part === "..")) {
    throw new ProductionPolicyError(`${name} must be a normalized absolute path`);
  }
  return value;
}

function parseThreshold(value: unknown): Threshold {
  const raw = mappingOf(value, THRESHOLD_KEYS, "threshold");
  const k = intOf(raw.k, "threshold.k", 1, MAX_ITEMS);
  const n = intOf(raw.n, "threshold.n", 1, MAX_ITEMS);
  const minDomains = intOf(raw.min_domains, "threshold.min_domains", 1, MAX_ITEMS);
  if (k > n) {
    throw new ProductionPolicyError("threshold.k must not exceed threshold.n");
  }
  return { k, n, min_domains: minDomains };
}

function parseProviders(value: unknown): Provider[] {
  if (!Array.isArray(value) || !(value.length >= 1 && value.length <= MAX_ITEMS)) {
    throw new ProductionPolicyError("providers must be a non-empty bounded list");
  }
  const providers: Provider[] = [];
  const seen = new Set<string>();
  for (const item of value) {
    const raw = mappingOf(item, PROVIDER_KEYS, "provider");
    const providerId = tokenOf(raw.id, "provider.id");
    if (seen.has(providerId)) {
      throw new ProductionPolicyError(`duplicate provider id: ${providerId}`);
    }
    seen.add(providerId);
    const kind = tokenOf(raw.kind, "provider.kind");
    const sandboxOnly = boolOf(raw.sandbox_only, "provider.sandbox_only");
    const inProcess = boolOf(raw.in_process, "provider.in_process");
    const hardware = boolOf(raw.hardware, "provider.hardware");
    let verifier = raw.hardware_verifier;
    if (verifier !== null) {
      verifier = tokenOf(verifier, "provider.hardware_verifier");
      if (!hardware) {
        throw new ProductionPolicyError("provider.hardware_verifier requires hardware=true");
      }
    }
    providers.push({
      id: providerId,
      kind,
      sandbox_only: sandboxOnly,
      in_process: inProcess,
      hardware,
      hardware_verifier: verifier as string | null,
    });
  }
  return providers;
}

function parseBroker(value: unknown): BrokerConfig {
  const raw = mappingOf(value, BROKER_KEYS, "broker");
  const endpoint = textOf(raw.endpoint, "broker.endpoint", { allow_empty: true });
  const transport = tokenOf(raw.transport, "broker.transport");
  const authentication = tokenOf(raw.authentication, "broker.authentication");
  const allowlist = raw.caller_allowlist;
  if (!Array.isArray(allowlist) || allowlist.length > MAX_ITEMS) {
    throw new ProductionPolicyError("broker.caller_allowlist must be a bounded list");
  }
  const callers = allowlist.map((item) => tokenOf(item, "broker.caller"));
  const fingerprint = raw.pinned_key_fingerprint;
  if (typeof fingerprint !== "string" || fingerprint.length > 128) {
    throw new ProductionPolicyError("broker.pinned_key_fingerprint must be a string");
  }
  const host = tokenOf(raw.host, "broker.host");
  const envelopesHeld = intOf(raw.envelopes_held, "broker.envelopes_held", 0, MAX_ITEMS);
  const unlockHeld = intOf(raw.unlock_factors_held, "broker.unlock_factors_held", 0, MAX_ITEMS);
  return new BrokerConfig(
    endpoint,
    transport,
    authentication,
    callers,
    fingerprint,
    host,
    envelopesHeld,
    unlockHeld,
  );
}

function parseAudit(value: unknown): AuditConfig {
  const raw = mappingOf(value, AUDIT_KEYS, "audit");
  return {
    sink: textOf(raw.sink, "audit.sink", { allow_empty: true }),
    reachable: boolOf(raw.reachable, "audit.reachable"),
    append_only: boolOf(raw.append_only, "audit.append_only"),
    signed: boolOf(raw.signed, "audit.signed"),
  };
}

function parseAnchor(value: unknown): AnchorConfig {
  const raw = mappingOf(value, ANCHOR_KEYS, "anchor");
  const endpoint = textOf(raw.endpoint, "anchor.endpoint", { allow_empty: true });
  const keyId = raw.key_id;
  if (typeof keyId !== "string" || keyId.length > MAX_TOKEN_LEN) {
    throw new ProductionPolicyError("anchor.key_id must be a bounded string");
  }
  if (keyId && !TOKEN_RE.test(keyId)) {
    throw new ProductionPolicyError("anchor.key_id must be a safe token");
  }
  return {
    endpoint,
    host: tokenOf(raw.host, "anchor.host"),
    reachable: boolOf(raw.reachable, "anchor.reachable"),
    independent_host: boolOf(raw.independent_host, "anchor.independent_host"),
    key_id: keyId,
  };
}

function parseFiles(value: unknown): PrivateFile[] {
  if (!Array.isArray(value) || value.length > MAX_ITEMS) {
    throw new ProductionPolicyError("files must be a bounded list");
  }
  const files: PrivateFile[] = [];
  const seen = new Set<string>();
  for (const item of value) {
    const raw = mappingOf(item, FILE_KEYS, "file");
    const path = pathOf(raw.path, "file.path");
    if (seen.has(path)) {
      throw new ProductionPolicyError(`duplicate file path: ${path}`);
    }
    seen.add(path);
    const mode = raw.mode;
    if (typeof mode !== "string" || !MODE_RE.test(mode)) {
      throw new ProductionPolicyError("file.mode must be four octal digits");
    }
    const privateMaterial = boolOf(raw.private_material, "file.private_material");
    files.push({ path, mode, private_material: privateMaterial });
  }
  return files;
}

function parseDeployment(value: unknown): DeploymentConfig {
  const raw = mappingOf(value, DEPLOYMENT_KEYS, "deployment");
  const mode = raw.mode;
  if (typeof mode !== "string" || !DEPLOYMENT_MODES.has(mode)) {
    throw new ProductionPolicyError("deployment.mode is not supported");
  }
  const platform = tokenOf(raw.platform, "deployment.platform");
  const projectRoot = pathOf(raw.project_root, "deployment.project_root");
  return new DeploymentConfig(mode, platform, projectRoot);
}

function parseShare(value: unknown): Share {
  const raw = mappingOf(value, SHARE_KEYS, "share");
  const envelopeRaw = mappingOf(raw.envelope, ENVELOPE_KEYS, "envelope");
  const version = intOf(envelopeRaw.version, "envelope.version", 1, 1000);
  const kdf = envelopeRaw.kdf;
  if (typeof kdf !== "string" || !KDFS.has(kdf)) {
    throw new ProductionPolicyError("envelope.kdf is not supported");
  }
  const kdfFloor = intOf(envelopeRaw.kdf_floor, "envelope.kdf_floor", 1, MAX_KDF_PARAM);
  const kdfCeiling = intOf(envelopeRaw.kdf_ceiling, "envelope.kdf_ceiling", 1, MAX_KDF_PARAM);
  if (kdfFloor > kdfCeiling) {
    throw new ProductionPolicyError("envelope.kdf_floor must not exceed kdf_ceiling");
  }
  const salt = envelopeRaw.salt;
  const nonce = envelopeRaw.nonce;
  if (typeof salt !== "string" || !SALT_RE.test(salt)) {
    throw new ProductionPolicyError("envelope.salt must be 32-byte lowercase hex");
  }
  if (typeof nonce !== "string" || !NONCE_RE.test(nonce)) {
    throw new ProductionPolicyError("envelope.nonce must be 12-byte lowercase hex");
  }
  return {
    share_id: tokenOf(raw.share_id, "share_id"),
    custodian_id: tokenOf(raw.custodian_id, "custodian_id"),
    domain: tokenOf(raw.domain, "domain"),
    host: tokenOf(raw.host, "host"),
    provider: tokenOf(raw.provider, "provider"),
    unlock_factor_id: tokenOf(raw.unlock_factor_id, "unlock_factor_id"),
    envelope: {
      version,
      kdf,
      kdf_floor: kdfFloor,
      kdf_ceiling: kdfCeiling,
      salt,
      nonce,
    },
  };
}

function isUnder(path: string, root: string): boolean {
  const trimmed = root.replace(/\/+$/, "");
  return path === trimmed || path.startsWith(trimmed + "/");
}

function validateProviders(profile: ProductionProfile, refusals: Set<string>): void {
  for (const provider of profile.providers) {
    const normalizedKind = provider.kind.toLowerCase().replace(/-/g, "_");
    const normalizedId = provider.id.toLowerCase().replace(/-/g, "_");
    if (provider.sandbox_only || normalizedKind.includes("sandbox")) {
      refusals.add(`sandbox_provider:${provider.id}`);
    }
    const localNames = new Set([
      "local_broker_client",
      "localbrokerclient",
      "local_broker",
      "localbroker",
    ]);
    if (localNames.has(normalizedKind) || localNames.has(normalizedId)) {
      refusals.add(`local_broker_client:${provider.id}`);
    }
    if (provider.in_process) {
      refusals.add(`in_process_provider:${provider.id}`);
    }
    if (provider.hardware) {
      if (provider.hardware_verifier === null) {
        refusals.add(`hardware_without_verifier:${provider.id}`);
      } else if (provider.hardware_verifier === provider.id) {
        refusals.add(`hardware_verifier_not_independent:${provider.id}`);
      }
    }
  }
}

function validateBroker(broker: BrokerConfig, threshold: Threshold, refusals: Set<string>): boolean {
  if (!broker.endpoint) {
    refusals.add("broker_endpoint_missing");
  }
  if (!(TRANSPORTS as readonly string[]).includes(broker.transport)) {
    refusals.add("unsupported_transport");
  } else {
    const prefix = broker.transport === "unix" ? "unix://" : "tls://";
    const rest = broker.endpoint.startsWith(prefix) ? broker.endpoint.slice(prefix.length) : "";
    if (!broker.endpoint.startsWith(prefix) || broker.endpoint.length <= prefix.length) {
      refusals.add("broker_endpoint_transport_mismatch");
    } else if (broker.transport === "unix" && !rest.startsWith("/")) {
      refusals.add("broker_endpoint_invalid");
    } else if (broker.transport === "tls" && !rest.replace(/^\/+|\/+$/g, "")) {
      refusals.add("broker_endpoint_invalid");
    }
    if (!AUTH_BY_TRANSPORT[broker.transport]!.has(broker.authentication)) {
      refusals.add("broker_unauthenticated");
    }
  }
  if (broker.caller_allowlist.length === 0) {
    refusals.add("empty_caller_allowlist");
  }
  const seen = new Set<string>();
  for (const caller of broker.caller_allowlist) {
    if (seen.has(caller)) {
      refusals.add(`duplicate_caller:${caller}`);
    }
    seen.add(caller);
  }
  if (!HEX64_RE.test(broker.pinned_key_fingerprint)) {
    refusals.add("unpinned_broker_key");
  }
  if (broker.envelopes_held >= threshold.k) {
    refusals.add(`broker_holds_k_envelopes:${broker.envelopes_held}`);
  }
  if (broker.unlock_factors_held >= threshold.k) {
    refusals.add(`broker_holds_k_unlock_factors:${broker.unlock_factors_held}`);
  }
  return true;
}

function addToSetMap(map: Map<string, Set<string>>, key: string, value: string): void {
  const existing = map.get(key);
  if (existing) {
    existing.add(value);
  } else {
    map.set(key, new Set([value]));
  }
}

function validateTopology(
  profile: ProductionProfile,
  topology: Topology,
  broker: BrokerConfig,
  deployment: DeploymentConfig,
  refusals: Set<string>,
): void {
  const threshold = profile.threshold;
  if (topology.shares.length !== threshold.n) {
    refusals.add("share_count_mismatch");
  }
  const aliases = new Map<string, string>(topology.domain_aliases);
  for (const [alias, target] of aliases) {
    if (alias === target) {
      refusals.add(`self_domain_alias:${alias}`);
    }
    if (aliases.has(target)) {
      refusals.add(`chained_domain_alias:${alias}`);
    }
  }

  const providerIds = new Set(profile.providers.map((provider) => provider.id));
  const domainHosts = new Map<string, Set<string>>();
  const hostDomains = new Map<string, Set<string>>();
  const hostEnvelopes = new Map<string, number>();
  const hostUnlocks = new Map<string, Set<string>>();
  const providerEnvelopes = new Map<string, number>();
  const providerUnlocks = new Map<string, Set<string>>();
  const salts = new Set<string>();
  const nonces = new Set<string>();
  for (const share of topology.shares) {
    if (!providerIds.has(share.provider)) {
      refusals.add(`unknown_provider:${share.provider}`);
    }
    const canonical = aliases.get(share.domain) ?? share.domain;
    addToSetMap(domainHosts, canonical, share.host);
    addToSetMap(hostDomains, share.host, canonical);
    hostEnvelopes.set(share.host, (hostEnvelopes.get(share.host) ?? 0) + 1);
    addToSetMap(hostUnlocks, share.host, share.unlock_factor_id);
    providerEnvelopes.set(share.provider, (providerEnvelopes.get(share.provider) ?? 0) + 1);
    addToSetMap(providerUnlocks, share.provider, share.unlock_factor_id);
    if (salts.has(share.envelope.salt)) {
      refusals.add(`duplicate_salt:${share.share_id}`);
    }
    salts.add(share.envelope.salt);
    if (nonces.has(share.envelope.nonce)) {
      refusals.add(`duplicate_nonce:${share.share_id}`);
    }
    nonces.add(share.envelope.nonce);
  }

  for (const [domain, hosts] of domainHosts) {
    if (hosts.size > 1) {
      refusals.add(`domain_spans_hosts:${domain}`);
    }
  }
  for (const [host, domains] of hostDomains) {
    if (domains.size > 1) {
      refusals.add(`host_shared_between_domains:${host}`);
    }
  }
  const effectiveDomains = new Set(domainHosts.keys());
  const effectiveHosts = new Set(hostDomains.keys());
  const needDomains = Math.max(threshold.k, threshold.min_domains);
  if (effectiveDomains.size < needDomains) {
    refusals.add(`insufficient_domains:${effectiveDomains.size}<${needDomains}`);
  }
  if (effectiveHosts.size < needDomains) {
    refusals.add(`insufficient_hosts:${effectiveHosts.size}<${needDomains}`);
  }
  for (const [host, count] of hostEnvelopes) {
    if (count >= threshold.k) {
      refusals.add(`host_holds_k_envelopes:${host}`);
    }
  }
  for (const [host, unlockIds] of hostUnlocks) {
    if (unlockIds.size >= threshold.k) {
      refusals.add(`host_holds_k_unlock_factors:${host}`);
    }
  }
  for (const [provider, count] of providerEnvelopes) {
    if (count >= threshold.k) {
      refusals.add(`provider_holds_k_envelopes:${provider}`);
    }
  }
  for (const [provider, unlockIds] of providerUnlocks) {
    if (unlockIds.size >= threshold.k) {
      refusals.add(`provider_holds_k_unlock_factors:${provider}`);
    }
  }
  if (effectiveHosts.has(broker.host)) {
    refusals.add(`broker_on_custodian_host:${broker.host}`);
  }
  if (effectiveHosts.has(profile.anchor.host)) {
    refusals.add(`anchor_on_custodian_host:${profile.anchor.host}`);
  }
  if (profile.anchor.host === broker.host) {
    refusals.add(`anchor_on_broker_host:${broker.host}`);
  }

  for (const item of profile.files) {
    if (!item.private_material) {
      continue;
    }
    if (!PRIVATE_FILE_MODES.has(item.mode)) {
      refusals.add(`private_file_permissions:${item.path}`);
    }
    if (isUnder(item.path, deployment.project_root)) {
      refusals.add(`private_file_in_project_tree:${item.path}`);
    }
  }
}

interface SplitUrl {
  scheme: string;
  netloc: string;
  path: string;
}

function urlsplit(value: string): SplitUrl {
  let rest = value;
  let scheme = "";
  const match = /^([A-Za-z][A-Za-z0-9+.-]*):(.*)$/s.exec(rest);
  if (match) {
    scheme = match[1]!.toLowerCase();
    rest = match[2]!;
  }
  let netloc = "";
  if (rest.startsWith("//")) {
    const afterSlashes = rest.slice(2);
    const end = afterSlashes.search(/[/?#]/);
    if (end === -1) {
      netloc = afterSlashes;
      rest = "";
    } else {
      netloc = afterSlashes.slice(0, end);
      rest = afterSlashes.slice(end);
    }
  }
  const pathEnd = rest.search(/[?#]/);
  const path = pathEnd === -1 ? rest : rest.slice(0, pathEnd);
  return { scheme, netloc, path };
}

function secureEndpointValid(endpoint: string, schemes: readonly string[]): boolean {
  const parsed = urlsplit(endpoint);
  if (!schemes.includes(parsed.scheme)) {
    return false;
  }
  if (parsed.scheme === "unix") {
    return !parsed.netloc && parsed.path.startsWith("/") && parsed.path.length > 1;
  }
  return Boolean(parsed.netloc);
}

function validateAuditAnchor(profile: ProductionProfile, refusals: Set<string>): void {
  const audit = profile.audit;
  if (!audit.sink) {
    refusals.add("audit_sink_missing");
  } else if (
    !(audit.sink.startsWith("https://") || audit.sink.startsWith("tls://") || audit.sink.startsWith("unix://"))
  ) {
    refusals.add("audit_sink_insecure");
  } else if (!secureEndpointValid(audit.sink, ["https", "tls", "unix"])) {
    refusals.add("audit_sink_invalid");
  }
  if (!audit.reachable) {
    refusals.add("audit_unreachable");
  }
  if (!audit.append_only) {
    refusals.add("audit_not_append_only");
  }
  if (!audit.signed) {
    refusals.add("audit_not_signed");
  }
  const anchor = profile.anchor;
  if (!anchor.endpoint) {
    refusals.add("anchor_endpoint_missing");
  } else if (!(anchor.endpoint.startsWith("tls://") || anchor.endpoint.startsWith("https://"))) {
    refusals.add("anchor_endpoint_insecure");
  } else if (!secureEndpointValid(anchor.endpoint, ["tls", "https"])) {
    refusals.add("anchor_endpoint_invalid");
  }
  if (!anchor.reachable) {
    refusals.add("anchor_unreachable");
  }
  if (!anchor.independent_host) {
    refusals.add("anchor_not_independent");
  }
  if (!anchor.key_id) {
    refusals.add("anchor_key_missing");
  }
}

function coerceProfile(value: unknown): ProductionProfile {
  if (value instanceof ProductionProfile) {
    return value;
  }
  return ProductionProfile.fromMapping(value);
}

function coerceTopology(value: unknown): Topology {
  if (value instanceof Topology) {
    return value;
  }
  return Topology.fromMapping(value);
}

export function validateProductionProfile(
  profile: unknown,
  topology: unknown,
  broker?: unknown,
  deployment?: unknown,
): ProductionReport {
  const parsedProfile = coerceProfile(profile);
  const parsedTopology = coerceTopology(topology);
  let parsedBroker: BrokerConfig;
  if (broker === undefined || broker === null) {
    parsedBroker = parsedProfile.broker;
  } else if (broker instanceof BrokerConfig) {
    parsedBroker = broker;
  } else {
    parsedBroker = BrokerConfig.fromMapping(broker);
  }
  let parsedDeployment: DeploymentConfig;
  if (deployment === undefined || deployment === null) {
    parsedDeployment = parsedProfile.deployment;
  } else if (deployment instanceof DeploymentConfig) {
    parsedDeployment = deployment;
  } else {
    parsedDeployment = DeploymentConfig.fromMapping(deployment);
  }

  const refusals = new Set<string>();
  const threshold = parsedProfile.threshold;
  if (threshold.min_domains < threshold.k) {
    refusals.add("min_domains_below_threshold");
  }
  if (threshold.min_domains > threshold.n) {
    refusals.add("min_domains_above_n");
  }
  validateProviders(parsedProfile, refusals);
  validateBroker(parsedBroker, threshold, refusals);
  validateAuditAnchor(parsedProfile, refusals);
  validateTopology(parsedProfile, parsedTopology, parsedBroker, parsedDeployment, refusals);
  if (parsedDeployment.mode === DIAGNOSTIC_MODE) {
    refusals.add("diagnostic_only");
  }
  if (parsedDeployment.platform !== "linux") {
    refusals.add("unsupported_platform");
  }
  const sorted = [...refusals].sort();
  return { ok: sorted.length === 0, refusals: sorted };
}

export function assertProductionReady(
  profile: unknown,
  topology: unknown,
  broker?: unknown,
  deployment?: unknown,
): void {
  const report = validateProductionProfile(profile, topology, broker, deployment);
  if (!report.ok) {
    throw new ProductionPolicyError("production profile refused: " + report.refusals.join(", "));
  }
}

export function loadJsonStrict(path: string): unknown {
  const text = fs.readFileSync(path, "utf8");
  try {
    return canon.loads(text);
  } catch (error) {
    if (error instanceof canon.CanonError && error.message.startsWith("duplicate key: ")) {
      throw new ProductionPolicyError(
        "duplicate JSON key: " + error.message.slice("duplicate key: ".length),
      );
    }
    throw error;
  }
}

function emit(payload: { ok: boolean; refusals: string[] }, options: { as_json: boolean }): void {
  if (options.as_json) {
    process.stdout.write(JSON.stringify(payload) + "\n");
  } else if (payload.ok) {
    process.stdout.write("production profile ready\n");
  } else {
    process.stdout.write("production profile refused: " + payload.refusals.join("; ") + "\n");
  }
}

function errorPayload(message: string): { ok: boolean; refusals: string[] } {
  return { ok: false, refusals: [`input_error:${message}`] };
}

export function main(argv: string[]): number {
  const args: Record<string, string | boolean> = {};
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index]!;
    if (arg === "--json") {
      args.json = true;
    } else if (arg.startsWith("--")) {
      const name = arg.slice(2);
      const value = argv[++index];
      if (value === undefined) {
        emit(errorPayload(`--${name} requires a value`), { as_json: Boolean(args.json) });
        return 2;
      }
      args[name] = value;
    }
  }
  const asJson = Boolean(args.json);
  if (!args.profile || !args.topology) {
    emit(errorPayload("--profile and --topology are required"), { as_json: asJson });
    return 2;
  }
  try {
    const profile = loadJsonStrict(String(args.profile));
    const topology = loadJsonStrict(String(args.topology));
    const broker = args.broker ? loadJsonStrict(String(args.broker)) : undefined;
    const deployment = args.deployment ? loadJsonStrict(String(args.deployment)) : undefined;
    const report = validateProductionProfile(profile, topology, broker, deployment);
    emit(reportToDict(report), { as_json: asJson });
    return report.ok ? 0 : 1;
  } catch (error) {
    emit(errorPayload(error instanceof Error ? error.message : String(error)), { as_json: asJson });
    return 2;
  }
}
