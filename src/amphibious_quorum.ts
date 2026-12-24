// SPDX-License-Identifier: Apache-2.0
// Port of amphibious_quorum.py (algovoi-bubble-production 0.1.0).
//
// Amphibious quorum requires valid hybrid approvals from every configured
// phase (water/air) across distinct custody domains. Foam margin measures how
// much custody concentration is needed to reach the share threshold.

import {
  HybridKeyPair,
  HybridPublicKey,
  PRODUCTION_SUITE,
  signPayload,
  verifySignedStatement,
  type SignedStatement,
} from "./production_common.js";

export const SCHEMA = "bubble-amphibious-quorum-v1";
export const APPROVAL_TYPE = "bubble-amphibious-approval-v1";
export const REQUEST_TYPE = "bubble-amphibious-request-v1";
export const PHASES = ["water", "air"] as const;
export type Phase = (typeof PHASES)[number];

const TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const REQUEST_KEYS = new Set([
  "schema",
  "type",
  "request_id",
  "action_digest",
  "era",
  "nonce",
]);
const APPROVAL_KEYS = new Set([
  "schema",
  "type",
  "request_id",
  "action_digest",
  "era",
  "nonce",
  "approver_id",
  "domain",
  "phase",
]);

export class AmphibiousError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AmphibiousError";
  }
}

export class FoamPolicyError extends AmphibiousError {
  constructor(message: string) {
    super(message);
    this.name = "FoamPolicyError";
  }
}

function isInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function token(value: unknown, name: string): string {
  if (typeof value !== "string" || !TOKEN_RE.test(value)) {
    throw new AmphibiousError(`${name} must be a token of 1-64 safe characters`);
  }
  return value;
}

function hex64(value: unknown, name: string): string {
  if (typeof value !== "string" || !HEX64_RE.test(value)) {
    throw new AmphibiousError(`${name} must be 64 lowercase hex characters`);
  }
  return value;
}

export class Approver {
  readonly approver_id: string;
  readonly domain: string;
  readonly phase: Phase;
  readonly public: HybridPublicKey;

  constructor(input: { approver_id: string; domain: string; phase: string; public: HybridPublicKey }) {
    token(input?.approver_id, "approver_id");
    token(input?.domain, "domain");
    if (!PHASES.includes(input?.phase as Phase)) {
      throw new AmphibiousError(`phase must be one of (${PHASES.join(", ")})`);
    }
    if (!(input?.public instanceof HybridPublicKey)) {
      throw new AmphibiousError("approver public key is required");
    }
    this.approver_id = input.approver_id;
    this.domain = input.domain;
    this.phase = input.phase as Phase;
    this.public = input.public;
  }
}

export function registerApprover(
  approverId: string,
  domain: string,
  phase: string,
): { approver: Approver; keypair: HybridKeyPair } {
  if (!PHASES.includes(phase as Phase)) {
    throw new AmphibiousError(`phase must be one of (${PHASES.join(", ")})`);
  }
  const keypair = HybridKeyPair.generate();
  return {
    approver: new Approver({
      approver_id: token(approverId, "approver_id"),
      domain: token(domain, "domain"),
      phase,
      public: keypair.public,
    }),
    keypair,
  };
}

export interface QuorumRequest {
  schema: string;
  type: string;
  request_id: string;
  action_digest: string;
  era: number;
  nonce: string;
}

export function createRequest(input: {
  request_id: string;
  action_digest: string;
  era: number;
  nonce: string;
}): QuorumRequest {
  if (!isInt(input?.era) || input.era < 1) {
    throw new AmphibiousError("era must be an integer >= 1");
  }
  return {
    schema: SCHEMA,
    type: REQUEST_TYPE,
    request_id: token(input.request_id, "request_id"),
    action_digest: hex64(input.action_digest, "action_digest"),
    era: input.era,
    nonce: token(input.nonce, "nonce"),
  };
}

function checkRequest(request: unknown): QuorumRequest {
  if (!isPlainRecord(request) || Object.keys(request).length !== REQUEST_KEYS.size) {
    throw new AmphibiousError("malformed request shape");
  }
  if (!Object.keys(request).every((key) => REQUEST_KEYS.has(key))) {
    throw new AmphibiousError("malformed request shape");
  }
  if (request.schema !== SCHEMA || request.type !== REQUEST_TYPE) {
    throw new AmphibiousError("wrong request schema or type");
  }
  return createRequest({
    request_id: request.request_id as string,
    action_digest: request.action_digest as string,
    era: request.era as number,
    nonce: request.nonce as string,
  });
}

export function signApproval(
  approver: Approver,
  keypair: HybridKeyPair,
  request: unknown,
): SignedStatement {
  if (!(approver instanceof Approver)) {
    throw new AmphibiousError("approver must be a registered Approver");
  }
  if (!(keypair instanceof HybridKeyPair) || !samePublic(keypair.public, approver.public)) {
    throw new AmphibiousError("keypair does not match approver public key");
  }
  const req = checkRequest(request);
  const payload: Record<string, unknown> = {
    ...req,
    type: APPROVAL_TYPE,
    approver_id: approver.approver_id,
    domain: approver.domain,
    phase: approver.phase,
  };
  return signPayload(keypair, payload, { era: req.era, suite_id: PRODUCTION_SUITE });
}

function samePublic(a: HybridPublicKey, b: HybridPublicKey): boolean {
  if (a.classical.length !== b.classical.length || a.pqc.length !== b.pqc.length) return false;
  for (let i = 0; i < a.classical.length; i++) if (a.classical[i] !== b.classical[i]) return false;
  for (let i = 0; i < a.pqc.length; i++) if (a.pqc[i] !== b.pqc[i]) return false;
  return true;
}

export interface QuorumDecision {
  ok: boolean;
  reasons: string[];
  approvers: string[];
  domains: string[];
  phases: string[];
}

function registryMap(registry: unknown): Map<string, Approver> {
  const result = new Map<string, Approver>();
  if (registry instanceof Map) {
    for (const [key, value] of registry) {
      if (!(value instanceof Approver)) {
        throw new AmphibiousError("registry entries must be Approver objects");
      }
      if (key !== value.approver_id) {
        throw new AmphibiousError("registry keys must match approver_id");
      }
      result.set(key, value);
    }
  } else if (isPlainRecord(registry)) {
    for (const [key, value] of Object.entries(registry)) {
      if (!(value instanceof Approver)) {
        throw new AmphibiousError("registry entries must be Approver objects");
      }
      if (key !== value.approver_id) {
        throw new AmphibiousError("registry keys must match approver_id");
      }
      result.set(key, value);
    }
  } else if (Array.isArray(registry)) {
    for (const approver of registry) {
      if (!(approver instanceof Approver)) {
        throw new AmphibiousError("registry entries must be Approver objects");
      }
      if (result.has(approver.approver_id)) {
        throw new AmphibiousError(`duplicate registry approver: ${approver.approver_id}`);
      }
      result.set(approver.approver_id, approver);
    }
  } else {
    throw new AmphibiousError("registry must be a mapping or iterable");
  }
  const seenPublic = new Set<string>();
  for (const value of result.values()) {
    const publicId = `${Buffer.from(value.public.classical).toString("hex")}:${Buffer.from(value.public.pqc).toString("hex")}`;
    if (seenPublic.has(publicId)) {
      throw new AmphibiousError("duplicate approver public key across registry entries");
    }
    seenPublic.add(publicId);
  }
  return result;
}

export function evaluateQuorum(
  request: unknown,
  approvals: unknown,
  registry: unknown,
  options: {
    threshold: number;
    min_domains?: number;
    required_phases?: readonly string[];
  },
): QuorumDecision {
  const threshold = options?.threshold;
  const minDomains = options?.min_domains ?? threshold;
  const requiredPhases = options?.required_phases ?? PHASES;
  if (!isInt(threshold) || threshold < 1) {
    throw new AmphibiousError("threshold must be an integer >= 1");
  }
  if (!isInt(minDomains) || minDomains < 1) {
    throw new AmphibiousError("min_domains must be an integer >= 1");
  }
  if (
    !Array.isArray(requiredPhases) ||
    requiredPhases.length === 0 ||
    requiredPhases.some((phase) => !PHASES.includes(phase as Phase))
  ) {
    throw new AmphibiousError("required_phases must be a non-empty subset of PHASES");
  }
  if (new Set(requiredPhases).size !== requiredPhases.length) {
    throw new AmphibiousError("required_phases must not contain duplicates");
  }
  const failed = (reason: string): QuorumDecision => ({
    ok: false,
    reasons: [reason],
    approvers: [],
    domains: [],
    phases: [],
  });
  let req: QuorumRequest;
  try {
    req = checkRequest(request);
  } catch {
    return failed("malformed_request");
  }
  let registryEntries: Map<string, Approver>;
  try {
    registryEntries = registryMap(registry);
  } catch {
    return failed("malformed_registry");
  }
  if (
    approvals === null ||
    approvals === undefined ||
    typeof approvals === "string" ||
    approvals instanceof Uint8Array ||
    (isPlainRecord(approvals) && !Array.isArray(approvals))
  ) {
    return failed("malformed_approvals");
  }
  if (!Array.isArray(approvals)) {
    return failed("malformed_approvals");
  }

  const reasons: string[] = [];
  const seen = new Set<string>();
  const accepted: Approver[] = [];
  for (const approval of approvals) {
    const payload = isPlainRecord(approval) && isPlainRecord(approval.payload) ? approval.payload : null;
    const approverId = payload ? payload.approver_id : undefined;
    const label = typeof approverId === "string" ? approverId : "unknown";
    if (typeof approverId !== "string" || !registryEntries.has(approverId)) {
      reasons.push(`unregistered_approver:${label}`);
      continue;
    }
    if (seen.has(approverId)) {
      reasons.push(`duplicate_approver:${approverId}`);
      continue;
    }
    seen.add(approverId);
    const approver = registryEntries.get(approverId)!;
    if (
      !verifySignedStatement(approval, approver.public, {
        expected_suite: PRODUCTION_SUITE,
        expected_era: req.era,
      })
    ) {
      reasons.push(`invalid_approval:${approverId}`);
      continue;
    }
    if (!payload) {
      reasons.push(`invalid_approval:${approverId}`);
      continue;
    }
    const payloadKeys = Object.keys(payload);
    if (
      payloadKeys.length !== APPROVAL_KEYS.size ||
      !payloadKeys.every((key) => APPROVAL_KEYS.has(key))
    ) {
      reasons.push(`invalid_approval:${approverId}`);
      continue;
    }
    const requestFields: [string, string][] = [
      ["schema", "schema"],
      ["request_id", "request_id"],
      ["action_digest", "action_digest"],
      ["era", "era"],
      ["nonce", "nonce"],
    ];
    let mismatch = false;
    for (const [key] of requestFields) {
      if (payload[key] !== (req as unknown as Record<string, unknown>)[key]) {
        mismatch = true;
        break;
      }
    }
    if (mismatch) {
      reasons.push(`invalid_approval:${approverId}`);
      continue;
    }
    if (
      payload.schema !== SCHEMA ||
      payload.type !== APPROVAL_TYPE ||
      payload.approver_id !== approver.approver_id ||
      payload.domain !== approver.domain ||
      payload.phase !== approver.phase
    ) {
      reasons.push(`invalid_approval:${approverId}`);
      continue;
    }
    accepted.push(approver);
  }

  const phases = [...new Set(accepted.map((a) => a.phase))].sort();
  const domains = [...new Set(accepted.map((a) => a.domain))].sort();
  for (const phase of [...requiredPhases].sort()) {
    if (!phases.includes(phase as Phase)) {
      reasons.push(`missing_phase:${phase}`);
    }
  }
  const needDomains = Math.max(threshold, minDomains);
  if (domains.length < needDomains) {
    reasons.push(`insufficient_domains:${domains.length}<${needDomains}`);
  }
  return {
    ok: reasons.length === 0,
    reasons,
    approvers: accepted.map((a) => a.approver_id).sort(),
    domains,
    phases,
  };
}

export interface FoamReport {
  ok: boolean;
  reasons: string[];
  total: number;
  distinct_domains: number;
  max_domain_weight: number;
  domains_to_threshold: number | null;
  margin: number;
}

export function assessFoamMargin(
  domainWeights: unknown,
  options: {
    threshold: number;
    max_domain_weight?: number;
    min_margin?: number;
    min_domains?: number;
  },
): FoamReport {
  const threshold = options?.threshold;
  const maxDomainWeight = options?.max_domain_weight ?? 0.5;
  const minMargin = options?.min_margin ?? 2;
  const minDomains = options?.min_domains ?? 2;
  if (!isPlainRecord(domainWeights) || Object.keys(domainWeights).length === 0) {
    throw new AmphibiousError("domain_weights must be a non-empty mapping");
  }
  if (!isNumber(threshold) || threshold <= 0) {
    throw new AmphibiousError("threshold must be a positive finite number");
  }
  if (!isNumber(maxDomainWeight) || !(maxDomainWeight > 0 && maxDomainWeight <= 1)) {
    throw new AmphibiousError("max_domain_weight must be in (0, 1]");
  }
  if (!isInt(minMargin) || minMargin < 0) {
    throw new AmphibiousError("min_margin must be a non-negative int");
  }
  if (!isInt(minDomains) || minDomains < 1) {
    throw new AmphibiousError("min_domains must be an integer >= 1");
  }
  const weights: Record<string, number> = {};
  for (const [domain, weight] of Object.entries(domainWeights)) {
    token(domain, "domain");
    if (!isNumber(weight) || weight <= 0) {
      throw new AmphibiousError("every domain weight must be positive and finite");
    }
    weights[domain] = weight;
  }
  const total = Object.values(weights).reduce((acc, value) => acc + value, 0);
  if (!Number.isFinite(total)) {
    throw new AmphibiousError("total domain weight must be finite");
  }
  const maxWeight = Math.max(...Object.values(weights)) / total;
  const ordered = Object.values(weights).sort((a, b) => b - a);
  let running = 0;
  let domainsToThreshold: number | null = null;
  ordered.forEach((weight, index) => {
    running += weight;
    if (domainsToThreshold === null && running >= threshold) {
      domainsToThreshold = index + 1;
    }
  });

  const reasons: string[] = [];
  let margin: number;
  if (total < threshold || domainsToThreshold === null) {
    reasons.push("insufficient_shares");
    margin = 0;
  } else {
    margin = domainsToThreshold;
    if (margin < minMargin) {
      reasons.push("thin_margin");
    }
  }
  if (maxWeight > maxDomainWeight) {
    reasons.push("coarsened");
  }
  if (Object.keys(weights).length < minDomains) {
    reasons.push("too_few_domains");
  }
  return {
    ok: reasons.length === 0,
    reasons,
    total,
    distinct_domains: Object.keys(weights).length,
    max_domain_weight: maxWeight,
    domains_to_threshold: domainsToThreshold,
    margin,
  };
}

export function assertFoamMargin(report: unknown): void {
  if (!(report instanceof Object) || !("ok" in report) || !("reasons" in report)) {
    throw new FoamPolicyError("foam margin refused: invalid report");
  }
  const isReport =
    "total" in report && "distinct_domains" in report && "max_domain_weight" in report;
  if (!isReport) {
    throw new FoamPolicyError("foam margin refused: invalid report");
  }
  const value = report as FoamReport;
  if (!value.ok) {
    throw new FoamPolicyError(`foam margin refused: ${(value.reasons ?? []).join(", ")}`);
  }
}
