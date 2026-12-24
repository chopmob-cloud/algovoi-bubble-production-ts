// SPDX-License-Identifier: Apache-2.0
// Port of production_metrics.py (algovoi-bubble-production 0.1.0).
//
// Bounded, secret-free operational metrics with a bounded Prometheus text
// renderer. Only allowlisted metric names and a bounded reason label exist,
// so callers cannot attach secrets, key material, plaintext or free labels.

export const ALLOWED_NAMES: ReadonlySet<string> = new Set([
  "broker_refusals_total",
  "broker_rate_limit_hits_total",
  "anchor_failures_total",
  "witness_conflicts_total",
  "audit_chain_failures_total",
  "ceremony_latency_seconds",
  "audit_backlog_records",
  "clock_skew_seconds",
]);

const COUNTER_NAMES: ReadonlySet<string> = new Set([
  "broker_refusals_total",
  "broker_rate_limit_hits_total",
  "anchor_failures_total",
  "witness_conflicts_total",
  "audit_chain_failures_total",
]);

export const ALLOWED_REASONS: ReadonlySet<string> = new Set([
  "bad_auth",
  "bad_policy",
  "rate_limit",
  "anchor_failure",
  "witness_conflict",
  "head_conflict",
  "audit_chain_failure",
  "clock_skew",
  "ceremony_timeout",
]);

export const MAX_ABS_VALUE = 1_000_000_000_000;

export class MetricsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MetricsError";
  }
}

function validReason(reason: unknown): string {
  if (typeof reason !== "string" || !ALLOWED_REASONS.has(reason)) {
    throw new MetricsError("reason label must be an allowlisted reason token");
  }
  return reason;
}

export class ProductionMetrics {
  readonly #values = new Map<string, number>();
  readonly #labels = new Map<string, Array<[string, string]>>();

  static key(name: unknown, reason: unknown): { id: string; labels: Array<[string, string]> } {
    if (typeof name !== "string" || !ALLOWED_NAMES.has(name)) {
      throw new MetricsError("unknown metric name");
    }
    const labels: Array<[string, string]> =
      reason === undefined || reason === null ? [] : [["reason", validReason(reason)]];
    return { id: `${name}|${JSON.stringify(labels)}`, labels };
  }

  inc(name: string, amount: unknown = 1, options: { reason?: string } = {}): void {
    if (typeof name !== "string" || !COUNTER_NAMES.has(name)) {
      throw new MetricsError("metric is not a counter");
    }
    if (
      typeof amount !== "number" ||
      !Number.isInteger(amount) ||
      amount < 0 ||
      amount > MAX_ABS_VALUE
    ) {
      throw new MetricsError("counter increment must be a bounded non-negative int");
    }
    const { id, labels } = ProductionMetrics.key(name, options.reason);
    this.#values.set(id, (this.#values.get(id) ?? 0) + amount);
    this.#labels.set(id, labels);
  }

  setValue(name: string, value: unknown, options: { reason?: string } = {}): void {
    if (typeof name === "string" && COUNTER_NAMES.has(name)) {
      throw new MetricsError("counter cannot be set directly");
    }
    if (typeof value !== "number" || !Number.isFinite(value) || Math.abs(value) > MAX_ABS_VALUE) {
      throw new MetricsError("gauge value must be a bounded finite number");
    }
    const { id, labels } = ProductionMetrics.key(name, options.reason);
    this.#values.set(id, value);
    this.#labels.set(id, labels);
  }

  renderPrometheus(): string {
    const entries = [...this.#values.entries()].map(([id, value]) => {
      const name = id.slice(0, id.indexOf("|"));
      return { name, labels: this.#labels.get(id) ?? [], value };
    });
    entries.sort((a, b) => {
      if (a.name !== b.name) return a.name < b.name ? -1 : 1;
      if (a.labels.length !== b.labels.length) return a.labels.length - b.labels.length;
      const ak = JSON.stringify(a.labels);
      const bk = JSON.stringify(b.labels);
      return ak < bk ? -1 : ak > bk ? 1 : 0;
    });
    const lines = entries.map(({ name, labels, value }) => {
      const rendered = Number.isInteger(value) ? String(value) : String(value);
      if (labels.length > 0) {
        const labelText = labels.map(([k, v]) => `${k}="${v}"`).join(",");
        return `${name}{${labelText}} ${rendered}`;
      }
      return `${name} ${rendered}`;
    });
    return lines.join("\n") + (lines.length > 0 ? "\n" : "");
  }
}
