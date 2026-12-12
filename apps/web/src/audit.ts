export type AuditOutcome = "success" | "denied";
export type UsageBucketKind = "simulated" | "reported" | "unknown" | "not_invoked" | "pending";

export type AuditEventItem = {
  id: string;
  actor_id: string | null;
  correlation_id: string;
  event_type: string;
  outcome: AuditOutcome;
  resource_id: string | null;
  occurred_at: string;
  expires_at: string;
  event_hash: string;
};

export type AuditEventPage = {
  items: AuditEventItem[];
  next_cursor: string | null;
  audit_retention_days: number;
};

export type UsageBucket = {
  provider: "mock" | "bedrock";
  usage_kind: UsageBucketKind;
  invocations: number;
  input_tokens: number | null;
  output_tokens: number | null;
  reserved_cost_microusd: number;
  estimated_cost_microusd: number | null;
};

export type UsageSummaryView = {
  window_start: string;
  window_end: string;
  policy: {
    status: "configured" | "unavailable";
    daily_calls: number | null;
    daily_tokens: number | null;
    monthly_cost_microusd: number | null;
  };
  retention: {
    evidence_retention_days: number;
    audit_retention_days: number;
    artifact_retention_days: number;
  };
  buckets: UsageBucket[];
};

export function auditOutcomeFilter(value: unknown): AuditOutcome | "" {
  if (value === "success" || value === "denied") return value;
  return "";
}

/**
 * Format microUSD values while keeping null/missing estimates explicitly Unknown
 * instead of silently displaying $0.00.
 */
export function formatMicroUsd(value: number | null | undefined): string {
  if (value === null || value === undefined) return "Unknown";
  return `$${(value / 1_000_000).toFixed(4)}`;
}

export function usageKindPresentation(kind: UsageBucketKind) {
  switch (kind) {
    case "simulated":
      return { label: "Simulated (mock)", tone: "simulation" as const };
    case "reported":
      return { label: "Reported (estimated)", tone: "information" as const };
    case "pending":
      return { label: "Reserved (pending)", tone: "medium" as const };
    case "not_invoked":
      return { label: "Not invoked", tone: "unknown" as const };
    case "unknown":
    default:
      return { label: "Unknown usage", tone: "unknown" as const };
  }
}
