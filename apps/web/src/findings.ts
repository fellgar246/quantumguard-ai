import { versionCursor } from "./cbom";
import type { coverageDimensions } from "./dashboard";
import { assetIdPattern, scanIdPattern } from "./scans";

export const severities = {
  critical: "Critical", high: "High", medium: "Medium", low: "Low", informational: "Informational", unassessed: "Unassessed",
} as const;
export const categories = {
  conventional: "Conventional", pqc_transition: "PQC transition", evidence_quality: "Evidence quality",
} as const;
export const dispositions = {
  risk: "Risk", observation: "Observation", needs_review: "Needs review", control_observed: "Control observed",
} as const;

export type FindingFilters = {
  severity?: keyof typeof severities;
  category?: keyof typeof categories;
  rule_id?: string;
  disposition?: keyof typeof dispositions;
};
export type FindingsScope = FindingFilters & {
  application_id?: string; assessment_id?: string; cursor?: string; focus_finding?: string; focus_critical?: string;
};

export type Finding = {
  id: string; rule_id: string; rule_version: string;
  category: keyof typeof categories; disposition: keyof typeof dispositions; base_severity: keyof typeof severities;
  rationale: string; recommendation_category: string;
  references: { id: string; title: string; edition: string; location: string }[];
  evidence: { evidence_digest: string } & (
    { source: "inventory"; scan_id: string; snapshot_id: string; asset_id: string; evidence_hash: string } |
    { source: "tls"; tls_scan_id: string; attempt_id: string; origin: string; profile_id: string; observed_at: string }
  );
  matched_facts: Record<string, string | number>;
  observed_facts: Record<string, string | number>;
};

export type Assessment = {
  id: string; application_id: string; created_at: string; input_digest: string; approved_snapshot: string | null;
  finding_count: number; policy: { version: string; digest: string };
  inventory_coverage: { status: "completed" | "partial"; files_analyzed: number; files_eligible: number } | null;
};

type DimensionResult = {
  weight: number; covered_units: number; eligible_units: number;
  credit_numerator: number; credit_denominator: number; credit_ceiling: number | null;
  evidence: { passed: number; failed: number; unknown: number } |
    { reason: "no_cryptographic_usage" | "no_tls_endpoints"; evidence_digest: string };
};

export const insufficientReasons = {
  missing_inventory_baseline: "Inventory baseline unavailable",
  insufficient_inventory_coverage: "Inventory coverage below the minimum",
  insufficient_weighted_coverage: "Weighted coverage below the minimum",
} as const;
export const inventoryStates = {
  not_assessed: "Not assessed", scope_incomplete: "Scope incomplete", unavailable: "Unavailable", expired: "Expired", retained: "Retained",
} as const;
export const priorityFactors = {
  high_application_criticality: "High application criticality", critical_application: "Critical application",
  production_environment: "Production environment", confidential_data: "Confidential data", restricted_data: "Restricted data",
  long_confidentiality_horizon: "Long confidentiality horizon",
} as const;

export type Readiness = {
  application_id: string; formula_version: string; assessment: { id: string; created_at: string } | null;
  score_basis_points: number | null; band: "low" | "developing" | "high" | null;
  weighted_coverage_basis_points: number; applicable_weight: number;
  dimensions: Record<keyof typeof coverageDimensions, DimensionResult>;
  insufficient_reason: keyof typeof insufficientReasons | null;
  inventory_state: keyof typeof inventoryStates; tls_fixture_endpoints: number;
  critical_finding_count: number; critical_finding_ids: string[];
  priority_version: string;
  priority_context: {
    application_criticality: string; production: boolean; sensitivity: string; confidentiality_until: string; exposure: "unknown";
  };
  prioritized_findings: {
    finding_id: string; rule_id: string; rule_version: string; base_severity: keyof typeof severities;
    priority_points: number; adjustments: { factor: keyof typeof priorityFactors; points: number }[];
  }[];
};

function choice<T extends string>(value: unknown, labels: Record<T, string>) {
  return typeof value === "string" && Object.hasOwn(labels, value) ? value as T : undefined;
}

export function findingFilters(input: Record<string, unknown>): FindingFilters {
  return {
    severity: choice(input.severity, severities),
    category: choice(input.category, categories),
    rule_id: typeof input.rule_id === "string" && /^(PQC|CRYPTO)-[0-9]{3}$/.test(input.rule_id) ? input.rule_id : undefined,
    disposition: choice(input.disposition, dispositions),
  };
}

function uuid(value: unknown) {
  return typeof value === "string" && scanIdPattern.test(value) ? value : undefined;
}

function digest(value: unknown) {
  return typeof value === "string" && assetIdPattern.test(value) ? value : undefined;
}

export function findingsScope(input: Record<string, unknown>): FindingsScope {
  return {
    ...findingFilters(input),
    application_id: uuid(input.application_id),
    assessment_id: uuid(input.assessment_id),
    cursor: versionCursor(input.cursor),
    focus_finding: digest(input.focus_finding),
    focus_critical: digest(input.focus_critical),
  };
}

function parameters(values: Record<string, string | undefined>) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) {
    if (value) query.set(key, value);
  }
  return query;
}

export function findingsPath(scope: FindingsScope = {}) {
  const query = parameters(scope);
  return query.size ? `/findings?${query}` : "/findings";
}

export function findingPath(id: string, scope: FindingsScope, sourceAssessmentId?: string) {
  const query = parameters({ ...scope, focus_finding: undefined, focus_critical: undefined, source_assessment_id: sourceAssessmentId });
  return `/findings/${id.slice("sha256:".length)}?${query}`;
}

export function findingListQuery(scope: FindingsScope) {
  return parameters({ ...findingFilters(scope), cursor: scope.cursor, limit: "10" });
}
