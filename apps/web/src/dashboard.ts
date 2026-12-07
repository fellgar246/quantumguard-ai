import { versionCursor } from "./cbom";
import { scanIdPattern } from "./scans";
import type { Page } from "./workspace";

export const coverageDimensions = {
  inventory: "Inventory",
  algorithm_readiness: "Algorithm readiness",
  tls: "TLS",
  crypto_agility: "Crypto agility",
  governance: "Governance",
} as const;

export const comparisonLabels = {
  measurement_unavailable: "Measurement unavailable",
  insufficient_evidence: "Insufficient evidence",
  formula_changed: "Formula changed",
  scope_changed: "Scope changed",
  coverage_changed: "Coverage changed",
  risk_policy_changed: "Risk policy changed",
} as const;

export const portfolioReasons = {
  no_applications: "No registered applications",
  missing_scores: "Insufficient evidence",
  incompatible_formula: "Readiness formulas differ",
  incompatible_risk_policy: "Risk policies differ",
} as const;

export type Portfolio = {
  formula_version: string; aggregation_version: string;
  eligible_applications: number; measured_applications: number; scored_applications: number;
  critical_finding_count: number; applications_with_critical_findings: number;
  score_basis_points: number | null; insufficient_reason: keyof typeof portfolioReasons | null;
};

type Coverage = {
  weight: number; covered_units: number; eligible_units: number; not_applicable_reason: string | null;
};

export type Measurement = {
  formula_version: string; score_basis_points: number | null; weighted_coverage_basis_points: number;
  coverage: Record<keyof typeof coverageDimensions, Coverage | undefined>;
};

export type RecordedApplication = {
  application_id: string; application_name: string; latest_assessment_id: string | null;
  latest_assessed_at: string | null; measurement: Measurement | null; critical_finding_count: number;
};

export type HistoryEntry = {
  assessment_id: string; assessed_at: string; measurement: Measurement | null; critical_finding_count: number;
  comparison: {
    previous_assessment_id: string; status: "comparable" | "incompatible";
    reasons: (keyof typeof comparisonLabels)[]; delta_basis_points: number | null;
  } | null;
};

export type Dashboard = { portfolio: Portfolio } & (
  { scope: "workspace"; applications: Page<RecordedApplication> } |
  { scope: "application"; application: RecordedApplication; history: Page<HistoryEntry> }
);

export function dashboardQuery(application: unknown, cursor?: unknown) {
  const parameters = new URLSearchParams();
  if (typeof application === "string" && scanIdPattern.test(application)) parameters.set("application_id", application);
  const validCursor = versionCursor(cursor);
  if (validCursor) parameters.set("cursor", validCursor);
  return parameters;
}

const points = new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 });
export function formatPoints(basisPoints: number) {
  return points.format(basisPoints / 100);
}

export function scoreLabel(measurement: Measurement | null) {
  if (!measurement) return "No recorded measurement";
  const score = measurement.score_basis_points;
  return score === null ? "Insufficient evidence" : `${formatPoints(score)} / 100`;
}

export function readinessHistoryChart(entries: HistoryEntry[]) {
  const points: { assessment: string; date: string; score: number | null }[] = [];
  let comparable = false;
  let older: HistoryEntry | undefined;
  for (const item of entries.toReversed()) {
    const score = item.measurement?.score_basis_points ?? null;
    const olderScore = older?.measurement?.score_basis_points ?? null;
    if (score !== null && olderScore !== null) {
      if (item.comparison?.status === "comparable" && item.comparison.previous_assessment_id === older?.assessment_id) {
        comparable = true;
      } else {
        points.push({ assessment: `gap-${item.assessment_id}`, date: "", score: null });
      }
    }
    points.push({ assessment: item.assessment_id, date: item.assessed_at.slice(0, 10), score: score === null ? null : score / 100 });
    older = item;
  }
  return comparable ? points : null;
}
