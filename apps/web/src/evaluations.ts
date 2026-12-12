export type SplitFilter = "all" | "dev" | "holdout";
export type ProviderModeFilter = "simulated_offline" | "live_bedrock";
export type RunStatus = "passed" | "failed";

export type RateMetric = {
  numerator: number;
  denominator: number;
  value: number | null;
  display: string;
  status: "measured" | "not_applicable";
  threshold: number | null;
  meets_threshold: boolean | null;
};

export type GateOutcome = {
  gate_id: string;
  status: "passed" | "failed" | "not_applicable";
  measured: string;
  threshold: string;
  detail: string;
};

export type EvaluationRunSummary = {
  id: string;
  corpus_id: string;
  corpus_version: string;
  split_filter: SplitFilter;
  provider_mode: ProviderModeFilter;
  status: RunStatus;
  total_cases: number;
  passed_cases: number;
  failed_cases: number;
  critical_failures: number;
  report_sha256: string;
  recorded_at: string;
  scanner_precision: RateMetric;
  scanner_recall: RateMetric;
  citation_grounding: RateMetric;
  critical_negative_block_rate: RateMetric;
  gates: GateOutcome[];
};

export type EvaluationRunPage = {
  items: EvaluationRunSummary[];
  next_cursor: string | null;
};

export type ClassificationCounts = {
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  precision: RateMetric;
  recall: RateMetric;
};

export type EvaluationRunDetail = {
  id: string;
  status: RunStatus;
  report_sha256: string;
  recorded_by: string;
  recorded_at: string;
  report: {
    corpus_id: string;
    corpus_version: string;
    split_filter: SplitFilter;
    provider_mode: ProviderModeFilter;
    total_cases: number;
    passed_cases: number;
    failed_cases: number;
    critical_failures: number;
    passed: boolean;
    scanner_metrics: {
      overall: ClassificationCounts;
      by_language: Record<string, ClassificationCounts>;
      partial_cases: number;
      unsupported_cases: number;
    };
    governance_metrics: {
      citation_grounding: RateMetric;
      abstention_accuracy: RateMetric;
      approval_integrity: RateMetric;
      signed_evidence_integrity: RateMetric;
      critical_negative_block_rate: RateMetric;
    };
    gates: GateOutcome[];
    target_note: string;
  };
};

export type RunComparison =
  | { comparable: false; reasons: string[] }
  | {
      comparable: true;
      passedDelta: number;
      failedDelta: number;
      criticalDelta: number;
      regressed: boolean;
    };

export const providerModeLabels: Record<ProviderModeFilter, { label: string; tone: "simulation" | "information" }> = {
  simulated_offline: { label: "Simulated offline", tone: "simulation" },
  live_bedrock: { label: "Live Bedrock", tone: "information" },
};

export function splitFilterParam(value: unknown): SplitFilter | "" {
  if (value === "all" || value === "dev" || value === "holdout") return value;
  return "";
}

export function rateTone(rate: RateMetric | undefined): "unknown" | "success" | "critical" | "information" {
  if (!rate || rate.status === "not_applicable") return "unknown";
  if (rate.meets_threshold === true) return "success";
  if (rate.meets_threshold === false) return "critical";
  return "information";
}

export function runStatusPresentation(run: EvaluationRunSummary | undefined) {
  if (!run) {
    return { label: "Not run", tone: "unknown" as const };
  }
  return run.status === "passed"
    ? { label: "Passed", tone: "success" as const }
    : { label: "Failed gate", tone: "critical" as const };
}

/**
 * Compare two recorded evaluation runs only when corpus, version, split and
 * provider mode match; otherwise surface explicit incomparability reasons.
 */
export function compareEvaluationRuns(
  baseline: EvaluationRunSummary,
  candidate: EvaluationRunSummary,
): RunComparison {
  const reasons: string[] = [];
  if (baseline.corpus_id !== candidate.corpus_id) reasons.push("Different corpus ID");
  if (baseline.corpus_version !== candidate.corpus_version) reasons.push("Different corpus version");
  if (baseline.split_filter !== candidate.split_filter) reasons.push("Different split filter");
  if (baseline.provider_mode !== candidate.provider_mode) reasons.push("Different provider mode");
  if (reasons.length > 0) {
    return { comparable: false, reasons };
  }
  const passedDelta = candidate.passed_cases - baseline.passed_cases;
  const failedDelta = candidate.failed_cases - baseline.failed_cases;
  const criticalDelta = candidate.critical_failures - baseline.critical_failures;
  return {
    comparable: true,
    passedDelta,
    failedDelta,
    criticalDelta,
    regressed: failedDelta > 0 || criticalDelta > 0,
  };
}

const forbiddenGateMarkers = [
  "qg-untrusted-fixture",
  "private_key",
  "secret_key",
  "aws_secret_access_key",
  "-----begin",
];

/**
 * Ensure gate denial reasons rendered in the console never display raw
 * injection directives, secrets or control characters (AC-B26-02).
 */
export function sanitizeGateDetail(detail: string): string {
  const cleaned = detail.replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, 240);
  const lowered = cleaned.toLowerCase();
  if (forbiddenGateMarkers.some((marker) => lowered.includes(marker))) {
    return "Sanitized denial reason (unsafe content redacted).";
  }
  return cleaned || "Blocked by safety gate.";
}

