export type ReviewStatus = "draft" | "validated" | "needs_review" | "blocked";
export type PlanReference = { id: string; revision: number; plan_hash: string };
type CheckStatus = "passed" | "needs_review" | "blocked" | "not_evaluated";
type Issue = { code: string; disposition: "needs_review" | "blocked"; section: string | null; index: number | null };
type Check = { status: CheckStatus; issues: Issue[] };

export const validationChecks = [
  ["format", "Format"],
  ["context", "Context"],
  ["citations", "Citation evidence"],
  ["compatibility", "Compatibility"],
  ["safety", "Safety"],
] as const;

export type ValidationReceipt = {
  revision: number;
  input_sha256: string;
  recorded_at: string;
  policy_version: string;
  active_corpus_sha256: string | null;
  active_matrix_version: string | null;
  report: Record<(typeof validationChecks)[number][0], Check> & {
    plan_hash: string;
    status: Exclude<ReviewStatus, "draft">;
  };
};

export type Citation = {
  chunk_id: string;
  source_id: string;
  source_version: string;
  canonical_url: string;
  location: { kind: "pdf_page"; page: number } | { kind: "json_pointer"; pointer: string } | { kind: "text" };
  start: number;
  end: number;
};

export type PlanAction = { id: string; instruction: string; expected_result: string };
type Step = {
  id: string; objective: string; proposed_change: string; impact: string;
  target: { kind: string; id: string; version: string };
  depends_on: string[]; citation_ids: string[]; test_ids: string[]; rollback_ids: string[];
};

export type MigrationPlan = {
  id: string; application_id: string; repository_id: string | null;
  source_run_id: string; snapshot_id: string; revision: number; plan_hash: string;
  created_at: string; status: ReviewStatus; summary: string;
  provider: { name: "mock" | "bedrock"; model_id: string };
  policy_version: string; compatibility_matrix_version: string | null;
  steps: Step[]; citations: Citation[]; unresolved_citation_ids: string[];
  assumptions: string[]; unknowns: string[]; prerequisites: string[];
  compatibility_checks: { id: string; library_id: string; library_version: string; algorithm_id: string; purpose: string }[];
  test_plan: PlanAction[]; rollback: PlanAction[]; latest_validation: ValidationReceipt | null;
};

export const planStatus = {
  draft: { label: "Draft", tone: "unknown" },
  validated: { label: "Validated", tone: "success" },
  needs_review: { label: "Needs review", tone: "medium" },
  blocked: { label: "Blocked", tone: "critical" },
  passed: { label: "Passed", tone: "success" },
  not_evaluated: { label: "Not evaluated", tone: "unknown" },
} satisfies Record<ReviewStatus | CheckStatus, { label: string; tone: string }>;

export function planRevision(value: unknown) {
  if (typeof value !== "string" || !/^[1-9][0-9]{0,9}$/.test(value)) return undefined;
  const revision = Number(value);
  return revision <= 2_147_483_647 ? revision : undefined;
}

export function planPath(id: string, revision?: number) {
  return `/copilot/${id}${revision === undefined ? "" : `?revision=${revision}`}`;
}

export function citationUrl(value: string): string | undefined {
  try {
    const url = new URL(value);
    if (url.protocol === "https:" && !url.username && !url.password) return url.href;
  } catch {
    // The citation can still be shown as provenance without an external link.
  }
}
