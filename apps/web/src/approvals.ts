import type { MigrationPlan } from "./migration-plans";

export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired" | "revoked";
export type StaleReason = "revision_superseded" | "validation_outdated" | "policy_unavailable" | "scope_unavailable";
export type DecisionDenial = "role_denied" | "self_review_denied" | "approval_closed" | "approval_stale";

export type ApprovalSummary = {
  id: string; status: ApprovalStatus; stale_reasons: StaleReason[];
  plan_id: string; revision: number; plan_hash: string; application_id: string;
  requested_by: string; requested_at: string; expires_at: string; decided_at: string | null; checked_at: string;
};

export type ApprovalBinding = {
  profile: string; tenant_id: string; plan_id: string; revision: number; plan_hash: string;
  source_run_id: string; application_id: string; repository_id: string | null; snapshot_id: string;
  targets: { kind: string; id: string; version: string }[];
  validation_sha256: string; policy_version: string; policy_sha256: string;
  requested_by: string; requested_at: string; expires_at: string;
};

export type Approval = ApprovalSummary & {
  binding: ApprovalBinding; binding_sha256: string; reason: string;
  decision: { outcome: "approved" | "rejected"; reviewer_id: string; reason: string; decided_at: string } | null;
  revocation: { revoked_by: string; reason: string; revoked_at: string } | null;
  claim: { claimed_by: string; claimed_at: string } | null;
  permissions: { decide: boolean; decide_denial: DecisionDenial | null; revoke: boolean };
  plan: MigrationPlan; patch_preview: "unavailable"; external_effect: false;
};

export const approvalStatus = {
  pending: { label: "Pending review", tone: "medium" },
  approved: { label: "Approved", tone: "success" },
  rejected: { label: "Rejected", tone: "critical" },
  expired: { label: "Expired", tone: "unknown" },
  revoked: { label: "Revoked", tone: "unknown" },
} satisfies Record<ApprovalStatus, { label: string; tone: string }>;

export const staleLabels: Record<StaleReason, string> = {
  revision_superseded: "A newer revision of this plan exists.",
  validation_outdated: "The policy or evidence used for validation has changed.",
  policy_unavailable: "The validation policy is unavailable, so the binding cannot be checked.",
  scope_unavailable: "The repository snapshot authorization is no longer active.",
};

export const denialLabels: Record<DecisionDenial, string> = {
  role_denied: "Only an administrator can approve or reject a request.",
  self_review_denied: "You requested this approval, so another administrator must review it.",
  approval_closed: "This request is no longer awaiting a decision.",
  approval_stale: "The binding is stale. The requester must validate the latest revision and request approval again.",
};

export const approvalFilters = ["", "pending", "approved", "rejected", "expired", "revoked"] as const;
export type ApprovalFilter = (typeof approvalFilters)[number];

export function approvalFilter(value: unknown): ApprovalFilter {
  return approvalFilters.find((item) => item === value) ?? "";
}

export function approvalPath(id: string) {
  return `/approvals/${id}`;
}

export function actorLabel(actor: string, self: string) {
  return actor === self ? "You" : actor;
}

/** Confirm that a response describes the request the reviewer examined. */
export function sameBinding(left: Approval, right: Approval) {
  return left.id === right.id && left.binding_sha256 === right.binding_sha256 &&
    right.plan.plan_hash === right.binding.plan_hash && right.plan.revision === right.binding.revision;
}
