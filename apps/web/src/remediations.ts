import type { Approval } from "./approvals";
import type { ScanStatus } from "./scans";

export type RemediationStatus =
  | "claimed" | "denied" | "test_failed" | "rescan_queued" | "rescan_running"
  | "rescan_failed" | "reassessment_ready" | "reassessed";
export type RemediationDenial =
  | "approval_revoked" | "approval_expired" | "approval_stale" | "approval_conflict"
  | "lab_unavailable" | "lab_unsafe" | "base_changed" | "template_inapplicable";

export type Remediation = {
  id: string; approval_id: string; binding_sha256: string; plan_id: string; revision: number; plan_hash: string;
  application_id: string; repository_id: string; base_snapshot: string; requested_by: string; requested_at: string;
  status: RemediationStatus; denial: RemediationDenial | null; denied_at: string | null;
  template: { id: string; version: string; fixture: string; test_id: string };
  patch: {
    patch_sha256: string; identity_sha256: string; base_snapshot: string; result_snapshot: string;
    changed_paths: string[]; content: string; authorization_id: string; created_at: string;
  } | null;
  check: { test_id: string; status: "passed" | "failed"; code: string; checked_at: string } | null;
  rescan: { scan_id: string; status: ScanStatus; failure_code: string | null; requested_at: string } | null;
  reassessment: {
    from_version_id: string; to_version_id: string; coverage_assessment: "regressed" | "unknown";
    coverage_reasons: string[]; added: number; modified: number; not_observed: number; reassessed_at: string;
  } | null;
  permissions: { execute: boolean; reassess: boolean };
  external_effect: "none"; pull_request: "disabled"; checked_at: string;
};

export const remediationStatus = {
  claimed: { label: "Claimed", tone: "medium" },
  denied: { label: "Denied before the patch", tone: "critical" },
  test_failed: { label: "Fixed test failed", tone: "critical" },
  rescan_queued: { label: "Rescan queued", tone: "medium" },
  rescan_running: { label: "Rescan running", tone: "medium" },
  rescan_failed: { label: "Rescan failed", tone: "critical" },
  reassessment_ready: { label: "Ready to reassess", tone: "medium" },
  reassessed: { label: "Reassessed", tone: "success" },
} satisfies Record<RemediationStatus, { label: string; tone: string }>;

export const remediationDenials: Record<RemediationDenial, string> = {
  approval_revoked: "The approval was revoked or rejected before the patch, so nothing was changed.",
  approval_expired: "The approval expired before the patch, so nothing was changed.",
  approval_stale: "The plan, validation or scope changed after approval, so nothing was changed.",
  approval_conflict: "The approval claim no longer matches this remediation, so nothing was changed.",
  lab_unavailable: "The lab fixture is not available on this server, so nothing was changed.",
  lab_unsafe: "The lab fixture contains an entry the template refuses to read, so nothing was changed.",
  base_changed: "The lab fixture no longer matches the approved base snapshot, so nothing was changed.",
  template_inapplicable: "The template no longer applies to the lab fixture, so nothing was changed.",
};

export const coverageReasons: Record<string, string> = {
  target_partial: "The rescan ended with partial coverage.",
  increased_limitations: "The rescan reported more coverage limitations.",
  detector_changed: "The scanner version or configuration changed.",
  scope_unverified: "Equivalent coverage has not been verified.",
};

/** Lab remediation needs an approved, current and unclaimed binding. */
export function canStartRemediation(approval: Approval) {
  return approval.status === "approved" && approval.stale_reasons.length === 0 && approval.claim === null &&
    approval.plan.plan_hash === approval.binding.plan_hash;
}

/** Confirm that a response belongs to the approval binding the operator examined. */
export function sameRemediationBinding(approval: Approval, remediation: Remediation) {
  return remediation.approval_id === approval.id && remediation.binding_sha256 === approval.binding_sha256 &&
    remediation.plan_hash === approval.binding.plan_hash && remediation.revision === approval.binding.revision;
}

/** Classify each diff line by its leading marker; the text itself is never interpreted. */
export function diffLines(content: string) {
  return content.split("\n").filter((line, index, lines) => line || index < lines.length - 1).map((line) => ({
    line,
    kind: line.startsWith("+++") || line.startsWith("---") ? "header" as const
      : line.startsWith("@@") ? "hunk" as const
        : line.startsWith("+") ? "added" as const
          : line.startsWith("-") ? "removed" as const : "context" as const,
  }));
}
