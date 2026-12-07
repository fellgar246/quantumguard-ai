import type { Page } from "./workspace";

export const scanLabels = {
  queued: "Queued", running: "Running", completed: "Completed", partial: "Partial",
  failed: "Failed", cancelled: "Cancelled",
} as const;
export type ScanStatus = keyof typeof scanLabels;
export const assetLabels = {
  algorithm: "Algorithm", library: "Library", tls_protocol: "TLS protocol", certificate: "Certificate",
} as const;
export type AssetType = keyof typeof assetLabels;

export type ScanSummary = {
  id: string;
  requested_by: string;
  status: ScanStatus;
  scope: { application_id: string; repository_id: string; authorization_id: string; snapshot: string; authorization_expires_at: string };
  queued_at: string;
  started_at: string | null;
  finished_at: string | null;
  cancel_requested_at: string | null;
  failure_code: string | null;
  evidence_status: "available" | "unavailable" | "expired";
  evidence_expires_at: string | null;
};
export type Scan = ScanSummary & {
  attempts: {
    id: string; number: number; status: Exclude<ScanStatus, "queued"> | "lease_expired";
    claimed_at: string; finished_at: string | null; failure_code: string | null;
  }[];
  report: {
    scanner_version: string; registry_version: string; registry_digest: string;
    input_manifest_digest: string; processed_manifest_digest: string;
    coverage: { files_eligible: number; files_analyzed: number; files_skipped: number; traversal_complete: boolean };
    warnings: { code: string; count: number }[];
    evidence_count: number;
  } | null;
};
export type Observation = {
  id: string;
  observation: {
    asset_type: AssetType; asset_id: string; algorithm_id?: string | null; library_id?: string | null;
    protocol?: string | null; path: string; line_start: number; line_end: number;
    parameter_set?: string | null; key_size_bits: number | null; purpose: string; operation: string;
    language: string; detection_method: string; evidence_hash: string;
    usage_level: string; confidence: string; rule_id: string;
    certificate?: { public_key_algorithm: string; signature_algorithm: string; not_before: string; not_after: string; is_ca: boolean } | null;
  };
};
export type InventoryItem = {
  asset_id: string; asset_type: AssetType; label: string; source_count: number;
  usage_count: number; usage_levels: string[];
};
export type InventoryPage = Page<InventoryItem> & {
  scan_id: string; snapshot: string; scan_status: "completed" | "partial";
};

export const scanIdPattern = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
export const assetIdPattern = /^sha256:[a-f0-9]{64}$/;

export function scanHistoryQuery(application: unknown, status: unknown) {
  const query = new URLSearchParams();
  if (typeof application === "string" && scanIdPattern.test(application)) query.set("application_id", application);
  if (typeof status === "string" && Object.hasOwn(scanLabels, status)) query.set("status", status);
  return query;
}

export function scanActive(status: ScanStatus) {
  return status === "queued" || status === "running";
}

export function utcLabel(value: string) {
  return `${value.slice(0, 19).replace("T", " ")} UTC`;
}
