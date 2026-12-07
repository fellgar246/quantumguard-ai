import { scanIdPattern } from "./scans";
import type { Scan } from "./scans";

export const cbomMediaType = "application/vnd.cyclonedx+json";
export const cbomFilename = (id: string) => `cbom-${id}.json`;
export const versionPageSize = 10;

type Report = NonNullable<Scan["report"]>;
type Profile = { spec_version: string; schema_bundle_digest: string; mapping_version: string; report_schema: string; registry_digest: string };
export type CBOMCoverage = {
  status: "completed" | "partial";
  coverage: Report["coverage"];
  language_coverage: {
    language: string; files_eligible: number; files_analyzed: number; files_skipped: number;
    limited_files: number; parse_errors: number; parser_failures: number; unsupported_files: number;
  }[];
  warnings: Report["warnings"];
};
export type CBOMVersion = {
  id: string; application_id: string; repository_id: string; published_at: string; expires_at: string;
  artifact_sha256: string; asset_count: number;
  provenance: { snapshot: string; scan_id: string; scanner_version: string; profile: Profile };
  coverage: CBOMCoverage;
};
export type CBOMComparison = {
  coverage: { assessment: "regressed" | "unknown"; reasons: string[]; before: CBOMCoverage; after: CBOMCoverage };
  changes: {
    bom_ref: string; change: "added" | "modified" | "not_observed";
    before: { name: string } | null; after: { name: string } | null;
  }[];
};

export type CBOMComponent = {
  "bom-ref": string; name: string; type: string; cryptoProperties?: { assetType: string };
};

export type CBOMDocument = {
  components: CBOMComponent[];
  dependencies?: { ref: string; dependsOn?: string[]; provides?: string[] }[];
};

export function versionFilters(application: unknown, repository: unknown) {
  const query = new URLSearchParams();
  if (typeof application === "string" && scanIdPattern.test(application)) {
    query.set("application_id", application);
    if (typeof repository === "string" && scanIdPattern.test(repository)) query.set("repository_id", repository);
  }
  return query;
}

export function versionCursor(value: unknown) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{1,2048}$/.test(value) ? value : undefined;
}

export function sameProfile(left: CBOMVersion, right: CBOMVersion) {
  const a = left.provenance.profile, b = right.provenance.profile;
  return left.application_id === right.application_id && left.repository_id === right.repository_id &&
    a.spec_version === b.spec_version && a.schema_bundle_digest === b.schema_bundle_digest &&
    a.mapping_version === b.mapping_version && a.report_schema === b.report_schema && a.registry_digest === b.registry_digest;
}
