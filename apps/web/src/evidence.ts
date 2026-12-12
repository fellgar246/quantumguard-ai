export type SigningMode = "simulated" | "real";
export type SigningProvider = "mock" | "aws_kms";
export type SigningAlgorithm = "MOCK_HMAC_SHA256" | "ML_DSA_65";
export type KeyStatus = "active" | "retired" | "revoked";

export type EvidenceSubjectKind =
  | "cbom_export"
  | "cbom_diff"
  | "tls_observation"
  | "risk_assessment"
  | "migration_plan_revision"
  | "approval_record"
  | "remediation_reassessment";

export type VerificationStatus =
  | "verified_simulated"
  | "verified_pqc"
  | "invalid"
  | "untrusted_key"
  | "simulated_rejected"
  | "oversize_manifest"
  | "provider_unavailable";

export type ArtifactDescriptor = {
  id: string;
  kind: string;
  media_type: string;
  size_bytes: number;
  sha256: string;
};

export type ArtifactCheckResult = {
  id: string;
  expected_size_bytes: number;
  actual_size_bytes: number | null;
  expected_sha256: string;
  actual_sha256: string | null;
  matched: boolean;
  reason: "matched" | "artifact_missing" | "artifact_size_mismatch" | "artifact_hash_mismatch";
};

export type SignedArtifactSummary = {
  id: string;
  application_id: string;
  repository_id: string | null;
  snapshot_id: string;
  subject_kind: EvidenceSubjectKind;
  subject_object_id: string;
  manifest_sha256: string;
  manifest_bytes_length: number;
  key_id: string;
  provider: SigningProvider;
  mode: SigningMode;
  algorithm: SigningAlgorithm;
  created_at: string;
  signed_at: string;
};

export type SignedArtifactPage = {
  items: SignedArtifactSummary[];
  next_cursor: string | null;
};

export type SignedArtifactDetail = {
  id: string;
  application_id: string;
  repository_id: string | null;
  snapshot_id: string;
  source_run_id: string | null;
  subject: {
    kind: EvidenceSubjectKind;
    object_id: string;
    related_ids: { role: string; object_id: string }[];
  };
  provenance: {
    scanner_version: string | null;
    rule_catalog_version: string | null;
    cbom_schema_version: string | null;
    policy_version: string | null;
    policy_sha256: string | null;
  };
  manifest_sha256: string;
  manifest_bytes_length: number;
  artifacts: ArtifactDescriptor[];
  key_id: string;
  provider: SigningProvider;
  mode: SigningMode;
  algorithm: SigningAlgorithm;
  created_by: string;
  created_at: string;
  signed_at: string;
  signature_b64: string;
  permissions: { sign: boolean; verify: boolean };
};

export type SignedArtifactVerification = {
  signed_artifact_id: string;
  status: VerificationStatus;
  verified: boolean;
  verified_pqc: boolean;
  mode: SigningMode | null;
  provider: SigningProvider | null;
  algorithm: SigningAlgorithm | null;
  key_id: string | null;
  key_status: KeyStatus | null;
  manifest_id: string | null;
  manifest_sha256: string | null;
  manifest_bytes_length: number | null;
  reason: string;
  detail: string;
  artifact_checks: ArtifactCheckResult[];
  checked_at: string;
};

export const MAX_MANIFEST_BYTES = 4096;

export const evidenceSubjectLabels: Record<EvidenceSubjectKind, string> = {
  cbom_export: "CBOM export",
  cbom_diff: "CBOM diff",
  tls_observation: "TLS observation",
  risk_assessment: "Risk assessment",
  migration_plan_revision: "Migration plan revision",
  approval_record: "Approval record",
  remediation_reassessment: "Remediation reassessment",
};

export const subjectKinds = Object.keys(evidenceSubjectLabels) as EvidenceSubjectKind[];
export const signableSubjectKinds = ["cbom_export", "remediation_reassessment"] as const;
export type SignableSubjectKind = typeof signableSubjectKinds[number];

export function signingPath(kind: SignableSubjectKind, id: string) {
  return `/evidence?${new URLSearchParams({ sign_kind: kind, sign_id: id })}#sign-evidence`;
}

export function subjectFilter(value: unknown): EvidenceSubjectKind | "" {
  if (typeof value === "string" && Object.hasOwn(evidenceSubjectLabels, value)) {
    return value as EvidenceSubjectKind;
  }
  return "";
}

export function modePresentation(mode: SigningMode, provider: SigningProvider) {
  if (mode === "real" && provider === "aws_kms") {
    return { label: "Real (AWS KMS)", tone: "information" as const };
  }
  return { label: "Simulated (local mock)", tone: "simulation" as const };
}

/**
 * Only an explicit backend real post-quantum verification result may carry a
 * verified PQC claim. Simulated results never qualify.
 */
export function isAuthoritativePqcVerification(
  result: SignedArtifactVerification | undefined,
): boolean {
  return Boolean(
    result &&
      result.status === "verified_pqc" &&
      result.verified &&
      result.verified_pqc &&
      result.mode === "real",
  );
}

export function verificationPresentation(result: SignedArtifactVerification | undefined) {
  if (!result) {
    return {
      label: "Pending server verification",
      tone: "unknown" as const,
      summary: "Run server verification to check canonical bytes, artifact digests and key trust.",
    };
  }
  if (isAuthoritativePqcVerification(result)) {
    return {
      label: "Verified PQC",
      tone: "success" as const,
      summary: "Trusted post-quantum signature, canonical manifest and artifact digests verified by the backend.",
    };
  }
  switch (result.status) {
    case "verified_simulated":
      return {
        label: "Simulated — not PQ-verified",
        tone: "simulation" as const,
        summary: "Canonical manifest, artifacts and local mock signature matched. This is simulated and carries no post-quantum verification claim.",
      };
    case "simulated_rejected":
      return {
        label: "Simulated signature rejected",
        tone: "critical" as const,
        summary: "Real post-quantum verification was required, so the simulated signature was rejected.",
      };
    case "untrusted_key":
      return {
        label: "Untrusted key",
        tone: "critical" as const,
        summary: result.detail,
      };
    case "oversize_manifest":
      return {
        label: "Oversize manifest",
        tone: "critical" as const,
        summary: result.detail,
      };
    case "provider_unavailable":
      return {
        label: "Provider unavailable",
        tone: "medium" as const,
        summary: result.detail,
      };
    case "invalid":
    default:
      return {
        label: "Invalid signature or digest",
        tone: "critical" as const,
        summary: result.detail,
      };
  }
}
