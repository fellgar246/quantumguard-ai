import { strict as assert } from "node:assert";
import { test } from "node:test";
import {
  isAuthoritativePqcVerification,
  modePresentation,
  type SignedArtifactVerification,
  subjectFilter,
  verificationPresentation,
} from "../../src/evidence.ts";

const baseVerification: SignedArtifactVerification = {
  signed_artifact_id: "10000000-0000-4000-8000-000000000b24",
  status: "verified_simulated",
  verified: true,
  verified_pqc: false,
  mode: "simulated",
  provider: "mock",
  algorithm: "MOCK_HMAC_SHA256",
  key_id: "mock:local-sim-v1",
  key_status: "active",
  manifest_id: "10000000-0000-4000-8000-000000000b24",
  manifest_sha256: `sha256:${"a".repeat(64)}`,
  manifest_bytes_length: 1768,
  reason: "ok_simulated",
  detail: "Canonical manifest, artifacts and simulated signature verified (not PQ-verified).",
  artifact_checks: [],
  checked_at: "2026-12-11T12:05:01Z",
};

test("simulated verification never claims verified PQC", () => {
  assert.equal(isAuthoritativePqcVerification(undefined), false);
  assert.equal(isAuthoritativePqcVerification(baseVerification), false);
  // Even a malformed payload with simulated mode + verified_pqc=true is rejected
  assert.equal(
    isAuthoritativePqcVerification({ ...baseVerification, verified_pqc: true }),
    false,
  );
  const sim = verificationPresentation(baseVerification);
  assert.equal(sim.tone, "simulation");
  assert.match(sim.label, /Simulated/i);
  assert.match(sim.summary, /no post-quantum verification claim/i);
});

test("only an explicit real backend verified_pqc result displays Verified PQC", () => {
  const realVerified: SignedArtifactVerification = {
    ...baseVerification,
    status: "verified_pqc",
    verified: true,
    verified_pqc: true,
    mode: "real",
    provider: "aws_kms",
    algorithm: "ML_DSA_65",
    key_id: "arn:aws:kms:eu-central-1:111122223333:key/12345678-1234-4123-8123-1234567890ab",
    reason: "ok_pqc",
    detail: "Verified by AWS KMS ML-DSA-65.",
  };
  assert.equal(isAuthoritativePqcVerification(realVerified), true);
  const view = verificationPresentation(realVerified);
  assert.equal(view.tone, "success");
  assert.equal(view.label, "Verified PQC");
});

test("pending, tampered invalid, simulated_rejected and provider_unavailable stay distinct", () => {
  const pending = verificationPresentation(undefined);
  assert.equal(pending.tone, "unknown");
  assert.match(pending.label, /Pending/i);

  const tampered = verificationPresentation({
    ...baseVerification,
    status: "invalid",
    verified: false,
    reason: "artifact_hash_mismatch",
    detail: "Artifact integrity check failed (artifact_hash_mismatch).",
  });
  assert.equal(tampered.tone, "critical");
  assert.match(tampered.label, /Invalid/i);

  const rejected = verificationPresentation({
    ...baseVerification,
    status: "simulated_rejected",
    verified: false,
    reason: "simulated_not_allowed",
  });
  assert.equal(rejected.tone, "critical");
  assert.match(rejected.label, /rejected/i);

  const unavailable = verificationPresentation({
    ...baseVerification,
    status: "provider_unavailable",
    verified: false,
    mode: "real",
    provider: "aws_kms",
    algorithm: "ML_DSA_65",
    reason: "real_verifier_unavailable",
    detail: "No real post-quantum signature verifier is configured in offline mode.",
  });
  assert.equal(unavailable.tone, "medium");
  assert.equal(unavailable.label, "Provider unavailable");
});

test("mode presentation and URL subject filter reject unknown values", () => {
  assert.equal(modePresentation("simulated", "mock").tone, "simulation");
  assert.equal(modePresentation("real", "aws_kms").tone, "information");
  assert.equal(subjectFilter("cbom_export"), "cbom_export");
  assert.equal(subjectFilter("remediation_reassessment"), "remediation_reassessment");
  assert.equal(subjectFilter("not-a-valid-kind"), "");
  assert.equal(subjectFilter(undefined), "");
});
