import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { readFileSync } from "node:fs";

const fixtures = new URL("./fixtures/evidence/", import.meta.url);
const manifest = JSON.parse(readFileSync(new URL("manifest.v1.json", fixtures), "utf8"));
const expectedCanonical = readFileSync(new URL("manifest-canonical.v1.json", fixtures));
const signature = JSON.parse(readFileSync(new URL("signature.v1.json", fixtures), "utf8"));
const mutations = JSON.parse(readFileSync(new URL("mutation-cases.v1.json", fixtures), "utf8"));

const MAX_MANIFEST_BYTES = 4096;
const MOCK_SIGNER_DOMAIN = "quantumguard.mock-signer.v1:";

function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.keys(value)
      .sort()
      .map((key) => [key, sortKeys(value[key])]),
  );
}

function compareStrings(left, right) {
  if (left === right) return 0;
  return left < right ? -1 : 1;
}

function normalizeUtc(value) {
  const date = new Date(value);
  assert.ok(!Number.isNaN(date.getTime()), `Invalid timestamp: ${value}`);
  return date.toISOString().replace(/\.000Z$/, "Z");
}

function canonicalManifestBytes(raw) {
  const normalized = {
    schema_version: "1.0",
    canonical_profile: "quantumguard.evidence-manifest.v1",
    repository_id: null,
    source_run_id: null,
    provenance: {
      scanner_version: null,
      rule_catalog_version: null,
      cbom_schema_version: null,
      policy_version: null,
      policy_sha256: null,
    },
    ...structuredClone(raw),
  };
  normalized.provenance = {
    scanner_version: null,
    rule_catalog_version: null,
    cbom_schema_version: null,
    policy_version: null,
    policy_sha256: null,
    ...normalized.provenance,
  };
  for (const key of ["manifest_id", "tenant_id", "application_id", "repository_id", "source_run_id"]) {
    if (normalized[key] != null) normalized[key] = normalized[key].toLowerCase();
  }
  normalized.subject.object_id = normalized.subject.object_id.toLowerCase();
  normalized.subject.related_ids = (normalized.subject.related_ids ?? []).map((item) => ({
    role: item.role,
    object_id: item.object_id.toLowerCase(),
  }));
  normalized.subject.related_ids.sort(
    (left, right) =>
      compareStrings(left.role, right.role) ||
      compareStrings(left.object_id, right.object_id),
  );
  normalized.created_at = normalizeUtc(normalized.created_at);
  normalized.artifacts.sort((left, right) => compareStrings(left.id, right.id));
  return Buffer.from(JSON.stringify(sortKeys(normalized)), "utf8");
}

function sha256Digest(bytes) {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function withMutation(document, { operation, path, value }) {
  const next = structuredClone(document);
  const container = path.slice(0, -1).reduce((parent, key) => parent[key], next);
  const key = path.at(-1);
  if (operation === "set") container[key] = value;
  else if (operation === "reverse") container[key].reverse();
  else if (operation === "delete") delete container[key];
  else throw new Error(`Unsupported mutation operation: ${operation}`);
  return next;
}

const canonical = canonicalManifestBytes(manifest);
assert.ok(canonical.length <= MAX_MANIFEST_BYTES, "Canonical manifest exceeds 4096 bytes");
assert.deepEqual(canonical, expectedCanonical);
assert.equal(sha256Digest(canonical), signature.manifest_sha256);
assert.equal(canonical.length, signature.manifest_bytes_length);

const artifactFiles = {
  "cbom-diff": "artifacts/cbom-diff.v1.json",
  "lab-patch": "artifacts/lab-patch.v1.diff",
  "reassessment-summary": "artifacts/reassessment-summary.v1.json",
};
for (const descriptor of manifest.artifacts) {
  const bytes = readFileSync(new URL(artifactFiles[descriptor.id], fixtures));
  assert.equal(bytes.length, descriptor.size_bytes, `Size mismatch for ${descriptor.id}`);
  assert.equal(sha256Digest(bytes), descriptor.sha256, `Digest mismatch for ${descriptor.id}`);
}

const expectedTag = createHmac("sha256", Buffer.from(MOCK_SIGNER_DOMAIN + signature.key_id, "utf8"))
  .update(canonical)
  .digest("base64");
assert.equal(signature.signature_b64, expectedTag);

for (const mutation of mutations) {
  const mutated = withMutation(manifest, mutation);
  const mutatedBytes = canonicalManifestBytes(mutated);
  const changed = !mutatedBytes.equals(expectedCanonical);
  assert.equal(changed, mutation.changes_bytes, mutation.name);
}

console.log(
  `Node verified the v1 evidence manifest (${canonical.length} bytes), 3 artifacts, simulated signature and ${mutations.length} mutations.`,
);
