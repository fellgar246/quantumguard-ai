import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const fixtures = new URL("./fixtures/migration_plans/", import.meta.url);
const revision = JSON.parse(readFileSync(new URL("revision.v1.json", fixtures), "utf8"));
const cases = JSON.parse(readFileSync(new URL("hash-cases.v1.json", fixtures), "utf8"));

function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(Object.keys(value).sort().map((key) => [key, sortKeys(value[key])]));
}

function compareIds(left, right) {
  if (left === right) return 0;
  return left < right ? -1 : 1;
}

function canonicalBytes(content) {
  const normalized = {
    schema_version: "1.0",
    hash_profile: "quantumguard.plan-revision.v1",
    repository_id: null,
    assessment_id: null,
    finding_ids: [],
    compatibility_matrix_version: null,
    citations: [],
    assumptions: [],
    unknowns: [],
    compatibility_checks: [],
    prerequisites: [],
    ...structuredClone(content),
  };
  const uuidFields = [
    "plan_id", "tenant_id", "application_id", "repository_id", "source_run_id", "assessment_id",
  ];
  for (const key of uuidFields) {
    if (normalized[key] != null) normalized[key] = normalized[key].toLowerCase();
  }
  normalized.finding_ids.sort();
  normalized.citations.sort((left, right) => compareIds(left.chunk_id, right.chunk_id));
  normalized.compatibility_checks.sort((left, right) => compareIds(left.id, right.id));
  for (const check of normalized.compatibility_checks) {
    if (!Object.hasOwn(check, "citation_ids")) check.citation_ids = [];
    check.citation_ids.sort();
  }
  for (const step of normalized.steps) {
    for (const key of ["depends_on", "citation_ids", "compatibility_check_ids"]) {
      if (!Object.hasOwn(step, key)) step[key] = [];
      step[key].sort();
    }
    step.test_ids.sort();
    step.rollback_ids.sort();
  }
  return Buffer.from(JSON.stringify(sortKeys(normalized)), "utf8");
}

function withChange(document, { operation, path, value }) {
  const next = structuredClone(document);
  const container = path.slice(0, -1).reduce((parent, key) => parent[key], next);
  const key = path.at(-1);
  if (operation === "set") container[key] = value;
  else if (operation === "reverse") container[key].reverse();
  else if (operation === "delete") delete container[key];
  else throw new Error("Unsupported fixture operation.");
  return next;
}

function digest(bytes) {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

const expected = readFileSync(new URL("revision-canonical.v1.json", fixtures));
assert.deepEqual(canonicalBytes(revision.content), expected);
assert.equal(digest(expected), revision.plan_hash);
for (const fixture of cases) {
  const changed = withChange(revision, fixture);
  const changedHash = digest(canonicalBytes(changed.content));
  assert.equal(changedHash !== revision.plan_hash, fixture.changes_hash, fixture.name);
}
console.log(`Node verified the v1 canonical bytes and ${cases.length} hash mutations.`);
