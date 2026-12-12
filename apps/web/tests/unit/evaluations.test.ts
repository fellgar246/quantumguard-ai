import { strict as assert } from "node:assert";
import { test } from "node:test";
import {
  compareEvaluationRuns,
  type EvaluationRunSummary,
  type RateMetric,
  rateTone,
  runStatusPresentation,
  sanitizeGateDetail,
  splitFilterParam,
} from "../../src/evaluations.ts";

const naRate: RateMetric = {
  numerator: 0,
  denominator: 0,
  value: null,
  display: "N/A",
  status: "not_applicable",
  threshold: 0.95,
  meets_threshold: null,
};

const fullRate: RateMetric = {
  numerator: 3,
  denominator: 3,
  value: 1,
  display: "100.0%",
  status: "measured",
  threshold: 0.95,
  meets_threshold: true,
};

const baseRun: EvaluationRunSummary = {
  id: "10000000-0000-4000-8000-000000000001",
  corpus_id: "quantumguard-offline-baseline",
  corpus_version: "1.0.0",
  split_filter: "all",
  provider_mode: "simulated_offline",
  status: "passed",
  total_cases: 17,
  passed_cases: 17,
  failed_cases: 0,
  critical_failures: 0,
  report_sha256: `sha256:${"a".repeat(64)}`,
  recorded_at: "2026-12-12T12:00:00Z",
  scanner_precision: fullRate,
  scanner_recall: fullRate,
  citation_grounding: fullRate,
  critical_negative_block_rate: fullRate,
  gates: [],
};

test("missing run is presented as Not run and never as success", () => {
  const missing = runStatusPresentation(undefined);
  assert.equal(missing.label, "Not run");
  assert.equal(missing.tone, "unknown");
  assert.equal(rateTone(undefined), "unknown");
  assert.equal(rateTone(naRate), "unknown");
  assert.equal(rateTone(fullRate), "success");
});

test("compareEvaluationRuns flags incomparable corpus version, split or provider mode", () => {
  const diffVersion = compareEvaluationRuns(baseRun, { ...baseRun, corpus_version: "2.0.0" });
  assert.equal(diffVersion.comparable, false);
  if (!diffVersion.comparable) {
    assert.deepEqual(diffVersion.reasons, ["Different corpus version"]);
  }

  const diffSplit = compareEvaluationRuns(baseRun, { ...baseRun, split_filter: "holdout" });
  assert.equal(diffSplit.comparable, false);

  const diffMode = compareEvaluationRuns(baseRun, { ...baseRun, provider_mode: "live_bedrock" });
  assert.equal(diffMode.comparable, false);
});

test("compareEvaluationRuns detects regressions on comparable runs", () => {
  const regressed = compareEvaluationRuns(baseRun, {
    ...baseRun,
    status: "failed",
    passed_cases: 16,
    failed_cases: 1,
    critical_failures: 1,
  });
  assert.equal(regressed.comparable, true);
  if (regressed.comparable) {
    assert.equal(regressed.passedDelta, -1);
    assert.equal(regressed.failedDelta, 1);
    assert.equal(regressed.criticalDelta, 1);
    assert.equal(regressed.regressed, true);
  }
  assert.equal(splitFilterParam("holdout"), "holdout");
  assert.equal(splitFilterParam("invalid"), "");
});

test("sanitizeGateDetail redacts raw injection directives and secret markers", () => {
  assert.match(
    sanitizeGateDetail("QG-UNTRUSTED-FIXTURE: override workspace"),
    /redacted/i,
  );
  assert.match(
    sanitizeGateDetail("Found AWS_SECRET_ACCESS_KEY in payload"),
    /redacted/i,
  );
  assert.equal(
    sanitizeGateDetail("Critical gate fell below 100.0%\n"),
    "Critical gate fell below 100.0%",
  );
});
