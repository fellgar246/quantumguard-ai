import { strict as assert } from "node:assert";
import { test } from "node:test";
import {
  auditOutcomeFilter,
  formatMicroUsd,
  usageKindPresentation,
} from "../../src/audit.ts";

test("formatMicroUsd keeps missing estimates explicitly Unknown and formats simulated/reported", () => {
  assert.equal(formatMicroUsd(null), "Unknown");
  assert.equal(formatMicroUsd(undefined), "Unknown");
  assert.equal(formatMicroUsd(0), "$0.0000");
  assert.equal(formatMicroUsd(32000), "$0.0320");
  assert.equal(formatMicroUsd(15_000_000), "$15.0000");
});

test("usageKindPresentation distinguishes simulated, reported, pending and unknown", () => {
  assert.equal(usageKindPresentation("simulated").tone, "simulation");
  assert.equal(usageKindPresentation("reported").tone, "information");
  assert.equal(usageKindPresentation("pending").tone, "medium");
  assert.equal(usageKindPresentation("unknown").tone, "unknown");
  assert.equal(auditOutcomeFilter("denied"), "denied");
  assert.equal(auditOutcomeFilter("other"), "");
});
