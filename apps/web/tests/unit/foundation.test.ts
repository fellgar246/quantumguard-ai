import { strict as assert } from "node:assert";
import { test } from "node:test";
import { isReady, safeProblem } from "../../src/health.ts";
import { pageWindow, validLimit } from "../../src/pagination.ts";
import { describeStatus } from "../../src/status.ts";

test("states use independent presentation with a neutral fallback", () => {
  assert.equal(describeStatus("partial").tone, "medium");
  assert.equal(describeStatus("simulated").tone, "simulation");
  assert.equal(describeStatus("loading").label, "Checking API");
  assert.equal(describeStatus("empty").label, "No results");
  assert.equal(describeStatus("constructor").tone, "unknown");
  assert.equal(describeStatus({ status: "ready" }).label, "Unknown");
});

test("only fixed readiness and redacted problem values are accepted", () => {
  assert.equal(isReady({ status: "live" }), false);
  assert.equal(isReady({ status: "ready" }), true);
  const correlation = "63eeda99-4cec-4f55-8098-f8d430446687";
  assert.deepEqual(
    safeProblem({ code: "database_unavailable", correlation_id: correlation, detail: "fixture input" }),
    { code: "database_unavailable", correlation },
  );
  assert.equal(safeProblem({ code: "database_unavailable", correlation_id: "fixture input" }).correlation, undefined);
  assert.deepEqual(safeProblem({ code: "unrecognized", detail: "fixture input" }), { code: "api_unavailable" });
});

test("the cursor has a safe default and cannot exceed the displayed data", () => {
  assert.equal(validLimit("101"), 25);
  assert.equal(validLimit("100"), 100);
  assert.deepEqual(pageWindow(32, 25, "sample-25"), { start: 25, end: 32, previous: "sample-0", next: null });
  assert.deepEqual(pageWindow(4, 25, "sample-25"), { start: 0, end: 4, previous: null, next: null });
});
