import { strict as assert } from "node:assert";
import { test } from "node:test";
import type { Approval } from "../../src/approvals.ts";
import { canStartRemediation, diffLines, type Remediation, sameRemediationBinding } from "../../src/remediations.ts";

const hash = `sha256:${"a".repeat(64)}`;
const approval = {
  id: "approval", status: "approved", stale_reasons: [], claim: null, binding_sha256: hash,
  binding: { plan_hash: hash, revision: 1 }, plan: { plan_hash: hash, revision: 1 },
} as unknown as Approval;

test("only an approved, current and unclaimed binding can start lab remediation", () => {
  assert.equal(canStartRemediation(approval), true);
  assert.equal(canStartRemediation({ ...approval, status: "pending" }), false);
  assert.equal(canStartRemediation({ ...approval, stale_reasons: ["revision_superseded"] }), false);
  assert.equal(canStartRemediation({ ...approval, claim: { claimed_by: "user", claimed_at: "now" } }), false);
  assert.equal(canStartRemediation({ ...approval, plan: { ...approval.plan, plan_hash: `sha256:${"b".repeat(64)}` } }), false);
});

test("a remediation response must belong to the examined binding", () => {
  const remediation = { approval_id: "approval", binding_sha256: hash, plan_hash: hash, revision: 1 } as Remediation;
  assert.equal(sameRemediationBinding(approval, remediation), true);
  assert.equal(sameRemediationBinding(approval, { ...remediation, binding_sha256: `sha256:${"0".repeat(64)}` }), false);
  assert.equal(sameRemediationBinding(approval, { ...remediation, revision: 2 }), false);
});

test("diff lines are classified by marker and kept as text", () => {
  const lines = diffLines("--- a/example.py\n+++ b/example.py\n@@ -1 +1 @@\n-old\n+<b>new</b>\n same\n");
  assert.deepEqual(lines.map(({ kind }) => kind), ["header", "header", "hunk", "removed", "added", "context"]);
  assert.equal(lines[4].line, "+<b>new</b>");
});
