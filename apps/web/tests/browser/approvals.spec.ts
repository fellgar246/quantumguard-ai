import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Browser, type Page } from "@playwright/test";
import type { Approval } from "../../src/approvals";

type Fixture = {
  approvalId: string; approvalPlanId: string; approvalPlanHash: string; conflictApprovalId: string; staleApprovalId: string;
};

const fixture = process.env.QG_COPILOT_FIXTURE
  ? JSON.parse(process.env.QG_COPILOT_FIXTURE) as Fixture : undefined;
const password = process.env.QG_COPILOT_PASSWORD;
const viewerPassword = process.env.QG_COPILOT_VIEWER_PASSWORD;
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const requester = "reviewer@copilot.example";
const approver = "approver@copilot.example";
const secondApprover = "second-approver@copilot.example";

test.use({ trace: "off", actionTimeout: 10_000 });
test.setTimeout(90_000);

async function signIn(page: Page, email: string, secret: string) {
  await page.goto("/approvals");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(secret);
  await page.getByRole("button", { name: "Sign in" }).click();
  const workspace = page.getByLabel("Active organization");
  await expect(workspace).toBeVisible();
  if (await workspace.locator("option:checked").textContent() !== "Copilot Alpha") {
    await workspace.selectOption({ label: "Copilot Alpha" });
    await expect(workspace.locator("option:checked")).toHaveText("Copilot Alpha");
  }
}

function recordWrites(page: Page) {
  const writes: string[] = [];
  page.on("request", (request) => {
    if (request.method() !== "GET" && request.url().includes("/api/workspace/") && !request.url().includes("/auth/")) {
      writes.push(new URL(request.url()).pathname);
    }
  });
  return writes;
}

/** Post outside the UI so the server's own decision can be checked. */
async function forcedDecision(page: Page, id: string, bindingHash: string) {
  return page.evaluate(async ({ id, bindingHash }) => {
    const session = await (await fetch("/api/workspace/auth/me")).json() as {
      csrf_token: string; active: { organization_id: string };
    };
    const response = await fetch(`/api/workspace/approvals/${id}/decision`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json", "x-qg-csrf": session.csrf_token,
        "x-qg-workspace": session.active.organization_id,
      },
      body: JSON.stringify({ outcome: "approved", reason: "Forced outside the review page.", binding_sha256: bindingHash }),
    });
    return { status: response.status, body: await response.json() as { code?: string } };
  }, { id, bindingHash });
}

async function openReview(page: Page, id: string) {
  const loaded = page.waitForResponse((response) => new URL(response.url()).pathname === `/api/workspace/approvals/${id}`);
  await page.goto(`/approvals/${id}`);
  const response = await loaded;
  expect(response.status()).toBe(200);
  await expect(page.getByRole("heading", { name: "Approval review" })).toBeFocused();
  return await response.json() as Approval;
}

async function signedInPage(browser: Browser, email: string) {
  const context = await browser.newContext();
  const page = await context.newPage();
  await signIn(page, email, password!);
  return { context, page };
}

test("an independent administrator approves the exact revision, then revokes it", async ({ page }) => {
  test.skip(!fixture || !password, "Run with the disposable Copilot console fixture.");
  const { approvalId, approvalPlanHash } = fixture!;
  await page.setViewportSize({ width: 1440, height: 900 });
  await signIn(page, approver, password!);
  const writes = recordWrites(page);
  await page.getByRole("link", { name: "Approvals" }).click();
  await expect(page.getByRole("heading", { name: "Approvals", exact: true })).toBeFocused();
  await page.getByLabel("Status").selectOption("pending");
  await expect(page).toHaveURL(/\/approvals\?status=pending$/);
  const queue = page.getByRole("region", { name: "Approval queue" });
  await expect(queue.getByRole("link", { name: `Review approval ${approvalId.slice(0, 8)}` })).toBeVisible();
  await expect(queue.getByText("Stale")).toBeVisible();
  await queue.getByRole("link", { name: `Review approval ${approvalId.slice(0, 8)}` }).click();
  await expect(page).toHaveURL(new RegExp(`/approvals/${approvalId}\\?from=pending$`));
  await expect(page.getByRole("heading", { name: "Approval review" })).toBeFocused();
  await expect(page.getByText("Pending review", { exact: true })).toBeVisible();
  await expect(page.getByText(approvalPlanHash, { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("list", { name: "Target scope" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Validation checks" }).getByText("Passed")).toHaveCount(5);
  await expect(page.getByRole("heading", { name: "Test plan" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Rollback", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Lab remediation" })).toBeVisible();
  await expect(page.getByText("Approval records a decision only.", { exact: false })).toBeVisible();
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);

  const approve = page.getByRole("button", { name: "Approve", exact: true });
  await approve.click();
  await expect(page.getByRole("alert").filter({ hasText: "Enter a reason" })).toBeVisible();
  await expect(page.getByLabel("Reason")).toBeFocused();
  await page.getByLabel("Reason").fill("Evidence, tests and rollback match the bound revision.");
  await approve.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Approve this exact revision?" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(approve).toBeFocused();
  expect(writes).toEqual([]);

  await approve.click();
  const decision = page.waitForResponse((response) => new URL(response.url()).pathname.endsWith(`/${approvalId}/decision`));
  await dialog.getByRole("button", { name: "Approve revision" }).click();
  const decided = await decision;
  expect(decided.status()).toBe(200);
  const submitted = decided.request().postDataJSON() as { outcome: string; binding_sha256: string };
  expect(submitted.outcome).toBe("approved");
  const approved = await decided.json() as Approval;
  expect(submitted.binding_sha256).toBe(approved.binding_sha256);
  expect(approved.external_effect).toBe(false);
  await expect(page.getByRole("heading", { name: "Status" })).toBeFocused();
  await expect(page.getByText("Recorded: approved.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Approved", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);

  await page.getByLabel("Reason").fill("Scope will change before remediation.");
  await page.getByRole("button", { name: "Revoke approval" }).click();
  const revokeDialog = page.getByRole("dialog", { name: "Revoke this approval?" });
  await expect(revokeDialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  const revocation = page.waitForResponse((response) => new URL(response.url()).pathname.endsWith(`/${approvalId}/revoke`));
  await revokeDialog.getByRole("button", { name: "Revoke approval" }).click();
  expect((await revocation).status()).toBe(200);
  await expect(page.getByText("Revoked", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Revoked", exact: true })).toBeVisible();
  expect(writes).toEqual([`/api/workspace/approvals/${approvalId}/decision`, `/api/workspace/approvals/${approvalId}/revoke`]);

  await page.getByRole("link", { name: "Back to approvals" }).click();
  // The revoked request left the pending filter, so focus returns to the page heading.
  await expect(page).toHaveURL(/\/approvals\?status=pending$/);
  await expect(page.getByRole("heading", { name: "Approvals", exact: true })).toBeFocused();
  await page.getByLabel("Status").selectOption("revoked");
  await expect(page.getByRole("link", { name: `Review approval ${approvalId.slice(0, 8)}` })).toBeVisible();
});

test("the server denies self-review and stale bindings and the page offers no decision", async ({ page }) => {
  test.skip(!fixture || !password, "Run with the disposable Copilot console fixture.");
  const { approvalPlanId, approvalPlanHash, conflictApprovalId, staleApprovalId } = fixture!;
  await signIn(page, requester, password!);
  // The first test revoked this plan's request, so its author can ask again from Copilot.
  await page.goto(`/copilot/${approvalPlanId}`);
  await page.getByLabel("Reason for review").fill("Re-request after the previous approval was revoked.");
  const created = page.waitForResponse((response) => response.url().endsWith(`/${approvalPlanId}/approval-requests`));
  await page.getByRole("button", { name: "Request approval of revision 1" }).click();
  const response = await created;
  expect(response.status()).toBe(201);
  expect(response.request().postDataJSON()).toMatchObject({ revision: 1, plan_hash: approvalPlanHash, expires_in_hours: 24 });
  const requested = await response.json() as Approval;
  await expect(page).toHaveURL(new RegExp(`/approvals/${requested.id}$`));
  await expect(page.getByText("Pending review", { exact: true })).toBeVisible();
  await expect(page.getByText("You requested this approval, so another administrator must review it.")).toBeVisible();
  const own = await openReview(page, conflictApprovalId);
  await expect(page.getByText("You requested this approval, so another administrator must review it.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Withdraw request" })).toBeVisible();
  const selfDenied = await forcedDecision(page, conflictApprovalId, own.binding_sha256);
  expect(selfDenied).toEqual({ status: 403, body: expect.objectContaining({ code: "self_review_denied" }) });

  await page.getByRole("link", { name: "Back to approvals" }).click();
  await signOut(page);
  await signIn(page, approver, password!);
  const stale = await openReview(page, staleApprovalId);
  expect(stale.stale_reasons).toEqual(["revision_superseded"]);
  await expect(page.getByText("Stale", { exact: true })).toBeVisible();
  await expect(page.getByText("A newer revision of this plan exists.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  const staleDenied = await forcedDecision(page, staleApprovalId, stale.binding_sha256);
  expect(staleDenied).toEqual({ status: 409, body: expect.objectContaining({ code: "approval_stale" }) });
  await page.reload();
  await expect(page.getByText("Pending review", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Approved", exact: true })).toHaveCount(0);
});

async function signOut(page: Page) {
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login$/);
}

test("a conflicting decision records nothing optimistic and asks for a fresh review", async ({ browser }) => {
  test.skip(!fixture || !password, "Run with the disposable Copilot console fixture.");
  const { conflictApprovalId } = fixture!;
  const first = await signedInPage(browser, approver);
  const second = await signedInPage(browser, secondApprover);
  try {
    const review = await openReview(first.page, conflictApprovalId);
    await openReview(second.page, conflictApprovalId);
    await second.page.getByLabel("Reason").fill("The rollback does not cover the shared configuration.");
    await second.page.getByRole("button", { name: "Reject" }).click();
    const rejection = second.page.waitForResponse((response) => response.url().endsWith(`/${conflictApprovalId}/decision`));
    await second.page.getByRole("dialog").getByRole("button", { name: "Reject request" }).click();
    expect((await rejection).status()).toBe(200);

    await first.page.getByLabel("Reason").fill("Approving the revision displayed earlier.");
    await first.page.getByRole("button", { name: "Approve", exact: true }).click();
    const conflict = first.page.waitForResponse((response) => response.url().endsWith(`/${conflictApprovalId}/decision`));
    await first.page.getByRole("dialog").getByRole("button", { name: "Approve revision" }).click();
    const result = await conflict;
    expect(result.status()).toBe(409);
    expect(result.request().postDataJSON()).toMatchObject({ binding_sha256: review.binding_sha256 });
    const alert = first.page.getByRole("alert").filter({ hasText: "Nothing was recorded" });
    await expect(alert).toBeFocused();
    await expect(first.page.getByText("Pending review", { exact: true })).toBeVisible();
    await expect(first.page.getByText("Recorded:", { exact: false })).toHaveCount(0);
    await expect(first.page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
    await alert.getByRole("button", { name: "Reload approval" }).click();
    await expect(first.page.getByText("Rejected", { exact: true }).first()).toBeVisible();
    await expect(first.page.getByText("The rollback does not cover the shared configuration.")).toBeVisible();
  } finally {
    await first.context.close();
    await second.context.close();
  }
});

test("keyboard review restores context and stays usable in both themes and narrow viewports", async ({ page }) => {
  test.skip(!fixture || !password, "Run with the disposable Copilot console fixture.");
  const { staleApprovalId } = fixture!;
  await page.setViewportSize({ width: 375, height: 820 });
  await signIn(page, approver, password!);
  const writes = recordWrites(page);
  await openReview(page, staleApprovalId);
  await page.getByRole("navigation", { name: "Evidence sections" }).getByRole("link", { name: "Tests" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Test plan" })).toBeFocused();
  await page.getByRole("navigation", { name: "Evidence sections" }).getByRole("link", { name: "Lab remediation" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Lab remediation" })).toBeFocused();
  await expect(page.getByText("Not started", { exact: true })).toBeVisible();
  await expect(page.getByText("A lab patch can be generated only from an approved request.")).toBeVisible();
  await page.getByRole("link", { name: "Back to approvals" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("link", { name: `Review approval ${staleApprovalId.slice(0, 8)}` })).toBeFocused();
  await page.goBack();
  await expect(page.getByRole("heading", { name: "Approval review" })).toBeFocused();
  await expect(page.getByText("A newer revision of this plan exists.")).toBeVisible();
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.setViewportSize({ width: 320, height: 820 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  await page.getByRole("button", { name: "Switch to dark theme" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/approvals");
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  expect(writes).toEqual([]);
});

test("a viewer sees approvals as unavailable and makes no approval request", async ({ page }) => {
  test.skip(!fixture || !viewerPassword, "Run with the disposable Copilot console fixture.");
  await page.goto("/copilot");
  await page.getByLabel("Email").fill("viewer@copilot.example");
  await page.getByLabel("Password").fill(viewerPassword!);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByLabel("Active organization")).toBeVisible();
  const approvalRequests: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/api/workspace/approvals") || request.url().includes("/approval-requests")) {
      approvalRequests.push(request.url());
    }
  });
  await expect(page.getByText("Approvals (unavailable)", { exact: false })).toBeVisible();
  await page.goto(`/approvals/${fixture!.approvalId}`);
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("Approval access requires an administrator or analyst.");
  await page.goto("/approvals");
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("Approval access requires an administrator or analyst.");
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  expect(approvalRequests).toEqual([]);
});
