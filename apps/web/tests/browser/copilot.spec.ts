import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { ValidationReceipt } from "../../src/migration-plans";

type Fixture = {
  planId: string; firstHash: string; latestHash: string; runId: string;
  unsupportedPlanId: string; rejectedRunId: string; exhaustedRunId: string;
};

const fixture = process.env.QG_COPILOT_FIXTURE
  ? JSON.parse(process.env.QG_COPILOT_FIXTURE) as Fixture : undefined;
const password = process.env.QG_COPILOT_PASSWORD;
const viewerPassword = process.env.QG_COPILOT_VIEWER_PASSWORD;
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

test.use({ trace: "off", actionTimeout: 10_000 });
test.setTimeout(90_000);

async function signIn(page: Page, email: string, password: string) {
  await page.goto("/copilot");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByLabel("Active organization")).toBeVisible();
}

async function validate(page: Page, planId: string) {
  const response = page.waitForResponse((item) =>
    new URL(item.url()).pathname === `/api/workspace/migration-plans/${planId}/validate`);
  await page.getByRole("button", { name: "Validate plan" }).focus();
  await page.keyboard.press("Enter");
  const result = await response;
  expect(result.status()).toBe(200);
  expect(await result.headerValue("cache-control")).toBe("private, no-store");
  return {
    receipt: await result.json() as ValidationReceipt,
    submitted: result.request().postDataJSON() as { revision: number; plan_hash: string },
  };
}

test("reviews and validates stored revisions with scoped citations, tests and rollback", async ({ page }) => {
  test.skip(!fixture || !password, "Run with the disposable Copilot console fixture.");
  const { planId, firstHash, latestHash } = fixture!;
  await page.setViewportSize({ width: 1440, height: 900 });
  await signIn(page, "reviewer@copilot.example", password!);
  const workspace = page.getByLabel("Active organization");
  if (await workspace.locator("option:checked").textContent() !== "Copilot Alpha") {
    await workspace.selectOption({ label: "Copilot Alpha" });
    await expect(page.getByRole("link", { name: "Synthetic migration application" })).toBeVisible();
  }
  const posts: string[] = [];
  page.on("request", (request) => {
    if (request.method() === "POST" && request.url().includes("/migration-plans/")) posts.push(request.url());
  });
  await page.getByRole("link", { name: "Migration Copilot" }).click();
  await page.getByLabel("Migration plan ID").fill(planId);
  await page.getByRole("button", { name: "Open plan" }).click();
  await expect(page).toHaveURL(new RegExp(`/copilot/${planId}$`));
  await expect(page.getByRole("heading", { name: "Migration plan", exact: true })).toBeFocused();
  await expect(page.getByRole("heading", { name: "Revision 2" })).toBeVisible();
  await expect(page.getByText(latestHash, { exact: true })).toBeVisible();
  await expect(page.getByText("<strong>Review the revised fixture</strong>", { exact: true })).toBeVisible();
  await expect(page.locator("strong").filter({ hasText: "Review the revised fixture" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Unresolved citation" })).toBeVisible();
  await expect(page.locator('a[href*="untrusted.example"]')).toHaveCount(0);
  await expect(page.getByText("No validation has been recorded for this revision.")).toBeVisible();
  expect(posts).toHaveLength(0);

  const blocked = await validate(page, planId);
  expect(blocked.submitted).toEqual({ revision: 2, plan_hash: latestHash });
  expect(blocked.receipt.report.status).toBe("blocked");
  await expect(page.getByRole("heading", { name: "Validation results" })).toBeFocused();
  await expect(page.getByText("Citation metadata does not match the retrieved source.")).toBeVisible();
  await expect(page.getByRole("list", { name: "Validation checks" }).getByText("Blocked")).toBeVisible();

  await page.getByRole("link", { name: "Previous revision" }).click();
  await expect(page).toHaveURL(/\?revision=1$/);
  await expect(page.getByRole("heading", { name: "Revision 1" })).toBeVisible();
  await expect(page.getByText(firstHash, { exact: true })).toBeVisible();
  const citation = page.getByRole("link", { name: /Open source.*synthetic-library-compatibility/ });
  await expect(citation).toHaveAttribute("href", "https://standards.test/compatibility/1");
  await expect(citation).toHaveAttribute("rel", "noopener noreferrer");
  await expect(page.getByText("Version 1.0 · Characters", { exact: false })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Test plan" })).toBeVisible();
  await expect(page.getByText("Peer identity and certificate trust are verified.", { exact: false })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Rollback", exact: true })).toBeVisible();
  await expect(page.getByText("Restore the reviewed fixture baseline while preserving all validation controls.")).toBeVisible();
  expect(posts).toHaveLength(1);

  const accepted = await validate(page, planId);
  expect(accepted.submitted).toEqual({ revision: 1, plan_hash: firstHash });
  expect(accepted.receipt.report.status).toBe("validated");
  await expect(page.getByRole("list", { name: "Validation checks" }).getByText("Passed")).toHaveCount(5);
  await page.reload();
  await expect(page.getByRole("list", { name: "Validation checks" }).getByText("Passed")).toHaveCount(5);
  expect(posts).toHaveLength(2);

  await page.getByRole("navigation", { name: "Plan sections" }).getByRole("link", { name: "Citations" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Citations", exact: true })).toBeFocused();
  await expect(citation).toBeVisible();
  await page.getByRole("link", { name: "Open another plan" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Migration Copilot" })).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(/revision=1/);
  await expect(page.getByRole("heading", { name: "Migration plan", exact: true })).toBeFocused();
  await expect(page.getByText(firstHash, { exact: true })).toBeVisible();
  expect(posts).toHaveLength(2);

  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.setViewportSize({ width: 320, height: 820 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  await page.getByRole("button", { name: "Switch to dark theme" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.setViewportSize({ width: 375, height: 820 });
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);

  await page.getByRole("link", { name: "Latest revision" }).click();
  await expect(page.getByRole("heading", { name: "Revision 2" })).toBeVisible();
  await expect(page.getByText("Citation metadata does not match the retrieved source.")).toBeVisible();
  await workspace.selectOption({ label: "Copilot Beta" });
  await expect(page).toHaveURL(/\/copilot$/);
  await expect(page.getByRole("heading", { name: "Migration Copilot" })).toBeVisible();
  await page.goto(`/copilot/${planId}?revision=1`);
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("The requested resource was not found.");
  await expect(page.getByText(firstHash, { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Validate plan" })).toHaveCount(0);
});

test("a viewer cannot load a migration plan or start validation", async ({ page }) => {
  test.skip(!fixture || !viewerPassword, "Run with the disposable Copilot console fixture.");
  await signIn(page, "viewer@copilot.example", viewerPassword!);
  const planRequests: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/api/workspace/migration-plans/")) planRequests.push(request.url());
  });
  await page.goto(`/copilot/${fixture!.planId}`);
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("Migration plan access requires an administrator or analyst.");
  await expect(page.getByRole("button", { name: "Validate plan" })).toHaveCount(0);
  expect(planRequests).toEqual([]);
});

test("generates from a completed mock review and repairs into a new revision", async ({ page }) => {
  test.skip(!fixture || !password, "Run with the disposable Copilot console fixture.");
  await signIn(page, "reviewer@copilot.example", password!);
  const workspace = page.getByLabel("Active organization");
  if (await workspace.locator("option:checked").textContent() !== "Copilot Alpha") {
    await workspace.selectOption({ label: "Copilot Alpha" });
    await expect(page.getByRole("link", { name: "Synthetic migration application" })).toBeVisible();
  }
  await page.getByRole("link", { name: "Migration Copilot" }).click();
  await page.getByLabel("Review run ID").fill(fixture!.runId);
  const generation = page.waitForResponse((response) =>
    new URL(response.url()).pathname === "/api/workspace/migration-plans" && response.request().method() === "POST");
  await page.getByRole("button", { name: "Generate plan" }).click();
  const created = await generation;
  expect(created.status()).toBe(200);
  const first = await created.json() as { id: string; revision: number; plan_hash: string };
  expect(first.revision).toBe(1);
  await expect(page).toHaveURL(new RegExp(`/copilot/${first.id}\\?revision=1$`));
  await expect(page.getByText("Mock provider")).toBeVisible();
  await expect(page.getByText(fixture!.runId, { exact: true })).toBeVisible();
  await expect(page.getByText(first.plan_hash, { exact: true })).toBeVisible();
  const needsReview = await validate(page, first.id);
  expect(needsReview.receipt.report.status).toBe("needs_review");
  await expect(page.getByText("The proposed change or its procedures require policy review.")).toBeVisible();

  const repair = page.waitForResponse((response) => new URL(response.url()).pathname.endsWith(`/${first.id}/repair`));
  await page.getByRole("button", { name: "Repair revision" }).focus();
  await page.keyboard.press("Enter");
  const repaired = await repair;
  expect(repaired.status()).toBe(200);
  expect(repaired.request().postDataJSON()).toEqual({ revision: 1, plan_hash: first.plan_hash });
  const second = await repaired.json() as { id: string; revision: number; plan_hash: string };
  expect(second.id).toBe(first.id);
  expect(second.revision).toBe(2);
  expect(second.plan_hash).not.toBe(first.plan_hash);
  await expect(page.getByRole("heading", { name: "Revision 2" })).toBeVisible();
  await expect(page.getByText(second.plan_hash, { exact: true })).toBeVisible();
  await expect(page.getByText("No validation has been recorded for this revision.")).toBeVisible();
  const accepted = await validate(page, first.id);
  expect(accepted.receipt.report.status).toBe("validated");
  await expect(page.getByRole("button", { name: "Repair revision" })).toHaveCount(0);

  await page.getByRole("link", { name: "Previous revision" }).click();
  await expect(page.getByRole("heading", { name: "Revision 1" })).toBeVisible();
  await expect(page.getByText(first.plan_hash, { exact: true })).toBeVisible();
  await expect(page.getByText("The proposed change or its procedures require policy review.")).toBeVisible();
});

test("shows the mock mode and refuses missing citations and exhausted quotas", async ({ page }) => {
  test.skip(!fixture || !password, "Run with the disposable Copilot console fixture.");
  await signIn(page, "reviewer@copilot.example", password!);
  const workspace = page.getByLabel("Active organization");
  if (await workspace.locator("option:checked").textContent() !== "Copilot Alpha") {
    await workspace.selectOption({ label: "Copilot Alpha" });
    await expect(page.getByRole("link", { name: "Synthetic migration application" })).toBeVisible();
  }
  const writes: string[] = [];
  const external: string[] = [];
  await page.route("https://untrusted.example/**", async (route) => {
    external.push(route.request().url());
    await route.abort();
  });
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (request.method() === "POST" && /\/workspace\/(migration-plans|agent-runs)(?:\/|$)/.test(path)) writes.push(path);
  });
  await page.getByRole("link", { name: "Migration Copilot" }).click();
  await expect(page.getByText("Mock provider", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Generate plan" })).toBeEnabled();
  expect(writes).toEqual([]);

  for (const [runId, message] of [
    [fixture!.rejectedRunId, "The source review abstained and produced no plan draft."],
    [fixture!.exhaustedRunId, "The source review could not use the provider quota."],
  ]) {
    await page.getByLabel("Review run ID").fill(runId);
    const denial = page.waitForResponse((response) =>
      new URL(response.url()).pathname === "/api/workspace/migration-plans" && response.request().method() === "POST");
    await page.getByRole("button", { name: "Generate plan" }).click();
    const result = await denial;
    expect(result.status()).toBe(409);
    expect(await result.json()).toMatchObject({ code: "review_abstained" });
    await expect(page.getByRole("main").getByRole("alert")).toContainText(message);
    await expect(page).toHaveURL(/\/copilot$/);
    await expect(page.getByRole("link", { name: "external marker" })).toHaveCount(0);
    await expect(page.getByText("Untrusted fixture", { exact: false })).toHaveCount(0);
  }
  expect(writes).toEqual(["/api/workspace/migration-plans", "/api/workspace/migration-plans"]);
  expect(external).toEqual([]);
});

test("shows unsupported compatibility and unknowns without repairing unsupported evidence", async ({ page }) => {
  test.skip(!fixture || !password, "Run with the disposable Copilot console fixture.");
  await signIn(page, "reviewer@copilot.example", password!);
  const workspace = page.getByLabel("Active organization");
  if (await workspace.locator("option:checked").textContent() !== "Copilot Alpha") {
    await workspace.selectOption({ label: "Copilot Alpha" });
    await expect(page.getByRole("link", { name: "Synthetic migration application" })).toBeVisible();
  }
  const id = fixture!.unsupportedPlanId;
  await page.goto(`/copilot/${id}`);
  const blocked = await validate(page, id);
  expect(blocked.receipt.report.status).toBe("blocked");
  expect(blocked.receipt.report.compatibility.issues).toContainEqual(expect.objectContaining({ code: "compatibility_unsupported" }));
  await expect(page.getByText("The active matrix marks this combination as unsupported.")).toBeVisible();
  await expect(page.getByText("Replacement support is unconfirmed for this library version.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Test plan" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Rollback", exact: true })).toBeVisible();
  const denial = page.waitForResponse((response) => new URL(response.url()).pathname.endsWith(`/${id}/repair`));
  await page.getByRole("button", { name: "Repair revision" }).focus();
  await page.keyboard.press("Enter");
  const result = await denial;
  expect(result.status()).toBe(409);
  expect(await result.json()).toMatchObject({ code: "repair_unavailable" });
  await expect(page.getByRole("main").getByRole("alert")).toContainText("This revision requires review");
  await expect(page.getByRole("heading", { name: "Revision 1" })).toBeVisible();
});
