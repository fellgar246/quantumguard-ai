import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { Remediation } from "../../src/remediations";

type Fixture = { labApprovalId: string; reassessApprovalId: string; baseSnapshot: string };

const fixture = process.env.QG_COPILOT_FIXTURE
  ? JSON.parse(process.env.QG_COPILOT_FIXTURE) as Partial<Fixture> : undefined;
const ready = Boolean(fixture?.labApprovalId && fixture.reassessApprovalId);
const password = process.env.QG_COPILOT_PASSWORD;
const viewerPassword = process.env.QG_COPILOT_VIEWER_PASSWORD;
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const operator = "operator@remediation.example";
const approver = "approver@remediation.example";

test.use({ trace: "off", actionTimeout: 10_000 });
test.setTimeout(90_000);
// The tests share one approval, so the order of claim and review matters.
test.describe.configure({ mode: "serial" });

async function signIn(page: Page, email: string, secret: string) {
  await page.goto("/approvals");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(secret);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByLabel("Active organization").locator("option:checked")).toHaveText("Remediation Lab");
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

async function openRemediation(page: Page, id: string) {
  const loaded = page.waitForResponse((response) => new URL(response.url()).pathname === "/api/workspace/remediations");
  await page.goto(`/approvals/${id}`);
  expect((await loaded).status()).toBe(200);
  await expect(page.getByRole("heading", { name: "Approval review" })).toBeFocused();
  return page.getByRole("region", { name: "Lab remediation" });
}

/** Read through the workspace proxy outside the UI, with the active workspace. */
async function apiGet(page: Page, path: string) {
  return page.evaluate(async (path) => {
    const session = await (await fetch("/api/workspace/auth/me")).json() as { active: { organization_id: string } };
    const response = await fetch(`/api/workspace/${path}`, {
      headers: { "x-qg-workspace": session.active.organization_id },
    });
    return { status: response.status, body: await response.json() as Record<string, unknown> };
  }, path);
}

/** Post outside the UI so the server's own claim decision can be checked. */
async function forcedStart(page: Page, approvalId: string, bindingHash: string) {
  return page.evaluate(async ({ approvalId, bindingHash }) => {
    const session = await (await fetch("/api/workspace/auth/me")).json() as {
      csrf_token: string; active: { organization_id: string };
    };
    const response = await fetch("/api/workspace/remediations", {
      method: "POST",
      headers: {
        "Content-Type": "application/json", "x-qg-csrf": session.csrf_token,
        "x-qg-workspace": session.active.organization_id,
      },
      body: JSON.stringify({ approval_id: approvalId, binding_sha256: bindingHash }),
    });
    return { status: response.status, body: await response.json() as { code?: string } };
  }, { approvalId, bindingHash });
}

test("the operator claims an approval once and reviews the lab patch, fixed test and rescan", async ({ page }) => {
  test.skip(!ready || !password, "Run with the disposable remediation console fixture.");
  const { labApprovalId, baseSnapshot } = fixture as Fixture;
  await page.setViewportSize({ width: 1440, height: 900 });
  await signIn(page, operator, password!);
  const writes = recordWrites(page);
  const panel = await openRemediation(page, labApprovalId);
  await expect(panel.getByText("Not started", { exact: true })).toBeVisible();
  await expect(panel.getByText("Draft pull request disabled", { exact: true })).toBeVisible();
  await expect(panel.getByText("It writes no repository and calls no external service.", { exact: false })).toBeVisible();
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);

  const generate = panel.getByRole("button", { name: "Generate lab patch" });
  await generate.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Generate the lab patch?" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByText(baseSnapshot)).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(generate).toBeFocused();
  expect(writes).toEqual([]);

  await generate.click();
  const started = page.waitForResponse((response) =>
    new URL(response.url()).pathname === "/api/workspace/remediations" && response.request().method() === "POST");
  await dialog.getByRole("button", { name: "Generate lab patch" }).click();
  const response = await started;
  expect(response.status()).toBe(201);
  const remediation = await response.json() as Remediation;
  expect(response.request().postDataJSON()).toEqual({
    approval_id: labApprovalId, binding_sha256: remediation.binding_sha256,
  });
  expect(remediation.external_effect).toBe("none");
  expect(remediation.pull_request).toBe("disabled");
  await expect(panel.getByRole("status")).toHaveText("Current status: Rescan queued.");
  await expect(panel.getByRole("status")).toBeFocused();
  const diff = panel.getByRole("region", { name: "Patch diff" });
  await expect(diff).toContainText("-from hashlib import md5 as legacy_digest");
  await expect(diff).toContainText("+from hashlib import sha256 as legacy_digest");
  await expect(panel.getByText(remediation.patch!.result_snapshot, { exact: true })).toBeVisible();
  await expect(panel.getByRole("heading", { name: "Fixed test" })).toBeVisible();
  await expect(panel.getByText("Passed", { exact: true })).toBeVisible();
  await expect(panel.getByRole("link", { name: remediation.rescan!.scan_id })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Generate lab patch" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Claimed for remediation" })).toBeVisible();

  await panel.getByRole("button", { name: "Refresh status" }).click();
  await expect(panel.getByRole("status")).toHaveText("Current status: Rescan queued.");
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  expect(writes).toEqual(["/api/workspace/remediations"]);
});

test("another administrator sees the claimed remediation and cannot claim it again", async ({ page }) => {
  test.skip(!ready || !password, "Run with the disposable remediation console fixture.");
  const { labApprovalId } = fixture as Fixture;
  await signIn(page, approver, password!);
  const writes = recordWrites(page);
  const panel = await openRemediation(page, labApprovalId);
  await expect(panel.getByText("Rescan queued", { exact: true })).toBeVisible();
  await expect(panel.getByRole("button", { name: /lab patch/ })).toHaveCount(0);
  const approval = await apiGet(page, `approvals/${labApprovalId}`);
  expect(approval.status).toBe(200);
  const forced = await forcedStart(page, labApprovalId, approval.body.binding_sha256 as string);
  expect(forced).toMatchObject({ status: 409, body: { code: "approval_claimed" } });
  expect(writes).toEqual(["/api/workspace/remediations"]);
});

test("a completed rescan is reassessed with the CBOM diff, by keyboard, in both themes and narrow viewports", async ({ page }) => {
  test.skip(!ready || !password, "Run with the disposable remediation console fixture.");
  const { reassessApprovalId } = fixture as Fixture;
  await page.setViewportSize({ width: 375, height: 820 });
  await signIn(page, operator, password!);
  const writes = recordWrites(page);
  const panel = await openRemediation(page, reassessApprovalId);
  await page.getByRole("navigation", { name: "Evidence sections" }).getByRole("link", { name: "Lab remediation" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Lab remediation" })).toBeFocused();
  await expect(panel.getByText("Ready to reassess", { exact: true })).toBeVisible();
  const diff = panel.getByRole("region", { name: "Patch diff" });
  await diff.focus();
  await expect(diff).toBeFocused();

  const reassess = panel.getByRole("button", { name: "Reassess with rescan" });
  await reassess.focus();
  const reassessed = page.waitForResponse((response) => new URL(response.url()).pathname.endsWith("/reassessment"));
  await page.keyboard.press("Enter");
  const result = await reassessed;
  expect(result.status()).toBe(200);
  const { id } = await result.json() as Remediation;
  await expect(panel.getByRole("status")).toHaveText("Current status: Reassessed.");
  await expect(panel.getByRole("status")).toBeFocused();
  const changes = panel.getByRole("list", { name: "CBOM changes" });
  await expect(changes).toContainText("1 no longer observed");
  await expect(changes).toContainText("0 added");
  await expect(panel.getByRole("link", { name: "Open the rescan CBOM" })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Reassess with rescan" })).toHaveCount(0);
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);

  await page.setViewportSize({ width: 320, height: 820 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  await page.getByRole("button", { name: "Switch to dark theme" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  expect(writes).toEqual([`/api/workspace/remediations/${id}/reassessment`]);
});

test("a viewer cannot read lab remediation", async ({ page }) => {
  test.skip(!ready || !viewerPassword, "Run with the disposable remediation console fixture.");
  await page.goto("/approvals");
  await page.getByLabel("Email").fill("viewer@remediation.example");
  await page.getByLabel("Password").fill(viewerPassword!);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByLabel("Active organization")).toBeVisible();
  const reads: string[] = [];
  page.on("request", (request) => { if (request.url().includes("/api/workspace/remediations")) reads.push(request.url()); });
  await page.goto(`/approvals/${fixture!.reassessApprovalId}`);
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("Approval access requires an administrator or analyst.");
  expect(reads).toEqual([]);
  const denied = await apiGet(page, `remediations?approval_id=${fixture!.reassessApprovalId}`);
  expect(denied).toMatchObject({ status: 403, body: { code: "role_denied" } });
});
