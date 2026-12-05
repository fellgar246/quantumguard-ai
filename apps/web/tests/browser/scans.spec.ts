import { execFile } from "node:child_process";
import { promisify } from "node:util";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { Scan } from "../../src/scans";

const run = promisify(execFile);
const project = process.env.QG_SCAN_CONSOLE_PROJECT;
const password = process.env.QG_SCAN_CONSOLE_PASSWORD;
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
test.use({ trace: "off", actionTimeout: 10_000 });
test.setTimeout(90_000);

async function fixture(action: "dispatch" | "dispatch-partial" | "wait-for-cancel" | "expire", scan?: string) {
  return run("docker", [
    "compose", "-p", project!, "--profile", "integration", "--profile", "dispatch",
    "run", "-T", "--rm", "--no-deps", "--pull", "never",
    "-e", "QG_TEST_SCANNER_IMAGE", "-e", "QG_SCAN_WORKER_DB_PASSWORD",
    "api-dispatch-test", "python", "-m", "integration.scan_console_fixture", action,
    ...(scan ? ["--scan", scan] : []),
  ], { cwd: new URL("../../../../", import.meta.url), timeout: 55_000 });
}

async function selectFixtureApplication(page: Page) {
  await page.getByLabel("Application", { exact: true }).selectOption({ label: "Synthetic Go application" });
}

async function selectSnapshot(page: Page) {
  const select = page.getByLabel("Authorized snapshot");
  await expect(select.getByRole("option", { name: /^sha256:/ })).toHaveCount(1);
  const grant = await select.getByRole("option", { name: /^sha256:/ }).getAttribute("value");
  await select.selectOption(grant!);
  await expect(page.getByText("Exact snapshot", { exact: true })).toBeVisible();
}

function scanStatus(page: Page) {
  return page.locator("#scan-summary").getByRole("status");
}

async function submitScan(page: Page) {
  await selectSnapshot(page);
  const requested = page.waitForResponse((response) =>
    new URL(response.url()).pathname === "/api/workspace/scans" && response.request().method() === "POST");
  await page.getByRole("button", { name: "Run scan" }).click();
  const response = await requested;
  expect(response.status()).toBe(202);
  const scan = await response.json() as Scan;
  expect(scan.status).toBe("queued");
  expect(await response.headerValue("location")).toBe(`/api/workspace/scans/${scan.id}`);
  expect(await response.request().headerValue("idempotency-key")).toMatch(/^[a-f0-9-]{36}$/);
  await expect(page).toHaveURL(new RegExp(`/scans/${scan.id}$`));
  await expect(page.getByRole("heading", { name: "Scan details" })).toBeFocused();
  await expect(scanStatus(page)).toHaveText("Status Queued");
  return scan;
}

test("scans run through the console, publish evidence, and honor cancellation and workspace scope", async ({ page }, testInfo) => {
  test.skip(!project || !password, "Run the browser test with the disposable scanner console fixture.");
  await page.goto("/scans");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Email").fill("scanner@console.example");
  await page.getByLabel("Password").fill(password!);
  await page.getByRole("button", { name: "Sign in" }).click();
  const workspace = page.getByLabel("Active organization");
  await expect(workspace.getByRole("option", { name: "Scanner fixture" })).toHaveCount(1);
  if (await workspace.locator("option:checked").textContent() !== "Scanner fixture") {
    await workspace.selectOption({ label: "Scanner fixture" });
  }
  await page.getByRole("link", { name: "Synthetic Go application" }).click();
  await page.getByRole("link", { name: "Run scan" }).click();
  let lostScanId: string | undefined;
  await page.route("**/api/workspace/scans", async (route) => {
    const result = await route.fetch();
    try {
      expect(result.status()).toBe(202);
      lostScanId = (await result.json() as Scan).id;
      await route.abort("connectionreset");
    } finally {
      await result.dispose();
    }
  }, { times: 1 });
  await selectSnapshot(page);
  await page.getByRole("button", { name: "Run scan" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Unable to reach the workspace service." })).toBeVisible();
  const queued = await submitScan(page);
  expect(queued.id).toBe(lostScanId);
  const queuedCancel = page.waitForResponse((response) => response.url().endsWith(`/scans/${queued.id}/cancel`));
  await page.getByRole("button", { name: "Cancel scan" }).click();
  expect((await queuedCancel).status()).toBe(200);
  await expect(scanStatus(page)).toHaveText("Status Cancelled");

  await page.getByRole("link", { name: "Back to scans" }).click();
  await selectFixtureApplication(page);
  const running = await submitScan(page);
  await Promise.all([
    fixture("wait-for-cancel"),
    (async () => {
      await expect(scanStatus(page)).toHaveText("Status Running", { timeout: 15_000 });
      const runningCancel = page.waitForResponse((response) => response.url().endsWith(`/scans/${running.id}/cancel`));
      await page.getByRole("button", { name: "Cancel scan" }).click();
      const result = await runningCancel;
      expect(result.status()).toBe(202);
      expect(await result.json()).toMatchObject({ status: "running" });
      await expect(scanStatus(page)).toHaveText("Status Cancelled", { timeout: 12_000 });
    })(),
  ]);
  await expect(page.getByText("Attempt 1 · Cancelled")).toBeVisible();

  await page.getByRole("link", { name: "Back to scans" }).click();
  await selectFixtureApplication(page);
  await submitScan(page);
  await fixture("dispatch-partial");
  await expect(scanStatus(page)).toHaveText("Status Partial");
  await expect(page.getByText("Incomplete", { exact: true })).toBeVisible();
  await expect(page.getByRole("list", { name: "Coverage warnings" })).toContainText("deadline");

  await page.getByRole("link", { name: "Back to scans" }).click();
  await selectFixtureApplication(page);
  const completed = await submitScan(page);
  await fixture("dispatch");
  await expect(scanStatus(page)).toHaveText("Status Completed", { timeout: 15_000 });
  await expect(page.getByText("Attempt 1 · Completed")).toBeVisible();
  await expect(page.getByText("1 of 1", { exact: true })).toBeVisible();
  const evidence = page.getByRole("list", { name: "Evidence observations" });
  await expect(evidence.getByRole("listitem")).toHaveCount(2);
  await expect(evidence.getByText("md5", { exact: true })).toBeVisible();
  await expect(evidence.getByText(/^source\/[a-f0-9]{64}\.go$/).first()).toBeVisible();
  const resultsLink = page.getByRole("link", { name: "Results", exact: true });
  await resultsLink.focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("#scan-results")).toBeFocused();
  const assetLink = page.getByRole("link", { name: "Evidence for md5" });
  await assetLink.focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("#scan-evidence")).toBeFocused();
  await expect(evidence.getByRole("listitem")).toHaveCount(1);
  await expect(evidence.getByText("md5", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Show all evidence" }).click();
  await expect(evidence.getByRole("listitem")).toHaveCount(2);
  await page.getByLabel("Asset type").selectOption({ label: "Library" });
  await expect(page.getByText("No assets match this filter.")).toBeVisible();
  await page.getByLabel("Asset type").selectOption({ label: "Algorithm" });
  await expect(page.getByRole("link", { name: "Evidence for rsa" })).toBeVisible();

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.evaluate(() => window.scrollTo(0, 0));
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.screenshot({ path: testInfo.outputPath("scan-desktop-light.png"), fullPage: true });
  for (const theme of ["dark", "light"]) {
    await page.setViewportSize({ width: 320, height: 820 });
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
    const toggle = page.getByRole("button", { name: `Switch to ${theme} theme` });
    await toggle.focus();
    await page.keyboard.press("Enter");
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await page.setViewportSize({ width: 375, height: 820 });
    await page.evaluate(() => window.scrollTo(0, 0));
    expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
    await page.screenshot({ path: testInfo.outputPath(`scan-mobile-${theme}.png`), fullPage: true });
  }
  await page.setViewportSize({ width: 1280, height: 820 });
  await page.getByRole("link", { name: "Back to scans" }).click();
  await page.getByLabel("Status", { exact: true }).selectOption({ label: "Completed" });
  await expect(page.getByRole("region", { name: "Scan history" }).getByRole("link")).toHaveCount(1);
  const completedLink = page.getByRole("link", { name: `View scan ${completed.id.slice(0, 8)}` });
  await completedLink.focus();
  await page.keyboard.press("Enter");
  await expect(evidence.getByRole("listitem")).toHaveCount(2);
  await page.getByRole("link", { name: "Back to scans" }).click();
  await expect(page.getByLabel("Status", { exact: true })).toHaveValue("completed");
  await expect(completedLink).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(evidence.getByRole("listitem")).toHaveCount(2);
  await fixture("expire", completed.id);
  await page.getByRole("button", { name: "Refresh scan" }).click();
  await expect(page.getByText("The evidence retention period has ended.")).toBeVisible();
  await expect(scanStatus(page)).toHaveText("Status Completed");
  await expect(evidence).toHaveCount(0);

  await workspace.selectOption({ label: "Other scanner workspace" });
  await expect(page.getByRole("link", { name: "Separate application" })).toBeVisible();
  await page.goto(`/scans/${completed.id}`);
  await expect(page.getByRole("alert").filter({ hasText: "The requested resource was not found." })).toBeVisible();
});

test("viewer scan pages show the permission boundary without querying scans", async ({ page }) => {
  const viewerPassword = process.env.QG_DEMO_VIEWER_PASSWORD;
  test.skip(!project || !viewerPassword, "Run with the disposable scanner console fixture.");
  await page.goto("/login");
  await page.getByLabel("Email").fill("viewer@demo.example");
  await page.getByLabel("Password").fill(viewerPassword!);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("link", { name: "Alpha Ledger" })).toBeVisible();
  const scanRequests: string[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/api/workspace/scans")) scanRequests.push(path);
  });
  for (const path of ["/scans", "/scans/00000000-0000-4000-8000-000000000000"]) {
    await page.goto(path);
    await expect(page.getByRole("main").getByRole("alert")).toHaveText("Scan access requires an administrator or analyst.");
    await expect(page.getByRole("button", { name: "Run scan" })).toHaveCount(0);
  }
  expect(scanRequests).toEqual([]);
});
