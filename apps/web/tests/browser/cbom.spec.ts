import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { promisify } from "node:util";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { CBOMVersion } from "../../src/cbom";
import type { Session } from "../../src/workspace";

const run = promisify(execFile);
const project = process.env.QG_SCAN_CONSOLE_PROJECT;
const password = process.env.QG_SCAN_CONSOLE_PASSWORD;
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

test.use({ trace: "off", actionTimeout: 10_000 });
test.setTimeout(120_000);

async function fixture(action: "seed" | "grant" | "expire", version?: string) {
  return run("docker", [
    "compose", "-p", project!, "--profile", "integration", "run", "-T", "--rm", "--no-deps", "--pull", "never",
    "-e", "QG_RUNTIME_DB_PASSWORD", "-e", "QG_SCAN_WORKER_DB_PASSWORD",
    "api-db-test", "python", "-m", "integration.cbom_console_fixture", action,
    ...(version ? ["--version", version] : []),
  ], { cwd: new URL("../../../../", import.meta.url), timeout: 55_000 });
}

async function signIn(page: Page, email: string, value: string) {
  await page.goto("/cbom");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(value);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByLabel("Active organization")).toBeVisible();
}

test("publishes and compares paginated CBOM versions with a scoped, expiring download", async ({ page }, testInfo) => {
  test.skip(!project || !password, "Run with the disposable PostgreSQL console fixture.");
  const { stdout } = await fixture("seed");
  const seed = JSON.parse(stdout) as { pendingScan: string; baseline: string; newest: string; application: string; repository: string };
  await signIn(page, "scanner@console.example", password!);
  const workspace = page.getByLabel("Active organization");
  await expect(workspace.getByRole("option", { name: "CBOM fixture" })).toHaveCount(1);
  if (await workspace.locator("option:checked").textContent() !== "CBOM fixture") {
    await workspace.selectOption({ label: "CBOM fixture" });
    await expect(page.getByRole("link", { name: "Synthetic CBOM application" })).toBeVisible();
  }
  await page.getByRole("link", { name: "CBOM explorer" }).click();
  const application = page.getByRole("combobox", { name: "Application", exact: true });
  const repository = page.getByRole("combobox", { name: "Repository", exact: true });
  await application.selectOption({ label: "Synthetic CBOM application" });
  await repository.selectOption({ label: "Synthetic CBOM repository" });
  const versions = page.getByRole("list", { name: "CBOM versions" });
  const pagination = page.getByRole("navigation", { name: "CBOM history pages" });
  await expect(versions.getByRole("link")).toHaveCount(10);
  await expect(versions.getByRole("link", { name: `View version ${seed.newest.slice(0, 8)}` })).toBeVisible();
  await pagination.getByRole("button", { name: "Next" }).click();
  await expect(versions.getByRole("link")).toHaveCount(1);
  await pagination.getByRole("button", { name: "Previous" }).click();
  await expect(versions.getByRole("link")).toHaveCount(10);
  await pagination.getByRole("button", { name: "Next" }).click();
  const baselineLink = versions.getByRole("link", { name: `View version ${seed.baseline.slice(0, 8)}` });
  await baselineLink.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "CBOM version", exact: true })).toBeFocused();
  await page.getByRole("link", { name: "Back to CBOM history" }).click();
  await expect(application).toHaveValue(seed.application);
  await expect(repository).toHaveValue(seed.repository);
  await expect(baselineLink).toBeFocused();

  await page.goto(`/scans/${seed.pendingScan}`);
  const publication = page.waitForResponse((response) => response.url().endsWith(`/scans/${seed.pendingScan}/cbom-versions`));
  await page.getByRole("button", { name: "Publish CBOM" }).click();
  const published = await publication;
  expect(published.status()).toBe(201);
  const version = await published.json() as CBOMVersion;
  expect(await published.headerValue("location")).toBe(`/api/workspace/cboms/${version.id}`);
  await expect(page).toHaveURL(new RegExp(`/cbom/${version.id}\\?`));
  await expect(page.getByRole("heading", { name: "Version summary" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Compare versions" })).toBeDisabled();
  await page.getByRole("navigation", { name: "Baseline version pages" }).getByRole("button", { name: "Next" }).click();
  const baseline = page.getByRole("combobox", { name: "Baseline version" });
  await baseline.selectOption(seed.baseline);
  await page.getByRole("button", { name: "Compare versions" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Comparison results" })).toBeFocused();
  await expect(page.getByText("Coverage decreased", { exact: true })).toBeVisible();
  await expect(page.getByText("Completed · 2 of 2 files analyzed", { exact: true })).toBeVisible();
  await expect(page.getByText("Partial · 1 of 2 files analyzed", { exact: true }).last()).toBeVisible();
  await expect(page.getByRole("list", { name: "Target coverage warnings" })).toContainText("deadline (1)");
  const changes = page.getByRole("table", { name: "Observed asset changes" });
  await expect(changes.getByRole("row").filter({ hasText: "sha-256" })).toContainText("Not observed");
  await expect(changes.getByText("Removed", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Back to baseline selector" }).click();
  await expect(baseline).toBeFocused();

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.evaluate(() => window.scrollTo(0, 0));
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.screenshot({ path: testInfo.outputPath("cbom-desktop-light.png"), fullPage: true });
  for (const theme of ["dark", "light"]) {
    await page.setViewportSize({ width: 320, height: 820 });
    const toggle = page.getByRole("button", { name: `Switch to ${theme} theme` });
    await toggle.focus();
    await page.keyboard.press("Enter");
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
    await page.setViewportSize({ width: 375, height: 820 });
    await page.evaluate(() => window.scrollTo(0, 0));
    expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
    await page.screenshot({ path: testInfo.outputPath(`cbom-mobile-${theme}.png`), fullPage: true });
  }

  const downloadPath = `/api/workspace/cboms/${version.id}/download`;
  const denied = page.waitForResponse((response) => response.url().endsWith(downloadPath));
  await page.getByRole("button", { name: "Download CBOM" }).click();
  expect((await denied).status()).toBe(403);
  await expect(page.getByRole("alert").filter({ hasText: "An active export grant is required" })).toBeVisible();
  const deniedContents = page.waitForResponse((response) => response.url().endsWith(downloadPath));
  await page.getByRole("button", { name: "View CBOM contents" }).click();
  expect((await deniedContents).status()).toBe(403);
  await expect(page.getByRole("heading", { name: "CBOM contents" })).toHaveCount(0);
  await fixture("grant");
  await page.getByRole("link", { name: "Contents", exact: true }).focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("#cbom-contents")).toBeFocused();
  await page.getByRole("button", { name: "View CBOM contents" }).click();
  await expect(page.getByRole("heading", { name: "CBOM contents" })).toBeFocused();
  await expect(page.getByText("This version contains no observed assets.")).toBeVisible();
  const allowed = page.waitForResponse((response) => response.url().endsWith(downloadPath));
  const browserDownload = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download CBOM" }).click();
  const response = await allowed;
  expect(response.status()).toBe(200);
  expect(await response.headerValue("cache-control")).toBe("private, no-store");
  expect(await response.headerValue("content-disposition")).toBe(`attachment; filename="cbom-${version.id}.json"`);
  const file = await browserDownload;
  expect(file.suggestedFilename()).toBe(`cbom-${version.id}.json`);
  const artifact = await readFile(await file.path());
  expect(`sha256:${createHash("sha256").update(artifact).digest("hex")}`).toBe(version.artifact_sha256);
  expect(JSON.parse(artifact.toString("utf-8"))).toMatchObject({ bomFormat: "CycloneDX", specVersion: "1.7" });

  await page.goto(`/cbom/${seed.newest}`);
  await page.getByRole("button", { name: "View CBOM contents" }).click();
  const inventory = page.getByRole("table", { name: "CBOM asset inventory" });
  const inventoryPages = page.getByRole("navigation", { name: "CBOM asset inventory pages" });
  await expect(inventory.locator("tbody tr")).toHaveCount(20);
  await inventoryPages.getByRole("button", { name: "Next" }).click();
  await expect(inventory.locator("tbody tr")).toHaveCount(1);
  await expect(inventory.locator("tbody code")).toHaveText(/^urn:quantumguard:asset:algorithm:[a-f0-9]{64}$/);
  await expect(page.getByText("No relationships were recorded in this version.")).toBeVisible();
  await page.getByRole("button", { name: "Hide contents" }).click();
  await expect(page.getByRole("button", { name: "View CBOM contents" })).toBeFocused();
  await expect(inventory).toHaveCount(0);

  await page.goto(`/cbom/${version.id}`);

  await fixture("expire", version.id);
  const expired = page.waitForResponse((item) => item.url().endsWith(downloadPath));
  await page.getByRole("button", { name: "Download CBOM" }).click();
  expect((await expired).status()).toBe(410);
  await expect(page.getByRole("alert").filter({ hasText: "The CBOM artifact retention period has ended." })).toBeVisible();
  await workspace.selectOption({ label: "Other scanner workspace" });
  await expect(page.getByRole("link", { name: "Separate application" })).toBeVisible();
  const session = await (await page.request.get("/api/workspace/auth/me")).json() as Session;
  const foreign = await page.request.get(downloadPath, { headers: { "x-qg-workspace": session.active.organization_id } });
  expect(foreign.status()).toBe(404);
  await page.goto(`/cbom/${version.id}`);
  await expect(page.getByRole("alert").filter({ hasText: "The requested resource was not found." })).toBeVisible();
});

test("viewers see the CBOM access boundary without querying protected endpoints", async ({ page }) => {
  const viewerPassword = process.env.QG_DEMO_VIEWER_PASSWORD;
  test.skip(!project || !viewerPassword, "Run with the disposable PostgreSQL console fixture.");
  await signIn(page, "viewer@demo.example", viewerPassword!);
  const requests: string[] = [];
  page.on("request", (request) => {
    if (new URL(request.url()).pathname.startsWith("/api/workspace/cboms")) requests.push(request.url());
  });
  for (const path of ["/cbom", "/cbom/00000000-0000-4000-8000-000000000000"]) {
    await page.goto(path);
    await expect(page.getByRole("main").getByRole("alert")).toHaveText("CBOM access requires an administrator or analyst.");
    await expect(page.getByRole("button", { name: "Download CBOM" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "View CBOM contents" })).toHaveCount(0);
  }
  expect(requests).toEqual([]);
});
