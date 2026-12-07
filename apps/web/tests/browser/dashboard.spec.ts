import { execFile } from "node:child_process";
import { promisify } from "node:util";
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const run = promisify(execFile);
const project = process.env.QG_SCAN_CONSOLE_PROJECT;
const password = process.env.QG_SCAN_CONSOLE_PASSWORD;
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

test.use({ trace: "off" });
test.setTimeout(120_000);

test("recorded readiness keeps criticals visible and isolates workspace history", async ({ page, context }) => {
  test.skip(!project || !password, "Run with the disposable PostgreSQL console fixture.");
  const { stdout } = await run("docker", [
    "compose", "-p", project!, "--profile", "integration", "run", "-T", "--rm", "--no-deps", "--pull", "never",
    "-e", "QG_SCAN_CONSOLE_PASSWORD", "-e", "QG_RUNTIME_DB_PASSWORD", "-e", "QG_SCAN_WORKER_DB_PASSWORD",
    "api-db-test", "python", "-m", "integration.dashboard_console_fixture",
  ], { cwd: new URL("../../../../", import.meta.url), timeout: 55_000 });
  const fixture = JSON.parse(stdout) as { alpha: string; beta: string };

  await page.goto("/overview");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Email").fill("overview@console.example");
  await page.getByLabel("Password").fill(password!);
  await page.getByRole("button", { name: "Sign in" }).click();
  const selector = page.getByLabel("Active organization");
  await expect(selector).toBeVisible();
  if (await selector.locator("option:checked").textContent() !== "Overview Alpha") {
    await selector.selectOption({ label: "Overview Alpha" });
    await expect(selector.locator("option:checked")).toHaveText("Overview Alpha");
  }
  await page.getByRole("link", { name: "Overview", exact: true }).click();
  const portfolio = page.getByRole("region", { name: "Readiness score", exact: true });
  const criticals = page.getByRole("region", { name: "Critical findings", exact: true });
  await expect(portfolio.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(portfolio.getByText("Formula 1.0.0")).toBeVisible();
  await expect(portfolio.getByText("—", { exact: true })).toBeVisible();
  await expect(criticals.getByText("1", { exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Scored applications" })).toContainText("0 of 1 eligible applications");
  const alphaRow = page.getByRole("row").filter({ hasText: "Critical Payments" });
  await expect(alphaRow).toContainText("Inventory baseline unavailable");
  await expect(page.getByText("Regional Archive", { exact: true })).toHaveCount(0);

  await alphaRow.getByRole("link", { name: "Critical Payments", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`application_id=${fixture.alpha}$`));
  const coverage = page.getByRole("region", { name: "Coverage by dimension" });
  await expect(coverage.getByRole("row").filter({ hasText: "Inventory" })).toContainText("Baseline unavailable");
  const history = page.getByRole("region", { name: "Readiness history table" });
  const gap = history.getByRole("row").filter({ hasText: "Coverage changed" });
  await expect(gap.getByRole("cell", { name: "Insufficient evidence Formula 1.0.0" })).toBeVisible();
  await expect(gap.getByRole("cell", { name: "1", exact: true })).toBeVisible();
  await expect(history.getByRole("cell", { name: "-35 points", exact: true })).toBeVisible();
  await expect(page.getByTestId("recorded-readiness-chart").locator(".recharts-line-curve")).toBeVisible();
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.setViewportSize({ width: 375, height: 820 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  await page.getByRole("button", { name: "Switch to dark theme" }).press("Enter");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.setViewportSize({ width: 1280, height: 900 });

  const sibling = await context.newPage();
  await sibling.goto(`/overview?application_id=${fixture.alpha}`);
  await expect(sibling.getByRole("heading", { name: "Critical Payments" })).toBeVisible();
  await selector.selectOption({ label: "Overview Beta" });
  await expect(page).toHaveURL(/\/overview$/);
  await expect(page.getByRole("link", { name: "Regional Archive" })).toBeVisible();
  await expect(portfolio).toContainText("70");
  await expect(criticals.getByText("0", { exact: true })).toBeVisible();
  await expect(page.getByText("Critical Payments", { exact: true })).toHaveCount(0);
  await expect(sibling).toHaveURL(/\/overview$/);
  await expect(sibling.getByRole("link", { name: "Regional Archive" })).toBeVisible();
  await expect(sibling.getByText("Critical Payments", { exact: true })).toHaveCount(0);

  const workspace = await selector.inputValue();
  const foreign = await page.request.get(`/api/workspace/dashboard?application_id=${fixture.alpha}`, {
    headers: { "x-qg-workspace": workspace },
  });
  expect(foreign.status()).toBe(404);
  expect(foreign.headers()["cache-control"]).toBe("private, no-store");
  expect(await foreign.text()).not.toContain("Critical Payments");
  await page.goto(`/overview?application_id=${fixture.alpha}`);
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("The requested resource was not found.");
  await expect(page.getByText("Critical Payments", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Readiness history table" })).toHaveCount(0);
});
