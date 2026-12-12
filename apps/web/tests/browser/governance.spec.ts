import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

type Fixture = {
  orgId: string;
  otherOrgId: string;
  runId: string;
  correlationId: string;
};

const fixture: Fixture | undefined = process.env.QG_COPILOT_FIXTURE
  ? (JSON.parse(process.env.QG_COPILOT_FIXTURE) as Fixture)
  : undefined;
const password = process.env.QG_COPILOT_PASSWORD;
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

test.use({ trace: "off", actionTimeout: 10_000 });
test.setTimeout(60_000);

async function signIn(page: Page, email: string, secret: string) {
  await page.goto("/evaluations");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(secret);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(
    page.getByRole("combobox", { name: "Active organization" }).locator("option:checked")
  ).toHaveText("Governance Lab");
}

test("renders read-only evaluation runs, safety gates and meets WCAG 2.2 AA", async ({ page }) => {
  test.skip(!fixture || !password, "Run with the disposable governance console fixture.");
  const writes: string[] = [];
  page.on("request", (request) => {
    if (
      ["POST", "PUT", "PATCH", "DELETE"].includes(request.method()) &&
      request.url().includes("/api/workspace/evaluation-runs")
    ) {
      writes.push(`${request.method()} ${request.url()}`);
    }
  });

  await signIn(page, "operator@governance.example", password!);
  await page.goto("/evaluations");
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Evaluations");

  const inspectButton = page.getByRole("button", { name: "Inspect" }).first();
  await expect(inspectButton).toBeVisible();
  await inspectButton.click();
  await expect(page.getByRole("heading", { name: "Safety & quality gate outcomes" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Per-language scanner breakdown" })).toBeVisible();
  expect(writes).toHaveLength(0);

  await page.setViewportSize({ width: 1440, height: 900 });
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);

  for (const theme of ["dark", "light"]) {
    await page.setViewportSize({ width: 320, height: 820 });
    await page.getByRole("button", { name: `Switch to ${theme} theme` }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await expect
      .poll(() => page.evaluate(() => document.documentElement.scrollWidth))
      .toBeLessThanOrEqual(320);
    await page.setViewportSize({ width: 375, height: 820 });
    expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  }
});

test("renders audit timeline, separates simulated vs reported usage and isolates tenants", async ({
  page,
}) => {
  test.skip(!fixture || !password, "Run with the disposable governance console fixture.");
  await signIn(page, "operator@governance.example", password!);
  await page.goto("/audit");
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Audit & usage");

  const usageRegion = page.getByRole("heading", {
    name: "Provider usage, cost caps & retention",
  });
  await expect(usageRegion).toBeVisible();
  await expect(page.getByText("Simulated (mock)", { exact: false }).first()).toBeVisible();
  await expect(page.getByText("Reported (estimated)", { exact: false }).first()).toBeVisible();

  await expect(page.getByText("scan.completed")).toBeVisible();
  await expect(page.getByText("access.denied")).toBeVisible();

  await page.getByLabel("Outcome").selectOption("denied");
  await expect(page.getByText("access.denied")).toBeVisible();
  await expect(page.getByText("scan.completed")).toHaveCount(0);

  await page.setViewportSize({ width: 1440, height: 900 });
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);

  for (const theme of ["dark", "light"]) {
    await page.setViewportSize({ width: 320, height: 820 });
    await page.getByRole("button", { name: `Switch to ${theme} theme` }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await expect
      .poll(() => page.evaluate(() => document.documentElement.scrollWidth))
      .toBeLessThanOrEqual(320);
    await page.setViewportSize({ width: 375, height: 820 });
    expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  }

  // Switch to the second workspace and confirm tenant isolation
  await page.setViewportSize({ width: 1440, height: 900 });
  await page
    .getByRole("combobox", { name: "Active organization" })
    .selectOption({ label: "Z Other governance workspace" });
  await page.getByLabel("Outcome").selectOption("");
  await expect(page.getByText("scan.completed")).toHaveCount(0);
  await expect(page.getByText("access.denied")).toHaveCount(0);
});
