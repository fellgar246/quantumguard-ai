import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

test("keyboard navigation, reflow, and persistent themes work offline", async ({ page }, testInfo) => {
  const externalRequests: string[] = [];
  await page.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    if (url.hostname !== "127.0.0.1") {
      externalRequests.push(url.origin);
      await route.abort();
      return;
    }
    await route.continue();
  });
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.goto("/demo");
  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("#main")).toBeFocused();
  await expect(page.getByRole("button", { name: /Run scan/ })).toBeDisabled();
  await expect(page.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
  await page.evaluate(async () => await document.fonts.ready);
  expect(await page.evaluate(() => [...document.fonts].some((font) => font.family.includes("Geist") && font.status === "loaded"))).toBe(true);
  await expect(page.locator(".recharts-surface").first()).toBeVisible();
  await page.evaluate(() => {
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
    window.scrollTo(0, 0);
  });
  await page.screenshot({ path: testInfo.outputPath("overview-1440-light.png"), animations: "disabled" });
  const rules = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
  expect((await new AxeBuilder({ page }).withTags(rules).analyze()).violations).toEqual([]);

  const theme = page.getByRole("button", { name: "Switch to dark theme" });
  await theme.focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect((await new AxeBuilder({ page }).withTags(rules).analyze()).violations).toEqual([]);

  for (const width of [1024, 768, 375, 320]) {
    await page.setViewportSize({ width, height: 820 });
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
  }
  await page.setViewportSize({ width: 768, height: 820 });
  await page.evaluate(() => { document.documentElement.style.fontSize = "200%"; });
  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(768);
  await page.evaluate(() => { document.documentElement.style.fontSize = ""; });
  await page.setViewportSize({ width: 375, height: 820 });
  const navigation = page.getByRole("button", { name: "Open workspace navigation" });
  await navigation.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog", { name: "Workspace navigation" })).toBeVisible();
  await page.keyboard.press("Tab");
  expect(await page.getByRole("dialog").evaluate((dialog) => dialog.contains(document.activeElement))).toBe(true);
  await page.keyboard.press("Escape");
  await expect(navigation).toBeFocused();
  await page.screenshot({ path: testInfo.outputPath("overview-375-dark.png"), animations: "disabled" });
  expect((await new AxeBuilder({ page }).withTags(rules).analyze()).violations).toEqual([]);
  expect(externalRequests).toEqual([]);
});

test("fixture pagination resets on filter and restores focus after evidence details", async ({ page }) => {
  await page.goto("/demo");
  await expect(page.getByText("1–25 of 32 records")).toBeVisible();
  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page.getByText("26–32 of 32 records")).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/demo");
  await page.getByLabel("Filter by severity").selectOption("critical");
  await expect(page.getByText("1–4 of 4 records")).toBeVisible();
  expect(new URL(page.url()).searchParams.has("cursor")).toBe(false);
  const trigger = page.getByRole("button", { name: "RSA-2048 key exchange" }).first();
  await trigger.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog", { name: "RSA-2048 key exchange" })).toBeVisible();
  await expect(page.getByText("Remediation is unavailable in this fixture.")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(trigger).toBeFocused();
  await page.keyboard.press("Enter");
  await page.goBack();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByLabel("Filter by severity")).toHaveValue("critical");
  await page.getByRole("textbox", { name: "Search evidence" }).fill("outside-example");
  await expect(page.getByText("No fixture evidence matches the current filters.")).toBeVisible();
});

test("health check reveals unknown and redacted errors only after an explicit action", async ({ page }) => {
  let checks = 0;
  await page.route("**/api/health", async (route) => {
    checks += 1;
    if (checks === 1) {
      await route.fulfill({
        status: 503,
        json: { status: "failed", code: "database_unavailable", detail: "private backend string" },
      });
    } else if (checks === 2) {
      await route.fulfill({ json: { status: "unexpected_status" } });
    } else {
      await route.fulfill({ json: { status: "ready" } });
    }
  });
  await page.goto("/demo");
  await expect(page.getByText("API readiness has not been checked.")).toBeVisible();
  expect(checks).toBe(0);
  const check = page.getByRole("button", { name: "Check API" });
  await check.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("alert").filter({ hasText: "PostgreSQL is unavailable." })).toBeVisible();
  await expect(page.getByText("private backend string")).toHaveCount(0);
  await check.click();
  await expect(page.getByText("The API returned an unrecognized readiness response.")).toBeVisible();
  await check.click();
  await expect(page.getByText("The local PostgreSQL check passed.")).toBeVisible();
  expect(checks).toBe(3);
});
