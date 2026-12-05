import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

test.use({ trace: "off" });

test.use({ launchOptions: {
  executablePath: process.env.QG_CHROMIUM_PATH,
  ignoreDefaultArgs: ["--disable-back-forward-cache"],
} });

test("Back and an in-flight response cannot restore a previous organization", async ({ page, context }) => {
  const password = process.env.QG_DEMO_ADMIN_PASSWORD;
  test.skip(!password, "Provision the disposable demo to exercise workspace isolation.");
  await page.goto("/login");
  await expect(page).toHaveTitle("Sign in | QuantumGuard");
  await page.getByLabel("Email").fill("admin@demo.example");
  await page.getByLabel("Password").fill(password ?? "");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("link", { name: "Alpha Ledger" }).click();
  const alphaHeading = page.getByRole("heading", { name: "Alpha Ledger" });
  await expect(alphaHeading).toBeVisible();
  await expect(page).toHaveTitle("Application details | QuantumGuard");
  const alphaUrl = new URL(page.url());
  await page.goto("/settings");
  await expect(page).toHaveTitle("Settings | QuantumGuard");

  const otherTab = await context.newPage();
  let markCaptured!: () => void;
  let releaseResponse!: () => void;
  let markReleased!: () => void;
  const captured = new Promise<void>((resolve) => { markCaptured = resolve; });
  const release = new Promise<void>((resolve) => { releaseResponse = resolve; });
  const released = new Promise<void>((resolve) => { markReleased = resolve; });
  await otherTab.route(
    (url) => url.pathname === `/api/workspace${alphaUrl.pathname}`,
    async (route) => {
      const response = await route.fetch();
      try {
        expect(response.ok()).toBe(true);
        expect(await response.json()).toMatchObject({ name: "Alpha Ledger" });
        markCaptured();
        await release;
        await route.fulfill({ response });
      } finally {
        await response.dispose();
        markReleased();
      }
    },
    { times: 1 },
  );

  try {
    await otherTab.goto(alphaUrl.href);
    await captured;
    await page.getByLabel("Active organization").selectOption({ label: "Demo Beta" });
    await expect(page.getByRole("link", { name: "Beta Gateway" })).toBeVisible();
    await expect(page).toHaveTitle("Applications | QuantumGuard");
    await expect(otherTab.getByRole("link", { name: "Beta Gateway" })).toBeVisible();
    releaseResponse();
    await released;
    await expect(otherTab.getByText("Alpha Ledger")).toHaveCount(0);

    const browser = await context.newCDPSession(page);
    const history = await browser.send("Page.getNavigationHistory");
    await browser.detach();
    expect(history.entries[history.currentIndex - 1]?.url).toBe(alphaUrl.href);
    await page.goBack();
    await expect(page.getByLabel("Active organization")).toHaveValue(
      await page.getByRole("option", { name: "Demo Beta" }).getAttribute("value") ?? "",
    );
    await expect(alphaHeading).toHaveCount(0);
  } finally {
    releaseResponse();
  }
});

test("a workspace switch clears protected views and logout protects deep links", async ({ page, context }) => {
  const password = process.env.QG_DEMO_ADMIN_PASSWORD;
  test.skip(!password, "Provision the disposable demo to exercise workspace isolation.");
  await page.goto("/applications");
  await expect(page).toHaveURL(/\/login$/);
  const login = await page.reload();
  expect(login?.headers()["content-security-policy"]).toContain("'strict-dynamic'");
  const rules = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
  expect((await new AxeBuilder({ page }).withTags(rules).analyze()).violations).toEqual([]);
  await page.getByLabel("Email").fill("admin@demo.example");
  await page.getByLabel("Password").fill("invalid-fixture-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("The email or password is incorrect.");
  await page.getByLabel("Password").fill(password as string);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("link", { name: "Alpha Ledger" })).toBeVisible();
  await expect(page.getByText("Beta Gateway")).toHaveCount(0);
  await page.getByRole("link", { name: "Alpha Ledger" }).click();
  await expect(page.getByRole("heading", { name: "Alpha Ledger" })).toBeVisible();
  const alphaUrl = page.url();
  await expect(page.getByRole("link", { name: "Run scan" })).toHaveAttribute("href", /\/scans\?application_id=/);

  const otherTab = await context.newPage();
  await otherTab.goto(alphaUrl);
  await expect(otherTab.getByRole("heading", { name: "Alpha Ledger" })).toBeVisible();
  await page.getByLabel("Active organization").selectOption({ label: "Demo Beta" });
  await expect(page.getByRole("link", { name: "Beta Gateway" })).toBeVisible();
  await expect(page.getByText("Alpha Ledger")).toHaveCount(0);
  await expect(otherTab.getByRole("link", { name: "Beta Gateway" })).toBeVisible();
  await expect(otherTab.getByText("Alpha Ledger")).toHaveCount(0);
  await page.goto(alphaUrl);
  await expect(page.getByRole("alert").filter({ hasText: "The requested resource was not found." })).toBeVisible();
  await expect(page.getByText("Alpha Ledger")).toHaveCount(0);

  await page.setViewportSize({ width: 375, height: 820 });
  expect((await new AxeBuilder({ page }).withTags(rules).analyze()).violations).toEqual([]);
  await page.setViewportSize({ width: 320, height: 820 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  const theme = page.getByRole("button", { name: "Switch to dark theme" });
  await theme.focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect((await new AxeBuilder({ page }).withTags(rules).analyze()).violations).toEqual([]);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login$/);
  await page.goto(alphaUrl);
  await expect(page).toHaveURL(/\/login$/);
});

test("an admin can register an endpoint and grant and revoke its scope", async ({ page }) => {
  const password = process.env.QG_DEMO_ADMIN_PASSWORD;
  test.skip(!password, "Provision the disposable demo to exercise authorization controls.");
  await page.goto("/login");
  await page.getByLabel("Email").fill("admin@demo.example");
  await page.getByLabel("Password").fill(password ?? "");
  await page.getByRole("button", { name: "Sign in" }).click();
  const name = `Fixture ${crypto.randomUUID().slice(0, 8)}`;
  await page.getByLabel("Application name").fill(name);
  await page.getByLabel("Owner", { exact: true }).fill("Fixture Team");
  await page.getByLabel("Environment").fill("lab");
  await page.getByLabel("Confidentiality end date").fill("2035-01-01");
  await page.getByRole("button", { name: "Register application" }).click();
  await page.getByRole("link", { name }).click();
  await page.locator("summary").filter({ hasText: /^Register endpoint$/ }).click();
  await page.getByLabel("Hostname or IP address").fill("fixture.example");
  await page.getByRole("button", { name: "Register endpoint" }).click();
  await expect(page.getByText("fixture.example · Port 443")).toBeVisible();
  await page.locator("summary").filter({ hasText: /^Grant authorization$/ }).click();
  await page.getByLabel("Target type").selectOption("endpoint");
  await page.getByLabel("Registered endpoint").selectOption({ label: "fixture.example:443" });
  await page.getByLabel("Expiry (local time)").fill("2035-01-01T12:00");
  await page.getByRole("button", { name: "Grant authorization" }).click();
  await expect(page.getByText("active", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Revoke authorization" }).click();
  await expect(page.getByText("revoked", { exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Run scan" }).click();
  await expect(page.getByRole("button", { name: "Run scan" })).toBeDisabled();
});
