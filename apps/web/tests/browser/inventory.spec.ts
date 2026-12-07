import { execFile } from "node:child_process";
import { promisify } from "node:util";
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const run = promisify(execFile);
const project = process.env.QG_SCAN_CONSOLE_PROJECT;
const password = process.env.QG_SCAN_CONSOLE_PASSWORD;
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

test.use({ trace: "off", actionTimeout: 10_000 });
test.setTimeout(120_000);

test("inventory filters and redacted evidence stay in the selected application, scan and workspace", async ({ page, context }) => {
  test.skip(!project || !password, "Run with the disposable PostgreSQL console fixture.");
  const { stdout } = await run("docker", [
    "compose", "-p", project!, "--profile", "integration", "run", "-T", "--rm", "--no-deps", "--pull", "never",
    "-e", "QG_SCAN_CONSOLE_PASSWORD", "-e", "QG_RUNTIME_DB_PASSWORD", "-e", "QG_SCAN_WORKER_DB_PASSWORD",
    "api-db-test", "python", "-m", "integration.inventory_console_fixture",
  ], { cwd: new URL("../../../../", import.meta.url), timeout: 55_000 });
  const fixture = JSON.parse(stdout) as {
    alpha_application: string; alpha_completed: string; alpha_partial: string;
    beta_application: string; beta_scan: string; alpha_asset: string;
  };
  const alphaURL = `/inventory?application_id=${fixture.alpha_application}&scan_id=${fixture.alpha_partial}`;
  const alphaInventory = `/api/workspace/applications/${fixture.alpha_application}/inventory`;
  const alphaEvidence = `/api/workspace/scans/${fixture.alpha_partial}/evidence`;
  const evidenceRequests: URL[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname === alphaEvidence) evidenceRequests.push(url);
  });

  await page.goto("/inventory");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Email").fill("inventory@console.example");
  await page.getByLabel("Password").fill(password!);
  await page.getByRole("button", { name: "Sign in" }).click();
  const organization = page.getByLabel("Active organization");
  await expect(organization).toBeVisible();
  if (await organization.locator("option:checked").textContent() !== "Inventory Alpha") {
    await organization.selectOption({ label: "Inventory Alpha" });
    await expect(organization.locator("option:checked")).toHaveText("Inventory Alpha");
  }
  await page.getByRole("link", { name: "Crypto inventory", exact: true }).click();
  const application = page.getByRole("combobox", { name: "Application", exact: true });
  await expect(application.getByRole("option", { name: "Beta cryptographic assets" })).toHaveCount(0);
  await application.selectOption({ label: "Alpha cryptographic assets" });
  const scan = page.getByRole("combobox", { name: "Scan", exact: true });
  await scan.selectOption(fixture.alpha_partial);
  await expect(page.getByText("Partial scan", { exact: true })).toBeVisible();
  await expect(page.getByText("1 of 2", { exact: true })).toBeVisible();
  await expect(page.getByRole("list", { name: "Coverage warnings" })).toContainText("deadline");

  const assets = page.getByRole("region", { name: "Inventory assets", exact: true });
  await expect(assets.getByRole("row")).toHaveCount(11);
  await expect(assets.getByRole("rowheader", { name: "npm:@noble/hashes" })).toBeVisible();
  expect(evidenceRequests).toHaveLength(0);
  await page.getByRole("navigation", { name: "Asset pages" }).getByRole("button", { name: "Next" }).click();
  await expect(assets.getByRole("rowheader", { name: "npm:@noble/hashes" })).toHaveCount(0);
  await expect(assets.getByRole("row").first()).toBeVisible();

  const type = page.getByRole("combobox", { name: "Asset type", exact: true });
  const libraryFilter = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.pathname === alphaInventory && url.searchParams.get("asset_type") === "library";
  });
  await type.selectOption("library");
  const libraryResponse = await libraryFilter;
  const libraryQuery = new URL(libraryResponse.url()).searchParams;
  expect(libraryResponse.status()).toBe(200);
  expect(libraryQuery.get("scan_id")).toBe(fixture.alpha_partial);
  expect(libraryQuery.has("cursor")).toBe(false);
  const library = assets.getByRole("row").filter({ hasText: "npm:@noble/hashes" });
  await expect(assets.getByRole("row")).toHaveCount(2);
  await expect(library.getByRole("cell", { name: "Declared dependency", exact: true })).toBeVisible();
  const libraryTrigger = library.getByRole("button", { name: "View evidence for npm:@noble/hashes" });
  await libraryTrigger.press("Enter");
  const evidence = page.getByRole("region", { name: /^Evidence for/ });
  await expect(evidence.getByRole("heading", { name: "Evidence for npm:@noble/hashes" })).toBeFocused();
  await expect(evidence.getByRole("heading", { name: "Declared dependency" })).toBeVisible();
  await expect(evidence.getByText(/^source\/[a-f0-9]{64}\.json$/)).toBeVisible();
  await expect(evidence.getByText("DISC-NPM-FIXTURE", { exact: true })).toBeVisible();
  await expect(evidence.getByText("Registry version", { exact: true })).toBeVisible();
  await expect(evidence.getByText("Observed call", { exact: true })).toHaveCount(0);
  expect(evidenceRequests.map((url) => url.searchParams.get("asset_id"))).toEqual([fixture.alpha_asset]);
  await evidence.getByRole("button", { name: "Close evidence" }).press("Enter");
  await expect(libraryTrigger).toBeFocused();

  await type.selectOption("algorithm");
  const algorithm = assets.getByRole("row").filter({ hasText: "sha-256 (hashing)" });
  await expect(algorithm).toContainText("Imported · Observed call");
  await algorithm.getByRole("button", { name: "View evidence for sha-256 (hashing)" }).click();
  await expect(evidence.getByRole("heading", { name: "Observed call" })).toBeVisible();
  await expect(evidence.getByRole("heading", { name: "Imported" })).toBeVisible();
  await expect(evidence.getByRole("listitem")).toHaveCount(2);
  await expect(evidence.getByText("npm:@noble/hashes", { exact: true })).toHaveCount(0);
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.setViewportSize({ width: 375, height: 820 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  await page.getByRole("button", { name: "Switch to dark theme" }).press("Enter");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.setViewportSize({ width: 1280, height: 900 });

  await type.selectOption("certificate");
  await expect(page.getByText("No assets match this selection.")).toBeVisible();
  await expect(evidence).toHaveCount(0);
  await scan.selectOption(fixture.alpha_completed);
  await expect(type).toHaveValue("");
  await expect(assets.getByRole("rowheader", { name: "sha-512 (hashing)" })).toBeVisible();

  const sibling = await context.newPage();
  await sibling.goto(alphaURL);
  await sibling.getByRole("button", { name: "View evidence for npm:@noble/hashes" }).click();
  await expect(sibling.getByRole("heading", { name: "Declared dependency" })).toBeVisible();
  await organization.selectOption({ label: "Inventory Beta" });
  await expect(page).toHaveURL(/\/inventory$/);
  await expect(sibling).toHaveURL(/\/inventory$/);
  await expect(application).toHaveValue("");
  await expect(sibling.getByRole("region", { name: /^Evidence for/ })).toHaveCount(0);
  await application.selectOption({ label: "Beta cryptographic assets" });
  await scan.selectOption(fixture.beta_scan);
  await expect(assets.getByRole("rowheader", { name: "sha-1 (hashing)" })).toBeVisible();
  await expect(page.getByText("npm:@noble/hashes", { exact: true })).toHaveCount(0);

  const headers = { "x-qg-workspace": await organization.inputValue() };
  for (const path of [`${alphaInventory}?scan_id=${fixture.alpha_partial}`, `${alphaEvidence}?asset_id=${fixture.alpha_asset}`]) {
    const denied = await page.request.get(path, { headers });
    expect(denied.status()).toBe(404);
    expect(denied.headers()["cache-control"]).toBe("private, no-store");
    expect(await denied.text()).not.toContain("npm:@noble/hashes");
  }
  await page.goto(alphaURL);
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("The requested resource was not found.");
  await expect(assets).toHaveCount(0);
  await expect(evidence).toHaveCount(0);
});
