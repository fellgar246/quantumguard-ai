import { execFile } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { promisify } from "node:util";
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { tlsComparisonPath, type TLSJob } from "../../src/tls";

const run = promisify(execFile);
const root = new URL("../../../../", import.meta.url);
const project = process.env.QG_SCAN_CONSOLE_PROJECT;
const password = process.env.QG_SCAN_CONSOLE_PASSWORD;
const classical = "tls13-x25519-v1";
const hybrid = "tls13-x25519mlkem768-v1";
const observations = ["classical", "hybrid", "wrong_ca", "wrong_name"] as const;
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

type Scope = { org: string; application: string; endpoint: string; grant: string };
type Fixture = { alpha: Scope & { wrong_ca_grant: string; wrong_name_endpoint: string; wrong_name_grant: string }; beta: Scope };

test.use({ trace: "off", actionTimeout: 10_000 });
test.setTimeout(120_000);

test("B13 TLS observations distinguish negotiation, trust and identity and remain workspace scoped", async ({ page, context }) => {
  test.skip(!project || !password, "Run with the disposable PostgreSQL console fixture.");
  const { stdout } = await run("bash", ["scripts/tls-lab.sh", "run"], { cwd: root, timeout: 55_000 });
  const evidence = Object.fromEntries(observations.map((name) => {
    const match = new RegExp(`^=== RUN\\s+TestLoopbackEvidence/${name}\\s*\\n[^\\n]*tls-evidence (\\{[^\\n]*\\})`, "m").exec(stdout);
    if (!match) throw new Error(`B13 did not emit the ${name} observation.`);
    return [name, JSON.parse(match[1])];
  }));
  const env = {
    ...process.env,
    QG_TLS_BROWSER_DB_PASSWORD: randomBytes(24).toString("hex"),
    QG_TLS_BROWSER_EVIDENCE: JSON.stringify(evidence),
  };
  const fixtureCommand = (...args: string[]) => run("docker", [
    "compose", "-p", project!, "--profile", "integration", "run", "-T", "--rm", "--no-deps", "--pull", "never",
    "-e", "QG_SCAN_CONSOLE_PASSWORD", "-e", "QG_TLS_BROWSER_DB_PASSWORD", "-e", "QG_TLS_BROWSER_EVIDENCE",
    "api-db-test", "python", "-m", "integration.tls_console_fixture", ...args,
  ], { cwd: root, timeout: 35_000, env });
  const fixture = JSON.parse((await fixtureCommand("seed")).stdout) as Fixture;

  await page.goto("/tls");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Email").fill("tls@console.example");
  await page.getByLabel("Password").fill(password!);
  await page.getByRole("button", { name: "Sign in" }).click();
  const organization = page.getByLabel("Active organization");
  await expect(organization).toBeVisible();
  if (await organization.inputValue() !== fixture.alpha.org) {
    await organization.selectOption(fixture.alpha.org);
    await expect(organization).toHaveValue(fixture.alpha.org);
  }
  await page.getByRole("link", { name: "TLS analyzer", exact: true }).click();
  const application = page.getByRole("combobox", { name: "Application", exact: true });
  const endpoint = page.getByRole("combobox", { name: "Registered endpoint" });
  const authorization = page.getByRole("combobox", { name: "Endpoint authorization" });
  const profile = page.getByRole("combobox", { name: "TLS profile" });
  const classicalPanel = page.getByRole("region", { name: "Classical observation" });
  const hybridPanel = page.getByRole("region", { name: "Hybrid observation" });
  await expect(application.getByRole("option", { name: "Beta TLS service" })).toHaveCount(0);
  await application.selectOption(fixture.alpha.application);
  await endpoint.selectOption(fixture.alpha.endpoint);

  async function requestScan(scope: Scope, id: typeof classical | typeof hybrid) {
    await authorization.selectOption(scope.grant);
    await profile.selectOption(id);
    const submitted = page.waitForResponse((response) =>
      new URL(response.url()).pathname === "/api/workspace/tls-scans" && response.request().method() === "POST");
    await page.getByRole("button", { name: "Queue TLS scan" }).click();
    const response = await submitted;
    expect(response.status()).toBe(202);
    expect(response.request().postDataJSON()).toEqual({
      application_id: scope.application, endpoint_id: scope.endpoint, authorization_id: scope.grant, profile_id: id,
    });
    const job = await response.json() as TLSJob;
    expect(response.headers().location).toBe(`/api/workspace/tls-scans/${job.id}`);
    expect(response.headers()["cache-control"]).toBe("private, no-store");
    expect(job.status).toBe("queued");
    expect(job.attempt).toBeNull();
    return job.id;
  }

  const classicId = await requestScan(fixture.alpha, classical);
  await expect(classicalPanel.getByRole("status")).toHaveText("Queued. Waiting for a TLS observation.");
  await fixtureCommand("publish", fixture.alpha.org, classicId, "classical");
  const hybridId = await requestScan(fixture.alpha, hybrid);
  await fixtureCommand("publish", fixture.alpha.org, hybridId, "hybrid");
  const row = (label: string) => page.locator(".evidence-details > div").filter({
    has: page.getByText(label, { exact: true }),
  }).locator("dd");
  const observation = (label: string, value: string) => page.locator(".tls-observation > div").filter({
    has: page.getByText(label, { exact: true }),
  }).locator("dd").getByText(value, { exact: true });

  await expect(classicalPanel.locator(row("Negotiated group"))).toHaveText("X25519");
  await expect(hybridPanel.locator(row("Negotiated group"))).toHaveText("X25519MLKEM768");
  await expect(classicalPanel.locator(row("Key establishment"))).toHaveText("Classical observed");
  await expect(hybridPanel.locator(row("Key establishment"))).toHaveText("Hybrid confirmed");
  for (const panel of [classicalPanel, hybridPanel]) {
    await expect(panel.locator(row("Profile capability"))).toHaveText("Confirmed");
    await expect(panel.locator(row("Certificate trust"))).toHaveText("Verified");
    await expect(panel.locator(row("Server identity"))).toHaveText("Verified");
    await expect(panel.locator(row("Handshake authentication"))).toHaveText("Unknown");
    await expect(panel.locator(row("Source"))).toHaveText("Synthetic fixture");
    await expect(panel.locator(row("Trust bundle"))).toHaveText(/^sha256:[a-f0-9]{64}$/);
  }
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.setViewportSize({ width: 375, height: 820 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  await page.setViewportSize({ width: 1280, height: 900 });
  const sibling = await context.newPage();
  await sibling.goto(`/tls/${hybridId}`);
  await sibling.getByText("Certificate chain metadata", { exact: true }).click();
  await expect(sibling.getByText("Signature algorithm", { exact: true })).toHaveCount(2);
  await expect(sibling.locator(".tls-observation > div").filter({
    has: sibling.getByText("Handshake authentication", { exact: true }),
  }).locator("dd")).toHaveText("Unknown");

  const wrongCA = await requestScan({ ...fixture.alpha, grant: fixture.alpha.wrong_ca_grant }, classical);
  await fixtureCommand("publish", fixture.alpha.org, wrongCA, "wrong_ca");
  await expect(classicalPanel.locator(row("Outcome"))).toHaveText("Inconclusive");
  await expect(classicalPanel.locator(row("Certificate trust"))).toHaveText("Failed");
  await expect(classicalPanel.locator(row("Server identity"))).toHaveText("Verified");
  await expect(classicalPanel.locator(row("Negotiated group"))).toHaveText("Unknown");
  await expect(classicalPanel.locator(row("Profile capability"))).toHaveText("Unknown");
  await expect(classicalPanel.getByText("Certificate verification failed.", { exact: true })).toBeVisible();
  await expect(hybridPanel.locator(row("Key establishment"))).toHaveText("Hybrid confirmed");
  await expect(page.getByText("These observations used different trust bundles.")).toBeVisible();
  await expect(page.getByRole("button", { name: /bypass|continue anyway|ignore/i })).toHaveCount(0);
  await page.setViewportSize({ width: 375, height: 820 });
  await page.getByRole("button", { name: "Switch to dark theme" }).press("Enter");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.setViewportSize({ width: 1280, height: 900 });

  await endpoint.selectOption(fixture.alpha.wrong_name_endpoint);
  const wrongName = await requestScan({
    ...fixture.alpha, endpoint: fixture.alpha.wrong_name_endpoint, grant: fixture.alpha.wrong_name_grant,
  }, classical);
  await fixtureCommand("publish", fixture.alpha.org, wrongName, "wrong_name");
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("Choose scans for the same application and endpoint.");
  await expect(classicalPanel.locator(row("Outcome"))).toHaveCount(0);
  await classicalPanel.getByRole("link", { name: "Classical scan details" }).press("Enter");
  await expect(page).toHaveURL(new RegExp(`/tls/${wrongName}$`));
  await expect(row("Job status")).toHaveText("Completed");
  await expect(observation("Outcome", "Inconclusive")).toBeVisible();
  await expect(observation("Certificate trust", "Verified")).toBeVisible();
  await expect(observation("Server identity", "Failed")).toBeVisible();
  await expect(observation("Negotiated group", "Unknown")).toBeVisible();
  await expect(page.getByText("Certificate chain metadata", { exact: true })).toHaveCount(0);

  const alphaComparison = tlsComparisonPath({ [classical]: classicId, [hybrid]: hybridId });
  await sibling.goto(alphaComparison);
  await expect(sibling.getByText("X25519MLKEM768", { exact: true })).toBeVisible();
  await organization.selectOption(fixture.beta.org);
  await expect(page).toHaveURL(/\/tls$/);
  await expect(sibling).toHaveURL(/\/tls$/);
  await expect(sibling.getByText("X25519MLKEM768", { exact: true })).toHaveCount(0);
  await expect(application.getByRole("option", { name: "Alpha TLS service" })).toHaveCount(0);

  const foreignResponse = await page.request.get(`/api/workspace/tls-scans/${hybridId}`, {
    headers: { "x-qg-workspace": fixture.beta.org },
  });
  expect(foreignResponse.status()).toBe(404);
  expect(foreignResponse.headers()["cache-control"]).toBe("private, no-store");
  expect(await foreignResponse.text()).not.toContain("X25519MLKEM768");
  const crossTenantSubmit = await page.evaluate(async (alphaScope) => {
    const session = await fetch("/api/workspace/auth/me").then((response) => response.json());
    const response = await fetch("/api/workspace/tls-scans", {
      method: "POST",
      headers: { "x-qg-workspace": session.active.organization_id, "x-qg-csrf": session.csrf_token, "Content-Type": "application/json" },
      body: JSON.stringify({
        application_id: alphaScope.application, endpoint_id: alphaScope.endpoint,
        authorization_id: alphaScope.grant, profile_id: "tls13-x25519mlkem768-v1",
      }),
    });
    return response.status;
  }, fixture.alpha);
  expect(crossTenantSubmit).toBe(404);

  await page.goto(alphaComparison);
  await expect(classicalPanel.getByRole("alert")).toHaveText("The requested resource was not found.");
  await expect(hybridPanel.getByRole("alert")).toHaveText("The requested resource was not found.");
  await expect(page.getByText("X25519MLKEM768", { exact: true })).toHaveCount(0);
  await page.goto(`/tls/${wrongName}`);
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("The requested resource was not found.");

  await page.getByRole("link", { name: "Back to TLS analyzer" }).click();
  await application.selectOption(fixture.beta.application);
  await endpoint.selectOption(fixture.beta.endpoint);
  const betaId = await requestScan(fixture.beta, classical);
  await fixtureCommand("publish", fixture.beta.org, betaId, "classical");
  await expect(classicalPanel.locator(row("Negotiated group"))).toHaveText("X25519");
  await expect(hybridPanel.getByRole("link")).toHaveCount(0);
});

test("viewers cannot queue or read TLS jobs from the console", async ({ page }) => {
  const viewerPassword = process.env.QG_DEMO_VIEWER_PASSWORD;
  test.skip(!project || !viewerPassword, "Run with the disposable PostgreSQL console fixture.");
  const requests: string[] = [];
  page.on("request", (request) => {
    if (new URL(request.url()).pathname.startsWith("/api/workspace/tls-scans")) requests.push(request.url());
  });
  await page.goto("/login");
  await page.getByLabel("Email").fill("viewer@demo.example");
  await page.getByLabel("Password").fill(viewerPassword!);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByLabel("Active organization")).toBeVisible();
  const id = randomUUID();
  for (const path of [tlsComparisonPath({ [classical]: id, [hybrid]: "" }), `/tls/${id}`]) {
    await page.goto(path);
    await expect(page.getByRole("main").getByRole("alert")).toHaveText("TLS access requires an administrator or analyst.");
    await expect(page.getByRole("link", { name: "TLS analyzer", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Queue TLS scan" })).toHaveCount(0);
  }
  expect(requests).toEqual([]);
  const denied = await page.request.get(`/api/workspace/tls-scans/${id}`, {
    headers: { "x-qg-workspace": await page.getByLabel("Active organization").inputValue() },
  });
  expect(denied.status()).toBe(403);
});
