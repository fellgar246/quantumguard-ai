import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { promisify } from "node:util";
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Finding, Readiness } from "../../src/findings";

const run = promisify(execFile);
const project = process.env.QG_SCAN_CONSOLE_PROJECT;
const password = process.env.QG_SCAN_CONSOLE_PASSWORD;
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

type Scope = { organization: string; application: string; assessments: { id: string; scan_id: string }[] };

test.use({ trace: "off", actionTimeout: 10_000 });
test.setTimeout(120_000);

test("findings retain criticals and traceability across filters, assessments and workspaces", async ({ page, context }, testInfo) => {
  test.skip(!project || !password, "Run with the disposable PostgreSQL console fixture.");
  const { stdout } = await run("docker", [
    "compose", "-p", project!, "--profile", "integration", "run", "-T", "--rm", "--no-deps", "--pull", "never",
    "-e", "QG_SCAN_CONSOLE_PASSWORD", "-e", "QG_RUNTIME_DB_PASSWORD", "-e", "QG_SCAN_WORKER_DB_PASSWORD",
    "api-db-test", "python", "-m", "integration.findings_console_fixture",
  ], { cwd: new URL("../../../../", import.meta.url), timeout: 55_000 });
  const [alpha, beta] = JSON.parse(stdout) as [Scope, Scope];
  const [earlier, latest] = alpha.assessments;

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/findings");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Email").fill("findings@console.example");
  await page.getByLabel("Password").fill(password!);
  await page.getByRole("button", { name: "Sign in" }).click();
  const organization = page.getByLabel("Active organization");
  await expect(organization).toBeVisible();
  if (await organization.inputValue() !== alpha.organization) {
    await organization.selectOption(alpha.organization);
    await expect(organization).toHaveValue(alpha.organization);
  }
  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await page.getByRole("link", { name: "Critical findings for Alpha payments" }).press("Enter");

  const application = page.getByRole("combobox", { name: "Application", exact: true });
  const assessment = page.getByRole("combobox", { name: "Assessment", exact: true });
  const findings = page.getByRole("region", { name: "Findings table", exact: true });
  const criticals = page.getByRole("region", { name: "Current critical findings" });
  const ready = page.getByRole("region", { name: "Current application readiness" });
  const severity = page.getByRole("combobox", { name: "Severity" });
  const category = page.getByRole("combobox", { name: "Risk category" });
  const disposition = page.getByRole("combobox", { name: "Disposition" });
  const ruleID = page.getByRole("textbox", { name: "Rule ID" });
  const apply = page.getByRole("button", { name: "Apply filters" });
  const api = `/api/workspace/assessments/${latest.id}/findings`;
  const currentAPI = `/api/workspace/applications/${alpha.application}/readiness`;

  await expect(application).toHaveValue(alpha.application);
  await expect(application.getByRole("option", { name: "Beta archive" })).toHaveCount(0);
  await expect(assessment).toHaveValue(latest.id);
  await expect(ready).toContainText("Insufficient evidence");
  await expect(page.getByRole("region", { name: "Readiness dimensions" }).getByRole("row", { name: /^Inventory/ }))
    .toContainText("0 of 0 · Baseline unavailable");
  await expect(criticals).toContainText("1 in the latest assessment");
  await expect(criticals).toContainText("420 priority points");
  await expect(findings.getByRole("row")).toHaveCount(2);
  const severityLink = findings.getByRole("link", { name: /^CRYPTO-001/ });
  await expect(severityLink).toBeVisible();

  const headers = { "x-qg-workspace": alpha.organization };
  const response = await page.request.get(currentAPI, { headers });
  expect(response.status()).toBe(200);
  const readiness = await response.json() as Readiness;
  const [criticalId] = readiness.critical_finding_ids;
  const detailEndpoint = `${api}/${criticalId}`;
  const findingResponse = await page.request.get(detailEndpoint, { headers });
  expect(findingResponse.status()).toBe(200);
  const critical = await findingResponse.json() as Finding;
  if (critical.evidence.source !== "inventory") throw new Error("The critical fixture must use inventory evidence.");
  const detailURL = await severityLink.getAttribute("href");
  const parsedDetail = new URL(detailURL!, "http://127.0.0.1");
  expect(parsedDetail.pathname).toBe(`/findings/${criticalId.slice(7)}`);
  expect(parsedDetail.searchParams.get("assessment_id")).toBe(latest.id);
  await severityLink.press("Enter");
  await expect(page.getByRole("heading", { name: "Finding details" })).toBeFocused();
  await expect(page.getByRole("heading", { name: "CRYPTO-001" })).toBeVisible();
  const fact = (label: string) => page.locator(".evidence-details > div:visible").filter({
    has: page.getByText(label, { exact: true }),
  }).locator("dd");
  await expect(fact("Severity")).toHaveText("Critical");
  await expect(fact("Confidence")).toHaveText("high");
  await expect(fact("Rule version")).toHaveText("1.0.17");
  await expect(fact("Catalog version")).toHaveText("1.0.17");
  await expect(fact("Catalog digest")).toHaveText(/^sha256:[a-f0-9]{64}$/);
  await expect(fact("Approved snapshot")).toHaveText(/^sha256:[a-f0-9]{64}$/);
  await expect(fact("Processed snapshot")).toHaveText(critical.evidence.snapshot_id);
  await expect(fact("Observation hash")).toHaveText(critical.evidence.evidence_hash);
  await expect(fact("Evidence digest")).toHaveText(critical.evidence.evidence_digest);
  await expect(fact("Recorded inventory coverage")).toHaveText("1 of 2 files · partial");
  await expect(fact("Contextual priority")).toContainText("High application criticality · +20");
  await expect(page.getByText(critical.rationale, { exact: true })).toBeVisible();
  await page.getByText("Observed facts", { exact: true }).press("Enter");
  await expect(fact("algorithm id")).toHaveText("md5");
  await expect(page.getByRole("link", { name: "MD5 and HMAC-MD5 Security Considerations" })).toBeVisible();

  const openEvidence = page.getByRole("link", { name: "Open scan evidence for this asset" });
  const sourcePath = await openEvidence.getAttribute("href");
  expect(sourcePath).toContain(`/scans/${latest.scan_id}?`);
  expect(new URL(sourcePath!, "http://127.0.0.1").searchParams.get("asset_id")).toBe(critical.evidence.asset_id);
  const evidenceResponse = page.waitForResponse((result) =>
    new URL(result.url()).pathname === `/api/workspace/scans/${latest.scan_id}/evidence`);
  const back = page.getByRole("link", { name: "Back to findings" });
  await back.focus();
  await page.keyboard.press("Tab");
  await expect(openEvidence).toBeFocused();
  await page.keyboard.press("Enter");
  expect(new URL((await evidenceResponse).url()).searchParams.get("asset_id")).toBe(critical.evidence.asset_id);
  await expect(page.locator("#scan-evidence")).toBeFocused();
  await expect(page.getByRole("list", { name: "Evidence observations" })).toContainText("md5");
  await expect(page.getByRole("list", { name: "Evidence observations" })).toContainText(/source\/[a-f0-9]{64}\.go/);

  await page.goBack();
  await expect(page.getByRole("heading", { name: "CRYPTO-001" })).toBeVisible();
  await back.press("Enter");
  await expect(severityLink).toBeFocused();
  await expect(severity).toHaveValue("critical");
  await severity.selectOption("high");
  await category.selectOption("pqc_transition");
  await disposition.selectOption("risk");
  await ruleID.fill("pqc-001");
  const filtered = page.waitForResponse((result) => {
    const url = new URL(result.url());
    return url.pathname === api && url.searchParams.get("rule_id") === "PQC-001";
  });
  await apply.click();
  const filterResponse = await filtered;
  expect(filterResponse.status()).toBe(200);
  const params = new URL(filterResponse.url()).searchParams;
  expect(Object.fromEntries(params)).toEqual({ severity: "high", category: "pqc_transition", disposition: "risk", rule_id: "PQC-001", limit: "10" });
  const firstPage = await filterResponse.json() as { next_cursor: string };
  await expect(findings.getByRole("row")).toHaveCount(11);
  await expect(findings.getByRole("link", { name: /^CRYPTO-001/ })).toHaveCount(0);
  await expect(criticals.getByRole("link", { name: /^CRYPTO-001/ })).toBeVisible();

  const differentFilter = await page.request.get(api, { headers, params: { severity: "critical", cursor: firstPage.next_cursor } });
  expect(differentFilter.status()).toBe(422);
  await page.getByRole("navigation", { name: "Finding pages" }).getByRole("link", { name: "Next page" }).click();
  await expect(findings.getByRole("row")).toHaveCount(3);
  const criticalLink = criticals.getByRole("link", { name: /^CRYPTO-001/ });
  await criticalLink.press("Enter");
  await expect(page.getByRole("heading", { name: "CRYPTO-001" })).toBeVisible();
  await back.press("Enter");
  await expect(criticalLink).toBeFocused();
  await expect(findings.getByRole("row")).toHaveCount(3);
  await expect(category).toHaveValue("pqc_transition");
  await expect(severity).toHaveValue("high");
  await expect(ruleID).toHaveValue("PQC-001");
  const main = page.getByRole("main");
  const tree = await main.ariaSnapshot();
  expect(tree).toContain('region "Current critical findings"');
  expect(tree).toContain('region "Readiness dimensions"');
  expect(tree).toContain("Insufficient evidence");
  expect(tree).toContain('table "Findings in the selected assessment"');
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({ path: testInfo.outputPath("findings-1440-light.png"), animations: "disabled" });
  await page.setViewportSize({ width: 375, height: 820 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  await page.getByRole("button", { name: "Switch to dark theme" }).press("Enter");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({ path: testInfo.outputPath("findings-375-dark.png"), animations: "disabled" });
  await page.setViewportSize({ width: 320, height: 820 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  await page.setViewportSize({ width: 1280, height: 900 });

  await category.selectOption("conventional");
  await apply.click();
  await expect(page.getByText("No findings match this selection.")).toBeVisible();
  await expect(criticals.getByRole("link", { name: /^CRYPTO-001/ })).toBeVisible();
  await page.getByRole("link", { name: "Clear filters" }).click();
  await expect(severity).toHaveValue("");
  await assessment.selectOption(earlier.id);
  await expect(page.getByText("0 in this assessment · Catalog 1.0.17")).toBeVisible();
  await expect(criticals.getByRole("link", { name: /^CRYPTO-001/ })).toBeVisible();

  const source = await context.newPage();
  await source.goto(detailURL!);
  await expect(source.getByRole("heading", { name: "CRYPTO-001" })).toBeVisible();
  await organization.selectOption(beta.organization);
  await expect(page).toHaveURL(/\/findings$/);
  await expect(source).toHaveURL(/\/findings$/);
  await expect(source.getByRole("heading", { name: "CRYPTO-001" })).toHaveCount(0);
  await expect(application.getByRole("option", { name: "Alpha payments" })).toHaveCount(0);
  await application.selectOption(beta.application);
  await expect(findings.getByRole("link", { name: /^PQC-003/ })).toBeVisible();
  await expect(criticals).toContainText("0 in the latest assessment");
  for (const path of [currentAPI, `${currentAPI}/history`, `/api/workspace/assessments/${latest.id}`, api, detailEndpoint]) {
    const denied = await page.request.get(path, { headers: { "x-qg-workspace": beta.organization } });
    expect(denied.status()).toBe(404);
    expect(denied.headers()["cache-control"]).toBe("private, no-store");
    expect(await denied.text()).not.toContain(criticalId);
  }
  await page.goto(detailURL!);
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("The requested resource was not found.");
  await expect(page.getByRole("heading", { name: "CRYPTO-001" })).toHaveCount(0);
});

test("viewers cannot read findings or readiness from the console", async ({ page }) => {
  const viewerPassword = process.env.QG_DEMO_VIEWER_PASSWORD;
  test.skip(!project || !viewerPassword, "Run with the disposable PostgreSQL console fixture.");
  await page.goto("/login");
  await page.getByLabel("Email").fill("viewer@demo.example");
  await page.getByLabel("Password").fill(viewerPassword!);
  await page.getByRole("button", { name: "Sign in" }).click();
  const organization = page.getByLabel("Active organization");
  await expect(organization).toBeVisible();
  const requests: string[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/api/workspace/assessments/") || path.includes("/readiness")) requests.push(path);
  });
  const assessment = randomUUID();
  const finding = "a".repeat(64);
  for (const path of [`/findings?application_id=${randomUUID()}`, `/findings/${finding}?assessment_id=${assessment}`]) {
    await page.goto(path);
    await expect(page.getByRole("main").getByRole("alert"))
      .toHaveText("Findings access requires an administrator or analyst.");
    await expect(page.getByRole("link", { name: "Findings", exact: true })).toHaveCount(0);
    expect(await page.getByRole("main").ariaSnapshot()).toContain("alert: Findings access requires an administrator or analyst.");
  }
  expect(requests).toEqual([]);
  const denied = await page.request.get(`/api/workspace/assessments/${assessment}/findings/sha256:${finding}`, {
    headers: { "x-qg-workspace": await organization.inputValue() },
  });
  expect(denied.status()).toBe(403);
});
