import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { SignedArtifactDetail, SignedArtifactVerification } from "../../src/evidence";

type Fixture = { cbomId: string; remediationId: string; approvalId: string; corruptedId: string };
const fixture: Fixture | undefined = process.env.QG_COPILOT_FIXTURE
  ? JSON.parse(process.env.QG_COPILOT_FIXTURE) as Fixture : undefined;
const password = process.env.QG_COPILOT_PASSWORD;
const viewerPassword = process.env.QG_COPILOT_VIEWER_PASSWORD;
const wcag = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

test.use({ trace: "off", actionTimeout: 10_000 });
test.setTimeout(60_000);

async function signIn(page: Page, email: string, secret: string) {
  await page.goto("/evidence");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(secret);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("combobox", { name: "Active organization" }).locator("option:checked"))
    .toHaveText("Remediation Lab");
}

function responseFor(page: Page, id: string, action: "sign" | "verify") {
  return page.waitForResponse((response) =>
    new URL(response.url()).pathname === `/api/workspace/artifacts/${id}/${action}` &&
    response.request().method() === "POST");
}

test("signs a CBOM explicitly by keyboard, verifies the mock result and restores focus on return", async ({ page }) => {
  test.skip(!fixture || !password, "Run with the disposable evidence console fixture.");
  const { cbomId } = fixture!;
  await signIn(page, "operator@remediation.example", password!);
  const writes: string[] = [];
  page.on("request", (request) => {
    if (request.method() === "POST" && request.url().includes("/api/workspace/artifacts/")) writes.push(request.url());
  });

  await page.goto(`/cbom/${cbomId}`);
  await page.getByRole("link", { name: "Sign this CBOM" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByLabel("Source ID")).toHaveValue(cbomId);
  await expect(page.getByLabel("Source type")).toHaveValue("cbom_export");
  expect(writes).toHaveLength(0);

  const sign = responseFor(page, cbomId, "sign");
  await page.getByRole("button", { name: "Create simulated signature" }).focus();
  await page.keyboard.press("Enter");
  const signed = await sign;
  expect(signed.status()).toBe(201);
  const artifact = await signed.json() as SignedArtifactDetail;
  expect(artifact).toMatchObject({ mode: "simulated", subject: { kind: "cbom_export", object_id: cbomId } });
  expect(await signed.headerValue("location")).toBe(`/api/workspace/artifacts/${artifact.id}`);
  await expect(page.getByText("Simulated signature created.").locator("..")).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Inspect signed manifest" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 1 })).toBeFocused();
  await expect(page.getByText("Pending server verification", { exact: true }).first()).toBeVisible();
  expect(writes).toHaveLength(1);

  const verify = responseFor(page, artifact.id, "verify");
  await page.getByRole("button", { name: "Verify on server" }).focus();
  await page.keyboard.press("Enter");
  expect(await (await verify).json() as SignedArtifactVerification)
    .toMatchObject({ status: "verified_simulated", verified_pqc: false });
  await expect(page.getByText("Simulated — not PQ-verified", { exact: true }).last().locator("../..")).toBeFocused();
  await expect(page.getByText("Digest matched", { exact: true })).toBeVisible();

  const refused = responseFor(page, artifact.id, "verify");
  await page.getByRole("checkbox", { name: /Require real PQC/ }).check();
  await page.getByRole("button", { name: "Verify on server" }).click();
  expect(await (await refused).json()).toMatchObject({ status: "simulated_rejected", verified_pqc: false });
  await expect(page.getByText("Simulated signature rejected", { exact: true }).last()).toBeVisible();
  await expect(page.getByText("Verified PQC", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Signature verification" })).toContainText("Trusted key identity");

  await page.setViewportSize({ width: 1440, height: 900 });
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  for (const theme of ["dark", "light"]) {
    await page.setViewportSize({ width: 320, height: 820 });
    await page.getByRole("button", { name: `Switch to ${theme} theme` }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
    await page.setViewportSize({ width: 375, height: 820 });
    expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  }

  await page.getByRole("link", { name: "Back to signed evidence" }).focus();
  await page.keyboard.press("Enter");
  const row = page.getByRole("row").filter({ hasText: artifact.id });
  await expect(row.getByRole("link", { name: "Inspect & verify" })).toBeFocused();
  await page.setViewportSize({ width: 320, height: 820 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  expect((await new AxeBuilder({ page }).withTags(wcag).analyze()).violations).toEqual([]);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 1 })).toBeFocused();
  await expect(page.getByText("Pending server verification", { exact: true }).first()).toBeVisible();
  expect(writes).toHaveLength(3);
});

test("signs the completed lab reassessment and keeps it scoped to the active organization", async ({ page }) => {
  test.skip(!fixture || !password, "Run with the disposable evidence console fixture.");
  const { approvalId, remediationId } = fixture!;
  await signIn(page, "operator@remediation.example", password!);
  await page.goto(`/approvals/${approvalId}`);
  await page.getByRole("link", { name: "Sign this reassessment" }).click();
  await expect(page.getByLabel("Source ID")).toHaveValue(remediationId);
  await expect(page.getByLabel("Source type")).toHaveValue("remediation_reassessment");
  const signing = responseFor(page, remediationId, "sign");
  await page.getByRole("button", { name: "Create simulated signature" }).click();
  const signed = await signing;
  expect(signed.status()).toBe(201);
  const artifact = await signed.json() as SignedArtifactDetail;
  expect(artifact.subject).toMatchObject({ kind: "remediation_reassessment", object_id: remediationId });
  expect(artifact.artifacts.map((item) => item.id)).toEqual(["lab-patch", "reassessment-summary"]);
  await page.getByRole("link", { name: "Inspect signed manifest" }).click();
  const verification = responseFor(page, artifact.id, "verify");
  await page.getByRole("button", { name: "Verify on server" }).click();
  expect(await (await verification).json()).toMatchObject({ status: "verified_simulated", verified_pqc: false });
  await expect(page.getByText("Digest matched", { exact: true })).toHaveCount(2);

  await page.getByRole("combobox", { name: "Active organization" }).selectOption({ label: "Z Other evidence workspace" });
  await expect(page.getByText("No signed evidence manifests match the current filter in this workspace.")).toBeVisible();
  const detail = page.waitForResponse((response) => new URL(response.url()).pathname === `/api/workspace/artifacts/${artifact.id}`);
  await page.goto(`/evidence/${artifact.id}`);
  expect((await detail).status()).toBe(404);
  await expect(page.getByRole("button", { name: "Verify on server" })).toHaveCount(0);
});

test("lets viewers verify stored evidence and separates tampering from a provider failure", async ({ page }) => {
  test.skip(!fixture || !viewerPassword, "Run with the disposable evidence console fixture.");
  const { corruptedId } = fixture!;
  await signIn(page, "viewer@remediation.example", viewerPassword!);
  await page.goto("/evidence");
  await expect(page.getByRole("link", { name: "Inspect & verify" }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Create simulated signature" })).toHaveCount(0);
  await page.goto(`/evidence/${corruptedId}`);
  const verify = responseFor(page, corruptedId, "verify");
  await page.getByRole("button", { name: "Verify on server" }).click();
  expect(await (await verify).json()).toMatchObject({ status: "invalid", verified: false, verified_pqc: false });
  await expect(page.getByText("Invalid signature or digest", { exact: true }).last()).toBeVisible();

  await page.route(`**/api/workspace/artifacts/${corruptedId}/verify`, (route) => route.fulfill({
    status: 503, json: { detail: "The signature verification provider is temporarily unavailable." },
  }), { times: 1 });
  await page.getByRole("button", { name: "Verify on server" }).click();
  const alert = page.getByRole("region", { name: "Signature verification" }).getByRole("alert");
  await expect(alert).toHaveText("The signature verification provider is temporarily unavailable.");
  await expect(alert).toBeFocused();
  await expect(page.getByText("Invalid signature or digest", { exact: true })).toHaveCount(0);
});
