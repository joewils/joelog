import assert from "node:assert/strict";
import AxeBuilder from "@axe-core/playwright";
import { chromium } from "playwright";

let input = "";
for await (const chunk of process.stdin) input += chunk;
const config = JSON.parse(input);
const browser = await chromium.launch({ headless: true });
process.once("SIGINT", async () => {
  await browser.close();
  process.exit(130);
});
const widths = [320, 390, 1440];
let scans = 0;
try {
  const context = await browser.newContext();
  await context.addCookies(config.cookies);
  const allowedOrigins = new Set([new URL(config.baseURL).origin, new URL(config.redirectURI).origin]);
  await context.route("**/*", (route) =>
    allowedOrigins.has(new URL(route.request().url()).origin) ? route.continue() : route.abort(),
  );
  const page = await context.newPage();
  const scan = async (label, selector) => {
    await page.waitForLoadState("networkidle");
    for (const width of widths) {
      await page.setViewportSize({ width, height: 900 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth), false, `${label}: overflow at ${width}px`);
      const builder = new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]);
      if (selector) builder.include(selector);
      const results = await builder.analyze();
      assert.deepEqual(results.violations.map(({ id, impact, nodes }) => ({
        id, impact, nodes: nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
      })), [], `${label}: axe at ${width}px`);
      scans++;
    }
  };
  const guidePaths = ["/help/mcp", "/help/mcp/vscode", "/help/mcp/chatgpt", "/help/mcp/gemini", "/help/mcp/claude"];
  const dashboard = await page.goto(config.baseURL + "/app");
  assert.equal(dashboard.status(), 200);
  const navigation = page.getByRole("navigation", { name: "MCP help", exact: true });
  assert.deepEqual(await navigation.getByRole("link").evaluateAll((links) => links.map((link) => link.getAttribute("href"))), guidePaths);
  await scan("MCP sidebar", '[aria-labelledby="mcp-navigation-title"]');
  for (const path of guidePaths) {
    await page.goto(config.baseURL + "/app");
    const link = navigation.locator(`a[href="${path}"]`);
    await link.focus();
    assert.equal(await link.evaluate((element) => document.activeElement === element), true, `${path}: link cannot receive keyboard focus`);
    const [response] = await Promise.all([page.waitForNavigation(), page.keyboard.press("Enter")]);
    assert.equal(response.status(), 200);
    assert.equal(new URL(page.url()).pathname, path);
    await scan(path);
  }
  await page.goto(config.baseURL + "/account/connections");
  await scan("empty connections");
  await page.goto(config.baseURL + config.authorization);
  assert.equal(await page.locator('input[type="checkbox"]:checked').count(), 0, "consent must be explicit");
  await page.keyboard.press("Tab");
  assert.notEqual(await page.evaluate(() => document.activeElement.tagName), "BODY", "keyboard focus unavailable");
  await scan("consent");
  await page.locator('input[name="scope"][value="identity:read"]').check();
  await page.locator('input[name="reauth_password"]').fill("incorrect password");
  await Promise.all([
    page.waitForNavigation(),
    page.getByRole("button", { name: "Authorize selected access", exact: true }).click(),
  ]);
  assert.match(await page.getByRole("alert").innerText(), /password or MFA code was not accepted/);
  await scan("consent retry");
  await page.locator('input[name="scope"][value="identity:read"]').check();
  await page.locator('input[name="scope"][value="inventory:read"]').check();
  await page.locator('input[name="organization_ids"]').first().check();
  await page.locator('input[name="reauth_password"]').fill("correct horse battery staple");
  await Promise.all([
    page.waitForURL((url) => url.origin + url.pathname === config.redirectURI),
    page.getByRole("button", { name: "Authorize selected access", exact: true }).click(),
  ]);
  const callback = new URL(page.url());
  assert.equal(callback.searchParams.get("iss"), "http://example.com");
  assert.equal(callback.searchParams.get("state"), "browser-state");
  assert.ok(callback.searchParams.get("code"), "consent did not issue an authorization code");
  await page.goto(config.baseURL + "/account/connections");
  await scan("active connections");
  const revoke = page.locator('form[action$="/revoke"]').first();
  await revoke.locator('input[name="reauth_password"]').fill("correct horse battery staple");
  await Promise.all([page.waitForNavigation(), revoke.getByRole("button", { name: "Revoke connection", exact: true }).click()]);
  assert.match(await page.locator("article").innerText(), /Status: revoked/);
  await scan("revoked connections");
  console.log(`PASS: ${scans} Chromium/axe layout checks at 320/390/1440px, keyboard focus, consent retry/callback, and connection revocation`);
} finally {
  await browser.close();
}
