import { chromium } from "playwright";
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";

const baseURL = process.env.PREVIEW_BASE_URL;
const email = process.env.DEMO_OWNER_EMAIL;
const password = process.env.DEMO_OWNER_PASSWORD;
if (!baseURL || !email || !password || !["localhost", "127.0.0.1"].includes(new URL(baseURL).hostname)) {
  throw new Error("PREVIEW_BASE_URL must be local and demo owner credentials must be set");
}

const output = resolve("internal/web/static/images/preview");
await mkdir(output, { recursive: true });
const browser = await chromium.launch({ headless: true });
try {
  await waitForServer();
  for (const [device, viewport] of Object.entries({
    desktop: { width: 1440, height: 900 },
    mobile: { width: 390, height: 844 },
  })) {
    const context = await browser.newContext({ viewport, deviceScaleFactor: 1, reducedMotion: "reduce" });
    try {
      await context.route(/(?:gc\.zgo\.at|joelog\.goatcounter\.com)/, (route) => route.abort());
      const page = await context.newPage();
      await page.goto(`${baseURL}/login`, { waitUntil: "networkidle" });
      await page.locator('input[name="email"]').fill(email);
      await page.locator('input[name="password"]').fill(password);
      await Promise.all([
        page.waitForURL(`${baseURL}/app`),
        page.getByRole("button", { name: "Sign in" }).click(),
      ]);
      await page.locator("#organization-switcher").selectOption({ label: "Personal" });
      await Promise.all([
        page.waitForNavigation({ waitUntil: "networkidle" }),
        page.locator('form[action="/organizations/switch"]').evaluate((form) => form.requestSubmit()),
      ]);

      await capture(page, "overview", "/app", "Firearm collection overview", device);
      await capture(page, "inventory", "/app/inventory", "Inventory records", device);
      await page.goto(`${baseURL}/app/inventory?q=DEMO-P-001`, { waitUntil: "networkidle" });
      const recordLinks = page.locator('a[href^="/app/inventory/"]');
      const recordURL = await recordLinks.filter({ hasText: "DEMO-P-001" }).first().getAttribute("href", { timeout: 2000 }).catch(() => null);
      if (!recordURL) {
        throw new Error(`Seeded Personal firearm DEMO-P-001 was not found; page: ${(await page.locator("main").innerText()).slice(0, 850)}; links: ${await recordLinks.allTextContents()}`);
      }
      await capture(page, "record", recordURL, "DEMO-P-001", device);
      await capture(page, "locations", "/app/locations", "Storage locations", device);
    } finally {
      await context.close();
    }
  }
} finally {
  await browser.close();
}

async function capture(page, name, path, heading, device) {
  const response = await page.goto(`${baseURL}${path}`, { waitUntil: "networkidle" });
  if (response?.status() !== 200 || !(await page.getByRole("heading", { level: 1 }).innerText()).includes(heading)) {
    throw new Error(`Expected ${heading} at ${path}, got ${response?.status()} ${page.url()}`);
  }
  await page.evaluate(() => document.fonts.ready);
  if (name === "overview") {
    await page.getByText(/^Updated /).evaluate((element) => { element.textContent = "Demo collection"; });
  }
  if (name === "inventory" && device === "mobile") {
    await page.locator("table").first().evaluate((table) => {
      table.parentElement.scrollLeft = 65;
      window.scrollTo(0, table.getBoundingClientRect().top + window.scrollY - 200);
    });
  }
  await page.screenshot({ path: resolve(output, `${name}-${device}.png`), animations: "disabled" });
  console.log(`Captured ${name}-${device}.png`);
}

async function waitForServer() {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      if ((await fetch(`${baseURL}/healthz`)).ok) return;
    } catch {}
    await new Promise((done) => setTimeout(done, 100));
  }
  throw new Error(`Preview server did not become healthy at ${baseURL}`);
}