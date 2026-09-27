import AxeBuilder from "@axe-core/playwright";
import { chromium } from "playwright";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { createServer } from "node:net";

const pages = process.env.A11Y_PAGES?.split(",") ?? [
  "/",
  "/preview",
  "/login",
  "/register",
  "/forgot-password",
  "/privacy",
  "/terms",
  "/security",
  "/technology",
];
const root = await mkdtemp(join(tmpdir(), "joeffl-a11y-"));
const port = await availablePort();
const baseURL = `http://127.0.0.1:${port}`;
const application = spawn("./bin/joeffl", [], {
  env: {
    ...process.env,
    APP_ENV: "test",
    HTTP_ADDRESS: `127.0.0.1:${port}`,
    PUBLIC_BASE_URL: baseURL,
    OBJECT_STORAGE_DIR: join(root, "objects"),
  },
  stdio: ["ignore", "pipe", "pipe"],
});
let applicationOutput = "";
for (const stream of [application.stdout, application.stderr]) {
  stream.on("data", (chunk) => {
    applicationOutput = (applicationOutput + chunk.toString()).slice(-4000);
  });
}

let browser;
try {
  await waitForServer(`${baseURL}/healthz`, application, () => applicationOutput);
  browser = await chromium.launch({ headless: true });
  const browserContext = await browser.newContext();
  const page = await browserContext.newPage();
  const failures = [];
  for (const path of pages) {
    const viewports = path === "/preview" ? [{ width: 1440, height: 900 }, { width: 390, height: 844 }] : [{ width: 1280, height: 720 }];
    for (const viewport of viewports) {
      await page.setViewportSize(viewport);
      await page.goto(baseURL + path, { waitUntil: "networkidle" });
      if (path === "/preview") {
        for (const image of await page.locator("main picture img").all()) {
          await image.scrollIntoViewIfNeeded();
          await image.evaluate((element) => element.decode());
        }
        if (await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)) {
          failures.push(`${path} at ${viewport.width}px: horizontal page overflow`);
        }
      }
      const results = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
        .analyze();
      for (const violation of results.violations) {
        failures.push(`${path} at ${viewport.width}px: ${violation.id} (${violation.impact}) ${violation.help}: ${violation.nodes.map((node) => node.target.join(" ")).join(", ")}`);
      }
    }
  }
  if (failures.length > 0) {
    throw new Error(`accessibility violations:\n${failures.join("\n")}`);
  }
  console.log(`Accessibility checks passed for ${pages.join(", ")}`);
} finally {
  await browser?.close();
  if (application.exitCode === null && application.signalCode === null) {
    application.kill("SIGTERM");
    await new Promise((resolve) => application.once("exit", resolve));
  }
  await rm(root, { recursive: true, force: true });
}

async function availablePort() {
  const server = createServer();
  await new Promise((resolve, reject) => server.listen(0, "127.0.0.1", resolve).once("error", reject));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return port;
}

async function waitForServer(url, process, output) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (process.exitCode !== null) {
      throw new Error(`application exited before accessibility checks (code ${process.exitCode})\n${output()}`);
    }
    try {
      const response = await fetch(url);
      if (response.ok) return;
    } catch {
      // Startup is still in progress.
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`application did not become healthy for accessibility checks\n${output()}`);
}