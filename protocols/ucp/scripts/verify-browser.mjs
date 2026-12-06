import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const workspace = new URL("../", import.meta.url);
const production = process.argv.includes("--production");
const liveProfiles = production || process.argv.includes("--with-live-profiles");
const merchants = ["blueprint.bryanjohnson.com", "www.allbirds.com", "kith.com"];
const path = "/.well-known/ucp";
const business = await readFile(new URL("fixtures/business-profile.json", workspace), "utf8");
const platform = await readFile(new URL("fixtures/platform-profile.json", workspace), "utf8");

async function localServer(stateDirectory) {
  const listener = createServer().listen(0, "127.0.0.1");
  await once(listener, "listening");
  const port = listener.address().port;
  await new Promise((resolve, reject) => listener.close((error) => error ? reject(error) : resolve()));
  const config = process.argv.includes("--packaged") ? "dist/release/wrangler.toml" : "wrangler.toml";
  const cli = createRequire(import.meta.url).resolve("wrangler");
  const child = spawn(process.execPath, [cli, "dev", "--config", config,
    "--no-infer-origin-from-routes", "--ip", "127.0.0.1", "--port", String(port), "--persist-to", stateDirectory], {
    cwd: fileURLToPath(workspace), detached: process.platform !== "win32",
    env: { ...process.env, CI: "true", WRANGLER_SEND_METRICS: "false" }, stdio: ["ignore", "pipe", "pipe"],
  });
  let log = "";
  for (const pipe of [child.stdout, child.stderr]) pipe.on("data", (chunk) => { log = (log + chunk).slice(-4000); });
  child.on("error", (error) => { log = error.message; });
  return { child, readLog: () => log, origin: `http://127.0.0.1:${port}` };
}

async function waitForSite(origin, worker) {
  const limit = Date.now() + (production ? 180_000 : 30_000);
  let lastError;
  while (Date.now() < limit) {
    if (worker && (!worker.child.pid || worker.child.exitCode !== null)) break;
    try {
      const response = await fetch(origin, { redirect: "error", signal: AbortSignal.timeout(4000) });
      if (response.ok) {
        await response.body?.cancel();
        return;
      }
      lastError = new Error(`HTTP ${response.status}`);
      await response.body?.cancel();
    } catch (error) { lastError = error; }
    await delay(production ? 2500 : 250);
  }
  throw new Error(`UCP workbench unavailable at ${origin}. ${worker?.readLog() ?? ""}`, { cause: lastError });
}

const stateDirectory = production ? undefined : await mkdtemp(join(tmpdir(), "protocoldev-ucp-"));
let browser;
let worker;
try {
  if (stateDirectory) worker = await localServer(stateDirectory);
  const origin = worker?.origin ?? "https://ucp.protocoldev.org";
  await waitForSite(origin, worker);
  browser = await chromium.launch({ channel: "chrome", chromiumSandbox: true });
  const page = await browser.newPage({ baseURL: origin, viewport: { width: 390, height: 844 } });
  page.setDefaultTimeout(14_000);
  const outgoing = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.origin !== origin) outgoing.push({ method: request.method(), url: url.href });
  });
  if (!liveProfiles) {
    await page.route(`https://${merchants[0]}${path}`, (route) => route.fulfill({
      contentType: "application/json",
      headers: { "access-control-allow-origin": "*" },
      body: business,
    }));
  }
  const silkResponses = [];
  page.on("response", (assetResponse) => { if (new URL(assetResponse.url()).pathname === "/brand/silk.js") silkResponses.push(assetResponse.status()); });
  const response = await page.goto(origin, { waitUntil: "domcontentloaded" });
  assert.equal(response?.status(), 200);
  const csp = response.headers()["content-security-policy"] ?? "";
  assert.match(csp, /script-src 'self'/u);
  assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/u);
  assert.match(csp, /frame-ancestors 'none'/u);
  assert.equal(response.headers()["referrer-policy"], "no-referrer");
  assert.match(response.headers()["cache-control"] ?? "", /(?:^|,)\s*no-transform(?:,|$)/u);
  assert.equal(await page.evaluate(() => window.isSecureContext), true);
  await page.getByRole("heading", { name: "UCP profile inspector" }).waitFor();
  await page.locator('canvas[data-pd-silk="workbench"][data-silk-state]').waitFor({ state: "visible" });
  await page.waitForFunction(() => document.querySelector('canvas[data-pd-silk="workbench"]')?.dataset.silkState !== undefined);
  assert.deepEqual(silkResponses, [200], "shared ProtocolDev Silk motion asset should load once from the same origin");
  assert.equal(await page.getByRole("link", { name: "Protocols" }).getAttribute("href"), "https://protocoldev.org/#protocols");
  const license = await page.request.get("/licenses/ucp.txt");
  assert.equal(license.status(), 200);
  assert.match(await license.text(), /Apache License\s+Version 2\.0/u);
  const retired = await page.request.get("/api/discover");
  assert.equal(retired.status(), 404);

  await page.getByRole("button", { name: "Try Blueprint’s live profile" }).click();
  await page.getByText("Business profile passes validation", { exact: true }).waitFor();
  await page.getByText(/^Services\s+\d+$/u).click();
  await page.locator(".entries dt").getByText("dev.ucp.shopping", { exact: true }).waitFor();
  await page.getByText("Compare with a platform profile", { exact: true }).click();
  await page.getByLabel("Platform profile JSON").fill(platform);
  await page.getByRole("button", { name: "Compare declared versions" }).click();
  await page.getByText("Platform profile passes validation", { exact: true }).waitFor();
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "Mobile profile content overflows.");

  if (liveProfiles) {
    for (const host of merchants.slice(1)) {
      await page.getByLabel("Merchant site or profile URL").fill(`https://${host}`);
      await page.getByRole("button", { name: "Fetch profile" }).click();
      await page.getByText(`https://${host}${path}`, { exact: true }).waitFor();
      await page.getByText("Business profile passes validation", { exact: true }).waitFor();
    }
  }

  await page.getByText("Validate pasted JSON", { exact: true }).click();
  const validator = page.locator("#local-validator");
  await validator.getByLabel("JSON document").fill("{");
  await validator.getByRole("button", { name: "Validate JSON" }).click();
  await validator.getByText("The document is not valid JSON.").waitFor();
  await validator.getByLabel("JSON document").fill(business);
  await validator.getByRole("button", { name: "Validate JSON" }).click();
  await validator.getByText("Business profile passes validation", { exact: true }).waitFor();
  await page.setViewportSize({ width: 1280, height: 900 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "Desktop profile content overflows.");
  assert.deepEqual(outgoing, (liveProfiles ? merchants : merchants.slice(0, 1)).map((host) => ({ method: "GET", url: `https://${host}${path}` })));
  console.log(`Chrome checked ${liveProfiles ? merchants.join(", ") : "the local browser fixture"}, profile comparison, pasted JSON, security headers, and desktop and mobile layouts at ${origin}.`);
} finally {
  await browser?.close();
  if (worker?.child.pid && worker.child.exitCode === null && worker.child.signalCode === null) {
    const exit = once(worker.child, "exit");
    process.kill(process.platform === "win32" ? worker.child.pid : -worker.child.pid, "SIGTERM");
    await exit;
  }
  if (stateDirectory) await rm(stateDirectory, { force: true, recursive: true });
}
