import assert from "node:assert/strict";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, resolve, sep } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const root = resolve(fileURLToPath(new URL("../", import.meta.url)), "dist");
const issuer = "https://issuer.eudiw.dev";
const production = process.argv.includes("--production");
assert.ok(process.argv.slice(2).every((argument) => argument === "--production"), "Use --production to check the public Worker.");
const productionOrigin = "https://openid4vci.protocoldev.org";
const contentTypes = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2" };
const server = createServer(async (request, response) => {
  try {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    const pathname = decodeURIComponent(url.pathname === "/" ? "/index.html" : url.pathname);
    const file = resolve(root, `.${pathname}`);
    if (file !== root && !file.startsWith(`${root}${sep}`)) return response.writeHead(403).end();
    const body = await readFile(file);
    response.writeHead(200, { "content-type": contentTypes[extname(file)] ?? "application/octet-stream", "cache-control": "no-store" });
    response.end(body);
  } catch {
    response.writeHead(404).end();
  }
});

let browser;
let origin = productionOrigin;
try {
  if (!production) {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    origin = `http://127.0.0.1:${server.address().port}`;
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      try {
        const response = await fetch(origin, { signal: AbortSignal.timeout(1000) });
        if (response.ok) break;
      } catch { await delay(100); }
    }
  }
  browser = await chromium.launch({ channel: "chrome", chromiumSandbox: true });
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  page.setDefaultTimeout(15_000);
  const pageErrors = [];
  const silkResponses = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  page.on("response", (response) => { if (new URL(response.url()).pathname === "/brand/silk.js") silkResponses.push(response.status()); });
  const response = await page.goto(origin);
  assert.equal(response?.status(), 200);
  if (production) {
    assert.match(response.headers()["content-security-policy"] ?? "", /frame-ancestors 'none'/u);
    assert.equal(response.headers()["x-content-type-options"], "nosniff");
    assert.equal(response.headers()["referrer-policy"], "no-referrer");
  }
  await page.locator('canvas[data-pd-silk="workbench"][data-silk-state]').waitFor({ state: "attached" });
  assert.deepEqual(silkResponses, [200], "shared ProtocolDev Silk motion asset should load once from the same origin");
  await page.getByRole("button", { name: "Try EUDI test issuer" }).click();
  assert.equal(await page.getByLabel("Credential Issuer Identifier").inputValue(), issuer);
  await page.getByRole("button", { name: "Fetch issuer metadata" }).click();
  await page.getByText("Metadata loaded. Review issuer identity and advertised endpoints/configurations before using them.").waitFor();
  const metadataText = await page.getByLabel("Credential Issuer Metadata JSON").inputValue();
  const metadata = JSON.parse(metadataText);
  assert.equal(metadata.credential_issuer, issuer);
  const configurationCount = Object.keys(metadata.credential_configurations_supported ?? {}).length;
  assert.ok(configurationCount > 0, "official EUDI issuer returned no credential configurations");
  const metadataUrl = `${issuer}/.well-known/openid-credential-issuer`;
  assert.ok(await page.getByRole("link", { name: metadataUrl }).count());

  const offer = { credential_issuer: issuer, credential_configuration_ids: [Object.keys(metadata.credential_configurations_supported)[0]] };
  const deepLink = `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offer))}`;
  await page.getByLabel("credential_offer_uri (optional)").fill(deepLink);
  await page.getByRole("button", { name: "Fetch offer" }).click();
  const offerText = await page.getByLabel("Credential Offer JSON").inputValue();
  assert.deepEqual(JSON.parse(offerText), offer, "embedded offer deep link was not parsed locally");
  assert.ok(await page.getByRole("link", { name: /oauth-authorization-server/ }).count(), "authorization metadata link is missing");
  assert.deepEqual(pageErrors, [], "workbench raised a browser error");
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "mobile workbench overflows horizontally");
  console.log(`${production ? "Production" : "Local"} Chrome verified live EUDI metadata (${configurationCount} credential configurations), guided sample selection, issuer metadata output, and local credential offer deep-link parsing.`);
} finally {
  await browser?.close();
  if (server.listening) {
    const closed = once(server, "close");
    server.close();
    await closed;
  }
}
