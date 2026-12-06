import assert from "node:assert/strict";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, resolve, sep } from "node:path";
import { chromium } from "playwright-core";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("../", import.meta.url)), "dist");
const production = process.argv.includes("--production");
assert.ok(process.argv.slice(2).every((arg) => arg === "--production"), "Use --production to check the public Worker.");
const securityHeaders = await readFile(resolve(root, "_headers"), "utf8");
assert.match(securityHeaders, /frame-ancestors 'none'/u, "Worker asset bundle is missing the frame policy");
assert.match(securityHeaders, /X-Content-Type-Options: nosniff/u, "Worker asset bundle is missing the MIME sniffing policy");
const origin = "https://ap2.protocoldev.org";
const types = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2" };
const server = createServer(async (request, response) => {
  try {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    const pathname = decodeURIComponent(url.pathname === "/" ? "/index.html" : url.pathname);
    const file = resolve(root, `.${pathname}`);
    if (file !== root && !file.startsWith(`${root}${sep}`)) return response.writeHead(403).end();
    const body = await readFile(file);
    response.writeHead(200, { "content-type": types[extname(file)] ?? "application/octet-stream" });
    response.end(body);
  } catch { response.writeHead(404).end(); }
});

let browser;
try {
  let target = origin;
  if (!production) {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    target = `http://127.0.0.1:${server.address().port}`;
  }
  browser = await chromium.launch({ channel: "chrome", chromiumSandbox: true });
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  page.setDefaultTimeout(15_000);
  const pageErrors = [];
  const externalRequests = [];
  const silkResponses = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  page.on("response", (response) => { if (new URL(response.url()).pathname === "/brand/silk.js") silkResponses.push(response.status()); });
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (!request.url().startsWith(target) && url.protocol !== "data:" && url.hostname !== "static.cloudflareinsights.com") externalRequests.push(request.url());
  });
  const response = await page.goto(target);
  assert.equal(response?.status(), 200);
  if (production) {
    const headers = response.headers();
    assert.match(headers["content-security-policy"] ?? "", /frame-ancestors 'none'/u);
    assert.equal(headers["x-content-type-options"], "nosniff");
    assert.equal(headers["referrer-policy"], "no-referrer");
    assert.equal(headers["x-frame-options"], "DENY");
  }

  await page.getByRole("link", { name: "ProtocolDev home" }).waitFor();
  await page.locator('canvas[data-pd-silk="workbench"][data-silk-state]').waitFor({ state: "attached" });
  assert.deepEqual(silkResponses, [200], "shared ProtocolDev Silk motion asset should load once from the same origin");
  assert.equal(await page.getByRole("heading", { name: "Inspect AP2 artifacts" }).count(), 1);
  for (const label of ["Merchant Checkout JWT", "Checkout Mandate", "Payment Mandate", "Checkout Receipt", "Payment Receipt"]) {
    assert.equal(await page.getByLabel(label).inputValue(), "", `${label} should start blank`);
  }
  await page.getByLabel("AP2 artifact schema").selectOption("payment");
  await page.getByLabel("transaction_id").fill("checkout-hash-from-operator");
  await page.getByLabel("payee").fill('{"id":"merchant-1","name":"Merchant"}');
  await page.getByLabel("payment_amount").fill('{"amount":27999,"currency":"USD"}');
  await page.getByLabel("payment_instrument").fill('{"id":"instrument-1","type":"card"}');
  await page.getByRole("button", { name: "Generate unsigned JSON" }).click();
  const draft = JSON.parse(await page.getByLabel("Raw JSON · editable").inputValue());
  assert.equal(draft.vct, "mandate.payment.1");
  assert.equal(draft.transaction_id, "checkout-hash-from-operator");
  assert.deepEqual(draft.payment_amount, { amount: 27999, currency: "USD" });
  await page.getByLabel("Raw JSON · editable").fill('{"vct":"mandate.payment.1","operator_edit":true}');
  assert.equal(JSON.parse(await page.getByLabel("Raw JSON · editable").inputValue()).operator_edit, true);
  assert.deepEqual(pageErrors, [], "workbench raised a browser error");
  assert.deepEqual(externalRequests, [], "workbench unexpectedly sent a request outside its own origin");
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "mobile workbench overflows horizontally");
  console.log(`${production ? "Production" : "Local"} Chrome verified branded AP2 artifact inputs, blank initial state, guided claim generation, raw JSON editing, no workbench-originated external requests, ${production ? "security headers, " : ""}and mobile layout.`);
} finally {
  await browser?.close();
  if (server.listening) {
    const closed = once(server, "close");
    server.close();
    await closed;
  }
}
