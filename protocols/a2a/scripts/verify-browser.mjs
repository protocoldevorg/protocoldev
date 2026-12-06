import assert from "node:assert/strict";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, resolve, sep } from "node:path";
import { chromium } from "playwright-core";
import { fileURLToPath } from "node:url";

const workspace = resolve(fileURLToPath(new URL("../", import.meta.url)));
const root = resolve(workspace, "dist");
const officialCard = JSON.parse(await readFile(resolve(workspace, "tests/fixtures/agent-card-example.json"), "utf8"));
const production = process.argv.includes("--production");
const realEndpoint = process.argv.includes("--real-endpoint");
assert.ok(process.argv.slice(2).every((arg) => ["--production", "--real-endpoint"].includes(arg)), "Use --production and optionally --real-endpoint for live checks.");
assert.ok(!realEndpoint || production, "--real-endpoint requires --production.");
const securityHeaders = await readFile(resolve(root, "_headers"), "utf8");
assert.match(securityHeaders, /frame-ancestors 'none'/u, "Worker asset bundle is missing the frame policy");
assert.match(securityHeaders, /connect-src 'self' https:/u, "Worker asset bundle must permit the user's HTTPS A2A targets");
assert.match(securityHeaders, /http:\/\/localhost:/u, "Worker asset bundle must permit localhost development targets");
const productionOrigin = "https://a2a.protocoldev.org";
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
  } catch { response.writeHead(404).end(); }
});

let browser;
try {
  let origin = productionOrigin;
  if (!production) {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    origin = `http://127.0.0.1:${server.address().port}`;
  }
  browser = await chromium.launch({ channel: "chrome", chromiumSandbox: true });
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  page.setDefaultTimeout(15_000);
  const pageErrors = [];
  const badResponses = [];
  const unexpectedRequests = [];
  const silkResponses = [];
  page.on("pageerror", (error) => pageErrors.push(`${error.message} ${error.stack ?? ""}`));
  page.on("response", (response) => {
    const url = new URL(response.url());
    if (url.pathname === "/brand/silk.js") silkResponses.push(response.status());
    if (response.status() >= 400 && !url.pathname.endsWith("/favicon.ico")) badResponses.push(`${response.status()} ${response.url()}`);
  });
  page.on("request", (request) => {
    const url = new URL(request.url());
    const expectedLiveTarget = realEndpoint && url.origin === "https://www.agentcard.net";
    if (!request.url().startsWith(origin) && url.protocol !== "data:" && url.hostname !== "static.cloudflareinsights.com" && !expectedLiveTarget) unexpectedRequests.push(request.url());
  });

  const response = await page.goto(origin);
  assert.equal(response?.status(), 200);
  if (production) {
    const headers = response.headers();
    assert.match(headers["content-security-policy"] ?? "", /frame-ancestors 'none'/u);
    assert.match(headers["content-security-policy"] ?? "", /connect-src[^;]*https:/u);
    assert.equal(headers["x-content-type-options"], "nosniff");
    assert.equal(headers["referrer-policy"], "no-referrer");
    assert.equal(headers["x-frame-options"], "DENY");
  }
  await page.getByRole("link", { name: "ProtocolDev platform home" }).waitFor().catch(async (error) => {
    throw new Error(`${error.message}\nPage title: ${await page.title()}\nBody: ${(await page.locator("body").innerText()).slice(0, 1500)}\nBrowser errors: ${pageErrors.join(" | ")}`);
  });
  await page.locator('canvas[data-pd-silk="workbench"][data-silk-state]').waitFor({ state: "attached" });
  assert.deepEqual(silkResponses, [200], "shared ProtocolDev Silk motion asset should load once from the same origin");
  assert.equal(await page.getByRole("heading", { name: /Inspect an agent/u }).count(), 1);
  assert.equal(await page.getByLabel("Agent origin or Agent Card URL").inputValue(), "", "Agent URL should start blank");
  assert.equal(await page.getByLabel("Request endpoint").inputValue(), "", "Request endpoint should start blank");
  await page.getByText("Paste Agent Card JSON", { exact: true }).click();
  await page.getByLabel("Agent Card JSON").fill(JSON.stringify(officialCard, null, 2));
  await page.getByRole("button", { name: "Validate and use card" }).click();
  await page.getByText(/parsed Example Agent/u).waitFor();
  assert.equal(await page.getByLabel("Request endpoint").inputValue(), "https://example.com/a2a/v1");
  await page.getByLabel("Method").selectOption("ListTasks");
  const listTasks = JSON.parse(await page.getByLabel("Request body · fully editable JSON").inputValue());
  assert.equal(listTasks.jsonrpc, "2.0");
  assert.equal(listTasks.method, "ListTasks");
  assert.equal(listTasks.params.pageSize, 20);
  assert.equal("id" in listTasks.params, false);
  await page.getByLabel("Method").selectOption("SendStreamingMessage");
  const streaming = JSON.parse(await page.getByLabel("Request body · fully editable JSON").inputValue());
  assert.equal(streaming.method, "SendStreamingMessage");
  assert.equal(streaming.params.message.role, "ROLE_USER");
  assert.ok(await page.getByRole("link", { name: /A2A v1\.0\.1 specification/u }).count());
  assert.deepEqual(pageErrors, [], "workbench raised a browser error");
  assert.deepEqual(badResponses, [], "workbench requested a missing or failing resource");
  assert.deepEqual(unexpectedRequests, [], "workbench unexpectedly requested another service");
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "mobile workbench overflows horizontally");
  await page.setViewportSize({ width: 1440, height: 1000 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "desktop workbench overflows horizontally");
  if (realEndpoint) {
    await page.getByLabel("Agent origin or Agent Card URL").fill("https://www.agentcard.net");
    await page.getByRole("button", { name: "Fetch Agent Card" }).click();
    await page.getByText(/parsed AgentCard\.net Toolkit/u).waitFor();
    assert.match(await page.getByLabel("Advertised request interface").inputValue(), /^0$/u);
    assert.match(await page.locator("#interface-select").locator("option:checked").innerText(), /HTTP\+JSON/u);
    assert.equal(await page.getByLabel("Request endpoint").inputValue(), "https://www.agentcard.net/api/a2a");
    const card = JSON.parse(await page.getByLabel("Agent Card JSON").inputValue());
    await page.getByLabel("Method").selectOption("SendMessage");
    await page.getByLabel("Request body · fully editable JSON").fill(JSON.stringify({
      message: {
        messageId: `protocoldev-release-${Date.now()}`,
        role: "ROLE_USER",
        parts: [{ data: { skillId: "validate-agent-card", input: { card } } }],
      },
    }, null, 2));
    await page.getByRole("button", { name: "Send request" }).click();
    await page.getByText("Response received.", { exact: true }).waitFor({ timeout: 30_000 });
    assert.equal(await page.locator(".state-pill.ok").innerText(), "HTTP 200");
    assert.match(await page.locator("#response-body").innerText(), /"valid": true/u, "real HTTP+JSON validator did not report a valid public Agent Card");
  }
  assert.deepEqual(pageErrors, [], "workbench raised a browser error");
  assert.deepEqual(badResponses, [], "workbench requested a missing or failing resource");
  assert.deepEqual(unexpectedRequests, [], "workbench unexpectedly requested another service");
  console.log(`${production ? "Production" : "Local"} Chrome verified ProtocolDev branding/motion, Agent Card inspection, editable method templates, blank-by-default endpoint fields, ${production ? "security headers, " : ""}${realEndpoint ? "a live AgentCard.net HTTP+JSON discovery and validator call, " : ""}and responsive layout.`);
} finally {
  await browser?.close();
  if (server.listening) {
    const closed = once(server, "close");
    server.close();
    await closed;
  }
}
