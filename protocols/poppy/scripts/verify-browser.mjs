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
const serviceOrigin = process.env.POPPY_TEST_ORIGIN ?? "https://poppy.protocoldev.org";

async function startWorker(state) {
  const socket = createServer().listen(0, "127.0.0.1");
  await once(socket, "listening");
  const { port } = socket.address();
  await new Promise((resolve, reject) => socket.close((error) => error ? reject(error) : resolve()));
  const origin = `http://127.0.0.1:${port}`;
  const wrangler = createRequire(import.meta.url).resolve("wrangler");
  const config = process.argv.includes("--packaged") ? "dist/release/wrangler.test.toml" : "wrangler.dev.toml";
  const child = spawn(process.execPath, [wrangler, "dev", "--config", config, "--ip", "127.0.0.1", "--port", String(port), "--persist-to", state], {
    cwd: fileURLToPath(workspace), detached: process.platform !== "win32",
    env: { ...process.env, CI: "true", WRANGLER_SEND_METRICS: "false" }, stdio: ["ignore", "pipe", "pipe"],
  });
  let logs = "";
  for (const stream of [child.stdout, child.stderr]) stream.on("data", (chunk) => { logs = (logs + chunk).slice(-4000); });
  child.on("error", (error) => { logs = error.message; });
  await new Promise((resolve, reject) => {
    child.once("spawn", resolve);
    child.once("error", reject);
  });
  return { origin, child, log: () => logs };
}

async function waitForService(origin, worker) {
  const deadline = Date.now() + (production ? 180_000 : 30_000);
  while (Date.now() < deadline) {
    if (worker && worker.child.exitCode !== null) break;
    try {
      const response = await fetch(`${origin}/.well-known/poppy.json`, { signal: AbortSignal.timeout(4500), redirect: "error" });
      if (response.ok && (await response.json()).protocol_version === "1.0") return;
    } catch { /* The local Worker or new production version may still be starting. */ }
    await delay(production ? 2500 : 250);
  }
  throw new Error(`The Poppy service did not load at ${origin}.\n${worker?.log() ?? ""}`);
}

async function verifyCatalogApi(origin) {
  const response = await fetch(`${origin}/api/protocols`, { redirect: "error" });
  assert.equal(response.status, 200);
  const catalog = await response.json();
  assert.ok(Array.isArray(catalog.protocols) && catalog.protocols.length > 0);
  assert.ok(catalog.protocols.every((item) => item.status === "Live"));
  assert.ok(!JSON.stringify(catalog).toLowerCase().includes("acme"));
  const spec = await fetch(`${origin}/openapi.json`, { redirect: "error" });
  assert.equal(spec.status, 200);
  assert.equal((await spec.json()).openapi, "3.1.0");
  const unknown = await fetch(`${origin}/api/protocols/not-a-live-protocol`, { redirect: "error" });
  assert.equal(unknown.status, 404);
  const removed = await fetch(`${origin}/api/demo/orders`, { redirect: "error" });
  assert.equal(removed.status, 404);
  const initialize = await fetch(`${origin}/mcp`, { method: "POST", redirect: "error", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "ProtocolDev verification", version: "1.0.0" } } }) });
  assert.equal(initialize.status, 200);
  assert.equal(initialize.headers.get("mcp-protocol-version"), "2025-11-25");
  const initialized = await initialize.json();
  assert.equal(initialized.result.protocolVersion, "2025-11-25");
  const tools = await fetch(`${origin}/mcp`, { method: "POST", redirect: "error", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25" }, body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) });
  const toolResult = await tools.json();
  assert.deepEqual(toolResult.result.tools.map((tool) => tool.name), ["list_live_protocols", "get_protocol_workbench"]);
  const call = await fetch(`${origin}/mcp`, { method: "POST", redirect: "error", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25" }, body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "list_live_protocols", arguments: {} } }) });
  assert.ok((await call.json()).result.structuredContent.count > 0);
  const badCall = await fetch(`${origin}/mcp`, { method: "POST", redirect: "error", headers: { "Content-Type": "application/json", "MCP-Protocol-Version": "2025-11-25" }, body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "list_live_protocols", arguments: { area: "Identity", endpoint: "http://127.0.0.1" } } }) });
  assert.equal((await badCall.json()).error.code, -32602);
}

const state = production ? undefined : await mkdtemp(join(tmpdir(), "protocoldev-poppy-"));
let worker;
let browser;
try {
  if (state) worker = await startWorker(state);
  const origin = worker?.origin ?? serviceOrigin;
  await waitForService(origin, worker);
  await verifyCatalogApi(origin);
  browser = await chromium.launch({ channel: "chrome", chromiumSandbox: true });
  const context = await browser.newContext({ baseURL: origin, viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  page.setDefaultTimeout(13_000);
  const response = await page.goto("/");
  assert.equal(response?.status(), 200);
  const silk = await page.request.get("/brand/silk.js");
  assert.equal(silk.status(), 200, "shared ProtocolDev Silk motion asset should be deployed");
  await page.locator('canvas[data-pd-silk="workbench"][data-silk-state]').waitFor();
  await page.getByRole("heading", { name: "Inspect a real PAP service." }).waitFor();
  const headerNavText = (await page.locator("header").getByRole("navigation").allTextContents())
    .map((text) => text.replace(/\s+/g, ""));
  assert.deepEqual(headerNavText, ["ProtocolsDiscussions"]);
  assert.equal(await page.locator("header").getByRole("link", { name: "Discussions" }).getAttribute("href"), "https://protocoldev.org/discussions/");
  const navigation = page.getByLabel("Poppy Lab tools");
  assert.equal(await navigation.locator("button").count(), 4);
  assert.ok(await navigation.evaluate(nav => Boolean(nav.closest("main") && nav.previousElementSibling?.querySelector("h1"))));
  const cardTitle = await page.getByRole("heading", { name: "Discover a service", exact: true }).evaluate(element =>
    ({ weight: parseInt(getComputedStyle(element).fontWeight), family: getComputedStyle(element).fontFamily }));
  assert.ok(cardTitle.weight >= 650);
  assert.match(cardTitle.family, /IBM Plex Sans/u);
  assert.equal(await page.getByText(/demo orders|Acme Outdoor|synthetic catalog/i).count(), 0);
  await page.getByLabel("Service origin").fill(origin);
  await page.getByRole("button", { name: "Read poppy.json" }).click();
  await page.getByRole("heading", { name: "ProtocolDev", exact: true }).waitFor();
  const openApi = page.getByRole("region", { name: "OpenAPI result" });
  await openApi.getByRole("heading", { name: "OpenAPI operations" }).waitFor();
  await openApi.getByText("GET " + origin + "/openapi.json", { exact: true }).waitFor();
  const operation = openApi.getByText("/api/protocols/{id}", { exact: true });
  await operation.waitFor();
  await operation.click();
  await openApi.getByText("getProtocolWorkbench", { exact: true }).waitFor();
  await openApi.getByText("Parameters", { exact: true }).click();
  await openApi.getByText(/"required": true/u).filter({ visible: true }).waitFor();
  await page.getByText("Manifest JSON", { exact: true }).click();
  await page.getByText(/"protocol_version": "1.0"/u).waitFor();
  assert.equal(await page.getByRole("region", { name: "MCP result" }).count(), 0);
  await page.getByRole("button", { name: "List MCP tools", exact: true }).click();
  const mcp = page.getByRole("region", { name: "MCP result" });
  await mcp.getByRole("heading", { name: "MCP server and tools" }).waitFor();
  await mcp.getByText("tools/list", { exact: true }).waitFor();
  await mcp.getByText("list_live_protocols", { exact: true }).waitFor();
  await mcp.getByText("get_protocol_workbench", { exact: true }).click();
  await mcp.getByText("Input schema", { exact: true }).filter({ visible: true }).click();
  await mcp.getByText(/"additionalProperties": false/u).filter({ visible: true }).waitFor();
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "Mobile discovery results overflow");
  const screenshot = process.env.POPPY_TEST_SCREENSHOT;
  if (screenshot) {
    await page.evaluate(() => window.scrollTo({ top: 0, behavior: "instant" }));
    await page.screenshot({ path: screenshot + "-mobile.png", fullPage: true, animations: "disabled" });
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.screenshot({ path: screenshot + "-desktop.png", fullPage: true, animations: "disabled" });
    await page.setViewportSize({ width: 390, height: 844 });
  }
  await page.getByRole("button", { name: "Validate" }).click();
  const validation = await page.locator(".pap-validation").innerText();
  assert.match(validation, /Manifest passes the current checks\./u, `Unexpected discovery validation: ${validation}`);
  await page.getByRole("button", { name: "Test endpoints" }).click();
  await page.getByRole("button", { name: "Read document" }).click();
  await page.getByText("OpenAPI operations", { exact: true }).waitFor();
  await page.getByRole("button", { name: "List MCP tools", exact: true }).click();
  await mcp.getByRole("heading", { name: "MCP server and tools" }).waitFor();
  await mcp.getByText("get_protocol_workbench", { exact: true }).waitFor();
  const externalDocument = process.env.POPPY_TEST_EXTERNAL_OPENAPI_FILE;
  if (externalDocument) {
    const raw = await readFile(externalDocument, "utf8");
    await page.getByText("Paste OpenAPI JSON", { exact: true }).click();
    await page.getByRole("textbox", { name: "OpenAPI JSON", exact: true }).fill(raw);
    await page.getByRole("button", { name: "Inspect pasted document" }).click();
    await openApi.getByText("/api/catalog", { exact: true }).waitFor();
    assert.ok(await openApi.locator(".pap-wire-list > li").count() >= 10, "External OpenAPI operations missing");
  }
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "Mobile workbench overflows");
  console.log("Browser and protocol checks passed for PAP discovery, validation, OpenAPI, and MCP.");
} finally {
  await browser?.close();
  if (worker?.child.pid && worker.child.exitCode === null && worker.child.signalCode === null) {
    const closed = once(worker.child, "exit");
    process.kill(process.platform === "win32" ? worker.child.pid : -worker.child.pid, "SIGTERM");
    await closed;
  }
  if (state) await rm(state, { recursive: true, force: true });
}
