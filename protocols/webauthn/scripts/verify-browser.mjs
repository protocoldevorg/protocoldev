import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const productionOrigin = "https://webauthn.protocoldev.org";
const [mode = "--local", ...remainingArgs] = process.argv.slice(2);
assert.ok(!remainingArgs.length && ["--local", "--packaged", "--production"].includes(mode), "Use --local, --packaged or --production.");
const production = mode === "--production";

async function freePort() {
  const server = createServer().listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address();
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  return port;
}

async function startWorker(dataDirectory) {
  const port = await freePort();
  const origin = `http://localhost:${port}`;
  const wrangler = createRequire(import.meta.url).resolve("wrangler");
  const config = mode === "--packaged" ? ["--config", "dist/release/wrangler.toml", "--no-bundle"] : ["--config", "wrangler.toml"];
  const child = spawn(process.execPath, [
    wrangler, "dev", ...config, "--port", String(port), "--persist-to", dataDirectory,
    "--no-infer-origin-from-routes", "--var", `PUBLIC_ORIGIN:${origin}`,
  ], {
    cwd: fileURLToPath(new URL("../", import.meta.url)),
    detached: process.platform !== "win32",
    env: { ...process.env, CI: "true", WRANGLER_SEND_METRICS: "false" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  for (const pipe of [child.stdout, child.stderr]) {
    pipe.on("data", (chunk) => { output = (output + chunk).slice(-5000); });
  }
  child.on("error", (error) => { output = String(error); });
  return { origin, child, log: () => output };
}

async function waitForWorker(origin, worker) {
  const deadline = Date.now() + (production ? 180_000 : 30_000);
  let lastError;
  do {
    if (worker && (worker.child.exitCode !== null || worker.child.signalCode !== null || !worker.child.pid)) {
      throw new Error(`Wrangler stopped while starting the WebAuthn Worker.\n${worker.log()}`);
    }
    try {
      const response = await fetch(`${origin}/api/session`, { redirect: "error", signal: AbortSignal.timeout(4000) });
      assert.equal(response.status, 200, "Expected the WebAuthn session endpoint to be healthy.");
      assert.match(response.headers.get("cache-control") ?? "", /(?:^|,\s*)no-store\b/u);
      assert.deepEqual(await response.json(), { origin, secureContext: true, credentials: [] });
      return;
    } catch (error) {
      lastError = error;
    }
    await delay(production ? 2500 : 250);
  } while (Date.now() < deadline);
  throw new Error(`${origin} did not serve a fresh WebAuthn session.\n${worker?.log() ?? ""}`, { cause: lastError });
}

async function openWorkbench(browser, origin, authenticator = false) {
  const context = await browser.newContext({ baseURL: origin });
  context.setDefaultTimeout(10_000);
  const page = await context.newPage();
  if (authenticator) {
    const devtools = await context.newCDPSession(page);
    await devtools.send("WebAuthn.enable");
    await devtools.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        ctap2Version: "ctap2_1",
        hasLargeBlob: true,
        hasPrf: true,
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
  }
  const response = await page.goto(origin, { waitUntil: "domcontentloaded" });
  assert.equal(response?.status(), 200);
  const silk = await page.request.get("/brand/silk.js");
  assert.equal(silk.status(), 200, "shared ProtocolDev Silk motion asset should be deployed");
  assert.equal(new URL(page.url()).origin, origin);
  assert.match(response.headers()["content-security-policy"] ?? "", /frame-ancestors 'none'/u);
  assert.equal(await page.evaluate(() => window.isSecureContext), true);
  await page.locator(".pd-global-header").waitFor({ state: "visible" });
  await page.locator('canvas[data-pd-silk="workbench"][data-silk-state]').waitFor({ state: "visible" });
  return { page, context };
}

async function waitForText(page, selector, expected) {
  await page.locator(selector).filter({ hasText: expected }).waitFor({ state: "visible" });
}

async function credentials(page) {
  return page.evaluate(async () => {
    const response = await fetch("/api/session", { cache: "no-store" });
    if (!response.ok) throw new Error(`Session endpoint returned ${response.status}.`);
    return (await response.json()).credentials.map(({ username }) => username);
  });
}

async function verifyCeremonies(browser, origin) {
  const { page, context } = await openWorkbench(browser, origin, true);
  const { page: otherPage } = await openWorkbench(browser, origin);
  await otherPage.setViewportSize({ width: 390, height: 844 });
  assert.ok(await otherPage.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "The workbench overflows on mobile.");
  await otherPage.locator("#registration-advanced > summary").click();
  for (const summary of await otherPage.locator("#registration-advanced .option-group > summary").all()) await summary.click();
  assert.ok(await otherPage.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "The expanded registration picker overflows on mobile.");
  const username = `release-${randomUUID()}@example.invalid`;
  const cookieName = production ? "__Host-protocoldev-passkey" : "protocoldev-passkey-local";
  try {
    await page.locator("#username").fill(username);
    await page.locator("#registration-advanced > summary").click();
    await page.locator("#attachment").selectOption("platform");
    await page.locator("#resident-key").selectOption("required");
    await page.locator("#registration-uv").selectOption("preferred");
    assert.ok(await page.locator("#registration-attestation").isDisabled());
    await page.locator("#registration-extensions summary").click();
    const extensionInput = page.locator("#registration-extension-input");
    await extensionInput.fill("{");
    await page.locator("#create-passkey").click();
    await waitForText(page, "#registration-status", "Enter extension inputs as a JSON object");
    await extensionInput.fill("{}");
    const registrationPreset = page.locator("#registration-extension-choice option").filter({ hasText: "[credProps]" });
    await page.locator("#registration-extension-choice").selectOption(await registrationPreset.getAttribute("value"));
    await page.locator("#registration-json > summary").click();
    const registrationEditor = page.locator("#registration-options");
    const options = JSON.parse(await registrationEditor.inputValue());
    assert.deepEqual(options.publicKey.authenticatorSelection, { residentKey: "required", userVerification: "preferred", authenticatorAttachment: "platform" });
    assert.deepEqual(options.publicKey.extensions, { credProps: true });
    options.publicKey.rp.name = "ProtocolDev test label";
    await registrationEditor.fill(JSON.stringify(options));
    assert.equal(await page.locator("#rp-name").inputValue(), "ProtocolDev test label");
    await page.locator("#create-passkey").click();
    await waitForText(page, "#registration-status", "Registration response verified");
    await page.locator("#registration-extension-results summary").click();
    const outputs = JSON.parse(await page.locator("#registration-extension-results pre").textContent());
    assert.deepEqual(outputs.credProps, { rk: true });
    const cookie = (await context.cookies(origin)).find(({ name }) => name === cookieName);
    assert.ok(cookie, "The Worker did not issue a browser session cookie.");
    assert.ok(cookie.httpOnly && cookie.sameSite === "Strict" && cookie.path === "/", "Unexpected session cookie policy.");
    if (production) assert.ok(cookie.secure, "The production cookie must require HTTPS.");
    assert.deepEqual(await credentials(page), [username]);
    assert.deepEqual(await credentials(otherPage), []);

    await otherPage.locator("#session-details summary").click();
    await otherPage.locator("#reset-session").click();
    await waitForText(otherPage, "#session-status", "Session reset");
    assert.deepEqual(await credentials(page), [username]);

    await page.reload({ waitUntil: "domcontentloaded" });
    await page.locator("#session-details summary").click();
    await waitForText(page, "#credential-list", username);
    assert.equal(await page.locator("#auth-username").inputValue(), "");
    await page.locator("#use-passkey").click();
    await waitForText(page, "#authentication-status", "Assertion verified");

    await page.locator("#reset-session").click();
    await waitForText(page, "#session-status", "Session reset");
    assert.deepEqual(await credentials(page), []);
    assert.ok(!(await context.cookies(origin)).some(({ name }) => name === cookieName), "Reset left a session cookie.");

    const apiPosts = [];
    page.on("request", (request) => {
      if (request.method() === "POST" && new URL(request.url()).pathname.startsWith("/api/")) apiPosts.push(new URL(request.url()).pathname);
    });
    await page.locator("#ceremony-mode").selectOption("browser");
    await page.locator("#username").fill(`browser-${randomUUID()}`);
    await page.locator("#registration-advanced").getByText("Algorithms, hints, and attestation formats").click();
    assert.ok(await page.locator("#registration-attestation").isEnabled());
    await page.locator("#add-hint").selectOption("client-device");
    await page.locator("#add-algorithm").selectOption("-35");
    await page.locator("#registration-advanced").getByText("Request details and excluded credentials").click();
    const challenge = Buffer.alloc(32, 7).toString("base64url");
    await page.locator("#registration-challenge").fill(challenge);
    const userId = Buffer.from(randomUUID()).toString("base64url");
    await page.locator("#registration-user-id").fill(userId);
    await page.locator("#resident-key").selectOption("required");
    const browserName = `browser-updated-${randomUUID()}`;
    await page.locator("#username").fill(browserName);
    const browserDraft = JSON.parse(await registrationEditor.inputValue());
    assert.equal(browserDraft.publicKey.challenge, challenge);
    assert.equal(browserDraft.publicKey.user.id, userId);
    assert.equal(browserDraft.publicKey.user.name, browserName);
    assert.deepEqual(browserDraft.publicKey.hints, ["client-device"]);
    assert.deepEqual(browserDraft.publicKey.pubKeyCredParams.map(({ alg }) => alg), [-7, -257, -8, -35]);
    await page.locator("#registration-extensions summary").click();
    const presetChoices = page.locator("#registration-extension-choice option");
    for (const preset of [/PRF availability/u, /Large blob support \(required\)/u]) {
      await page.locator("#registration-extension-choice").selectOption(await presetChoices.filter({ hasText: preset }).getAttribute("value"));
    }
    await page.locator("#create-passkey").click();
    await waitForText(page, "#registration-status", "Passkey created in browser");
    const browserOutputs = JSON.parse(await page.locator("#registration-extension-results pre").textContent());
    assert.deepEqual(browserOutputs.prf, { enabled: true });
    assert.deepEqual(browserOutputs.largeBlob, { supported: true });
    const signInEditor = page.locator("#authentication-options");
    assert.equal(await signInEditor.isVisible(), true);
    await page.locator("#authentication-extensions summary").click();
    const signInPreset = page.locator("#authentication-extension-choice option").filter({ hasText: "[largeBlob]" });
    await page.locator("#authentication-extension-choice").selectOption(await signInPreset.getAttribute("value"));
    assert.deepEqual(JSON.parse(await signInEditor.inputValue()).publicKey.extensions, { largeBlob: { read: true } });
    const signInExtensionInput = page.locator("#authentication-extension-input");
    const write = Buffer.from("protocoldev").toString("base64url");
    await signInExtensionInput.fill(JSON.stringify({ largeBlob: { write } }));
    await page.locator("#use-passkey").click();
    await waitForText(page, "#authentication-status", "Assertion received from browser");
    assert.deepEqual(JSON.parse(await page.locator("#authentication-extension-results pre").textContent()).largeBlob, { written: true });

    await page.locator("#authentication-extension-choice").selectOption(await signInPreset.getAttribute("value"));
    const prfPreset = page.locator("#authentication-extension-choice option").filter({ hasText: "[prf]" });
    await page.locator("#authentication-extension-choice").selectOption(await prfPreset.getAttribute("value"));
    await page.locator("#use-passkey").click();
    await waitForText(page, "#authentication-status", "Assertion received from browser");
    await page.locator("#authentication-extension-results summary").waitFor({ state: "visible" });
    const signInOutputs = JSON.parse(await page.locator("#authentication-extension-results pre").textContent());
    assert.equal(signInOutputs.largeBlob.blob, write);
    assert.equal(Buffer.from(signInOutputs.prf.results.first, "base64url").length, 32);
    assert.deepEqual(apiPosts, [], "Browser inspection must keep the credential response in the tab.");
    assert.deepEqual(await credentials(page), []);
  } finally {
    await page.evaluate(async () => {
      await fetch("/api/reset", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
        signal: AbortSignal.timeout(5000),
      });
    }).catch(() => {});
  }
}

const stateDirectory = production ? null : await mkdtemp(join(tmpdir(), "protocoldev-webauthn-"));
let worker;
let browser;
try {
  if (stateDirectory) worker = await startWorker(stateDirectory);
  const origin = worker?.origin ?? productionOrigin;
  await waitForWorker(origin, worker);
  browser = await chromium.launch({ channel: "chrome", chromiumSandbox: true });
  await verifyCeremonies(browser, origin);
  console.log(`Chrome registered and used a passkey at ${origin}. Picker and JSON synchronization, extension results, verified and browser-only ceremonies, reload, scoped cookies, and session isolation passed.`);
} finally {
  await browser?.close();
  if (worker && worker.child.pid && worker.child.exitCode === null && worker.child.signalCode === null) {
    const exit = once(worker.child, "exit");
    process.kill(process.platform === "win32" ? worker.child.pid : -worker.child.pid, "SIGTERM");
    await exit;
  }
  if (stateDirectory) await rm(stateDirectory, { force: true, recursive: true });
}
