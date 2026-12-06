import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { extname, join, resolve } from "node:path";
import { chromium } from "playwright-core";

const dist = new URL("../dist/", import.meta.url);
const external = process.env.OPENID4VP_TEST_ORIGIN;
const eudiPath = process.env.OPENID4VP_REQUEST_OBJECT_FILE;
const walletExtension = process.env.OPENID4VP_TEST_WALLET_EXTENSION;
const walletTrust = process.env.OPENID4VP_TEST_WALLET_TRUST_FILE;
const exerciseNative = process.env.OPENID4VP_EXERCISE_NATIVE === "1";
assert.ok(!walletExtension || !exerciseNative, "Run native chooser and extension wallet checks separately.");
const contentTypes = { ".html": "text/html", ".css": "text/css", ".js": "text/javascript", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8" };
const headers = Object.fromEntries((await readFile(new URL("_headers", dist), "utf8")).split("\n")
  .filter((line) => line.startsWith("  "))
  .map((line) => [line.trimStart().split(": ")[0], line.trimStart().split(": ").slice(1).join(": ")]));
const server = createServer(async (req, res) => {
  const pathname = new URL(req.url, "http://127.0.0.1").pathname;
  const asset = pathname === "/" ? "/index.html" : pathname;
  if (!/^\/(?:index\.html|assets\/[A-Za-z0-9_.-]+|brand\/silk\.js|licenses\/openid4vp-dependencies\.txt)$/u.test(asset)) return res.writeHead(404).end();
  try {
    const content = await readFile(new URL(asset.slice(1), dist));
    res.writeHead(200, { ...headers, "Content-Type": contentTypes[extname(asset)] });
    res.end(content);
  } catch {
    res.writeHead(404).end();
  }
});

let browser;
let context;
let profile;
try {
  if (!external) {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
  }
  const origin = external ?? `http://127.0.0.1:${server.address().port}`;
  const pageOptions = { viewport: { width: 390, height: 844 }, reducedMotion: "reduce" };
  if (walletExtension) {
    assert.ok(["127.0.0.1", "localhost", "[::1]"].includes(new URL(origin).hostname), "Use the wallet extension with local test data and a loopback workbench.");
    profile = await mkdtemp(join(tmpdir(), "protocoldev-vp-wallet-"));
    const extension = resolve(walletExtension);
    context = await chromium.launchPersistentContext(profile, {
      ...pageOptions,
      executablePath: chromium.executablePath(),
      chromiumSandbox: true,
      ignoreDefaultArgs: ["--disable-extensions"],
      args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
      timeout: 20_000,
    });
    const worker = context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker", { timeout: 15_000 });
    await worker.evaluate(async () => {
      for (let attempt = 0; attempt < 80; attempt++) {
        const registered = await chrome.scripting.getRegisteredContentScripts();
        if (registered.some(({ id }) => id === "eudi-dev-page") && registered.some(({ id }) => id === "eudi-dev-bridge")) return;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      throw new Error("The eudi-dev extension did not register its browser scripts.");
    });
  } else {
    browser = await chromium.launch({ channel: "chrome", chromiumSandbox: true });
    context = await browser.newContext(pageOptions);
  }
  const page = context.pages()[0] ?? await context.newPage();
  const errors = [];
  const outbound = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("request", (request) => {
    if (new URL(request.url()).origin !== origin) outbound.push(request.url());
  });
  const landing = await page.goto(origin, { waitUntil: walletExtension ? "commit" : "domcontentloaded" });
  const security = landing.headers();
  assert.equal(landing.status(), 200);
  assert.match(security["content-security-policy"], /connect-src 'self'/u);
  assert.match(security["content-security-policy"], /frame-ancestors 'none'/u);
  assert.match(security["permissions-policy"], /digital-credentials-get=\(self\)/u);
  assert.match(security["cache-control"], /no-store/u);
  await page.locator('canvas[data-pd-silk="workbench"][data-silk-state]').waitFor();
  assert.equal(await page.getByRole("link", { name: "Protocols", exact: true }).getAttribute("href"), "https://protocoldev.org/#protocols");
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "mobile layout overflows");
  const notices = await page.request.get(new URL("/licenses/openid4vp-dependencies.txt", origin).href);
  assert.equal(notices.status(), 200);
  assert.match(await notices.text(), /@openeudi\/openid4vp@\S+ \(Apache-2\.0\)/u);

  const request = page.getByLabel("Request input");
  assert.equal(await request.inputValue(), "");
  await page.getByText("Build a credential query", { exact: true }).click();
  await page.getByRole("button", { name: "Add an age check" }).click();
  const draft = JSON.parse(await request.inputValue());
  assert.equal(draft.dcql_query.credentials[0].claims[0].path[1], "age_over_18");
  assert.deepEqual(draft.client_metadata.vp_formats_supported, { mso_mdoc: {} });
  draft.dcql_query.credentials[0].claims[0].values = [true];
  await request.fill(JSON.stringify(draft));
  await page.getByRole("button", { name: "Inspect request" }).click();
  await page.getByText("JSON authorization request. Structure read.").waitFor();
  assert.match(await page.locator("#parsed-data").innerText(), /"values": \[/u);

  if (exerciseNative) {
    const requestWallet = page.getByRole("button", { name: "Request from wallet" });
    assert.equal(await requestWallet.isEnabled(), true, "Chrome lacks the OpenID4VP browser API on this host");
    await requestWallet.click();
    const status = page.locator("#response-status");
    await status.waitFor({ state: "visible" });
    try {
      await page.waitForFunction(() => !document.querySelector("#response-status").textContent.includes("Waiting"), null, { timeout: 3000 });
    } catch {
      await page.getByRole("button", { name: "Cancel request" }).click();
    }
    console.log("Native browser result:", await status.innerText());
    assert.equal(await page.getByRole("textbox", { name: "Wallet response", exact: true }).inputValue(), "", "No test wallet was paired for this browser invocation");
    await requestWallet.waitFor();
    await page.waitForFunction(() => !document.querySelector("#request-wallet").disabled);
    await requestWallet.click();
    await page.getByText(/nonce was already used/u).waitFor();
  }

  if (walletExtension) {
    await page.bringToFront();
    await page.waitForFunction(() => globalThis.eudiDevDigitalCredentials === true);
    for (const [format, meta, path] of [
      ["mso_mdoc", { doctype_value: "eu.europa.ec.eudi.pid.1" }, ["eu.europa.ec.eudi.pid.1", "family_name"]],
      ["dc+sd-jwt", { vct_values: ["urn:eudi:pid:1"] }, ["family_name"]],
    ]) {
      await request.fill(JSON.stringify({
        ...draft,
        nonce: crypto.randomUUID(),
        client_metadata: { vp_formats_supported: { [format]: {} } },
        dcql_query: { credentials: [{ id: "pid", format, meta, claims: [{ path }] }] },
      }));
      await page.getByRole("button", { name: "Request from wallet" }).click();
      await page.getByText(/^Found 1 credential query result\./u).waitFor();
      const response = JSON.parse(await page.getByRole("textbox", { name: "Wallet response", exact: true }).inputValue());
      assert.equal(response.vp_token.pid.length, 1);
      assert.ok(response.vp_token.pid[0].length > 100, `Expected a ${format} presentation from the independent wallet`);
      console.log(`Independent eudi-dev wallet returned one ${format} presentation through the browser extension.`);
      if (format === "dc+sd-jwt" && walletTrust) {
        await page.getByText("Verify presentation proofs", { exact: true }).click();
        await page.getByLabel("Issuer trust JSON").fill(await readFile(walletTrust, "utf8"));
        await page.getByRole("button", { name: "Verify presentation", exact: true }).click();
        await page.getByText(/Presentation verification failed/u).waitFor();
        const checked = JSON.parse(await page.locator("#verification-result").textContent());
        assert.match(checked.presentations[0].failure, /x5c must not include the trust anchor/u);
        await page.getByText("Verify presentation proofs", { exact: true }).click();
        console.log("SD-JWT VC proof check identified the built-in test credential's embedded trust anchor.");
      }
      await page.getByRole("button", { name: "Clear", exact: true }).click();
    }
    if (walletTrust) {
      await request.fill(JSON.stringify({
        ...draft,
        nonce: crypto.randomUUID(),
        dcql_query: { credentials: [{
          id: "pid", format: "mso_mdoc", meta: { doctype_value: "eu.europa.ec.eudi.pid.1" },
          claims: [{ path: ["eu.europa.ec.eudi.pid.1", "family_name"] }],
        }] },
      }));
      await page.getByText("Encrypt the wallet response", { exact: true }).click();
      await page.getByLabel("Content encryption", { exact: true }).selectOption("A256GCM");
      await page.getByRole("button", { name: "Generate ephemeral encryption key" }).click();
      await page.getByText(/Generated an ephemeral ECDH-ES key/u).waitFor();
      const encryptedRequest = JSON.parse(await request.inputValue());
      assert.equal(encryptedRequest.response_mode, "dc_api.jwt");
      assert.equal(Object.hasOwn(encryptedRequest.client_metadata.jwks.keys[0], "d"), false);
      await page.getByRole("button", { name: "Request from wallet" }).click();
      await page.getByText(/Encrypted response detected/u).waitFor();
      await page.getByText("Verify presentation proofs", { exact: true }).click();
      await page.getByText("Decrypt a captured response", { exact: true }).click();
      await page.getByRole("button", { name: "Decrypt response", exact: true }).click();
      await page.getByText(/Response decrypted/u).waitFor();
      assert.ok(JSON.parse(await page.locator("#verification-result").textContent()).vp_token.pid[0].length > 100);
      await page.getByLabel("Issuer trust JSON").fill(await readFile(walletTrust, "utf8"));
      await page.getByRole("button", { name: "Verify presentation", exact: true }).click();
      await page.getByText(/Presentation proofs verified/u).waitFor();
      const checked = JSON.parse(await page.locator("#verification-result").textContent());
      assert.equal(checked.presentations[0].format, "mso_mdoc");
      assert.equal(checked.valid, true);
      const captured = await page.getByRole("textbox", { name: "Wallet response", exact: true }).inputValue();
      await page.getByRole("textbox", { name: "Wallet response", exact: true }).fill(captured + " ");
      await request.fill(JSON.stringify({ ...encryptedRequest, nonce: crypto.randomUUID() }));
      await page.getByRole("button", { name: "Verify presentation", exact: true }).click();
      await page.getByText(/Presentation verification failed/u).waitFor();
      assert.equal(JSON.parse(await page.locator("#verification-result").textContent()).valid, false);
      console.log("Independent wallet returned an encrypted mdoc in Chrome. Decryption and proof verification passed; a changed nonce failed.");
      await page.getByRole("button", { name: "Clear", exact: true }).click();
    }
  }

  if (eudiPath) {
    const { request: jwt } = JSON.parse(await readFile(eudiPath, "utf8"));
    await request.fill(jwt);
    await page.getByRole("button", { name: "Inspect request" }).click();
    await page.getByText("Decoded Request Object. Structure read.").waitFor();
    const parsed = JSON.parse(await page.locator("#parsed-data").innerText());
    assert.equal(parsed.header.typ, "oauth-authz-req+jwt");
    assert.equal(parsed.request.response_mode, "direct_post");
    assert.equal(parsed.request.dcql_query.credentials[0].format, "mso_mdoc");
    await page.getByText(/signature and verifier identity require separate verification/u).waitFor();
  }

  await request.fill(JSON.stringify({ ...draft, state: "captured-state" }));
  const responseField = page.getByRole("textbox", { name: "Wallet response", exact: true });
  await responseField.fill(new URLSearchParams({ vp_token: JSON.stringify({ age_check: ["opaque-presentation"] }), state: "wrong-state" }).toString());
  await page.getByRole("button", { name: "Inspect response" }).click();
  await page.getByText("Response state does not match the request state.").waitFor();
  assert.match(await page.locator("#parsed-response-data").textContent(), /opaque-presentation/u);

  await page.getByRole("button", { name: "Clear", exact: true }).click();
  assert.equal(await request.inputValue(), "");
  assert.equal(await responseField.inputValue(), "");
  await page.setViewportSize({ width: 1440, height: 1000 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "desktop layout overflows");
  assert.deepEqual(errors, []);
  assert.deepEqual(outbound, []);
  console.log(`Chrome verified branding, layout, guided and raw input, restrictive headers, and local-only handling${eudiPath ? ", including a fresh EUDI Request Object" : ""}.`);
} finally {
  await context?.close();
  await browser?.close();
  if (profile) await rm(profile, { recursive: true, force: true });
  if (server.listening) {
    const closed = once(server, "close");
    server.close();
    await closed;
  }
}
