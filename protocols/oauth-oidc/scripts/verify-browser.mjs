import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, resolve, sep } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { chromium } from "playwright-core";

const workspace = new URL("../", import.meta.url);
const production = process.argv.includes("--production");
const withLiveProviders = production || process.argv.includes("--with-live-providers");
const microsoftIssuer = "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0";
const microsoftJwks = "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/discovery/v2.0/keys";

async function localOrigin() {
  const packaged = process.argv.includes("--packaged");
  const root = resolve(fileURLToPath(workspace), packaged ? "dist/release/dist" : "dist/site");
  const types = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2" };
  const server = createServer(async (request, response) => {
    try {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      let pathname = decodeURIComponent(url.pathname);
      if (pathname === "/") pathname = "/index.html";
      if (pathname === "/oauth-callback") pathname = "/oauth-callback.html";
      const file = resolve(root, `.${pathname}`);
      if (file !== root && !file.startsWith(`${root}${sep}`)) {
        response.writeHead(403).end();
        return;
      }
      const body = await readFile(file);
      response.writeHead(200, { "content-type": types[extname(file)] ?? "application/octet-stream", ...(pathname.startsWith("/oauth-callback") ? { "cache-control": "no-store, no-transform" } : {}) });
      response.end(body);
    } catch {
      response.writeHead(404).end();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address();
  const origin = `http://127.0.0.1:${port}`;
  return { origin, server, log: () => "" };
}
async function waitForSite(origin, worker) {
  const deadline = Date.now() + (production ? 180_000 : 30_000);
  while (Date.now() < deadline) {
    if (worker && !worker.server.listening) break;
    try {
      const response = await fetch(origin, { signal: AbortSignal.timeout(4500), redirect: "error" });
      if (response.ok && (await response.text()).includes("OAuth &amp; OpenID Connect")) return;
    } catch { /* Wrangler and new DNS names may need time to serve the expected app. */ }
    await delay(production ? 2500 : 250);
  }
  throw new Error(`The public OAuth workbench did not load at ${origin}.\n${worker?.log() ?? ""}`);
}

async function inspect(page, issuer) {
  await page.getByLabel("Issuer URL").fill(issuer);
  await page.getByRole("button", { name: "Fetch metadata" }).click();
  await page.getByText("Metadata validated for the exact issuer.", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Fetch signing keys" }).click();
  await page.getByText(/^\d+ public keys? available\./u).waitFor();
}

async function verifyFixture(context, page) {
  const issuer = "https://issuer.example.com/tenant";
  const kid = "browser-test";
  const { privateKey, publicKey } = await generateKeyPair("ES256");
  const jwks = { keys: [{ ...await exportJWK(publicKey), kid, use: "sig" }] };
  const metadata = {
    issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/keys`,
    response_types_supported: ["code"], id_token_signing_alg_values_supported: ["ES256"], subject_types_supported: ["public"],
    code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["none"],
  };
  const microsoftMetadata = {
    ...metadata,
    issuer: microsoftIssuer,
    authorization_endpoint: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/oauth2/v2.0/authorize",
    token_endpoint: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/oauth2/v2.0/token",
    jwks_uri: microsoftJwks,
  };
  const cors = { "access-control-allow-origin": "*" };
  await context.route(`${issuer}/.well-known/openid-configuration`, (route) => route.fulfill({ json: metadata, headers: cors }));
  await context.route(metadata.jwks_uri, (route) => route.fulfill({ json: jwks, headers: cors }));
  await context.route(`${microsoftIssuer}/.well-known/openid-configuration`, (route) => route.fulfill({ json: microsoftMetadata, headers: cors }));
  await context.route(microsoftMetadata.jwks_uri, (route) => route.fulfill({ json: jwks, headers: cors }));
  await context.route("https://microsoftonline.com/.well-known/openid-configuration", (route) => route.abort());
  await context.route("https://www.facebook.com/.well-known/openid-configuration", (route) => route.fulfill({
    json: { ...metadata, issuer: "https://www.facebook.com", token_endpoint: "http://www.facebook.com/token" }, headers: cors,
  }));
  let authorization;
  await context.route(`${metadata.authorization_endpoint}?*`, async (route) => {
    authorization = new URL(route.request().url()).searchParams;
    const redirect = new URL(authorization.get("redirect_uri"));
    redirect.searchParams.set("code", "browser-test-code");
    redirect.searchParams.set("state", authorization.get("state"));
    await route.fulfill({ status: 302, headers: { location: redirect.href } });
  });
  let sent = 0;
  await context.route(metadata.token_endpoint, async (route) => {
    if (route.request().method() !== "POST") return route.abort();
    sent++;
    const body = new URLSearchParams(route.request().postData() ?? "");
    assert.equal(body.get("code"), "browser-test-code");
    assert.equal(body.get("grant_type"), "authorization_code");
    assert.equal(body.get("client_id"), authorization.get("client_id"));
    assert.equal(body.get("redirect_uri"), authorization.get("redirect_uri"));
    assert.equal(createHash("sha256").update(body.get("code_verifier")).digest("base64url"), authorization.get("code_challenge"));
    assert.equal(body.has("client_secret"), false);
    const idToken = await new SignJWT({ nonce: authorization.get("nonce") })
      .setProtectedHeader({ alg: "ES256", kid }).setIssuer(issuer).setAudience(body.get("client_id"))
      .setSubject("browser-check").setIssuedAt().setExpirationTime("2m").sign(privateKey);
    await route.fulfill({ json: { access_token: "fixture-access", token_type: "Bearer", id_token: idToken }, headers: cors });
  });
  await inspect(page, issuer);
  await page.getByRole("button", { name: "Try Microsoft" }).click();
  assert.equal(await page.getByLabel("Issuer URL").inputValue(), microsoftIssuer);
  await page.getByText("Metadata validated for the exact issuer.", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Fetch signing keys" }).click();
  await page.getByText(/public keys? available\./u).waitFor();
  await page.getByLabel("Issuer URL").fill("https://microsoftonline.com");
  await page.getByRole("button", { name: "Fetch metadata" }).click();
  await page.getByText("Microsoft OIDC discovery needs a tenant-scoped issuer", { exact: false }).waitFor();
  await page.getByLabel("Issuer URL").fill("https://www.facebook.com/");
  await page.getByRole("button", { name: "Fetch metadata" }).click();
  await page.getByText("The endpoint returned JSON, but it failed the selected metadata checks.", { exact: false }).waitFor();
  await page.getByRole("button", { name: "Try Microsoft" }).click();
  await page.getByText("Metadata validated for the exact issuer.", { exact: true }).waitFor();
  await inspect(page, issuer);
  await page.getByRole("button", { name: "Set up an authorization request" }).click();
  await page.getByLabel("Client ID", { exact: true }).fill("registered-public-client");
  await page.getByRole("button", { name: "Prepare authorization" }).click();
  const popupPromise = context.waitForEvent("page");
  await page.getByRole("link", { name: "Open authorization page" }).click();
  const popup = await popupPromise;
  await popup.getByRole("heading", { name: "Authorization callback" }).waitFor();
  const callback = await popup.getByLabel("Callback URL").inputValue();
  assert.equal(new URL(popup.url()).search, "");
  await popup.close();
  await page.getByLabel("Callback URL").fill(callback.replace(authorization.get("state"), "incorrect"));
  await page.getByRole("button", { name: "Exchange code" }).click();
  await page.getByText("The callback state does not match this request.", { exact: true }).waitFor();
  assert.equal(sent, 0);
  await page.getByLabel("Callback URL").fill(callback);
  await page.getByRole("button", { name: "Exchange code" }).click();
  await page.getByText("Code exchange succeeded.", { exact: true }).waitFor();
  await page.getByText("Signature and checked claims verified.", { exact: true }).waitFor();
  assert.equal(sent, 1);
  assert.deepEqual(await page.evaluate(() => [localStorage.length, sessionStorage.length]), [0, 0]);
}

let worker;
let browser;
try {
  if (!production) worker = await localOrigin();
  const origin = worker?.origin ?? "https://oauth.protocoldev.org";
  await waitForSite(origin, worker);
  browser = await chromium.launch({ channel: "chrome", chromiumSandbox: true });
  const context = await browser.newContext({ baseURL: origin, viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  page.setDefaultTimeout(13_000);
  const response = await page.goto("/");
  assert.equal(response?.status(), 200);
  const silk = await page.request.get("/brand/silk.js");
  assert.equal(silk.status(), 200, "shared ProtocolDev Silk motion asset should be deployed");
  if (production) {
    assert.match(response.headers()["content-security-policy"] ?? "", /frame-ancestors 'none'/u);
    assert.match(response.headers()["cache-control"] ?? "", /no-transform/u);
  }
  await page.getByRole("heading", { name: "OAuth and OpenID Connect tools", exact: true }).first().waitFor();
  await page.locator('canvas[data-pd-silk="workbench"][data-silk-state]').waitFor();
  if (production) assert.match((await page.request.get("/oauth-callback.html")).headers()["cache-control"] ?? "", /no-store/u);
  if (withLiveProviders) {
    const outgoing = [];
    page.on("request", (request) => {
      if (new URL(request.url()).origin !== origin) outgoing.push([request.method(), request.url()]);
    });
    const providers = [
      ["https://accounts.google.com", "https://www.googleapis.com/oauth2/v3/certs"],
      ["https://appleid.apple.com", "https://appleid.apple.com/auth/keys"],
      [microsoftIssuer, microsoftJwks],
    ];
    for (const [issuer] of providers.slice(0, 2)) await inspect(page, issuer);
    await page.getByRole("button", { name: "Try Microsoft" }).click();
    await page.getByText("Metadata validated for the exact issuer.", { exact: true }).waitFor();
    await page.getByRole("button", { name: "Fetch signing keys" }).click();
    await page.getByText(/public keys? available\./u).waitFor();
    assert.deepEqual(outgoing, providers.flatMap(([issuer, keys]) => [
      ["GET", `${issuer}/.well-known/openid-configuration`], ["GET", keys],
    ]));
    await page.getByRole("button", { name: "Use keys to verify an ID token" }).click();
    assert.match(await page.getByLabel("Public JWKS JSON").inputValue(), /"kty"/u);
    console.log("Google, Apple, and Microsoft metadata and signing keys verified in Chrome.");
  } else {
    await verifyFixture(context, page);
    console.log("Chrome verified discovery, PKCE authorization, callback binding, code exchange, and an ID token.");
  }
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "Mobile workbench overflows");
} finally {
  await browser?.close();
  if (worker?.server.listening) {
    const closed = once(worker.server, "close");
    worker.server.close();
    await closed;
  }
}
