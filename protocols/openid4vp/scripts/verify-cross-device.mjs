import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { promisify } from "node:util";
import { chromium } from "playwright-core";
import { freshNonce } from "../src/protocol.js";

function localOrigin(raw, protocol) {
  const url = new URL(raw);
  assert.ok(["localhost", "127.0.0.1", "[::1]"].includes(url.hostname));
  assert.equal(url.protocol, protocol);
  assert.equal(url.href, url.origin + "/");
  return url.origin;
}

const origin = localOrigin(process.env.OPENID4VP_TEST_ORIGIN ?? "https://localhost:4197", "https:");
const wallet = localOrigin(process.env.OPENID4VP_TEST_WALLET_ORIGIN ?? "http://localhost:4198", "http:");
const binary = process.env.OPENID4VP_TEST_WALLET_BINARY;
assert.ok(binary, "Set OPENID4VP_TEST_WALLET_BINARY to the eudi-dev path.");
const issuerCa = process.env.OPENID4VP_TEST_SD_JWT_ISSUER_CA;
const sdJwtType = process.env.OPENID4VP_TEST_SD_JWT_VCT;
assert.equal(Boolean(issuerCa), Boolean(sdJwtType), "Set the SD-JWT VCT and independent CA together.");
const enc = sdJwtType ? "A128GCM" : "A256GCM";
const endpoint = origin + "/api/presentations";
const config = { method: "POST", headers: { Origin: origin, "Content-Type": "application/json" }, redirect: "error" };

const until = async (check) => {
  for (let i = 0; i < 20; i++) {
    if (await check()) return;
    await new Promise(resolve => setTimeout(resolve, 250));
  }
  throw new Error("The receiver remained visible after the tab closed it.");
};

const requestBody = { kid: freshNonce(), enc: "A128GCM", state: freshNonce() };
const invalidOrigin = await fetch(endpoint, {
  ...config, headers: { ...config.headers, Origin: "https://unrelated.example" }, body: JSON.stringify(requestBody),
});
assert.equal(invalidOrigin.status, 403);

const browser = await chromium.launch({ channel: "chrome", chromiumSandbox: true });
try {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, reducedMotion: "reduce", ignoreHTTPSErrors: true });
  const remote = [];
  const errors = [];
  page.on("request", req => { if (new URL(req.url()).origin !== origin) remote.push(req.url()); });
  page.on("pageerror", error => errors.push(error.message));
  const root = await page.goto(origin);
  assert.equal(root.status(), 200);
  assert.match(root.headers()["content-security-policy"], /connect-src 'self'/u);

  const type = "eu.europa.ec.eudi.pid.1";
  const query = sdJwtType
    ? { id: "age", format: "dc+sd-jwt", meta: { vct_values: [sdJwtType] }, claims: [{ path: ["age_over_18"], values: [true] }] }
    : { id: "pid", format: "mso_mdoc", meta: { doctype_value: type }, claims: [{ path: [type, "family_name"] }] };
  const formats = sdJwtType ? { "dc+sd-jwt": { "sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": ["ES256"] } } : { mso_mdoc: {} };
  await page.getByLabel("Request input").fill(JSON.stringify({
    response_type: "vp_token", response_mode: "dc_api", nonce: freshNonce(),
    dcql_query: { credentials: [query] }, client_metadata: { vp_formats_supported: formats },
  }));
  await page.getByText("Request from another device", { exact: true }).click();
  await page.locator("#cross-device-encryption").selectOption(enc);
  const creation = page.waitForResponse(res => res.url() === endpoint && res.request().method() === "POST");
  await page.getByRole("button", { name: "Create wallet link" }).click();
  const created = await creation;
  assert.equal(created.status(), 201);
  const { id, accessKey, expiresAt } = await created.json();
  assert.ok(expiresAt > Date.now() && expiresAt < Date.now() + 305_000);
  const receiver = endpoint + "/" + id;
  const callback = receiver + "/wallet";
  const auth = { Authorization: "Bearer " + accessKey };
  const response = await fetch(receiver, { headers: auth });
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  assert.deepEqual(await response.json(), { response: null });
  assert.equal((await fetch(receiver)).status, 404);
  assert.equal((await fetch(receiver, { headers: { Authorization: "Bearer " + freshNonce() } })).status, 404);
  assert.equal((await fetch(callback, { method: "POST", body: new URLSearchParams({ vp_token: "{}" }) })).status, 400);
  assert.equal((await fetch(callback, { method: "POST", body: new URLSearchParams({ error: "access_denied", state: freshNonce() }) })).status, 400);

  await page.locator("#wallet-qr").waitFor();
  const link = await page.getByLabel("Authorization URI sent to the wallet").inputValue();
  const parsedLink = new URL(link);
  assert.equal(parsedLink.protocol, "openid4vp:");
  assert.equal(parsedLink.searchParams.get("response_uri"), callback);
  assert.equal(parsedLink.searchParams.get("client_id"), "redirect_uri:" + callback);
  assert.equal(parsedLink.searchParams.get("response_mode"), "direct_post.jwt");
  assert.deepEqual(JSON.parse(parsedLink.searchParams.get("dcql_query")).credentials, [query]);
  const metadata = JSON.parse(parsedLink.searchParams.get("client_metadata"));
  assert.equal(metadata.jwks.keys.length, 1);
  assert.ok(!Object.hasOwn(metadata.jwks.keys[0], "d"));
  assert.deepEqual(metadata.encrypted_response_enc_values_supported, [enc]);
  assert.ok(!link.includes(accessKey));
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));

  let certificates;
  if (issuerCa) certificates = [await readFile(issuerCa, "utf8")];
  else {
    const list = await (await fetch(wallet + "/api/trustlist")).text();
    const { LoTE } = JSON.parse(Buffer.from(list.split(".")[1], "base64url"));
    certificates = LoTE.TrustedEntitiesList.flatMap(entry => entry.TrustedEntityServices)
      .map(entry => entry.ServiceInformation)
      .filter(entry => entry.ServiceTypeIdentifier.endsWith("/PID/Issuance"))
      .flatMap(entry => entry.ServiceDigitalIdentity.X509Certificates.map(certificate => certificate.val));
  }
  assert.ok(certificates.length);

  await promisify(execFile)(binary, ["wallet", "--remote", wallet, "accept", "--auto-accept", link], { timeout: 20_000 }).catch(error => {
    throw new Error(error.stderr?.split("\n").slice(-3).join("\n").trim() || "Independent wallet did not accept the request.");
  });
  await page.getByText(/Received an encrypted response with the matching state/u).waitFor({ timeout: 15_000 });
  await page.getByText("Verify presentation proofs", { exact: true }).click();
  await page.getByLabel("Issuer trust JSON").fill(JSON.stringify({ [query.id]: { certificates } }));
  await page.getByRole("button", { name: "Verify presentation", exact: true }).click();
  const verification = page.locator("#verification-status");
  await verification.waitFor({ timeout: 8_000 });
  assert.match(await verification.textContent(), /Presentation proofs verified/u);
  const verified = JSON.parse(await page.locator("#verification-result").textContent());
  assert.equal(verified.valid, true);
  assert.equal(verified.presentations[0].format, query.format);
  await until(async () => (await fetch(receiver, { headers: auth })).status === 404);
  assert.deepEqual(remote, []);
  assert.deepEqual(errors, []);
  console.log(`Independent wallet sent an encrypted ${query.format} by direct_post.jwt. The browser checked state and verified the credential proof.`);
} finally {
  await browser.close();
}
