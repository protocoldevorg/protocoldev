import assert from "node:assert/strict";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, resolve, sep } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const root = resolve(fileURLToPath(new URL("../", import.meta.url)), "dist");
const fixture = await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/certificate.pem"), "utf8");
const kerberosFixture = (await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/kerberos/ap-req.b64"), "utf8")).trim();
const ntlmFixture = (await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/ntlm/type3.b64"), "utf8")).trim();
const sshFixture = (await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/ssh/user-cert.pub"), "utf8")).trim();
const emailFixture = await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/email/signed.eml"), "utf8");
const samlFixture = await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/saml/response-post.xml"), "utf8");
const emailKeyFixture = (await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/email/dkim-key.txt"), "utf8")).trim();
const webrtcOfferFixture = await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/webrtc/offer.sdp"), "utf8");
const webrtcAnswerFixture = await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/webrtc/answer.sdp"), "utf8");
const webrtcStunFixture = (await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/webrtc/binding-response.hex"), "utf8")).trim();
const qrWifiFixture = (await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/qrcode/wifi.txt"), "utf8")).trim();
const qrEpcFixture = (await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/qrcode/epc-sepa.txt"), "utf8")).trim();
const otlpFixture = (await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/otlp/trace-request.hex"), "utf8")).trim();
const dnsFixture = async (name) => (await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), `test/fixtures/dns/${name}`))).toString("hex");
const parquetFixture = (name) => resolve(fileURLToPath(new URL("../", import.meta.url)), `test/fixtures/parquet/${name}`);
const executableFixture = (name) => resolve(fileURLToPath(new URL("../", import.meta.url)), `test/fixtures/executable/${name}`);
const c2paFixture = (name) => resolve(fileURLToPath(new URL("../", import.meta.url)), `test/fixtures/c2pa/${name}`);
const isobmffFixture = (name) => resolve(fileURLToPath(new URL("../", import.meta.url)), `test/fixtures/isobmff/${name}`);
const canFixture = (name) => resolve(fileURLToPath(new URL("../", import.meta.url)), `test/fixtures/can/${name}`);
const lakeFixture = (name) => resolve(fileURLToPath(new URL("../", import.meta.url)), `test/fixtures/lake/${name}`);
const tpmFixture = (name) => resolve(fileURLToPath(new URL("../", import.meta.url)), `test/fixtures/tpm/${name}`);
const icalendarFixture = (name) => resolve(fileURLToPath(new URL("../", import.meta.url)), `test/fixtures/icalendar/${name}`);
const sqliteFixture = (name) => resolve(fileURLToPath(new URL("../", import.meta.url)), `test/fixtures/sqlite/${name}`);
const ocppSession = async () => {
  const fixtures = JSON.parse(await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/ocpp/fixtures.json"), "utf8"));
  return fixtures.session.map((entry) => entry.frame).join("\n");
};
const a2aFixtures = JSON.parse(
  await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/a2a/fixtures.json"), "utf8")
);
const contentTypes = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2"
};

const server = createServer(async (request, response) => {
  try {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    let pathname = decodeURIComponent(url.pathname);
    // The production bundle is mounted at `/tools/`, so the test server
    // mirrors the Worker: assets live at the root of the bundle and every
    // tool has its own page under `tools/<id>/`.
    if (pathname === "/tools") {
      response.writeHead(301, { location: "/tools/" }).end();
      return;
    }
    if (pathname.startsWith("/tools/assets/") || pathname.startsWith("/tools/brand/")) {
      pathname = pathname.slice("/tools".length);
    } else if (pathname.startsWith("/tools/")) {
      pathname = pathname.endsWith("/") ? `${pathname}index.html` : pathname;
    }
    if (pathname === "/") pathname = "/index.html";
    const file = resolve(root, `.${pathname}`);
    if (file !== root && !file.startsWith(`${root}${sep}`)) {
      response.writeHead(403).end();
      return;
    }
    const body = await readFile(file);
    response.writeHead(200, {
      "content-type": contentTypes[extname(file)] ?? "application/octet-stream",
      "cache-control": "no-store"
    });
    response.end(body);
  } catch {
    response.writeHead(404).end();
  }
});

let browser;

/**
 * Open another tool page. Every tool has its own page under `/tools/<id>/`.
 */
async function switchTool(page, origin, id) {
  await page.goto(`${origin}/tools/${id}/`);
  await page.waitForURL(new RegExp(`/tools/${id}/$`, "u"));
}

try {
  // The virtual authenticator of Chrome rejects an address as the relying
  // party, so the page is served under the name localhost.
  server.listen(0, "localhost");
  await once(server, "listening");
  const origin = `http://localhost:${server.address().port}`;
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(origin, { signal: AbortSignal.timeout(1_000) });
      if (response.ok) break;
    } catch {
      await delay(100);
    }
  }

  console.log("Launching Chrome…");
  browser = await chromium.launch({ channel: "chrome", chromiumSandbox: true });
  console.log("Chrome launched.");
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  page.setDefaultTimeout(15_000);
  const pageErrors = [];
  const externalRequests = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.origin !== origin) externalRequests.push(request.url());
  });

  console.log(`Opening ${origin}/tools/…`);
  const response = await page.goto(`${origin}/tools/`);
  assert.equal(response?.status(), 200);
  await page.getByRole("heading", { name: "Protocol Toolbox" }).waitFor();
  await page.locator('canvas[data-pd-silk="workbench"][data-silk-state]').waitFor({ state: "attached" });

  console.log("Checking the Toolbox landing page…");
  const toolLinks = page.locator("ul.pd-tool-grid a.pd-tool-card");
  assert.equal(await toolLinks.count(), 0, "the landing page must not list every tool");
  assert.equal(
    await page.locator(".pd-global-search-input").count(),
    1,
    "the shared header carries the only search box"
  );
  assert.equal(
    await page.locator(".pd-tool-search input[type=\"search\"]").count(),
    0,
    "the Toolbox must not add a second search box"
  );
  assert.match(await page.title(), /Protocol Toolbox · ProtocolDev/u);

  console.log("Opening a tool page…");
  await page.goto(`${origin}/tools/mcp/`);
  await page.getByRole("heading", { name: "MCP schema & endpoint linter" }).waitFor();
  assert.equal(new URL(page.url()).pathname, "/tools/mcp/", "the tool page must have its own URL");
  assert.match(await page.title(), /MCP schema & endpoint linter · Protocol Toolbox · ProtocolDev/u);
  assert.equal(
    await page.locator('link[rel="canonical"]').getAttribute("href"),
    `${origin}/tools/mcp/`,
    "the tool page must point at its own canonical URL"
  );

  console.log("Checking MCP lint…");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText("Inspection complete: 0 error(s), 0 warning(s).").waitFor();
  await page.getByText("toolCount", { exact: false }).waitFor();
  console.log("MCP lint passed.");

  console.log("Checking Protobuf…");
  await switchTool(page, origin, "protobuf");
  await page.getByRole("heading", { name: "Protobuf wire & schema inspector" }).waitFor();
  assert.equal(new URL(page.url()).pathname, "/tools/protobuf/", "switching tools must update the URL");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText("Inspection complete: 0 error(s), 0 warning(s).").waitFor();
  const protobufResult = await page.locator("pre.pd-json").textContent();
  assert.match(protobufResult ?? "", /"name": "abc"/u);
  assert.match(protobufResult ?? "", /"count": 3/u);

  console.log("Checking DPoP…");
  await switchTool(page, origin, "dpop");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText("Inspection complete: 0 error(s), 0 warning(s).").waitFor();
  assert.match(await page.locator("pre.pd-json").textContent() ?? "", /"proof": "eyJ/u);

  console.log("Checking X.509…");
  await switchTool(page, origin, "x509");
  await page.getByLabel("PEM or DER certificate / CSR").fill(fixture);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  assert.match(await page.locator("pre.pd-json").textContent() ?? "", /api\.protocoldev\.test/u);

  console.log("Checking post-quantum key generation…");
  await switchTool(page, origin, "pqc");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText("Inspection complete: 0 error(s), 0 warning(s).").waitFor();
  const pqcResult = await page.locator("pre.pd-json").textContent();
  assert.match(pqcResult ?? "", /"family": "ML-KEM"/u);
  assert.match(pqcResult ?? "", /"publicKeyBytes": 1184/u);

  console.log("Checking TLS ClientHello fingerprints…");
  await switchTool(page, origin, "tls");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText("Inspection complete: 0 error(s), 0 warning(s).").waitFor();
  const tlsResult = await page.locator("pre.pd-json").textContent();
  assert.match(tlsResult ?? "", /"ja3": "8f71812d5729e18c288b7db8ca5d2606"/u);
  assert.match(tlsResult ?? "", /"ja4": "t13d0306h2_55b375c5d22e_ae33b6706940"/u);

  console.log("Checking Kerberos decoding…");
  await switchTool(page, origin, "kerberos");
  await page.getByLabel("Kerberos message or PAC (hex or Base64)").fill(kerberosFixture);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const kerberosResult = await page.locator("pre.pd-json").textContent();
  assert.match(kerberosResult ?? "", /"messageType": "AP-REQ"/u);
  assert.match(kerberosResult ?? "", /"principal": "krbtgt\/EXAMPLE\.COM"/u);

  console.log("Checking NTLM decoding…");
  await switchTool(page, origin, "ntlm");
  await page.getByLabel("NTLM token (hex, Base64 or an Authorization header)").fill(ntlmFixture);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const ntlmResult = await page.locator("pre.pd-json").textContent();
  assert.match(ntlmResult ?? "", /"messageName": "NTLM Type 3 \(Authenticate\)"/u);
  assert.match(ntlmResult ?? "", /"user": "alice"/u);

  console.log("Checking SSH certificate decoding…");
  await switchTool(page, origin, "ssh");
  await page.getByLabel("OpenSSH key, certificate or packet bytes").fill(sshFixture);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const sshResult = await page.locator("pre.pd-json").textContent();
  assert.match(sshResult ?? "", /"format": "OpenSSH certificate"/u);
  assert.match(sshResult ?? "", /"keyId": "protocoldev-test"/u);
  assert.match(sshResult ?? "", /SHA256:vDnmmTdSTOV\/QxvyT6PCKPDsQ\/Rg\/iOp2Ltu8Wm\+Jz8/u);

  console.log("Checking DKIM and ARC verification…");
  await switchTool(page, origin, "email-auth");
  await page.getByLabel("Raw message (.eml) or header block").fill(emailFixture);
  await page.getByLabel("DKIM public key record (optional)").fill(emailKeyFixture);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const emailResult = await page.locator("pre.pd-json").textContent();
  assert.match(emailResult ?? "", /"dkim": "example\.com"/u);
  assert.match(emailResult ?? "", /"dkimBodyHashValid": true/u);
  assert.match(emailResult ?? "", /"signatureValid": true/u);
  assert.match(emailResult ?? "", /"arcInstances": 1/u);

  console.log("Checking SAML signature verification…");
  await switchTool(page, origin, "saml");
  await page.getByLabel("SAML message, Base64 blob, or Redirect binding URL").fill(samlFixture);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const samlResult = await page.locator("pre.pd-json").textContent();
  assert.match(samlResult ?? "", /"type": "Response"/u);
  assert.match(samlResult ?? "", /"signaturesValid": 2/u);
  assert.match(samlResult ?? "", /"nameId": "alice@example\.com"/u);

  console.log("Checking the WebRTC SDP comparison…");
  await switchTool(page, origin, "webrtc");
  await page.getByLabel("Input type").selectOption("compare");
  await page.getByLabel("SDP or hexadecimal STUN packet").fill(webrtcOfferFixture);
  await page.getByLabel("Answer session description (for the comparison)").fill(webrtcAnswerFixture);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const webrtcResult = await page.locator("pre.pd-json").textContent();
  assert.match(webrtcResult ?? "", /"codec": "opus"/u);
  assert.match(webrtcResult ?? "", /"codec": "VP8"/u);
  assert.match(webrtcResult ?? "", /"type": "host"/u);

  console.log("Checking the STUN packet inspector…");
  await page.getByLabel("Input type").selectOption("stun");
  await page.getByLabel("SDP or hexadecimal STUN packet").fill(webrtcStunFixture);
  await page.getByLabel("ICE or TURN password (optional)").fill("protocoldev-secret");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const stunResult = await page.locator("pre.pd-json").textContent();
  assert.match(stunResult ?? "", /"class": "Success response"/u);
  assert.match(stunResult ?? "", /"method": "Binding"/u);
  assert.match(stunResult ?? "", /"address": "203\.0\.113\.42"/u);
  assert.match(stunResult ?? "", /"messageIntegrityValid": true/u);

  console.log("Checking the QR payload decoder…");
  await switchTool(page, origin, "qr-payload");
  await page.getByLabel("Decoded barcode content").fill(qrWifiFixture);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const qrResult = await page.locator("pre.pd-json").textContent();
  assert.match(qrResult ?? "", /"format": "Wi-Fi network credentials"/u);
  assert.match(qrResult ?? "", /"value": "ProtocolDev Office"/u);

  await page.getByLabel("Decoded barcode content").fill(qrEpcFixture);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const epcResult = await page.locator("pre.pd-json").textContent();
  assert.match(epcResult ?? "", /"format": "EPC and SEPA payment QR code"/u);
  assert.match(epcResult ?? "", /"value": "12\.34"/u);

  console.log("Checking the OTLP payload viewer…");
  await switchTool(page, origin, "otlp");
  await page.getByLabel("OTLP payload (hex, Base64, or JSON)").fill(otlpFixture);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const otlpResult = await page.locator("pre.pd-json").textContent();
  assert.match(otlpResult ?? "", /"spans": 3/u);
  assert.match(otlpResult ?? "", /"name": "GET \/api\/protocols"/u);
  assert.match(otlpResult ?? "", /"service": "protocoldev-api"/u);

  console.log("Checking the DNS wire packet inspector…");
  await switchTool(page, origin, "dns-wire");
  await page.getByLabel("DNS message (hexadecimal or Base64)").fill(await dnsFixture("response-a-dnssec.bin"));
  await page.getByLabel("DNSKEY and DS messages of the chain (optional)").fill(
    [
      await dnsFixture("response-root-dnskey.bin"),
      await dnsFixture("response-ds-org.bin"),
      await dnsFixture("response-dnskey-org.bin"),
      await dnsFixture("response-ds-cloudflare.bin"),
      await dnsFixture("response-dnskey-cloudflare.bin")
    ].join("\n\n")
  );
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const dnsResult = await page.locator("pre.pd-json").textContent();
  assert.match(dnsResult ?? "", /"rcode": "NOERROR"/u);
  assert.match(dnsResult ?? "", /"typeCovered": "A"/u);
  assert.match(dnsResult ?? "", /"valid": true/u);
  assert.match(dnsResult ?? "", /"zone": "cloudflare\.com\."/u);

  console.log("Checking the Parquet inspector…");
  await switchTool(page, origin, "parquet");
  await page.getByLabel("Parquet file").setInputFiles(parquetFixture("row-groups.parquet"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const parquetResult = await page.locator("pre.pd-json").textContent();
  assert.match(parquetResult ?? "", /"rowGroups": 3/u);
  assert.match(parquetResult ?? "", /"codecs": \[/u);
  assert.match(parquetResult ?? "", /"SNAPPY"/u);
  assert.match(parquetResult ?? "", /"createdBy": "parquet-cpp-arrow version 21\.0\.0"/u);

  console.log("Checking the regular expression analyzer…");
  await switchTool(page, origin, "regex");
  await page.getByLabel("Pattern").fill("^(a+)+$");
  await page.getByLabel("Test string").fill(`${"a".repeat(24)}!`);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const regexResult = await page.locator("pre.pd-json").textContent();
  assert.match(regexResult ?? "", /"starHeight": 2/u);
  assert.match(regexResult ?? "", /"exhausted": true/u);
  assert.match(regexResult ?? "", /nests 2 quantifiers/u);

  await page.getByLabel("Pattern").fill("(?<year>\\d{4})-(?<month>\\d{2})");
  await page.getByLabel("Test string").fill("on 2026-12 ok");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const safeRegexResult = await page.locator("pre.pd-json").textContent();
  assert.match(safeRegexResult ?? "", /"matched": true/u);
  assert.match(safeRegexResult ?? "", /"2026"/u);

  console.log("Checking the credential issuer and wallet simulator…");
  const vcFixtures = JSON.parse(
    await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/vc/fixtures.json"), "utf8")
  );
  await switchTool(page, origin, "vc-simulator");
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("issuer");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const vcIssuerResult = await page.locator("pre.pd-json").textContent();
  assert.match(vcIssuerResult ?? "", /"mode": "issuer"/u);
  assert.match(vcIssuerResult ?? "", /openid-credential-offer:\/\//u);
  assert.match(vcIssuerResult ?? "", /"errors": 0/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("wallet");
  await page.getByLabel("Credential offer (JSON or deep link)").fill(JSON.stringify({
    credential_issuer: "https://issuer.example.com",
    credential_configuration_ids: ["example-credential"],
    grants: { "pre-authorized_code": { tx_code: { length: 6, input_mode: "numeric" } } }
  }));
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const vcWalletResult = await page.locator("pre.pd-json").textContent();
  assert.match(vcWalletResult ?? "", /"code_challenge_method": "S256"/u);
  assert.match(vcWalletResult ?? "", /"dpopJkt": "/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("presentation");
  await page.getByLabel("Credential (JWT or SD-JWT)").fill(vcFixtures.sdJwt.credential);
  await page.getByLabel("Configuration of the verifier (JSON)").fill(JSON.stringify({
    client_id: vcFixtures.presentation.audience,
    response_uri: "https://verifier.example/response",
    nonce: vcFixtures.presentation.nonce,
    jwks: { keys: [vcFixtures.sdJwt.issuerJwk] },
    holder_jwk: vcFixtures.sdJwt.holderPrivateJwk
  }));
  await page.getByLabel("Claims to disclose").fill("given_name degree");
  // The credential of the trace has a lifetime, so the moment of the
  // simulation is the moment of the trace and not the moment of the check.
  await page.getByLabel("Moment of the simulation (Unix seconds)").fill(String(vcFixtures.expectations.dpopIssuedAt));
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const vcPresentationResult = await page.locator("pre.pd-json").textContent();
  assert.match(vcPresentationResult ?? "", /"presentationValid": true/u);
  assert.match(vcPresentationResult ?? "", /"selectiveDisclosure": true/u);

  console.log("Checking the Bluetooth Low Energy inspector…");
  const bleFixtures = JSON.parse(
    await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/ble/fixtures.json"), "utf8")
  );
  await switchTool(page, origin, "ble");
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("advertising");
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill("0201060aff0d0007065009040b00");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const bleAdvertisingResult = await page.locator("pre.pd-json").textContent();
  assert.match(bleAdvertisingResult ?? "", /"structures": 2/u);
  assert.match(bleAdvertisingResult ?? "", /Texas Instruments Inc\./u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("hci");
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill(bleFixtures.capture);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const bleHciResult = await page.locator("pre.pd-json").textContent();
  assert.match(bleHciResult ?? "", /"packets": 69/u);
  assert.match(bleHciResult ?? "", /"advertisements": 59/u);
  assert.match(bleHciResult ?? "", /LE Advertising Report/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("gatt");
  await page.locator("section[aria-labelledby='input-title'] textarea").last().fill(
    bleFixtures.gatt.trace.flatMap((entry) => [entry.request, entry.response]).join(" ")
  );
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const bleGattResult = await page.locator("pre.pd-json").textContent();
  assert.match(bleGattResult ?? "", /"services": 3/u);
  assert.match(bleGattResult ?? "", /Heart Rate Measurement/u);

  console.log("Checking the passkey ceremony workbench…");
  const devtools = await page.context().newCDPSession(page);
  await devtools.send("WebAuthn.enable");
  await devtools.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      ctap2Version: "ctap2_1",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true
    }
  });
  await switchTool(page, origin, "passkey-session");
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("register");
  await page.getByLabel("User name").fill("developer");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const registrationResult = await page.locator("pre.pd-json").textContent();
  assert.match(registrationResult ?? "", /"mode": "register"/u);
  assert.match(registrationResult ?? "", /"errors": 0/u);
  assert.match(registrationResult ?? "", /"algorithm": "ES256"/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("authenticate");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const authenticationResult = await page.locator("pre.pd-json").textContent();
  assert.match(authenticationResult ?? "", /"signatureValid": true/u);
  assert.match(authenticationResult ?? "", /"amr": \[/u);
  assert.match(authenticationResult ?? "", /"cnfJkt": "/u);

  console.log("Checking the A2A agent card validator…");
  await switchTool(page, origin, "a2a");
  await page.getByLabel("Input type").selectOption("card");
  await page.getByLabel("Agent Card or trace (JSON)").fill(JSON.stringify(a2aFixtures["signed-card"].card));
  await page.getByLabel("Public key of the signature (JWK, optional)").fill(JSON.stringify(a2aFixtures["signed-card"].publicKey));
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const a2aResult = await page.locator("pre.pd-json").textContent();
  assert.match(a2aResult ?? "", /"valid": true/u);
  assert.match(a2aResult ?? "", /signature 0 is valid/u);

  await page.getByLabel("Agent Card or trace (JSON)").fill(JSON.stringify(a2aFixtures["multi-turn-trace"].trace));
  await page.getByLabel("Input type").selectOption("lifecycle");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const a2aTraceResult = await page.locator("pre.pd-json").textContent();
  assert.match(a2aTraceResult ?? "", /"finalState": "TASK_STATE_COMPLETED"/u);
  assert.match(a2aTraceResult ?? "", /"terminal": true/u);

  console.log("Checking the EMV chip card decoder…");
  await switchTool(page, origin, "emv");
  await page.getByLabel("APDU or data objects (hexadecimal)").fill("77269f2608a1b2c3d4e5f607189f2701809f10081234567890abcdef9f3602002a950500000000009000");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const emvResult = await page.locator("pre.pd-json").textContent();
  assert.match(emvResult ?? "", /"status": "9000 Successful processing"/u);
  assert.match(emvResult ?? "", /"tag": "9F26"/u);
  assert.match(emvResult ?? "", /"value": "A1B2C3D4E5F60718"/u);

  await page.getByLabel("APDU or data objects (hexadecimal)").fill("5a0862123456789012349000");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const emvPanResult = await page.locator("pre.pd-json").textContent();
  assert.match(emvPanResult ?? "", /"masked": "\*+1234"/u);
  assert.match(emvPanResult ?? "", /cardholder number/u);

  console.log("Checking the SIP inspector…");
  const sipFixtures = JSON.parse(
    await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/sip/fixtures.json"), "utf8")
  );
  await switchTool(page, origin, "sip");
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("message");
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill(sipFixtures.messages[2].text);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const sipMessageResult = await page.locator("pre.pd-json").textContent();
  assert.match(sipMessageResult ?? "", /"method": "INVITE"/u);
  assert.match(sipMessageResult ?? "", /"callId": "a84b4c76e66710"/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("ladder");
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill(
    sipFixtures.messages.filter((message) => message.section === "session-setup").map((message) => message.text).join("")
  );
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const sipLadderResult = await page.locator("pre.pd-json").textContent();
  assert.match(sipLadderResult ?? "", /sequenceDiagram/u);
  assert.match(sipLadderResult ?? "", /participant P0 as alice/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("sdp");
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill(sipFixtures.sessionDescriptions[0].text);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const sipSdpResult = await page.locator("pre.pd-json").textContent();
  assert.match(sipSdpResult ?? "", /"media": 3/u);
  assert.match(sipSdpResult ?? "", /PCMU/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("rtp");
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill(sipFixtures.rtp[1].hex);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const sipRtpResult = await page.locator("pre.pd-json").textContent();
  assert.match(sipRtpResult ?? "", /"payloadType": 8/u);
  assert.match(sipRtpResult ?? "", /"payloadTypeName": "PCMA"/u);

  console.log("Checking the OCI image inspector…");
  const ociFixtures = JSON.parse(
    await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/oci/fixtures.json"), "utf8")
  );
  await switchTool(page, origin, "oci");
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("index");
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill(ociFixtures.index.text);
  await page.getByLabel("Digest of the registry (optional)").fill(ociFixtures.index.digest);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const ociIndexResult = await page.locator("pre.pd-json").textContent();
  assert.match(ociIndexResult ?? "", /"platforms": 8/u);
  assert.match(ociIndexResult ?? "", /linux\/amd64/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("manifest");
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill(ociFixtures.manifest.text);
  await page.getByLabel("Digest of the registry (optional)").fill(ociFixtures.manifest.digest);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const ociManifestResult = await page.locator("pre.pd-json").textContent();
  assert.match(ociManifestResult ?? "", /"layers": 7/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("config");
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill(ociFixtures.config.text);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const ociConfigResult = await page.locator("pre.pd-json").textContent();
  assert.match(ociConfigResult ?? "", /6379\/tcp/u);
  assert.match(ociConfigResult ?? "", /"diffIds": 7/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("layer");
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill(ociFixtures.layers[ociFixtures.layers.length - 1].base64);
  await page.getByLabel("Identifier of difference of the layer (optional)").fill(ociFixtures.layers[ociFixtures.layers.length - 1].diffId);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const ociLayerResult = await page.locator("pre.pd-json").textContent();
  assert.match(ociLayerResult ?? "", /docker-entrypoint\.sh/u);
  assert.match(ociLayerResult ?? "", /"compressed": true/u);

  console.log("Checking the Terraform plan summarizer…");
  const terraformFixtures = JSON.parse(
    await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/terraform/fixtures.json"), "utf8")
  );
  await switchTool(page, origin, "terraform");
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("plan");
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill(terraformFixtures.planText);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const terraformPlanResult = await page.locator("pre.pd-json").textContent();
  assert.match(terraformPlanResult ?? "", /"replace": 4/u);
  assert.match(terraformPlanResult ?? "", /"unmaskedSecrets": 2/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("redact");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const terraformRedactResult = await page.locator("pre.pd-json").textContent();
  assert.match(terraformRedactResult ?? "", /redacted/u);
  assert.doesNotMatch(terraformRedactResult ?? "", /s3cr3t-admin-password/u);

  console.log("Checking the HL7 v2 inspector and the redactor of FHIR…");
  const hl7Fixtures = JSON.parse(
    await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/hl7/fixtures.json"), "utf8")
  );
  await switchTool(page, origin, "hl7");
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("v2");
  await page
    .locator("section[aria-labelledby='input-title'] textarea")
    .first()
    .fill(hl7Fixtures.messages.find((message) => message.name === "adt-a01").text);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const hl7Result = await page.locator("pre.pd-json").textContent();
  assert.match(hl7Result ?? "", /"messageType": "ADT"/u);
  assert.match(hl7Result ?? "", /Patient Name/u);
  assert.match(hl7Result ?? "", /"phiFields": [1-9]/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("fhir");
  await page
    .locator("section[aria-labelledby='input-title'] textarea")
    .first()
    .fill(hl7Fixtures.fhir.find((document) => document.name === "bundle-transaction").text);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const fhirResult = await page.locator("pre.pd-json").textContent();
  assert.match(fhirResult ?? "", /"resourceType": "Bundle"/u);
  assert.match(fhirResult ?? "", /redacted/u);
  assert.doesNotMatch(fhirResult ?? "", /Chalmers/u);

  console.log("Checking the Modbus inspector…");
  const modbusFixtures = JSON.parse(
    await readFile(resolve(fileURLToPath(new URL("../", import.meta.url)), "test/fixtures/modbus/fixtures.json"), "utf8")
  );
  await switchTool(page, origin, "modbus");
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("frame");
  await page
    .locator("section[aria-labelledby='input-title'] textarea")
    .first()
    .fill(`${modbusFixtures.rtu.find((frame) => frame.name === "read-holding-registers").request}\n${modbusFixtures.rtu.find((frame) => frame.name === "read-holding-registers").response}`);
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const modbusFrameResult = await page.locator("pre.pd-json").textContent();
  assert.match(modbusFrameResult ?? "", /"functionName": "Read Holding Registers"/u);
  assert.match(modbusFrameResult ?? "", /"checksumValid": true/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("build");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const modbusBuildResult = await page.locator("pre.pd-json").textContent();
  assert.match(modbusBuildResult ?? "", /0103000800038409/u);

  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("float");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const modbusFloatResult = await page.locator("pre.pd-json").textContent();
  assert.match(modbusFloatResult ?? "", /1234\.5677/u);

  console.log("Checking the inspector of the executables…");
  await switchTool(page, origin, "executable");
  await page.getByLabel("Program or library").setInputFiles(executableFixture("sample-exe64.elf"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const executableElfResult = await page.locator("pre.pd-json").textContent();
  assert.match(executableElfResult ?? "", /"format": "ELF"/u);
  assert.match(executableElfResult ?? "", /"machine": "x86-64"/u);
  assert.match(executableElfResult ?? "", /"sections": 42/u);

  await page.getByLabel("Program or library").setInputFiles(executableFixture("imports.exe"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const executablePeResult = await page.locator("pre.pd-json").textContent();
  assert.match(executablePeResult ?? "", /"format": "PE"/u);
  assert.match(executablePeResult ?? "", /"library": "KERNEL32\.dll"/u);

  await page.getByLabel("Program or library").setInputFiles(executableFixture("program.macho"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const executableMachoResult = await page.locator("pre.pd-json").textContent();
  assert.match(executableMachoResult ?? "", /"format": "Mach-O"/u);
  assert.match(executableMachoResult ?? "", /"machine": "ARM64"/u);

  console.log("Checking the inspector of the manifests of C2PA…");
  await switchTool(page, origin, "c2pa");
  await page.getByLabel("Image, video, or manifest").setInputFiles(c2paFixture("C.jpg"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const c2paResult = await page.locator("pre.pd-json").textContent();
  assert.match(c2paResult ?? "", /"format": "JPEG"/u);
  assert.match(c2paResult ?? "", /"signatureAlgorithm": "PS256"/u);
  assert.match(c2paResult ?? "", /"assetHashVerified": true/u);
  assert.match(c2paResult ?? "", /C2PA Signer/u);

  console.log("Checking the inspector of the files of ISO base media…");
  await switchTool(page, origin, "isobmff");
  await page.getByLabel("File or segment").setInputFiles(isobmffFixture("dashinit.mp4"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const isobmffResult = await page.locator("pre.pd-json").textContent();
  assert.match(isobmffResult ?? "", /"brands": "iso6"/u);
  assert.match(isobmffResult ?? "", /"codec": "avc1"/u);
  assert.match(isobmffResult ?? "", /"c2pa": true/u);

  console.log("Checking the inspector of the messages of OCPP…");
  await switchTool(page, origin, "ocpp");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const ocppMessage = await page.locator("pre.pd-json").textContent();
  assert.match(ocppMessage ?? "", /"action": "BootNotification"/u);
  assert.match(ocppMessage ?? "", /follows the schema/u);
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("session");
  await page.locator("section[aria-labelledby='input-title'] select").nth(1).selectOption("1.6");
  await page
    .locator("section[aria-labelledby='input-title'] textarea")
    .first()
    .fill(await ocppSession());
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const ocppTrace = await page.locator("pre.pd-json").textContent();
  assert.match(ocppTrace ?? "", /"messages": 12/u);
  assert.match(ocppTrace ?? "", /follows the order of the protocol/u);

  console.log("Checking the inspector of CAN…");
  await switchTool(page, origin, "can");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const canFrame = await page.locator("pre.pd-json").textContent();
  assert.match(canFrame ?? "", /"name": "EEC1"/u);
  assert.match(canFrame ?? "", /"value": 7808/u);
  assert.match(canFrame ?? "", /"pgn": "0x0F004"/u);
  await page.locator("section[aria-labelledby='input-title'] input[type='file']").setInputFiles(canFixture("CSS-Electronics-SAE-J1939-DEMO.dbc"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const canDatabase = await page.locator("pre.pd-json").textContent();
  assert.match(canDatabase ?? "", /"name": "EngineSpeed"/u);
  assert.match(canDatabase ?? "", /"value": 7808/u);
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("obd");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const canObd = await page.locator("pre.pd-json").textContent();
  assert.match(canObd ?? "", /"unit": "rpm"/u);
  assert.match(canObd ?? "", /The speed of the engine/u);
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("uds");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const canUds = await page.locator("pre.pd-json").textContent();
  assert.match(canUds ?? "", /ReadDataByIdentifier/u);
  assert.match(canUds ?? "", /the number of identification of the vehicle/u);

  console.log("Checking the inspector of the tables of Iceberg and of Delta Lake…");
  await switchTool(page, origin, "lake");
  await page.locator("section[aria-labelledby='input-title'] input[type='file']").setInputFiles(lakeFixture("iceberg-metadata.json"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const lakeMetadata = await page.locator("pre.pd-json").textContent();
  assert.match(lakeMetadata ?? "", /"format": "Apache Iceberg"/u);
  assert.match(lakeMetadata ?? "", /"snapshots": 5/u);
  assert.match(lakeMetadata ?? "", /"currentSchemaId": 1/u);
  await page.locator("section[aria-labelledby='input-title'] input[type='file']").setInputFiles(lakeFixture("iceberg-manifest-list.avro"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const lakeManifest = await page.locator("pre.pd-json").textContent();
  assert.match(lakeManifest ?? "", /the list of the manifests of a snapshot/u);
  assert.match(lakeManifest ?? "", /"manifests": 4/u);
  await page.locator("section[aria-labelledby='input-title'] input[type='file']").setInputFiles(lakeFixture("delta-00000000000000000000.json"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const lakeDelta = await page.locator("pre.pd-json").textContent();
  assert.match(lakeDelta ?? "", /"format": "Delta Lake"/u);
  assert.match(lakeDelta ?? "", /"partitionColumns"/u);

  console.log("Checking the inspector of TPM 2.0…");
  await switchTool(page, origin, "tpm");
  await page.locator("section[aria-labelledby='input-title'] input[type='file']").setInputFiles(tpmFixture("public.bin"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const tpmPublic = await page.locator("pre.pd-json").textContent();
  assert.match(tpmPublic ?? "", /"type": "TPM_ALG_RSA"/u);
  assert.match(tpmPublic ?? "", /"keyBits": 2048/u);
  assert.match(tpmPublic ?? "", /The key is a storage key/u);
  await page.locator("section[aria-labelledby='input-title'] input[type='file']").setInputFiles(tpmFixture("quote.bin"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("attest");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const tpmAttest = await page.locator("pre.pd-json").textContent();
  assert.match(tpmAttest ?? "", /"type": "TPM_ST_ATTEST_QUOTE"/u);
  assert.match(tpmAttest ?? "", /"pcrs"/u);
  assert.match(tpmAttest ?? "", /the quote of the fixtures/u);
  await page.locator("section[aria-labelledby='input-title'] input[type='file']").setInputFiles(tpmFixture("pcr-read.bin"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("pcr");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const tpmPcr = await page.locator("pre.pd-json").textContent();
  assert.match(tpmPcr ?? "", /"registers"/u);
  assert.match(tpmPcr ?? "", /The chip answered with the values of the registers/u);

  console.log("Checking the pages of a database of SQLite and the log of the write-ahead…");
  await switchTool(page, origin, "sqlite");
  await page.locator("section[aria-labelledby='input-title'] input[type='file']").setInputFiles(sqliteFixture("app.db"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const sqliteDatabase = await page.locator("pre.pd-json").textContent();
  assert.match(sqliteDatabase ?? "", /"magic": "SQLite format 3"/u);
  assert.match(sqliteDatabase ?? "", /"pageSize": 4096/u);
  assert.match(sqliteDatabase ?? "", /"name": "authors"/u);
  assert.match(sqliteDatabase ?? "", /Ada Lovelace/u);
  assert.match(sqliteDatabase ?? "", /"type": "table interior"/u);
  await page.locator("section[aria-labelledby='input-title'] input[type='file']").setInputFiles(sqliteFixture("events.wal"));
  await page.getByText(/Base64 characters loaded/u).waitFor();
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("wal");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const sqliteWal = await page.locator("pre.pd-json").textContent();
  assert.match(sqliteWal ?? "", /"checksumValid": true/u);
  assert.match(sqliteWal ?? "", /"pageNumber": 1/u);

  console.log("Checking the token of VAPID and the body of a push message…");
  await switchTool(page, origin, "webpush");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const pushVapid = await page.locator("pre.pd-json").textContent();
  assert.match(pushVapid ?? "", /"audience": "https:\/\/push.example.net"/u);
  assert.match(pushVapid ?? "", /"alg": "ES256"/u);
  assert.match(pushVapid ?? "", /The signature of the token is correct/u);
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("payload");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const pushPayload = await page.locator("pre.pd-json").textContent();
  assert.match(pushPayload ?? "", /"plaintext": "When I grow up, I want to be a watermelon"/u);
  assert.match(pushPayload ?? "", /"recordSize": 4096/u);
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("encrypt");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const pushEncrypt = await page.locator("pre.pd-json").textContent();
  assert.match(pushEncrypt ?? "", /"salt": "DGv6ra1nlYgDCS1FRnbzlw"/u);

  console.log("Checking the recurrence of iCalendar and the change of the summer time…");
  await switchTool(page, origin, "icalendar");
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill(await readFile(icalendarFixture("calendar.ics"), "utf8"));
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const icalCalendar = await page.locator("pre.pd-json").textContent();
  assert.match(icalCalendar ?? "", /"wallClock": "1997-09-02T09:00:00"/u);
  assert.match(icalCalendar ?? "", /"offsetName": "-04:00"/u);
  assert.match(icalCalendar ?? "", /"offsetName": "-05:00"/u);
  assert.match(icalCalendar ?? "", /"1997-09-08T14:00:00"/u);
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill(
    [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//ProtocolDev//Toolbox//EN",
      "BEGIN:VEVENT",
      "UID:gap@example.org",
      "SUMMARY:The hole of the summer time",
      "DTSTART;TZID=Europe/Berlin:20240331T023000",
      "RRULE:FREQ=DAILY;COUNT=2",
      "END:VEVENT",
      "END:VCALENDAR"
    ].join("\r\n")
  );
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const icalGap = await page.locator("pre.pd-json").textContent();
  assert.match(icalGap ?? "", /"gap": true/u);
  assert.match(icalGap ?? "", /the clock jumps over it/u);
  await page.locator("section[aria-labelledby='input-title'] select").first().selectOption("rule");
  await page.locator("section[aria-labelledby='input-title'] textarea").first().fill("FREQ=WEEKLY;BYDAY=MO;COUNT=4");
  await page.getByRole("button", { name: "Run inspection" }).click();
  await page.getByText(/Inspection complete:/u).waitFor();
  const icalRule = await page.locator("pre.pd-json").textContent();
  assert.match(icalRule ?? "", /"wallClock": "2024-03-25T09:00:00"/u);
  assert.match(icalRule ?? "", /"offsetName": "\+01:00"/u);
  assert.match(icalRule ?? "", /"offsetName": "\+02:00"/u);

  console.log("Checking a direct tool link…");
  await page.goto(`${origin}/tools/ble/`);
  await page.getByRole("heading", { name: "BLE advertising payload, GATT & HCI snoop viewer" }).waitFor();
  assert.equal(new URL(page.url()).pathname, "/tools/ble/", "a tool page must load directly");

  assert.deepEqual(pageErrors, [], `browser raised errors: ${pageErrors.join("; ")}`);
  assert.deepEqual(externalRequests, [], "the local-only tools made an unexpected external request");
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "mobile workbench overflows horizontally");
  console.log("Local Chrome verified MCP linting, Protobuf schema decoding, DPoP generation, X.509 inspection, ML-KEM key generation, TLS JA3/JA4 calculation, Kerberos decoding, NTLM decoding, SSH certificate decoding, DKIM and ARC verification, SAML signature verification, the WebRTC SDP comparison, the STUN packet inspector, the QR payload decoder, the OTLP payload viewer, the DNS wire packet inspector with the DNSSEC chain of trust, the Parquet inspector with a file upload, the regular expression analyzer, the credential issuer and wallet simulator, the Bluetooth Low Energy inspector with the advertising payload, the log of the controller, and the trace of the protocol of the attribute, the passkey ceremony workbench with a live registration and authentication, the A2A agent card validator with the signature verification and the task lifecycle replay, the EMV chip card decoder, the SIP inspector with the messages of a call, the ladder diagram, the session description, and the packets of RTP, the OCI image inspector with the index, the manifest, the configuration, and a layer, the Terraform plan summarizer with the redaction of the secrets, the HL7 v2 inspector with the names of the fields and the codes of the standard, the redactor of FHIR, the Modbus inspector with the frame of the serial line, the builder of a frame, and the reader of the registers of a float, the inspector of the executables with a program of ELF, a program of PE, and a program of Mach-O, the inspector of the manifests of C2PA with the verification of the hash of the content, the inspector of the files of ISO base media with the brands and the tracks of a segment of DASH, the inspector of the messages of OCPP with a frame and a session of charging, the inspector of CAN with a frame of J1939, a database of a network, a reading of OBD-II, and a message of UDS, the inspector of the tables of Iceberg and of Delta Lake with the metadata of a table, the list of the manifests of a snapshot, and a commit of the log, the inspector of TPM 2.0 with the public area of a key, the attestation of a quote, and the values of the platform configuration registers, the debugger of the recurrence of iCalendar with the change of the summer time and the hole of the clock, the debugger of the push messages with the token of VAPID, the decryption of the body of the example of the RFC, and the encryption of a message, the viewer of the files of SQLite with the pages of a database, the rows of a table, and the frames of the log of the write-ahead, zero unexpected network requests, and mobile layout.");
} finally {
  await browser?.close();
  if (server.listening) {
    const closed = once(server, "close");
    server.close();
    await closed;
  }
}
