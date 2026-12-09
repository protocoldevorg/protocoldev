// Captures a real WebAuthn ceremony for the fixtures of the workbench.
//
// The script drives a Chromium instance with the virtual authenticator of the
// DevTools protocol, so the ceremony is a genuine one that the browser and
// the authenticator perform. The captured values are the output of a real
// implementation, not a hand written blob.
//
// Run the script from the root of the repository:
//
//   npm run build --workspace=@protocoldev/toolbox
//   node protocols/toolbox/test/fixtures/webauthn/gen_webauthn.mjs

import { chromium } from "playwright-core";
import { createServer } from "node:http";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { once } from "node:events";

const root = resolve(fileURLToPath(new URL("../../../dist/", import.meta.url)));
const fixtureDirectory = fileURLToPath(new URL("./", import.meta.url));
const contentTypes = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2"
};

const server = createServer(async (request, response) => {
  const url = new URL(request.url ?? "/", "http://127.0.0.1");
  const pathname = decodeURIComponent(url.pathname === "/" ? "/index.html" : url.pathname);
  const file = resolve(root, `.${pathname}`);
  if (file !== root && !file.startsWith(`${root}${sep}`)) {
    response.writeHead(403).end();
    return;
  }
  let body;
  try {
    body = await readFile(file);
  } catch {
    response.writeHead(404).end();
    return;
  }
  response.writeHead(200, { "content-type": contentTypes[file.slice(file.lastIndexOf("."))] ?? "application/octet-stream" });
  response.end(body);
});
server.listen(0, "localhost");
await once(server, "listening");
const origin = `http://localhost:${server.address().port}`;

const browser = await chromium.launch({ channel: "chrome" });
const context = await browser.newContext({ baseURL: origin });
const page = await context.newPage();
const devtools = await context.newCDPSession(page);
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
await page.goto(origin, { waitUntil: "domcontentloaded" });

const rpId = "localhost";
const captured = await page.evaluate(async (relyingParty) => {
  function toBase64Url(bytes) {
    let binary = "";
    for (const value of new Uint8Array(bytes)) binary += String.fromCharCode(value);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const userId = crypto.getRandomValues(new Uint8Array(16));
  const creation = await navigator.credentials.create({
    publicKey: {
      rp: { id: relyingParty, name: "ProtocolDev Fixture" },
      user: { id: userId, name: "developer", displayName: "Developer" },
      challenge,
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -257 },
        { type: "public-key", alg: -8 }
      ],
      timeout: 60_000,
      attestation: "none",
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" }
    }
  });
  const registration = {
    type: "webauthn.create",
    rpId: relyingParty,
    origin: location.origin,
    challenge: toBase64Url(challenge),
    response: {
      id: creation.id,
      rawId: toBase64Url(creation.rawId),
      clientDataJSON: toBase64Url(creation.response.clientDataJSON),
      attestationObject: toBase64Url(creation.response.attestationObject),
      transports: typeof creation.response.getTransports === "function" ? creation.response.getTransports() : []
    }
  };

  const assertionChallenge = crypto.getRandomValues(new Uint8Array(32));
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: assertionChallenge,
      timeout: 60_000,
      rpId: relyingParty,
      userVerification: "required",
      allowCredentials: [{ type: "public-key", id: creation.rawId }]
    }
  });
  const authentication = {
    type: "webauthn.get",
    rpId: relyingParty,
    origin: location.origin,
    challenge: toBase64Url(assertionChallenge),
    response: {
      id: assertion.id,
      rawId: toBase64Url(assertion.rawId),
      clientDataJSON: toBase64Url(assertion.response.clientDataJSON),
      authenticatorData: toBase64Url(assertion.response.authenticatorData),
      signature: toBase64Url(assertion.response.signature),
      userHandle: assertion.response.userHandle ? toBase64Url(assertion.response.userHandle) : ""
    }
  };

  return { registration, authentication };
}, rpId);

await mkdir(fixtureDirectory, { recursive: true });
await writeFile(resolve(fixtureDirectory, "ceremonies.json"), `${JSON.stringify(captured, null, 2)}\n`);
console.log("the ceremony of the registration was captured");
console.log("the ceremony of the authentication was captured");

await browser.close();
server.close();
