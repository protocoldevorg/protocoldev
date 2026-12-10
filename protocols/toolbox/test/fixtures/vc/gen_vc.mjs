// Builds the fixtures of the OpenID4VCI and OpenID4VP simulator.
//
// The DPoP proof is signed by the oauth4webapi package (MIT), the reference
// implementation of OAuth 2.0 of panva. The SD-JWT is built with the
// simulator and checked with the SdJwtParser of the @openeudi/openid4vp
// package (Apache-2.0), so an independent implementation confirms the
// digests of the disclosures, the hash of the presentation, and the binding
// of the key.
//
// Run the script in the repository:
//
//   node protocols/toolbox/test/fixtures/vc/gen_vc.mjs

import { writeFile, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import * as oauth from "oauth4webapi";
import { SdJwtParser } from "@openeudi/openid4vp";
import { createSdJwt, selectSdJwtDisclosures } from "../../../src/engines/vc.ts";

const directory = fileURLToPath(new URL("./", import.meta.url));

const issuer = "https://issuer.example.com";
const tokenEndpoint = `${issuer}/token`;

// The DPoP proof of the token request, signed by the reference library.
const walletKeys = await generateKeyPair("ES256", { extractable: true });
const handle = oauth.DPoP({ [oauth.clockSkew]: 0 }, walletKeys);
const headers = new Headers();
await handle.addProof(new URL(tokenEndpoint), headers, "POST");
const dpopProof = headers.get("dpop");
const dpopJkt = await handle.calculateThumbprint();

// The SD-JWT VC of the issuer with a holder binding.
const issuerKeys = await generateKeyPair("ES256", { extractable: true });
const holderKeys = await generateKeyPair("ES256", { extractable: true });
const issuerJwk = await exportJWK(issuerKeys.publicKey);
const holderJwk = await exportJWK(holderKeys.publicKey);
const now = Math.floor(Date.now() / 1000);
const claims = {
  iss: issuer,
  sub: "did:example:3f2a1b",
  nbf: now - 60,
  exp: now + 86_400,
  iat: now,
  vct: "UniversityDegree",
  given_name: "Ada",
  family_name: "Lovelace",
  degree: "BSc Computer Science",
  cnf: { jwk: holderJwk }
};
const { token: sdJwt } = await createSdJwt(claims, issuerKeys.privateKey, {
  disclosable: ["given_name", "family_name", "degree"],
  alwaysDisclosable: ["vct"],
  salt: "c2FsdHNhbHRzYWx0c2FsdA"
});

// The presentation of the wallet with the key binding token.
const nonce = "n-0S6_WzA2Mj";
const audience = "https://verifier.example";
const selected = await selectSdJwtDisclosures(sdJwt, ["given_name", "degree"]);
const parts = selected.token.split("~");
const disclosurePart = parts.slice(1).join("~");
const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${parts[0]}~${disclosurePart}~`));
const sdHash = Buffer.from(new Uint8Array(digest)).toString("base64url");
const keyBinding = await new SignJWT({ iat: now, nonce, sd_hash: sdHash, aud: audience })
  .setProtectedHeader({ alg: "ES256", typ: "kb+jwt" })
  .sign(holderKeys.privateKey);
const presentation = `${selected.token}~${keyBinding}`;

// The independent check with the parser of the reference library.
const parser = new SdJwtParser();
const parsed = await parser.parse(presentation, {
  trustedIssuerJwks: [issuerJwk],
  nonce,
  audience
});

const fixtures = {
  issuer,
  tokenEndpoint,
  dpop: {
    description: "The DPoP proof of a token request, signed by oauth4webapi.",
    proof: dpopProof,
    jkt: dpopJkt,
    method: "POST",
    url: tokenEndpoint
  },
  sdJwt: {
    description: "An SD-JWT VC of the issuer with a holder binding and three selectively disclosable claims.",
    credential: sdJwt,
    issuerJwk,
    holderJwk,
    holderPrivateJwk: await exportJWK(holderKeys.privateKey),
    disclosed: ["given_name", "degree"],
    nonce,
    audience
  },
  presentation: {
    description: "The presentation of the wallet with the key binding token of the holder.",
    token: presentation,
    nonce,
    audience,
    disclosed: selected.disclosed
  },
  expectations: {
    sdJwtAcceptedByReferenceParser: parsed.valid,
    sdJwtError: parsed.error,
    sdJwtClaims: parsed.claims,
    dpopHeaderType: "dpop+jwt",
    dpopIssuedAt: JSON.parse(Buffer.from(dpopProof.split(".")[1], "base64url").toString("utf8")).iat,
    dpopMethod: "POST",
    dpopUrl: tokenEndpoint
  }
};

await mkdir(directory, { recursive: true });
await writeFile(`${directory}fixtures.json`, `${JSON.stringify(fixtures, null, 2)}\n`);
console.log(`fixtures.json written`);
console.log(`the reference parser accepts the presentation: ${parsed.valid}`);
if (parsed.error) console.log(`the error of the parser: ${parsed.error}`);
