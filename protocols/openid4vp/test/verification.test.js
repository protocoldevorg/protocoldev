import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { CompactEncrypt, SignJWT, exportJWK, generateKeyPair, importJWK } from "jose";
import { createRequest } from "../src/protocol.js";
import { applyEncryption, decryptWalletEnvelope, generateRecipient, verifyWalletPresentation } from "../src/verification.js";

test("generates a new nonce and public encryption key while the private key remains unexportable", async () => {
  const first = await generateRecipient();
  const request = createRequest();
  const next = applyEncryption(request, first, "A256GCM");
  assert.equal(next.response_mode, "dc_api.jwt");
  assert.notEqual(next.nonce, request.nonce);
  assert.deepEqual(next.client_metadata.jwks.keys, [first.jwk]);
  assert.equal(Object.hasOwn(first.jwk, "d"), false);
  await assert.rejects(() => crypto.subtle.exportKey("jwk", first.key));
  const second = await generateRecipient();
  const refreshed = applyEncryption(next, { ...second, replaces: first.jwk.kid }, "A128GCM");
  assert.deepEqual(refreshed.client_metadata.jwks.keys, [second.jwk]);
});

test("opens an authentic JWE only with the request's matching public key and agreed method", async () => {
  const recipient = await generateRecipient();
  const request = applyEncryption(createRequest(), recipient, "A128GCM");
  const key = await importJWK(recipient.jwk, "ECDH-ES");
  const envelope = { vp_token: { pid: ["credential"] } };
  const ciphertext = await new CompactEncrypt(new TextEncoder().encode(JSON.stringify(envelope)))
    .setProtectedHeader({ alg: "ECDH-ES", enc: "A128GCM", kid: recipient.jwk.kid }).encrypt(key);
  assert.deepEqual((await decryptWalletEnvelope({ response: ciphertext }, request, recipient)).envelope, envelope);
  await assert.rejects(() => decryptWalletEnvelope({ response: ciphertext }, request), /test decryption key/u);
  await assert.rejects(() => decryptWalletEnvelope({ response: ciphertext, vp_token: {} }, request, recipient), /only the response field/u);
  const wrongMethod = { ...request, client_metadata: { ...request.client_metadata, encrypted_response_enc_values_supported: ["A256GCM"] } };
  await assert.rejects(() => decryptWalletEnvelope({ response: ciphertext }, wrongMethod, recipient), /allowed ECDH-ES/u);
  const parts = ciphertext.split(".");
  parts[3] = (parts[3][0] === "A" ? "B" : "A") + parts[3].slice(1);
  await assert.rejects(() => decryptWalletEnvelope({ response: parts.join(".") }, request, recipient), /Failed to decrypt/u);
});

test("rejects missing or private issuer trust before attempting to verify a presentation", async () => {
  const request = createRequest();
  request.dcql_query.credentials = [{ id: "pid", format: "dc+sd-jwt", meta: { vct_values: ["urn:test"] } }];
  const input = { parsed: { request }, response: { vp_token: { pid: ["presentation"] } }, origin: "https://example.org", protocol: "openid4vp-v1-unsigned" };
  await assert.rejects(() => verifyWalletPresentation({ ...input, rawTrust: "{}" }), /independently obtained/u);
  await assert.rejects(() => verifyWalletPresentation({ ...input, rawTrust: '{"pid":{"jwks":[{"kty":"EC","d":"secret"}]}}' }), /public JWK/u);
});

test("verifies SD-JWT disclosures and binds every presentation to the request's origin and nonce", async () => {
  const origin = "https://verifier.example.org";
  const issuer = await generateKeyPair("ES256");
  const holder = await generateKeyPair("ES256");
  const issuerJwk = { ...await exportJWK(issuer.publicKey), kid: "issuer-key" };
  const holderJwk = await exportJWK(holder.publicKey);
  const request = createRequest();
  const query = { id: "age", format: "dc+sd-jwt", meta: { vct_values: ["urn:test:age"] }, claims: [{ path: ["age_over_18"], values: [true] }] };
  request.dcql_query.credentials = [query, { ...query, id: "alternative" }];
  request.dcql_query.credential_sets = [{ options: [["age"], ["alternative"]] }];
  const digest = (value) => createHash("sha256").update(value).digest("base64url");
  const disclosure = Buffer.from(JSON.stringify(["test-disclosure-salt", "age_over_18", true])).toString("base64url");
  const signed = await new SignJWT({ vct: "urn:test:age", _sd: [digest(disclosure)], _sd_alg: "sha-256", cnf: { jwk: holderJwk } })
    .setProtectedHeader({ alg: "ES256", typ: "dc+sd-jwt", kid: issuerJwk.kid })
    .setIssuer("https://issuer.example.org").setIssuedAt().setExpirationTime("10m").sign(issuer.privateKey);
  const presented = `${signed}~${disclosure}~`;
  const proof = await new SignJWT({ nonce: request.nonce, sd_hash: digest(presented) })
    .setProtectedHeader({ alg: "ES256", typ: "kb+jwt" }).setIssuedAt().setAudience(`origin:${origin}`).sign(holder.privateKey);
  const input = {
    parsed: { request }, origin, protocol: "openid4vp-v1-unsigned",
    rawTrust: JSON.stringify({ age: { jwks: [issuerJwk] } }),
    response: { vp_token: { age: [presented + proof] } },
  };
  const good = await verifyWalletPresentation(input);
  assert.equal(good.valid, true, JSON.stringify(good));
  assert.equal((await verifyWalletPresentation({ ...input, origin: "https://different.example.org" })).valid, false);
  assert.equal((await verifyWalletPresentation({ ...input, parsed: { request: { ...request, nonce: createRequest().nonce } } })).valid, false);
  const tampered = Buffer.from(JSON.stringify(["test-disclosure-salt", "age_over_18", false])).toString("base64url");
  assert.equal((await verifyWalletPresentation({ ...input, response: { vp_token: { age: [`${signed}~${tampered}~${proof}`] } } })).valid, false);
});

test("does not report verified proofs for unvalidated transaction data bindings", async () => {
  await assert.rejects(verifyWalletPresentation({
    parsed: { request: { ...createRequest(), transaction_data: ["eyJ0eXBlIjoicGF5bWVudCJ9"] } },
    response: {},
  }), /cannot verify transaction_data bindings/u);
});
