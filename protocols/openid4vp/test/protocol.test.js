import assert from "node:assert/strict";
import test from "node:test";
import { buildInvocation, buildWalletOptions, checkDcql, createRequest, inspectInput, inspectRequest, inspectResponse, MULTISIGNED_PROTOCOL, parseResponseInput, SIGNED_PROTOCOL, UNSIGNED_PROTOCOL } from "../src/protocol.js";

const mdoc = { id: "pid", format: "mso_mdoc", meta: { doctype_value: "eu.europa.ec.eudi.pid.1" }, claims: [{ id: "family_name", path: ["eu.europa.ec.eudi.pid.1", "family_name"] }] };
const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const jws = (request) => `${encode({ typ: "oauth-authz-req+jwt", alg: "ES256" })}.${encode(request)}.eA`;

test("builds a wallet request without mutating editable input and rejects nonce reuse", () => {
  const request = createRequest();
  request.dcql_query.credentials = [mdoc];
  request.client_metadata.vp_formats_supported.mso_mdoc = {};
  const signal = new AbortController().signal;
  assert.notEqual(request.nonce, createRequest().nonce);
  assert.deepEqual(buildWalletOptions(request, new Set(), signal), {
    digital: { requests: [{ protocol: UNSIGNED_PROTOCOL, data: request }] }, signal,
  });
  assert.throws(() => buildWalletOptions(request, new Set([request.nonce]), signal), /already used/u);
  assert.throws(() => buildWalletOptions({ ...request, client_id: "https://verifier.example" }, new Set(), signal), /Remove client_id/u);
  assert.throws(() => buildWalletOptions({ ...request, response_mode: "dc_api.jwt" }, new Set(), signal), /public encryption JWKS/u);
});

test("keeps outer parameters separate from the decoded Request Object", () => {
  const request = { ...createRequest(), client_id: "x509_san_dns:example.org", response_mode: "direct_post", response_uri: "https://example.org/response", dcql_query: { credentials: [mdoc] } };
  const input = `openid4vp://?${new URLSearchParams({ request: jws(request), client_id: "https://different.example" })}`;
  const parsed = inspectInput(input);
  assert.deepEqual(parsed.request, request);
  assert.equal(parsed.header.typ, "oauth-authz-req+jwt");
  assert.deepEqual(inspectRequest(parsed), []);
  assert.match(parsed.notes.join(" "), /outer client_id differs/u);
  assert.throws(() => inspectInput("openid4vp://?client_id=a&client_id=b"), /repeats/u);
  assert.equal(inspectInput('{"request_uri":"https://example.org/request"}').reference, true);
  assert.deepEqual(Object.keys(inspectInput("openid4vp://?__proto__=value").request), ["__proto__"]);
});

test("forwards a compact signed DC API request verbatim only on an allowed origin", () => {
  const origin = "https://openid4vp.protocoldev.org";
  const request = {
    ...createRequest(),
    client_id: "x509_san_dns:openid4vp.protocoldev.org",
    expected_origins: [origin],
    client_metadata: { vp_formats_supported: { mso_mdoc: {} } },
    dcql_query: { credentials: [mdoc] },
  };
  const compact = jws(request);
  const signal = new AbortController().signal;
  assert.deepEqual(buildInvocation(inspectInput(compact), new Set(), signal, origin), {
    digital: { requests: [{ protocol: SIGNED_PROTOCOL, data: { request: compact } }] }, signal,
  });
  assert.throws(() => buildInvocation(inspectInput(compact), new Set(), signal, "https://elsewhere.example"), /expected_origins/u);
  const unsafe = { ...request, client_metadata: { ...request.client_metadata, jwks: { keys: [{ kty: "EC", d: "private" }] } } };
  assert.throws(() => buildInvocation(inspectInput(jws(unsafe)), new Set(), signal, origin), /private or symmetric key/u);
  assert.throws(() => buildInvocation(inspectInput(JSON.stringify({ request: compact, client_id: "other" })), new Set(), signal, origin), /outer client_id differs/u);
});

test("preserves every multisigned Request Object signature and reads identities only from protected headers", () => {
  const origin = "https://openid4vp.protocoldev.org";
  const request = {
    ...createRequest(), expected_origins: [origin], client_metadata: { vp_formats_supported: { mso_mdoc: {} } },
    dcql_query: { credentials: [mdoc] },
  };
  const envelope = {
    payload: encode(request),
    signatures: ["first", "second"].map((id) => ({
      protected: encode({ typ: "oauth-authz-req+jwt", alg: "ES256", client_id: `x509_hash:${id}` }), signature: "eA",
    })),
  };
  const parsed = inspectInput(JSON.stringify({ request: envelope }));
  assert.deepEqual(parsed.protectedHeaders.map((header) => header.client_id), ["x509_hash:first", "x509_hash:second"]);
  assert.deepEqual(buildInvocation(parsed, new Set(), undefined, origin).digital.requests, [{ protocol: MULTISIGNED_PROTOCOL, data: { request: envelope } }]);
  const unsafe = { ...envelope, payload: encode({ ...request, client_id: "should-be-in-protected-header" }) };
  assert.throws(() => buildInvocation(inspectInput(JSON.stringify(unsafe)), new Set(), undefined, origin), /Remove client_id/u);
});

test("checks path shape, duplicate queries and DCQL set references", () => {
  const query = { credentials: [mdoc], credential_sets: [{ options: [["pid"]] }] };
  assert.deepEqual(checkDcql(query), []);
  assert.match(checkDcql({ ...query, credentials: [mdoc, mdoc] }).join(" "), /unique/u);
  assert.match(checkDcql({ ...query, credential_sets: [{ options: [["unknown"]] }] }).join(" "), /existing credential IDs/u);
  assert.match(checkDcql({ credentials: [{ ...mdoc, claims: [{ path: ["name"] }] }] }).join(" "), /namespace and claim name/u);
  assert.match(checkDcql({ credentials: [{ ...mdoc, claim_sets: [["unknown"]] }] }).join(" "), /existing claim IDs/u);
  assert.match(checkDcql({ credentials: [{ ...mdoc, meta: null }] }).join(" "), /meta must be an object/u);
});

test("reads real response transport shapes and reports structural limits", () => {
  const response = { vp_token: { pid: ["encoded-mdoc"] }, state: "session-state" };
  const form = new URLSearchParams({ vp_token: JSON.stringify(response.vp_token), state: response.state });
  const request = { dcql_query: { credentials: [mdoc] }, state: response.state };
  assert.deepEqual(parseResponseInput(form.toString()), response);
  assert.throws(() => parseResponseInput(form.toString() + "&state=other"), /repeats/u);
  assert.equal(inspectResponse(response, request).validShape, true);
  assert.match(inspectResponse(response, request).message, /still require verification/u);
  assert.match(inspectResponse({ ...response, state: "wrong" }, request).message, /state does not match/u);
  assert.match(inspectResponse({ ...response, vp_token: { pid: ["one", "two"] } }, request).message, /accepts one/u);
  assert.match(inspectResponse({ ...response, vp_token: { other: ["one"] } }, request).message, /unrequested/u);
  assert.match(inspectResponse({ response: "encrypted" }).message, /Encrypted response/u);
  assert.equal(inspectResponse({ vp_token: { vc: [{ type: "VerifiablePresentation" }] } }).validShape, true);
});
