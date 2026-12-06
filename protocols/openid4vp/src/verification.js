import { StaticTrustStore, buildOpenID4VPDCAPIHandoverSessionTranscript, buildOpenID4VPHandoverSessionTranscript, decryptAuthorizationResponse, verifyAuthorizationResponse } from "@openeudi/openid4vp";
import { decodeProtectedHeader, importJWK } from "jose";
import { UNSIGNED_PROTOCOL, checkDcql, freshNonce, inspectRequest, inspectResponse, parseObject, walletProtocol } from "./protocol.js";

const FORMAT_SUPPORT = new Set(["mso_mdoc", "dc+sd-jwt"]);
const PRIVATE_JWK_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
const ENCRYPTION_METHODS = new Set(["A128GCM", "A256GCM"]);
const DC_MODES = new Set(["dc_api", "dc_api.jwt"]);
const DIRECT_MODES = new Set(["direct_post", "direct_post.jwt"]);

const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const hasPrivateMaterial = (jwk) => PRIVATE_JWK_MEMBERS.some((field) => Object.hasOwn(jwk, field));
const blockedFetch = async () => { throw new Error("Remote trust or credential requests are disabled in this workbench."); };

export async function generateRecipient() {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const exported = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const { kty, crv, x, y } = exported;
  const jwk = { kty, crv, x, y, kid: freshNonce(), use: "enc", alg: "ECDH-ES" };
  return { jwk, key: pair.privateKey };
}

export function applyEncryption(request, recipient, method) {
  if (!ENCRYPTION_METHODS.has(method)) throw new Error("Choose A128GCM or A256GCM for response encryption.");
  const metadata = request.client_metadata ?? {};
  if (!isObject(metadata)) throw new Error("Fix client_metadata before adding a response encryption key.");
  const jwks = metadata.jwks ?? {};
  const keys = jwks.keys ?? [];
  if (!isObject(jwks) || !Array.isArray(keys) || keys.some((key) => !isObject(key))) {
    throw new Error("Fix client_metadata.jwks.keys before adding a response encryption key.");
  }
  // A generated key is for this request only. Keep other explicitly entered keys.
  return {
    ...request,
    nonce: freshNonce(),
    response_mode: DIRECT_MODES.has(request.response_mode) ? "direct_post.jwt" : "dc_api.jwt",
    client_metadata: {
      ...metadata, encrypted_response_enc_values_supported: [method],
      jwks: { ...jwks, keys: [...keys.filter((key) => recipient.replaces === undefined || key.kid !== recipient.replaces), recipient.jwk] },
    },
  };
}

function decodeCertificate(pemOrDer) {
  if (typeof pemOrDer !== "string") throw new Error("Enter certificates as PEM strings or base64-encoded DER strings.");
  const base64 = pemOrDer.trim().replace(/^-----BEGIN CERTIFICATE-----\s*([\s\S]+?)\s*-----END CERTIFICATE-----$/u, "$1").replace(/\s/gu, "");
  if (!base64 || !/^[A-Za-z0-9+/]+={0,2}$/u.test(base64)) throw new Error("Enter a valid PEM certificate or base64-encoded DER certificate.");
  return Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));
}

function buildIssuerTrust(raw, query) {
  const input = parseObject(raw, "Issuer trust");
  const formats = new Map(query.credentials.map(({ id, format }) => [id, format]));
  const entries = Object.entries(input);
  if (!entries.length) throw new Error("Supply at least one independently obtained issuer trust entry.");
  return Object.fromEntries(entries.map(([id, entry]) => {
    if (!formats.has(id)) throw new Error(`Issuer trust references an unknown credential query: ${id}.`);
    if (!isObject(entry) || Object.keys(entry).some((key) => !["certificates", "jwks"].includes(key))) {
      throw new Error(`Issuer trust for ${id} accepts certificates and jwks arrays.`);
    }
    const { certificates = [], jwks = [] } = entry;
    if (!Array.isArray(certificates) || !Array.isArray(jwks) || (!certificates.length && !jwks.length)) {
      throw new Error(`Supply at least one issuer certificate or public JWK for ${id}.`);
    }
    if (formats.get(id) === "mso_mdoc" && !certificates.length) throw new Error(`The mdoc query ${id} needs issuer certificates.`);
    if (jwks.some((jwk) => !isObject(jwk) || !["EC", "RSA", "OKP"].includes(jwk.kty) || hasPrivateMaterial(jwk))) {
      throw new Error("Issuer trust accepts only asymmetric public JWKs.");
    }
    return [id, {
      ...(certificates.length ? { trustStore: new StaticTrustStore(certificates.map(decodeCertificate)) } : {}),
      ...(jwks.length ? { trustedIssuerJwks: jwks } : {}),
      statusPolicy: "skip",
      revocationPolicy: "skip",
    }];
  }));
}

function samePublicCoordinates(key, jwk) {
  return isObject(key) && key.kty === "EC" && key.kty === jwk.kty &&
    typeof key.x === "string" && typeof key.y === "string" &&
    key.crv === jwk.crv && key.x === jwk.x && key.y === jwk.y;
}

function checkOrigin(input) {
  const url = new URL(input);
  const loopback = ["127.0.0.1", "[::1]", "localhost"].includes(url.hostname);
  if (url.origin !== input || !(url.protocol === "https:" || (loopback && url.protocol === "http:"))) {
    throw new Error("Use the verifier's exact HTTPS origin without a path or trailing slash. HTTP is accepted for loopback testing.");
  }
}

async function responseKey(ciphertext, request, recipient, privateJwk) {
  const header = decodeProtectedHeader(ciphertext);
  const acceptedMethods = request.client_metadata?.encrypted_response_enc_values_supported ?? ["A128GCM"];
  if (header.alg !== "ECDH-ES" || !ENCRYPTION_METHODS.has(header.enc) || !Array.isArray(acceptedMethods) || !acceptedMethods.includes(header.enc)) {
    throw new Error("Encrypted response does not use an allowed ECDH-ES algorithm and content encryption method.");
  }
  const keys = request.client_metadata?.jwks?.keys;
  if (!Array.isArray(keys)) throw new Error("The Request Object does not contain its public encryption JWKS.");
  const encryptionKeys = keys.filter((key) => isObject(key) && key.alg === header.alg && (key.use === undefined || key.use === "enc"));
  const candidates = header.kid === undefined ? encryptionKeys : encryptionKeys.filter((key) => key.kid === header.kid);
  if (candidates.length !== 1 || hasPrivateMaterial(candidates[0])) throw new Error("The JWE must identify exactly one public encryption key from the request.");
  const [jwk] = candidates;
  if (recipient && jwk.kid === recipient.jwk.kid && samePublicCoordinates(jwk, recipient.jwk)) return { key: recipient.key, jwk };
  if (!privateJwk) throw new Error("Supply a test decryption key or use the ephemeral key generated for this request.");
  const supplied = typeof privateJwk === "string" ? parseObject(privateJwk, "Test decryption JWK") : privateJwk;
  if (!samePublicCoordinates(jwk, supplied) || typeof supplied.d !== "string") throw new Error("The decryption JWK must be the private EC key matching the request's public encryption key.");
  const key = await importJWK(supplied, "ECDH-ES");
  return { key, jwk };
}

export async function decryptWalletEnvelope(response, request, recipient, privateJwk) {
  const { response: ciphertext } = response;
  if (typeof ciphertext !== "string") throw new Error("Provide a wallet response with an encrypted response field.");
  if (Object.keys(response).length !== 1) throw new Error("An encrypted wallet response must contain only the response field.");
  const { key, jwk } = await responseKey(ciphertext, request, recipient, privateJwk);
  const envelope = await decryptAuthorizationResponse(ciphertext, key);
  if (!isObject(envelope)) throw new Error("The decrypted response must be a JSON object.");
  return { envelope, key, jwk };
}

export async function verifyWalletPresentation({ parsed, response, protocol, origin, rawTrust, recipient, privateJwk }) {
  const { request } = parsed;
  if (Object.hasOwn(request, "transaction_data")) throw new Error("This workbench cannot verify transaction_data bindings.");
  const dcApi = DC_MODES.has(request.response_mode);
  if (parsed.reference || (!dcApi && !DIRECT_MODES.has(request.response_mode))) throw new Error("Use an inline dc_api, dc_api.jwt, direct_post, or direct_post.jwt request for proof verification.");
  const errors = inspectRequest(parsed);
  if (!request.dcql_query) errors.push(...checkDcql(request.dcql_query));
  if (errors.length) throw new Error(errors.join("\n"));
  const encrypted = request.response_mode.endsWith(".jwt");
  const opened = encrypted ? await decryptWalletEnvelope(response, request, recipient, privateJwk) : { envelope: response };
  const shape = inspectResponse(opened.envelope, request);
  if (!shape.validShape) throw new Error(shape.message);
  const queries = new Map(request.dcql_query.credentials.map((query) => [query.id, query]));
  const presentations = Object.entries(opened.envelope.vp_token);
  const perCredential = buildIssuerTrust(rawTrust, request.dcql_query);
  for (const [id] of presentations) {
    if (!FORMAT_SUPPORT.has(queries.get(id)?.format)) throw new Error(`Proof verification for query ${id} requires ISO mdoc or SD-JWT VC.`);
    if (!Object.hasOwn(perCredential, id)) throw new Error(`Supply issuer trust for the presented query ${id}.`);
  }
  const options = {
    nonce: request.nonce, perCredential, fetcher: blockedFetch,
    statusPolicy: "skip", revocationPolicy: "skip",
  };
  if (dcApi) {
    checkOrigin(origin);
    if (protocol !== walletProtocol(parsed)) throw new Error("The response protocol does not match the request's signature transport.");
    if (protocol !== UNSIGNED_PROTOCOL && !(Array.isArray(request.expected_origins) && request.expected_origins.includes(origin))) throw new Error("The signed request does not allow the verifier origin supplied for this capture.");
  }
  let transcript;
  if (presentations.some(([id]) => queries.get(id)?.format === "mso_mdoc")) {
    const common = { nonce: request.nonce, verifierEncryptionJwk: opened.jwk };
    transcript = dcApi
      ? await buildOpenID4VPDCAPIHandoverSessionTranscript({ ...common, origin })
      : await buildOpenID4VPHandoverSessionTranscript({ ...common, clientId: request.client_id, responseUri: request.response_uri });
  }
  // The verifier library verifies one presentation at a time. The complete envelope
  // was checked above for requested IDs, cardinality, required credential sets, and state.
  const results = [];
  for (const [id, entries] of presentations) {
    const query = queries.get(id);
    for (const entry of entries) {
      const result = await verifyAuthorizationResponse({ vp_token: { [id]: [entry] } }, { credentials: [query] }, {
        ...options,
        perCredential: { [id]: perCredential[id] },
        audience: dcApi ? `origin:${origin}` : request.client_id,
        requireKeyBinding: query.require_cryptographic_holder_binding !== false,
        mdocSessionTranscript: transcript,
      });
      results.push({
        id,
        format: query.format,
        valid: result.valid,
        failure: result.parsed.error,
        findings: result.match?.unmatched ?? [],
        matched: result.valid ? result.match?.matches : [],
      });
    }
  }
  return { valid: results.every((result) => result.valid), presentations: results };
}
