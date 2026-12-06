export const UNSIGNED_PROTOCOL = "openid4vp-v1-unsigned";
export const SIGNED_PROTOCOL = "openid4vp-v1-signed";
export const MULTISIGNED_PROTOCOL = "openid4vp-v1-multisigned";
export const DC_PROTOCOLS = [UNSIGNED_PROTOCOL, SIGNED_PROTOCOL, MULTISIGNED_PROTOCOL];
export const FORMATS = {
  mso_mdoc: "ISO mdoc",
  "dc+sd-jwt": "SD-JWT VC",
  jwt_vc_json: "W3C JWT VC",
  ldp_vc: "W3C Data Integrity VC",
};
export const DOCUMENT_TYPES = {
  "org.iso.18013.5.1.mDL": "Mobile driver's license",
  "org.iso.23220.photoid.1": "ISO Photo ID",
  "com.google.wallet.idcard.1": "Google Wallet ID pass",
};
export const MDL_NAMESPACE = "org.iso.18013.5.1";
export const MDL_CLAIMS = ["age_over_18", "age_over_21", "given_name", "family_name", "birth_date", "issuing_country", "document_number", "portrait"];

const QUERY_ID = /^[A-Za-z0-9_-]+$/u;
const NONCE = /^[A-Za-z0-9._~-]+$/u;
const COMPACT_JWS = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u;
const BASE64URL = /^[A-Za-z0-9_-]+$/u;
const JSON_PARAMETERS = new Set(["dcql_query", "client_metadata", "presentation_definition", "transaction_data", "verifier_info"]);
const MAX_INPUT = 512_000;

const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const nonempty = (value) => typeof value === "string" && value.trim().length > 0;
const list = (value, predicate) => Array.isArray(value) && value.length > 0 && value.every(predicate);
const validId = (value) => typeof value === "string" && QUERY_ID.test(value);

export function freshNonce() {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_");
}

export function createRequest() {
  return {
    response_type: "vp_token",
    response_mode: "dc_api",
    nonce: freshNonce(),
    client_metadata: { vp_formats_supported: {} },
    dcql_query: { credentials: [] },
  };
}

export function parseObject(raw, label) {
  if (raw.length > MAX_INPUT) throw new Error(`${label} exceeds the 512,000 character limit.`);
  const value = JSON.parse(raw);
  if (!object(value)) throw new Error(`${label} must be a JSON object.`);
  return value;
}

function decodeRequestPart(segment, label) {
  try {
    if (typeof segment !== "string" || !BASE64URL.test(segment)) throw new Error();
    const binary = atob(segment.replaceAll("-", "+").replaceAll("_", "/"));
    const json = new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(binary, (character) => character.charCodeAt(0)));
    return parseObject(json, label);
  } catch {
    throw new Error(`Request Object ${label} must be base64url encoded UTF-8 JSON.`);
  }
}

function requestObject(token) {
  if (!COMPACT_JWS.test(token)) throw new Error("Expected a compact signed Request Object with three base64url segments.");
  const [protectedHeader, payload] = token.split(".");
  const header = decodeRequestPart(protectedHeader, "header");
  return {
    source: "Decoded Request Object",
    compact: token,
    header,
    request: decodeRequestPart(payload, "payload"),
    notes: [
      "The Request Object signature and verifier identity require separate verification.",
      ...(header.typ === "oauth-authz-req+jwt" ? [] : ["The Request Object typ should be oauth-authz-req+jwt."]),
    ],
  };
}

function multisignedObject(token) {
  if (!Array.isArray(token.signatures) || !token.signatures.length || token.signatures.length > 32) {
    throw new Error("A multisigned Request Object needs between 1 and 32 signature entries in this workbench.");
  }
  const protectedHeaders = token.signatures.map((entry, index) => {
    if (!object(entry) || typeof entry.signature !== "string" || !BASE64URL.test(entry.signature)) throw new Error(`Missing a base64url signature at signatures[${index}].`);
    return decodeRequestPart(entry.protected, `protected header ${index + 1}`);
  });
  return {
    source: "Decoded multisigned Request Object", multisigned: token, protectedHeaders,
    request: decodeRequestPart(token.payload, "payload"),
    notes: ["The Request Object signatures and verifier identities require separate verification."],
  };
}

function inspectParameters(request, source) {
  if (Object.hasOwn(request, "request") && Object.hasOwn(request, "request_uri")) {
    throw new Error("Use one Request Object transport. This input includes both request and request_uri.");
  }
  if (Object.hasOwn(request, "request")) {
    if (object(request.request)) return { ...multisignedObject(request.request), outer: request };
    if (typeof request.request !== "string") throw new Error("The request parameter must be a signed Request Object.");
    const decoded = requestObject(request.request);
    if (Object.hasOwn(request, "client_id") && request.client_id !== decoded.request.client_id) {
      decoded.notes.push("The outer client_id differs from the Request Object client_id.");
    }
    return { ...decoded, outer: request };
  }
  if (Object.hasOwn(request, "payload") && Object.hasOwn(request, "signatures")) return multisignedObject(request);
  if (Object.hasOwn(request, "request_uri")) {
    return {
      source, request, reference: true,
      notes: ["This request carries a reference. Retrieve the Request Object through your verifier or wallet and paste the JWT here to inspect its parameters."],
    };
  }
  return { source, request, notes: [] };
}

export function inspectInput(raw) {
  const input = raw.trim();
  if (!input) throw new Error("Enter JSON, an authorization URI, or a compact Request Object.");
  if (input.length > MAX_INPUT) throw new Error("Request input exceeds the 512,000 character limit.");
  if (input.startsWith("{") || input.startsWith("[")) return inspectParameters(parseObject(input, "Request"), "JSON authorization request");
  if (COMPACT_JWS.test(input)) return requestObject(input);
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new Error("Enter JSON, an authorization URI, or a compact Request Object.");
  }
  if (!url.search || url.username || url.password || url.hash) throw new Error("Enter an authorization URI with query parameters and without credentials or a fragment.");
  const entries = new Map();
  for (const [key, value] of url.searchParams) {
    if (entries.has(key)) throw new Error(`Authorization URI repeats ${key}.`);
    entries.set(key, JSON_PARAMETERS.has(key) ? JSON.parse(value) : value);
  }
  return inspectParameters(Object.fromEntries(entries), "Authorization URI");
}

function inspectReferences(groups, knownIds) {
  return list(groups, (group) => list(group, (id) => validId(id) && knownIds.has(id)));
}

function inspectClaims(query, at, errors) {
  const claimIds = new Set();
  const claimPaths = new Set();
  if (query.claims !== undefined && !list(query.claims, object)) {
    errors.push(`${at}.claims must be a nonempty array of claim query objects.`);
  } else {
    for (const [index, claim] of (query.claims ?? []).entries()) {
      const path = `${at}.claims[${index}]`;
      const validPath = query.format === "mso_mdoc"
        ? Array.isArray(claim.path) && claim.path.length === 2 && claim.path.every(nonempty)
        : list(claim.path, (part) => typeof part === "string" || part === null || (Number.isSafeInteger(part) && part >= 0));
      if (!validPath) errors.push(`${path}.path must be ${query.format === "mso_mdoc" ? "a namespace and claim name" : "a nonempty JSON array of names, nonnegative array indices, or null wildcards"}.`);
      else {
        const key = JSON.stringify(claim.path);
        if (claimPaths.has(key)) errors.push(`${path}.path repeats a requested claim.`);
        claimPaths.add(key);
      }
      if (claim.id !== undefined) {
        if (!validId(claim.id) || claimIds.has(claim.id)) errors.push(`${path}.id must be valid and unique within the credential query.`);
        else claimIds.add(claim.id);
      }
      if (claim.values !== undefined && !list(claim.values, (value) => typeof value === "string" || typeof value === "boolean" || Number.isInteger(value))) {
        errors.push(`${path}.values must be a nonempty array of strings, integers, or booleans.`);
      }
    }
  }
  if (query.claim_sets !== undefined && !inspectReferences(query.claim_sets, claimIds)) {
    errors.push(`${at}.claim_sets must contain nonempty groups of existing claim IDs.`);
  }
}

export function checkDcql(dcql) {
  const errors = [];
  if (!object(dcql) || !list(dcql.credentials, object)) return ["dcql_query.credentials must be a nonempty array of credential query objects."];
  const ids = new Set();
  for (const [index, query] of dcql.credentials.entries()) {
    const at = `dcql_query.credentials[${index}]`;
    if (!validId(query.id) || ids.has(query.id)) errors.push(`${at}.id must be unique and use letters, numbers, hyphens, or underscores.`);
    else ids.add(query.id);
    if (!nonempty(query.format)) errors.push(`${at}.format must be a nonempty string.`);
    if (!object(query.meta)) errors.push(`${at}.meta must be an object. Use {} when the format permits unconstrained metadata.`);
    if (query.format === "mso_mdoc" && !nonempty(query.meta?.doctype_value)) errors.push(`${at}.meta.doctype_value is required for mso_mdoc.`);
    if (query.format === "dc+sd-jwt" && !list(query.meta?.vct_values, nonempty)) errors.push(`${at}.meta.vct_values must list the accepted SD-JWT VC types.`);
    for (const flag of ["multiple", "require_cryptographic_holder_binding"]) {
      if (query[flag] !== undefined && typeof query[flag] !== "boolean") errors.push(`${at}.${flag} must be a boolean.`);
    }
    if (query.trusted_authorities !== undefined && !list(query.trusted_authorities, (authority) => object(authority) && nonempty(authority.type) && list(authority.values, nonempty))) {
      errors.push(`${at}.trusted_authorities must list objects with a type and nonempty values array.`);
    }
    inspectClaims(query, at, errors);
  }
  if (dcql.credential_sets !== undefined && !list(dcql.credential_sets, (set) => object(set) && inspectReferences(set.options, ids) && (set.required === undefined || typeof set.required === "boolean"))) {
    errors.push("dcql_query.credential_sets must use groups of existing credential IDs and a boolean required flag when present.");
  }
  return errors;
}

export function inspectRequest({ request, header, reference }) {
  if (reference) {
    try {
      const url = new URL(request.request_uri);
      if (url.protocol !== "https:" || url.username || url.password || url.hash) throw new Error();
      if (request.request_uri_method !== undefined && !["get", "post"].includes(request.request_uri_method)) return ["request_uri_method must be get or post."];
      return [];
    } catch {
      return ["request_uri must be an absolute HTTPS URL without embedded credentials or a fragment."];
    }
  }
  const errors = [];
  if (request.response_type !== "vp_token") errors.push("response_type must be vp_token for this OpenID4VP inspection.");
  if (typeof request.nonce !== "string" || !NONCE.test(request.nonce)) errors.push("nonce must be a nonempty string of ASCII URL-safe characters.");
  if (request.client_metadata !== undefined && !object(request.client_metadata)) errors.push("client_metadata must be a JSON object.");
  if (request.client_metadata?.vp_formats_supported !== undefined && (!object(request.client_metadata.vp_formats_supported) || !Object.values(request.client_metadata.vp_formats_supported).every(object))) {
    errors.push("client_metadata.vp_formats_supported must map credential formats to metadata objects.");
  }
  const isDcApi = ["dc_api", "dc_api.jwt"].includes(request.response_mode);
  if ((!isDcApi || header) && !nonempty(request.client_id)) errors.push("This request needs a client_id.");
  if (Object.hasOwn(request, "scope") && Object.hasOwn(request, "dcql_query")) errors.push("Use either scope or dcql_query, not both.");
  if (request.dcql_query !== undefined || !nonempty(request.scope)) errors.push(...checkDcql(request.dcql_query));
  if (["direct_post", "direct_post.jwt"].includes(request.response_mode)) {
    try {
      const url = new URL(request.response_uri);
      if (url.protocol !== "https:" || url.username || url.password || url.hash) throw new Error();
    } catch {
      errors.push("direct_post requires an absolute HTTPS response_uri without embedded credentials or a fragment.");
    }
    if (Object.hasOwn(request, "redirect_uri")) errors.push("Use response_uri with direct_post. Remove redirect_uri.");
  }
  return errors;
}

export function buildWalletOptions(request, usedNonces, signal) {
  return buildInvocation({ request }, usedNonces, signal);
}

export function buildInvocation(parsed, usedNonces, signal, origin) {
  const { request, compact, header, multisigned, protectedHeaders } = parsed;
  if (parsed.reference) throw new Error("Paste the Request Object itself before opening a browser wallet.");
  const errors = inspectRequest(parsed);
  if (!["dc_api", "dc_api.jwt"].includes(request.response_mode)) errors.push("Choose dc_api or dc_api.jwt for browser wallet invocation.");
  const protocol = walletProtocol(parsed);
  const disallowed = ["redirect_uri", "response_uri", "request", "request_uri", "request_uri_method", "state", "scope", "presentation_definition"];
  if (!compact && !multisigned) disallowed.push("client_id", "expected_origins");
  if (multisigned) disallowed.push("client_id", "verifier_info");
  for (const parameter of disallowed) {
    if (Object.hasOwn(request, parameter)) errors.push(`Remove ${parameter} for a DC API request with inline DCQL.`);
  }
  if (compact || multisigned) {
    const headers = compact ? [header] : protectedHeaders;
    if (!headers.every((entry) => entry.typ === "oauth-authz-req+jwt" && nonempty(entry.alg) && entry.alg !== "none")) errors.push("Send a signed Request Object with typ oauth-authz-req+jwt in each protected header.");
    if (multisigned && !headers.every((entry) => nonempty(entry.client_id))) errors.push("Each multisigned protected header needs a client_id.");
    if (!(typeof origin === "string" && list(request.expected_origins, nonempty) && request.expected_origins.includes(origin))) {
      errors.push("The signed Request Object does not list this page's origin in expected_origins.");
    }
    if (parsed.outer?.client_id !== undefined && parsed.outer.client_id !== request.client_id) errors.push("The outer client_id differs from the signed Request Object client_id.");
  }
  const advertised = request.client_metadata?.vp_formats_supported;
  if (Array.isArray(request.dcql_query?.credentials) && request.dcql_query.credentials.some((query) => object(query) && (!object(advertised) || !Object.hasOwn(advertised, query.format)))) {
    errors.push("Advertise each requested format in client_metadata.vp_formats_supported for this wallet request.");
  }
  if (typeof request.nonce === "string" && request.nonce.length < 22) errors.push("Use a fresh, high entropy nonce. Generate one with New nonce.");
  if (usedNonces.has(request.nonce)) errors.push("This nonce was already used in this tab. Generate a new one before requesting again.");
  const keys = request.client_metadata?.jwks?.keys;
  if (Array.isArray(keys) && keys.some((jwk) => object(jwk) && ["d", "p", "q", "dp", "dq", "qi", "oth", "k"].some((name) => Object.hasOwn(jwk, name)))) {
    errors.push("Remove private or symmetric key material from the request's public JWKS before sending.");
  }
  if (request.response_mode === "dc_api.jwt" && !list(keys, object)) errors.push("An encrypted dc_api.jwt request needs a public encryption JWKS. Generate a local key or import a verifier request.");
  if (errors.length) throw new Error(errors.join("\n"));
  const signedRequest = compact ?? multisigned;
  return { digital: { requests: [{ protocol, data: signedRequest ? { request: signedRequest } : request }] }, signal };
}

export function walletProtocol(parsed) {
  if (parsed.multisigned) return MULTISIGNED_PROTOCOL;
  return parsed.compact ? SIGNED_PROTOCOL : UNSIGNED_PROTOCOL;
}

export function parseResponseInput(raw) {
  const input = raw.trim();
  if (!input) throw new Error("Paste wallet response JSON or a direct_post form body.");
  if (input.length > MAX_INPUT) throw new Error("Wallet response exceeds the 512,000 character limit.");
  if (input.startsWith("{") || input.startsWith("[")) return parseObject(input, "Wallet response");
  const fields = new Map();
  for (const [key, value] of new URLSearchParams(input)) {
    if (fields.has(key)) throw new Error(`Wallet response repeats ${key}.`);
    fields.set(key, key === "vp_token" ? parseObject(value, "vp_token") : value);
  }
  if (!["vp_token", "error", "response"].some((key) => fields.has(key))) throw new Error("Expected wallet response JSON or a direct_post form body.");
  return Object.fromEntries(fields);
}

export function inspectResponse(response, request) {
  if (!object(response)) return { message: "Wallet data must be a JSON object.", validShape: false };
  if (typeof response.error === "string") return { message: `Wallet error: ${response.error}`, validShape: false };
  if (typeof response.response === "string") return { message: "Encrypted response detected. Open Verify presentation proofs to decrypt it with the matching test key.", validShape: false };
  if (!object(response.vp_token)) return { message: "Expected a vp_token object keyed by DCQL credential query ID.", validShape: false };
  const tokens = Object.entries(response.vp_token);
  if (!tokens.length || tokens.some(([id, entries]) => !validId(id) || !list(entries, (entry) => nonempty(entry) || object(entry)))) {
    return { message: "Expected valid query IDs mapped to nonempty arrays of presentation strings or objects.", validShape: false };
  }
  if (request?.state !== undefined && response.state !== request.state) return { message: "Response state does not match the request state.", validShape: false };
  const query = request?.dcql_query;
  const requested = new Map((query?.credentials ?? []).map((entry) => [entry.id, entry]));
  const matched = new Set();
  for (const [id, entries] of tokens) {
    if (requested.size && !requested.has(id)) return { message: `Response includes the unrequested credential query ID ${id}.`, validShape: false };
    const format = requested.get(id)?.format;
    if ((["dc+sd-jwt", "jwt_vc_json", "mso_mdoc"].includes(format) && !entries.every(nonempty)) || (format === "ldp_vc" && !entries.every(object))) {
      return { message: `Response entries for ${id} do not use the expected ${format} representation.`, validShape: false };
    }
    if (requested.has(id) && requested.get(id).multiple !== true && entries.length > 1) {
      return { message: `The request accepts one presentation for ${id}.`, validShape: false };
    }
    matched.add(id);
  }
  if (requested.size) {
    const covered = query.credential_sets
      ? query.credential_sets.every((set) => set.required === false || set.options.some((option) => option.every((id) => matched.has(id))))
      : [...requested.keys()].every((id) => matched.has(id));
    if (!covered) return { message: "The response does not cover all required credential queries or sets.", validShape: false };
  }
  return { message: `Found ${tokens.length} credential query ${tokens.length === 1 ? "result" : "results"}. Signatures, issuer trust, holder binding, and claims still require verification.`, validShape: true };
}
