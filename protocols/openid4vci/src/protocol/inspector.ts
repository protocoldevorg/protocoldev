import type { JsonObject, JwtInspection, MetadataProfile, MetadataResult, OfferInspection } from "./types";

export class WorkbenchError extends Error {
  constructor(message: string) { super(message); this.name = "WorkbenchError"; }
}

export const PRE_AUTHORIZED_GRANT = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
export const MAX_INSPECTION_BYTES = 2_000_000;

export function parseJsonObject(text: string, label: string): JsonObject {
  let value: unknown;
  try { value = JSON.parse(text); } catch { throw new WorkbenchError(`${label} is not valid JSON.`); }
  if (!isObject(value)) throw new WorkbenchError(`${label} must be a JSON object.`);
  return value;
}

export function inspectCredentialResponseJson(text: string, httpStatus: number): { response: JsonObject; findings: string[] } {
  const response = parseJsonObject(text, "Credential Response");
  const findings: string[] = [];
  const hasCredentials = Array.isArray(response.credentials);
  const hasTransaction = typeof response.transaction_id === "string";
  if (hasCredentials && hasTransaction) findings.push("Spec conflict: transaction_id must not be used when credentials is present.");
  if (hasTransaction && !(typeof response.interval === "number" && Number.isFinite(response.interval) && response.interval > 0)) findings.push("A deferred response with transaction_id requires a positive interval.");
  if (httpStatus === 202 && !hasTransaction) findings.push("HTTP 202 deferred issuance response should include transaction_id.");
  if (response.notification_id !== undefined && !hasCredentials) findings.push("notification_id must not be used when credentials is absent.");
  return { response, findings };
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function httpsUrl(value: string, label: string): URL {
  let url: URL;
  try { url = new URL(value.trim()); } catch { throw new WorkbenchError(`${label} must be a valid absolute URL.`); }
  if (url.protocol !== "https:") throw new WorkbenchError(`${label} must use HTTPS.`);
  if (url.username || url.password || url.search || url.hash) throw new WorkbenchError(`${label} cannot contain credentials, a query, or a fragment.`);
  return url;
}

export function metadataUrlFor(identifier: string, suffix: string): string {
  const url = httpsUrl(identifier, "Issuer identifier");
  const path = url.pathname === "/" ? "" : url.pathname.replace(/\/$/, "");
  return `${url.origin}/.well-known/${suffix}${path}`;
}

export async function discoverMetadata(identifier: string, profile: MetadataProfile): Promise<MetadataResult> {
  const issuer = identifier.trim();
  const credentialMetadataUrl = metadataUrlFor(issuer, "openid-credential-issuer");
  const credentialResponse = await fetch(credentialMetadataUrl, { headers: { Accept: "application/json" }, redirect: "error", credentials: "omit", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(10_000) });
  const credentialIssuerMetadata = await readJsonResponse(credentialResponse, "Credential Issuer Metadata");
  if (credentialIssuerMetadata.credential_issuer !== issuer) throw new WorkbenchError("credential_issuer does not exactly match the issuer identifier you entered.");

  const servers = Array.isArray(credentialIssuerMetadata.authorization_servers)
    ? credentialIssuerMetadata.authorization_servers.filter((item): item is string => typeof item === "string")
    : [];
  const authorizationServer = servers[0] ?? (typeof credentialIssuerMetadata.authorization_server === "string" ? credentialIssuerMetadata.authorization_server : issuer);
  const authorizationMetadataUrl = metadataUrlFor(authorizationServer, "oauth-authorization-server");
  let authorizationServerMetadata: JsonObject | undefined;
  let authorizationServerError: string | undefined;
  let authorizationServerHttpStatus: number | undefined;
  try {
    const response = await fetch(authorizationMetadataUrl, { headers: { Accept: "application/json" }, redirect: "error", credentials: "omit", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(10_000) });
    authorizationServerHttpStatus = response.status;
    authorizationServerMetadata = await readJsonResponse(response, "OAuth Authorization Server Metadata");
    if (authorizationServerMetadata.issuer !== authorizationServer) throw new WorkbenchError("OAuth metadata issuer does not exactly match the selected authorization server.");
  } catch (error) {
    if (error instanceof WorkbenchError && error.message.includes("does not exactly match")) throw error;
    authorizationServerError = error instanceof Error ? error.message : "OAuth Authorization Server Metadata could not be read.";
  }
  return { issuerIdentifier: issuer, metadataUrl: credentialMetadataUrl, metadataHttpStatus: credentialResponse.status, authorizationServer, authorizationMetadataUrl, authorizationServerHttpStatus, credentialIssuerMetadata, authorizationServerMetadata, authorizationServerError, profile };
}

async function readJsonResponse(response: Response, label: string): Promise<JsonObject> {
  if (!response.ok) throw new WorkbenchError(`${label} request failed with HTTP ${response.status}.`);
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("json")) throw new WorkbenchError(`${label} endpoint returned ${contentType || "no Content-Type"}, not JSON.`);
  const text = await readBoundedResponseText(response, label);
  return parseJsonObject(text, label);
}

export async function readBoundedResponseText(response: Response, label: string, limit = MAX_INSPECTION_BYTES): Promise<string> {
  const limitMb = limit / 1_000_000;
  const limitText = `${Number.isInteger(limitMb) ? limitMb : limitMb.toFixed(1)} MB`;
  const advertised = Number(response.headers.get("content-length"));
  if (Number.isFinite(advertised) && advertised > limit) throw new WorkbenchError(`${label} is larger than the ${limitText} inspection limit.`);
  const reader = response.body?.getReader();
  if (!reader) throw new WorkbenchError(`${label} response body is empty.`);
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        await reader.cancel();
        throw new WorkbenchError(`${label} is larger than the ${limitText} inspection limit.`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

export function parseCredentialOfferDeepLink(value: string): { offer?: JsonObject; offerUri?: string } {
  let url: URL;
  try { url = new URL(value.trim()); } catch { throw new WorkbenchError("Credential offer deep link is not a valid URL."); }
  if (url.protocol !== "openid-credential-offer:") throw new WorkbenchError("Credential offer deep link must use openid-credential-offer scheme.");
  const params = new URLSearchParams(url.search);
  const embedded = params.get("credential_offer");
  if (embedded) return { offer: parseJsonObject(embedded, "Embedded Credential Offer") };
  const offerUri = params.get("credential_offer_uri");
  if (offerUri) {
    httpsUrl(offerUri, "credential_offer_uri");
    return { offerUri };
  }
  throw new WorkbenchError("Deep link must contain credential_offer or credential_offer_uri.");
}

export function inspectImportedMetadata(identifier: string, metadataText: string, authText: string, profile: MetadataProfile): MetadataResult {
  const issuer = identifier.trim();
  metadataUrlFor(issuer, "openid-credential-issuer");
  const credentialIssuerMetadata = parseJsonObject(metadataText, "Credential Issuer Metadata");
  if (credentialIssuerMetadata.credential_issuer !== issuer) throw new WorkbenchError("credential_issuer does not exactly match the issuer identifier you entered.");
  const auth = authText.trim() ? parseJsonObject(authText, "OAuth Authorization Server Metadata") : undefined;
  const servers = Array.isArray(credentialIssuerMetadata.authorization_servers) ? credentialIssuerMetadata.authorization_servers : [];
  const authorizationServer = typeof servers[0] === "string" ? servers[0] : typeof credentialIssuerMetadata.authorization_server === "string" ? credentialIssuerMetadata.authorization_server : issuer;
  if (auth && auth.issuer !== authorizationServer) throw new WorkbenchError("OAuth metadata issuer does not exactly match its authorization server identifier.");
  return { issuerIdentifier: issuer, metadataUrl: metadataUrlFor(issuer, "openid-credential-issuer"), authorizationServer, authorizationMetadataUrl: metadataUrlFor(authorizationServer, "oauth-authorization-server"), credentialIssuerMetadata, authorizationServerMetadata: auth, profile };
}

export function inspectOffer(text: string, metadata?: JsonObject, profile: MetadataProfile = "openid4vci-1.0"): OfferInspection {
  const offer = parseJsonObject(text, "Credential Offer");
  const fatal: string[] = [];
  const findings: string[] = [];
  if (typeof offer.credential_issuer !== "string") fatal.push("credential_issuer is required and must be a string.");
  const finalProfile = profile === "openid4vci-1.0";
  const selectionKey = finalProfile ? "credential_configuration_ids" : "credentials";
  const selection = offer[selectionKey];
  if (!Array.isArray(selection) || selection.length === 0) fatal.push(`${selectionKey} must contain at least one offered credential for ${describeMetadataProfile(profile)}.`);
  const configurationIds = Array.isArray(selection) ? selection.filter((id): id is string => typeof id === "string") : [];
  if (Array.isArray(selection) && selection.length !== configurationIds.length && finalProfile) fatal.push("Every credential_configuration_id must be a string.");
  if (metadata) {
    if (offer.credential_issuer !== metadata.credential_issuer) fatal.push("Offer credential_issuer does not exactly match the loaded issuer metadata.");
    const supported = metadata[finalProfile ? "credential_configurations_supported" : "credentials_supported"];
    if (isObject(supported)) {
      for (const id of configurationIds) if (!(id in supported)) findings.push(`Configuration “${id}” was not found in loaded issuer metadata.`);
    } else if (!finalProfile && Array.isArray(selection)) {
      if (Array.isArray(supported)) {
      const supportedIds = new Set(supported.filter(isObject).map((entry) => entry.id).filter((id): id is string => typeof id === "string"));
      for (const id of configurationIds) if (supportedIds.size && !supportedIds.has(id)) findings.push(`Credential “${id}” was not found in loaded credentials_supported metadata.`);
      }
      if (selection.some(isObject)) findings.push("Draft 11 format-specific offer objects need to be compared with credentials_supported manually.");
    }
  }
  if ("grants" in offer && !isObject(offer.grants)) fatal.push("grants must be a JSON object when present.");
  const grantsObject = isObject(offer.grants) ? offer.grants : undefined;
  const grants = grantsObject ? Object.keys(grantsObject) : [];
  if (!grantsObject || grants.length === 0) findings.push("No grants are embedded. This is allowed; determine supported grants from Authorization Server Metadata.");
  else {
    if ("authorization_code" in grantsObject && !isObject(grantsObject.authorization_code)) fatal.push("grants.authorization_code must be an object.");
    if (PRE_AUTHORIZED_GRANT in grantsObject && !isObject(grantsObject[PRE_AUTHORIZED_GRANT])) fatal.push("The pre-authorized_code grant value must be an object.");
    if ("authorization_code" in grantsObject && "issuer_state" in (isObject(grantsObject.authorization_code) ? grantsObject.authorization_code : {})) findings.push("Authorization Code grant includes issuer_state.");
    const pre = grantsObject[PRE_AUTHORIZED_GRANT];
    if (isObject(pre) && typeof pre["pre-authorized_code"] !== "string") fatal.push("Pre-Authorized Code grant requires a string pre-authorized_code.");
    if (isObject(pre) && pre.tx_code === undefined && pre.user_pin_required !== true) findings.push("Pre-Authorized Code grant has no tx_code/PIN requirement; do not send a code unless required by the offer.");
    if (isObject(pre)) findings.push("The issuer must make pre-authorized codes short-lived and single-use. The workbench does not exchange or replay them.");
    if (isObject(pre) && pre.tx_code !== undefined && !isObject(pre.tx_code)) fatal.push("tx_code must be an object when present.");
  }
  if (grants.length > 1) findings.push("Multiple grants are present. Choose one supported grant for the wallet flow; this inspector preserves all of them.");
  if (grantsObject && grants.some((grant) => grant !== "authorization_code" && grant !== PRE_AUTHORIZED_GRANT)) findings.push("Offer contains grant types this workbench does not interpret; unknown grant data is preserved.");
  if (typeof offer.credential_offer_uri === "string") findings.push("This is a credential_offer_uri envelope. Fetch or paste the referenced offer separately; this page does not dereference arbitrary URLs automatically.");
  return { offer, configurationIds, grants, findings, fatal };
}

export function makePkcePair(): { verifier: string; challenge: string } {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const verifier = base64url(bytes);
  return { verifier, challenge: "" };
}

export async function createPkcePair(): Promise<{ verifier: string; challenge: string }> {
  const pair = makePkcePair();
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(pair.verifier));
  return { verifier: pair.verifier, challenge: base64url(new Uint8Array(digest)) };
}

export function randomState(): string { return base64url(crypto.getRandomValues(new Uint8Array(32))); }

function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

export function validateCredentialRequest(request: JsonObject, profile: MetadataProfile, configuration?: JsonObject, issuerMetadata?: JsonObject): string[] {
  const findings: string[] = [];
  if (profile === "openid4vci-1.0") {
    const byConfiguration = typeof request.credential_configuration_id === "string" && request.credential_configuration_id.length > 0;
    const byIdentifier = typeof request.credential_identifier === "string" && request.credential_identifier.length > 0;
    if (byConfiguration === byIdentifier) findings.push("Provide exactly one of credential_configuration_id or credential_identifier.");
    if ("format" in request) findings.push("OpenID4VCI 1.0 identifies the format through issuer metadata; remove format when using a credential configuration/identifier.");
    const supportedProofs = configuration?.proof_types_supported;
    if (supportedProofs && !isObject(request.proofs)) findings.push("The selected configuration advertises proof_types_supported, so proofs is required.");
    if (request.proofs !== undefined) {
      if (!isObject(request.proofs) || Object.keys(request.proofs).length !== 1) findings.push("proofs must be an object with exactly one proof type key.");
      else {
        const key = Object.keys(request.proofs)[0];
        const values = request.proofs[key];
        if (!Array.isArray(values) || values.length === 0) findings.push(`proofs.${key} must be a non-empty array.`);
      }
    }
    const encryption = issuerMetadata?.credential_response_encryption;
    if (isObject(encryption) && encryption.encryption_required === true && !isObject(request.credential_response_encryption)) findings.push("Issuer metadata requires credential_response_encryption, but it is missing.");
  } else {
    if (typeof request.format !== "string") findings.push("Draft 11 Credential Request requires format.");
    if (request.proof !== undefined && !isObject(request.proof)) findings.push("Draft 11 proof must be a JSON object when present.");
  }
  return findings;
}

export function inspectJwt(compact: string): JwtInspection {
  const parts = compact.trim().split(".");
  if (parts.length !== 3 || parts.some((part) => !part)) throw new WorkbenchError("Compact JWT must contain three non-empty segments.");
  return { compact: compact.trim(), header: decodeObject(parts[0], "JWT header"), payload: decodeObject(parts[1], "JWT payload"), signature: parts[2], signatureVerified: false };
}

function decodeObject(segment: string, label: string): JsonObject {
  try {
    const value = JSON.parse(new TextDecoder().decode(decodeBase64url(segment)));
    if (!isObject(value)) throw new Error("not an object");
    return value;
  } catch { throw new WorkbenchError(`${label} is not a base64url-encoded JSON object.`); }
}

function decodeBase64url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("invalid base64url");
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "="));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

export function generateAuthorizationRequest(options: { authorizationEndpoint: string; parameters: JsonObject }): string {
  const endpoint = httpsUrl(options.authorizationEndpoint, "Authorization endpoint");
  const values: Record<string, string> = {};
  for (const [key, value] of Object.entries(options.parameters)) {
    if (value === undefined || value === null) continue;
    values[key] = typeof value === "string" ? value : JSON.stringify(value);
  }
  const params = new URLSearchParams(values);
  endpoint.search = params.toString();
  return endpoint.toString();
}

export function checkAuthorizationResponse(expectedState: string, responseState: string, code: string): void {
  if (!code.trim()) throw new WorkbenchError("Paste the authorization code returned by the authorization server.");
  if (!expectedState || !responseState) throw new WorkbenchError("Both the generated state and response state are required.");
  if (expectedState !== responseState) throw new WorkbenchError("State mismatch. Do not exchange this authorization code.");
}

export function describeMetadataProfile(profile: MetadataProfile): string {
  return profile === "openid4vci-1.0" ? "OpenID4VCI 1.0 Final" : "OpenID4VCI draft 11 (legacy credential_supported)";
}
