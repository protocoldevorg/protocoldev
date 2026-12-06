import { findDuplicateJwkKids, selectPublicJwks } from "./openid";
import { validateAuthorizationServerMetadata, validateOpenIDProviderMetadata } from "./schemas";

export type DiscoveryKind = "openid" | "oauth";
export const documentLimit = 256 * 1024;
const field = (key: string) => `$.${key}`;
const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

export function publicHttpsUrl(input: string): URL {
  if (!input.startsWith("https://") || input.length > 2048 || /[\u0000-\u0020\u007f\\]/u.test(input)) {
    throw new Error("Enter a public HTTPS URL.");
  }
  const url = new URL(input);
  if (url.username || url.password || url.href.includes("#") ||
      !/\.[a-z][a-z0-9-]*$/iu.test(url.hostname) ||
      /(?:^|\.)(?:localhost|local|internal|invalid|test|example|onion|home\.arpa)$/iu.test(url.hostname)) {
    throw new Error("Use a public hostname and omit credentials and fragments.");
  }
  return url;
}

export function discoveryUrl(issuer: string, kind: DiscoveryKind): URL {
  const base = publicHttpsUrl(issuer);
  if (base.href.includes("?")) throw new Error("Issuer identifiers cannot contain a query.");
  const path = base.pathname.replace(/\/$/u, "");
  return new URL(kind === "openid"
    ? `${path}/.well-known/openid-configuration`
    : `/.well-known/oauth-authorization-server${path}`, base.origin);
}

export function parseBoundedJson(raw: string): unknown {
  if (raw.length > documentLimit || new TextEncoder().encode(raw).byteLength > documentLimit) {
    throw new Error("Keep each JSON document under 256 KiB.");
  }
  let parsed: unknown;
  try { parsed = JSON.parse(raw); }
  catch { throw new Error("Enter a valid JSON document."); }
  const pending: Array<[unknown, number]> = [[parsed, 0]];
  while (pending.length) {
    const [value, depth] = pending.pop()!;
    if (!value || typeof value !== "object") continue;
    if (depth >= 64) throw new Error("The JSON document exceeds 64 levels of nesting.");
    for (const item of Object.values(value)) {
      if (item && typeof item === "object") pending.push([item, depth + 1]);
    }
  }
  return parsed;
}

export async function getPublicJson(url: URL, fetcher: typeof fetch = fetch) {
  publicHttpsUrl(url.href);
  const response = await fetcher(url, {
    method: "GET", credentials: "omit", mode: "cors", redirect: "error",
    cache: "no-store", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(6000),
    headers: { Accept: "application/json, application/jwk-set+json" },
  });
  if (!response.ok) {
    await response.body?.cancel();
    return { status: response.status };
  }
  return { status: response.status, document: await readResponseJson(response) };
}

export async function readResponseJson(response: Response): Promise<unknown> {
  const contentType = response.headers.get("content-type") ?? "";
  if (!/^application\/(?:json|[\w!#$&^.+-]+\+json)(?:\s*;|\s*$)/iu.test(contentType)) {
    await response.body?.cancel();
    throw new Error("The endpoint must return JSON.");
  }
  if (!response.body) throw new Error("The endpoint returned an empty response.");
  if (Number(response.headers.get("content-length")) > documentLimit) {
    await response.body.cancel();
    throw new Error("The response exceeds 256 KiB.");
  }
  const reader = response.body.getReader();
  const bytes = new Uint8Array(documentLimit);
  let used = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      if (used + next.value.byteLength > bytes.byteLength) {
        await reader.cancel();
        throw new Error("The response exceeds 256 KiB.");
      }
      bytes.set(next.value, used);
      used += next.value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  return parseBoundedJson(new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, used)));
}

export function inspectMetadata(kind: DiscoveryKind, issuer: string, value: unknown) {
  discoveryUrl(issuer, kind);
  const validation = kind === "openid"
    ? validateOpenIDProviderMetadata(value, { expectedIssuer: issuer })
    : validateAuthorizationServerMetadata(value);
  const issues = validation.issues.filter(({ code }) => code !== "oidc.authorization_code_unsupported");
  const error = (key: string, message: string) => issues.push({
    level: "error", code: `inspection.${key}`, path: field(key), message,
  });
  let jwksUrl: URL | undefined;
  if (isRecord(value)) {
    if (kind === "oauth" && value.issuer !== issuer) {
      error("issuer", "The metadata issuer must exactly match the issuer entered above.");
    }
    if (kind === "oauth" && (!Array.isArray(value.response_types_supported) || !value.response_types_supported.length ||
        value.response_types_supported.some((entry) => typeof entry !== "string" || !entry))) {
      error("response_types_supported", "RFC 8414 requires a non-empty array of response types.");
    }
    if (typeof value.jwks_uri === "string") {
      try { jwksUrl = publicHttpsUrl(value.jwks_uri); }
      catch { error("jwks_uri", "The signing key URL must use a public HTTPS hostname."); }
    } else if (value.jwks_uri !== undefined && kind === "oauth") {
      error("jwks_uri", "The signing key URL must be a string.");
    }
  }
  const valid = !issues.some(({ level }) => level === "error");
  return { valid, issues, jwksUrl: valid ? jwksUrl : undefined };
}

export function inspectJwks(document: unknown) {
  const entries = isRecord(document) ? document.keys : undefined;
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > 50) {
    throw new Error("A JWKS must contain between 1 and 50 keys.");
  }
  const result = selectPublicJwks(entries);
  if (result.containsPrivateMaterial) throw new Error("This key set contains private or symmetric key material.");
  const encoded = (value: unknown) => typeof value === "string" && /^[A-Za-z0-9_-]+$/u.test(value);
  if (result.keys.length !== entries.length || result.keys.some((key) => {
    if (key.kid !== undefined && typeof key.kid !== "string") return true;
    if (key.kty === "RSA") return !encoded(key.n) || !encoded(key.e);
    if (key.kty === "EC") return !key.crv || !encoded(key.x) || !encoded(key.y);
    if (key.kty === "OKP") return !key.crv || !encoded(key.x);
    return true;
  })) {
    throw new Error("Supply well-formed public RSA, EC, or OKP keys.");
  }
  if (findDuplicateJwkKids(result.keys).length) throw new Error("Key IDs must be unique within the key set.");
  return { keys: result.keys };
}
