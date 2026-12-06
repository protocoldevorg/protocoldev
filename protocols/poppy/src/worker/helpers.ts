import type { Context } from "hono";
import { SignJWT, importJWK, jwtVerify, type JWK } from "jose";
import { validateClientMetadata } from "@shared/schemas";
import {
  verifyDpopProofJwt,
  verifySessionJwt,
  type ClientResolver,
} from "@shared/poppy-crypto";
import type { ClientMetadata, VerifiedSessionContext } from "@shared/types";
import {
  getOrCreateKeyRing,
  sessionKey,
  type PoppySessionRecord,
  type StoreBackend,
} from "./store";

export interface AppBindings {
  POPPY_STORE?: DurableObjectNamespace;
  ASSETS?: Fetcher;
  PUBLIC_ORIGIN?: string;
}

export interface AppVariables {
  store: StoreBackend;
  origin: string;
  session?: VerifiedSessionContext;
  sessionRecord?: PoppySessionRecord;
  authAccount?: {
    account_id: string;
    scopes: string[];
    client_id: string;
    token_type: "Bearer" | "DPoP";
  };
}

export type AppContext = Context<{ Bindings: AppBindings; Variables: AppVariables }>;

async function hashRateLimitIdentity(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function enforceRateLimit(
  c: AppContext,
  scope: string,
  limit: number,
  windowSeconds = 60,
): Promise<Response | null> {
  const ip = c.req.header("CF-Connecting-IP") ?? "local";
  const identity = await hashRateLimitIdentity(`${scope}\n${ip}`);
  const result = await c.get("store").consumeRateLimit(`${scope}:${identity}`, limit, windowSeconds);
  if (result.allowed) return null;
  return c.json(
    { error: "rate_limited", retry_after_seconds: result.retryAfterSeconds },
    429,
    { "Retry-After": String(result.retryAfterSeconds), "Cache-Control": "no-store" },
  );
}

export function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return normalized === "localhost" || normalized === "127.0.0.1" || normalized === "::1";
}

export function resolvePublicOrigin(c: AppContext): string {
  const url = new URL(c.req.url);
  if (isLoopbackHostname(url.hostname)) {
    return url.origin;
  }
  if (c.env?.PUBLIC_ORIGIN) {
    return c.env.PUBLIC_ORIGIN.replace(/\/+$/, "");
  }
  return `https://${url.host}`;
}

export function rawRequestUrl(c: AppContext): string {
  const url = new URL(c.req.url);
  const origin = resolvePublicOrigin(c);
  return `${origin}${url.pathname}${url.search}`;
}

export function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const MAX_EXTERNAL_RESPONSE_BYTES = 256_000;
const EXTERNAL_FETCH_TIMEOUT_MS = 5_000;
const DNS_LOOKUP_TIMEOUT_MS = 2_500;

function isPublicIpv4Address(value: string): boolean {
  const parts = value.split(".");
  if (parts.length !== 4) return false;
  const octets = parts.map((part) => /^\d{1,3}$/.test(part) ? Number(part) : -1);
  if (octets.some((part) => part < 0 || part > 255)) return false;
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && ((b === 0 && c === 0) || b === 168)) return false;
  if (a === 192 && b === 88 && c === 99) return false;
  if (a === 192 && b === 0 && c === 2) return false;
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

function parseIpv6Groups(value: string): number[] | null {
  let input = value.toLowerCase();
  if (input.includes("%")) return null;
  if (input.includes(".")) {
    const lastColon = input.lastIndexOf(":");
    const ipv4 = input.slice(lastColon + 1);
    if (!isPublicIpv4Address(ipv4)) return null;
    const octets = ipv4.split(".").map(Number);
    input = input.slice(0, lastColon) + ":" +
      ((octets[0] << 8) | octets[1]).toString(16) + ":" +
      ((octets[2] << 8) | octets[3]).toString(16);
  }
  const compressed = input.includes("::");
  const halves = input.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = compressed && halves[1] ? halves[1].split(":") : [];
  const groups = [...left, ...(compressed ? Array(8 - left.length - right.length).fill("0") : []), ...right];
  if (groups.length !== 8 || groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return null;
  return groups.map((group) => Number.parseInt(group, 16));
}

function isPublicIpAddress(value: string): boolean {
  if (value.includes(":")) {
    const groups = parseIpv6Groups(value);
    if (!groups) return false;
    const [first, second, third] = groups;
    if (first < 0x2000 || first > 0x3fff) return false;
    if (first === 0x2001 && second <= 0x01ff) return false;
    if (first === 0x2001 && second === 0x0db8) return false;
    if (first === 0x2002) return false;
    if (first === 0x3fff && second <= 0x0fff) return false;
    if (first === 0x0064 && second === 0xff9b) return false;
    if (first === 0x2620 && second === 0x004f && third === 0x8000) return false;
    return true;
  }
  return isPublicIpv4Address(value);
}

interface DnsJsonAnswer {
  type?: number;
  data?: string;
}

interface DnsJsonResponse {
  Status?: number;
  Answer?: DnsJsonAnswer[];
}

async function resolveAndCheckPublicHostname(hostname: string): Promise<void> {
  const queries = [1, 28].map(async (type) => {
    const url = new URL("https://cloudflare-dns.com/dns-query");
    url.searchParams.set("name", hostname);
    url.searchParams.set("type", String(type));
    const request = new Request(url, {
      headers: { accept: "application/dns-json" },
      redirect: "manual",
      signal: AbortSignal.timeout(DNS_LOOKUP_TIMEOUT_MS),
    });
    const response = await fetch(request);
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel();
      throw new Error("DNS resolver redirects are blocked.");
    }
    if (!response.ok) throw new Error("Could not resolve the external hostname safely.");
    return readLimitedResponseJson<DnsJsonResponse>(response, 64_000);
  });
  const answers = await Promise.all(queries);
  if (answers.some((answer) => answer.Status !== 0)) {
    throw new Error("The external hostname did not resolve successfully.");
  }
  const addresses = answers.flatMap((answer) =>
    (answer.Answer ?? [])
      .filter((record) => record.type === 1 || record.type === 28)
      .map((record) => record.data ?? ""),
  );
  if (addresses.length === 0) {
    throw new Error("The external hostname has no public IP address.");
  }
  if (addresses.some((address) => !isPublicIpAddress(address))) {
    throw new Error("The external hostname resolves to a private or reserved IP address.");
  }
}

export function validateExternalHttpsUrl(value: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("A valid absolute URL is required.");
  }

  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const reservedSuffixes = [
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
    ".test",
    ".invalid",
    ".example",
    ".onion",
  ];
  const ipv4Literal = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname);
  const blockedHostname =
    hostname === "localhost" ||
    hostname.includes(":") ||
    ipv4Literal ||
    !hostname.includes(".") ||
    reservedSuffixes.some((suffix) => hostname.endsWith(suffix));

  if (
    url.protocol !== "https:" ||
    (url.port !== "" && url.port !== "443") ||
    url.username !== "" ||
    url.password !== "" ||
    blockedHostname
  ) {
    throw new Error("External requests require a public DNS hostname over HTTPS on port 443.");
  }

  return url;
}

export function validateSameOriginOrExternalHttpsUrl(value: string, selfOrigin: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("A valid absolute URL is required.");
  }
  if (url.username || url.password) {
    throw new Error("URLs with embedded credentials are not allowed.");
  }
  if (url.origin === new URL(selfOrigin).origin) return url;
  return validateExternalHttpsUrl(url.toString());
}

export async function fetchExternalHttps(
  input: string | URL | Request,
  init: RequestInit = {},
): Promise<Response> {
  const inputUrl = input instanceof Request
    ? input.url
    : input instanceof URL
      ? input.toString()
      : input;
  const url = validateExternalHttpsUrl(inputUrl);
  await resolveAndCheckPublicHostname(url.hostname);
  const request = input instanceof Request
    ? new Request(input, {
        ...init,
        redirect: "manual",
        signal: AbortSignal.timeout(EXTERNAL_FETCH_TIMEOUT_MS),
      })
    : new Request(url, {
        ...init,
        redirect: "manual",
        signal: AbortSignal.timeout(EXTERNAL_FETCH_TIMEOUT_MS),
      });
  const response = await fetch(request);
  if (response.status >= 300 && response.status < 400) {
    await response.body?.cancel();
    throw new Error(`External redirects are blocked (HTTP ${response.status}). Enter the canonical site URL.`);
  }
  return response;
}

export async function readLimitedResponseText(
  response: Response,
  maxBytes = MAX_EXTERNAL_RESPONSE_BYTES,
): Promise<string> {
  const contentLength = Number(response.headers.get("content-length"));
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    await response.body?.cancel();
    throw new Error(`External response exceeds the ${maxBytes}-byte limit.`);
  }

  if (!response.body) return "";
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let totalBytes = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new Error(`External response exceeds the ${maxBytes}-byte limit.`);
      }
      text += decoder.decode(value, { stream: true });
    }
    return text + decoder.decode();
  } finally {
    reader.releaseLock();
  }
}

export async function readLimitedResponseJson<T = unknown>(
  response: Response,
  maxBytes = MAX_EXTERNAL_RESPONSE_BYTES,
): Promise<T> {
  const text = await readLimitedResponseText(response, maxBytes);
  return JSON.parse(text) as T;
}

export function buildBuiltinAgentClientMetadata(origin: string): ClientMetadata {
  const loopbackRedirects = isLoopbackHostname(new URL(origin).hostname)
    ? ["http://127.0.0.1:8787/agent/callback", "http://127.0.0.1:5173/agent/callback"]
    : [];
  return {
    client_id: `${origin}/agent/client.json`,
    client_name: "Poppy Lab Sandbox Agent (Non-Production)",
    logo_uri: `${origin}/favicon.svg`,
    jwks_uri: `${origin}/agent/jwks.json`,
    redirect_uris: [`${origin}/agent/callback`, ...loopbackRedirects],
    token_endpoint_auth_method: "private_key_jwt",
  };
}

export function createClientResolver(
  store: StoreBackend,
  selfOrigin: string,
): ClientResolver {
  return async (clientIdUrl: string) => {
    const builtinId = `${selfOrigin}/agent/client.json`;
    if (clientIdUrl === builtinId) {
      const ring = await getOrCreateKeyRing(store);
      return {
        metadata: buildBuiltinAgentClientMetadata(selfOrigin),
        jwks: {
          keys: [ring.agentEs256.publicJwk, ring.agentPs384.publicJwk],
        },
      };
    }

    validateExternalHttpsUrl(clientIdUrl);
    const metaRes = await fetchExternalHttps(clientIdUrl, {
      headers: { accept: "application/json" },
    });
    if (!metaRes.ok) {
      throw new Error(`Failed to fetch client_id metadata (${metaRes.status})`);
    }
    const metadata = (await readLimitedResponseJson(metaRes)) as ClientMetadata;
    const metadataValidation = validateClientMetadata(metadata, clientIdUrl);
    if (!metadataValidation.valid) {
      throw new Error("Personal Agent client metadata failed validation.");
    }
    if (!metadata.jwks_uri || typeof metadata.jwks_uri !== "string") {
      throw new Error("Client metadata missing jwks_uri");
    }
    validateExternalHttpsUrl(metadata.jwks_uri);
    const jwksRes = await fetchExternalHttps(metadata.jwks_uri, {
      headers: { accept: "application/json" },
    });
    if (!jwksRes.ok) {
      throw new Error(`Failed to fetch jwks_uri (${jwksRes.status})`);
    }
    const jwks = (await readLimitedResponseJson(jwksRes)) as { keys: JWK[] };
    if (!Array.isArray(jwks.keys)) {
      throw new Error("JWKS response missing keys array");
    }
    return { metadata, jwks };
  };
}

export async function mintAccessTokenJwt(params: {
  store: StoreBackend;
  issuer: string;
  aud: string;
  accountId: string;
  clientId: string;
  scope: string;
  dpopJkt?: string;
  expiresIn?: number;
}): Promise<string> {
  const ring = await getOrCreateKeyRing(params.store);
  const key = await importJWK(ring.companyEs256.privateJwk, "ES256");
  const now = Math.floor(Date.now() / 1000);
  const payload: Record<string, unknown> = {
    iss: params.issuer,
    sub: params.accountId,
    aud: params.aud,
    client_id: params.clientId,
    act: { sub: params.clientId },
    scope: params.scope,
    iat: now,
    exp: now + (params.expiresIn ?? 3600),
  };
  if (params.dpopJkt) {
    payload.cnf = { jkt: params.dpopJkt };
  }
  return new SignJWT(payload)
    .setProtectedHeader({
      alg: "ES256",
      typ: "at+jwt",
      kid: ring.companyEs256.kid,
    })
    .sign(key);
}

export async function verifyIncomingAccessToken(params: {
  store: StoreBackend;
  issuer: string;
  authHeader?: string;
  dpopHeader?: string;
  htm: string;
  htu: string;
}): Promise<
  | {
      present: false;
    }
  | {
      present: true;
      ok: true;
      token: string;
      tokenType: "Bearer" | "DPoP";
      accountId: string;
      clientId: string;
      scopes: string[];
    }
  | {
      present: true;
      ok: false;
      error: "invalid_token";
      detail: string;
      scheme: "Bearer" | "DPoP";
    }
> {
  if (!params.authHeader) {
    return { present: false };
  }

  const [schemeRaw, ...rest] = params.authHeader.trim().split(/\s+/);
  const token = rest.join(" ");
  const schemeLower = schemeRaw?.toLowerCase();
  if (!token || (schemeLower !== "bearer" && schemeLower !== "dpop")) {
    return {
      present: true,
      ok: false,
      error: "invalid_token",
      detail: "Unsupported Authorization scheme (expected Bearer or DPoP).",
      scheme: "Bearer",
    };
  }
  const scheme: "Bearer" | "DPoP" = schemeLower === "dpop" ? "DPoP" : "Bearer";

  try {
    const ring = await getOrCreateKeyRing(params.store);
    const key = await importJWK(ring.companyEs256.publicJwk, "ES256");
    const { payload } = await jwtVerify(token, key, {
      algorithms: ["ES256"],
      issuer: params.issuer,
      clockTolerance: 15,
    });

    const cnf = payload.cnf as { jkt?: string } | undefined;
    if (cnf?.jkt) {
      if (scheme !== "DPoP") {
        return {
          present: true,
          ok: false,
          error: "invalid_token",
          detail: "DPoP-bound token must use DPoP authorization scheme.",
          scheme: "DPoP",
        };
      }
      if (!params.dpopHeader) {
        return {
          present: true,
          ok: false,
          error: "invalid_token",
          detail: "Missing DPoP proof header for DPoP-bound token.",
          scheme: "DPoP",
        };
      }
      const dpopCheck = await verifyDpopProofJwt({
        dpopHeader: params.dpopHeader,
        expectedHtm: params.htm,
        expectedHtu: params.htu,
        expectedJkt: cnf.jkt,
        accessToken: token,
      });
      if (!dpopCheck.ok) {
        return {
          present: true,
          ok: false,
          error: "invalid_token",
          detail: dpopCheck.error,
          scheme: "DPoP",
        };
      }
    }

    const scopeStr = typeof payload.scope === "string" ? payload.scope : "";
    return {
      present: true,
      ok: true,
      token,
      tokenType: scheme,
      accountId: String(payload.sub ?? ""),
      clientId: String(payload.client_id ?? ""),
      scopes: scopeStr ? scopeStr.split(/\s+/).filter(Boolean) : [],
    };
  } catch (err) {
    return {
      present: true,
      ok: false,
      error: "invalid_token",
      detail: err instanceof Error ? err.message : "Invalid access token",
      scheme,
    };
  }
}

export async function authenticatePoppyRequest(
  c: AppContext,
): Promise<Response | null> {
  const store = c.get("store");
  const origin = c.get("origin");
  const htm = c.req.method.toUpperCase();
  const htu = rawRequestUrl(c);

  // Spec 5.6: never accept access tokens in URL query string
  const url = new URL(c.req.url);
  if (url.searchParams.has("access_token")) {
    return c.json(
      {
        error: "invalid_request",
        error_description: "Access tokens must never be sent in the URL query string.",
      },
      400,
    );
  }

  const versionHeader = c.req.header("Poppy-Version");
  if (!versionHeader) {
    return c.json(
      {
        error: "version_unsupported",
        error_description: "Missing Poppy-Version header (supported: 1.0, 1.1).",
      },
      400,
    );
  }
  if (versionHeader !== "1.0" && versionHeader !== "1.1") {
    return c.json(
      {
        error: "version_unsupported",
        error_description: `Poppy-Version "${versionHeader}" is not supported.`,
      },
      400,
    );
  }

  const sessionHeader = c.req.header("Poppy-Session");
  if (!sessionHeader) {
    return c.json(
      {
        error: "invalid_session",
        error_description: "Missing Poppy-Session header.",
      },
      400,
    );
  }

  // Verify access token first if present so we can verify ath + client_id match
  const authCheck = await verifyIncomingAccessToken({
    store,
    issuer: origin,
    authHeader: c.req.header("Authorization"),
    dpopHeader: c.req.header("DPoP"),
    htm,
    htu,
  });

  if (authCheck.present && !authCheck.ok) {
    return c.json(
      {
        error: "invalid_token",
        error_description: authCheck.detail,
      },
      401,
      {
        "WWW-Authenticate": `${authCheck.scheme} resource_metadata="${origin}/.well-known/oauth-protected-resource", error="invalid_token", error_description="${authCheck.detail.replace(/"/g, "'")}"`,
      },
    );
  }

  const verified = await verifySessionJwt({
    sessionJwt: sessionHeader,
    expectedHtm: htm,
    expectedHtu: htu,
    expectedAud: origin,
    accessToken: authCheck.present ? authCheck.token : undefined,
    protocolVersion: versionHeader,
    allowHttpLoopback: isLoopbackHostname(new URL(origin).hostname),
    extensionsHeader: c.req.header("Poppy-Extensions"),
    resolveClient: createClientResolver(store, origin),
  });

  if (!verified.ok) {
    return c.json(
      {
        error: verified.error,
        error_description: verified.detail,
        checks: verified.checks,
      },
      400,
    );
  }

  if (authCheck.present && authCheck.clientId !== verified.context.clientId) {
    return c.json(
      {
        error: "invalid_session",
        error_description: "Access token client_id does not match Poppy-Session iss.",
      },
      400,
    );
  }

  const quota = await enforceRateLimit(
    c,
    `poppy:${verified.context.clientId}:${verified.context.sub}`,
    120,
  );
  if (quota) return quota;

  const sKey = sessionKey(
    verified.context.clientId,
    verified.context.sid,
    verified.context.sub,
  );
  let record = await store.get<PoppySessionRecord>(sKey);
  if (!record) {
    record = {
      key: sKey,
      client_id: verified.context.clientId,
      sid: verified.context.sid,
      sub: verified.context.sub,
      account_id: authCheck.present ? authCheck.accountId : undefined,
      ended: false,
      created_at: new Date().toISOString(),
    };
    await store.put(sKey, record, 86400);
  } else if (record.ended) {
    return c.json(
      {
        error: "session_ended",
        error_description: "This Poppy Session has ended. Start a new sid.",
      },
      400,
    );
  } else if (authCheck.present && record.account_id !== authCheck.accountId) {
    record.account_id = authCheck.accountId;
    await store.put(sKey, record, 86400);
  }

  c.set("session", verified.context);
  c.set("sessionRecord", record);
  if (authCheck.present) {
    c.set("authAccount", {
      account_id: authCheck.accountId,
      scopes: authCheck.scopes,
      client_id: authCheck.clientId,
      token_type: authCheck.tokenType,
    });
  }
  c.header("X-Poppy-Session-Sid", verified.context.sid);
  c.header("X-Poppy-Checks-Passed", String(verified.context.checks.length));
  return null;
}

export function requireScope(
  c: AppContext,
  scope: string,
): Response | null {
  const origin = c.get("origin");
  const auth = c.get("authAccount");
  if (!auth) {
    return c.json(
      {
        error: "authorization_required",
        error_description: `Sign-in required with scope "${scope}".`,
        required_scope: scope,
      },
      401,
      {
        "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource", scope="${scope}"`,
      },
    );
  }
  if (!auth.scopes.includes(scope)) {
    return c.json(
      {
        error: "insufficient_scope",
        error_description: `Missing required scope "${scope}".`,
        required_scope: scope,
      },
      403,
      {
        "WWW-Authenticate": `${auth.token_type} resource_metadata="${origin}/.well-known/oauth-protected-resource", error="insufficient_scope", scope="${scope}"`,
      },
    );
  }
  return null;
}
