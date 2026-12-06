import { Hono } from "hono";
import { exportJWK, importJWK, type JWK } from "jose";
import { findDuplicateJwkKids, openIdConfigurationUrl, selectPublicJwks, verifyOpenIDIdToken } from "@shared/openid";
import {
  createPkcePair,
  decodeJwtUnverified,
  generateKeyPairJwk,
  normalizeHtu,
  randomUrlSafeId,
  signClientAssertion,
  signDelegation,
  signDpopProof,
  signSessionJwt,
  verifySessionJwt,
} from "@shared/poppy-crypto";
import {
  validateAuthorizationServerMetadata,
  validateClientMetadata,
  validateDelegationJwtStructure,
  validateOpenIDProviderMetadata,
  validatePoppyJson,
  validateProtectedResourceMetadata,
} from "@shared/schemas";
import type {
  OAuthAuthorizationServerMetadata,
  OAuthProtectedResourceMetadata,
  OpenIDProviderMetadata,
  PoppyDiscovery,
  ValidationIssue,
} from "@shared/types";
import {
  type AppBindings,
  type AppVariables,
  buildBuiltinAgentClientMetadata,
  createClientResolver,
  enforceRateLimit,
  fetchExternalHttps,
  isLoopbackHostname,
  readLimitedResponseJson,
  readLimitedResponseText,
  validateSameOriginOrExternalHttpsUrl,
} from "./helpers";
import {
  getOrCreateKeyRing,
  type OAuthEndpointBinding,
  type OAuthPkceStateRecord,
} from "./store";

export type DispatchFn = (req: Request, env?: AppBindings) => Promise<Response>;

async function oauthSecretKey(prefix: string, secret: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  const hex = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${prefix}:${hex}`;
}

async function discoverAuthorizationServer(
  issuer: string,
  origin: string,
  env: AppBindings | undefined,
  selfDispatch: DispatchFn,
): Promise<OAuthAuthorizationServerMetadata> {
  const issuerUrl = validateSameOriginOrExternalHttpsUrl(issuer, origin);
  if (issuerUrl.search || issuerUrl.hash) {
    throw new Error("The OAuth issuer URL cannot contain a query or fragment.");
  }
  const issuerPath = issuerUrl.pathname.replace(/\/+$/, "");
  const metadataUrl = new URL(
    `/.well-known/oauth-authorization-server${issuerPath}`,
    issuerUrl.origin,
  );
  const metadataRequest = new Request(metadataUrl, {
    headers: { accept: "application/json" },
  });
  const response =
    metadataUrl.origin === new URL(origin).origin
      ? await selfDispatch(metadataRequest, env)
      : await fetchExternalHttps(metadataRequest);
  if (!response.ok) {
    throw new Error(`Authorization server metadata returned HTTP ${response.status}.`);
  }
  const metadata = await readLimitedResponseJson<OAuthAuthorizationServerMetadata>(response, 256_000);
  const validation = validateAuthorizationServerMetadata(metadata, {
    allowHttpLoopback: isLoopbackHostname(new URL(origin).hostname),
    requirePoppyExtensions: true,
  });
  if (!validation.valid || metadata.issuer !== issuer) {
    throw new Error("Authorization server metadata is invalid or its issuer does not match.");
  }
  for (const endpoint of [
    metadata.authorization_endpoint,
    metadata.device_authorization_endpoint,
    metadata.token_endpoint,
  ]) {
    if (endpoint) validateSameOriginOrExternalHttpsUrl(endpoint, origin);
  }
  return metadata;
}

async function discoverOpenIDProviderMetadata(
  issuer: string,
  origin: string,
  env: AppBindings | undefined,
  selfDispatch: DispatchFn,
): Promise<OpenIDProviderMetadata> {
  const issuerUrl = validateSameOriginOrExternalHttpsUrl(issuer, origin);
  if (issuerUrl.search || issuerUrl.hash) {
    throw new Error("The OpenID Provider issuer URL cannot contain a query or fragment.");
  }
  const metadataUrl = openIdConfigurationUrl(issuer);
  const request = new Request(metadataUrl, { headers: { accept: "application/json" } });
  const response =
    metadataUrl.origin === new URL(origin).origin
      ? await selfDispatch(request, env)
      : await fetchExternalHttps(request);
  if (!response.ok) {
    throw new Error(`OpenID Provider metadata returned HTTP ${response.status}.`);
  }
  const metadata = await readLimitedResponseJson<OpenIDProviderMetadata>(response, 256_000);
  const validation = validateOpenIDProviderMetadata(metadata, {
    expectedIssuer: issuer,
    allowHttpLoopback: isLoopbackHostname(new URL(origin).hostname),
  });
  if (!validation.valid) {
    throw new Error(validation.issues.map((issue) => issue.message).join(" "));
  }
  return metadata;
}

async function fetchOpenIDProviderJwks(
  metadata: OpenIDProviderMetadata,
  origin: string,
  env: AppBindings | undefined,
  selfDispatch: DispatchFn,
): Promise<{ keys: JWK[] }> {
  const jwksUrl = validateSameOriginOrExternalHttpsUrl(metadata.jwks_uri, origin);
  const request = new Request(jwksUrl, { headers: { accept: "application/json" } });
  const response =
    jwksUrl.origin === new URL(origin).origin
      ? await selfDispatch(request, env)
      : await fetchExternalHttps(request);
  if (!response.ok) {
    throw new Error(`OpenID Provider JWKS returned HTTP ${response.status}.`);
  }
  const jwks = await readLimitedResponseJson<{ keys?: JWK[] }>(response, 256_000);
  if (!Array.isArray(jwks.keys) || jwks.keys.length === 0 || jwks.keys.length > 50) {
    throw new Error("OpenID Provider JWKS must contain between 1 and 50 keys.");
  }
  const publicJwks = selectPublicJwks(jwks.keys);
  if (publicJwks.containsPrivateMaterial) {
    throw new Error("OpenID Provider JWKS contains private key material.");
  }
  return { keys: publicJwks.keys };
}

async function discoverPoppyResource(
  resourceOrigin: string,
  origin: string,
  env: AppBindings | undefined,
  selfDispatch: DispatchFn,
): Promise<PoppyDiscovery> {
  const resourceUrl = validateSameOriginOrExternalHttpsUrl(resourceOrigin, origin);
  if (resourceUrl.pathname !== "/" || resourceUrl.search || resourceUrl.hash) {
    throw new Error("The Poppy resource must be an origin without a path, query, or fragment.");
  }
  const manifestUrl = new URL("/.well-known/poppy.json", resourceUrl.origin);
  const response =
    manifestUrl.origin === new URL(origin).origin
      ? await selfDispatch(new Request(manifestUrl, { headers: { accept: "application/json" } }), env)
      : await fetchExternalHttps(new Request(manifestUrl, { headers: { accept: "application/json" } }));
  if (!response.ok) throw new Error("The target domain does not publish a Poppy discovery document.");
  const manifest = await readLimitedResponseJson<PoppyDiscovery>(response, 256_000);
  const validation = validatePoppyJson(manifest, {
    expectedHost: resourceUrl.host,
    allowHttpLoopback: isLoopbackHostname(new URL(origin).hostname),
  });
  if (!validation.valid) throw new Error("The target domain's Poppy discovery document is invalid.");
  return manifest;
}

function sameEndpoint(left: string, right: URL): boolean {
  try {
    const candidate = new URL(left);
    return candidate.origin === right.origin && candidate.pathname === right.pathname && candidate.search === right.search;
  } catch {
    return false;
  }
}

async function readMcpJsonResponse(response: Response): Promise<Record<string, unknown>> {
  if (response.headers.get("content-type")?.includes("text/event-stream")) {
    const text = await readLimitedResponseText(response, 256_000);
    for (const line of text.split(/\r?\n/)) {
      if (!line.startsWith("data:")) continue;
      const payload = line.slice(5).trim();
      if (!payload || payload === "[DONE]") continue;
      try {
        const parsed = JSON.parse(payload);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          return parsed as Record<string, unknown>;
        }
      } catch {
        // Ignore non-JSON event payloads and look for the next data event.
      }
    }
    throw new Error("The MCP event stream did not contain a JSON response.");
  }
  return readLimitedResponseJson<Record<string, unknown>>(response, 256_000);
}

export function createPlaygroundRouter(selfDispatch: DispatchFn) {
  const router = new Hono<{ Bindings: AppBindings; Variables: AppVariables }>();

  router.use("/api/playground/*", async (c, next) => {
    const requestOrigin = c.req.header("Origin");
    const contentLength = Number(c.req.header("Content-Length") ?? 0);
    const requestUrlOrigin = new URL(c.req.url).origin;
    const allowedOrigins = new Set([c.get("origin"), requestUrlOrigin]);
    const localWorkerOrigin = new URL(c.get("origin"));
    const requestIsLocalDevOrigin = (() => {
      if (!requestOrigin || !isLoopbackHostname(localWorkerOrigin.hostname)) return false;
      try {
        return isLoopbackHostname(new URL(requestOrigin).hostname);
      } catch {
        return false;
      }
    })();
    if (requestOrigin && !allowedOrigins.has(requestOrigin) && !requestIsLocalDevOrigin) {
      return c.json({ error: "same_origin_required" }, 403);
    }
    if (Number.isFinite(contentLength) && contentLength > 1_000_000) {
      return c.json({ error: "request_too_large", limit_bytes: 1_000_000 }, 413);
    }
    const path = new URL(c.req.url).pathname;
    const bucket = path.includes("inspect-domain")
      ? "playground:inspect"
      : path.includes("sign-and-send")
        ? "playground:sign"
        : path.includes("oauth-")
          ? "playground:oauth"
          : "playground:general";
    const limit = bucket === "playground:oauth" ? 12 : bucket === "playground:inspect" ? 30 : 60;
    const limited = await enforceRateLimit(c, bucket, limit);
    if (limited) return limited;
    await next();
  });

  // Built-in Personal Agent CIMD & JWKS
  router.get("/agent/client.json", (c) => {
    const origin = c.get("origin");
    return c.json(buildBuiltinAgentClientMetadata(origin), 200, {
      "Cache-Control": "public, max-age=60",
    });
  });

  router.get("/agent/jwks.json", async (c) => {
    const ring = await getOrCreateKeyRing(c.get("store"));
    return c.json(
      {
        keys: [ring.agentEs256.publicJwk, ring.agentPs384.publicJwk],
      },
      200,
      { "Cache-Control": "public, max-age=60" },
    );
  });

  router.get("/agent/callback", (c) => {
    return c.html(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><meta name="referrer" content="no-referrer" /><title>Finishing sign-in · Personal Agent Protocol Lab</title></head>
<body style="margin:0;background:#f4f2ec;color:#171a15;font-family:system-ui,sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;">
  <main style="max-width:440px;width:100%;background:#fff;border:1px solid #e4e0d7;border-radius:16px;padding:24px;">
    <h1 style="margin:0 0 8px 0;font-size:18px;">Finishing sign-in</h1>
    <p id="status" style="margin:0;font-size:14px;color:#66675f;">Returning the authorization response to Poppy Lab…</p>
  </main>
  <script src="/agent-callback.js" defer></script>
</body>
</html>`);
  });

  // Domain Inspector & Live Discovery Validator
  router.post("/api/playground/inspect-domain", async (c) => {
    const origin = c.get("origin");
    const selfHost = new URL(origin).host.toLowerCase();
    const localApp = isLoopbackHostname(new URL(origin).hostname);
    const browserOrigin = c.req.header("Origin");
    let localFrontendOrigin: string | null = null;
    if (localApp && browserOrigin) {
      try {
        const parsedBrowserOrigin = new URL(browserOrigin);
        if (isLoopbackHostname(parsedBrowserOrigin.hostname)) {
          localFrontendOrigin = parsedBrowserOrigin.origin;
        }
      } catch {
        // Invalid Origin values never qualify for local self-dispatch.
      }
    }
    const body = (await c.req.json().catch(() => null)) as {
      domain?: string;
      runProbe?: boolean;
    } | null;

    if (!body?.domain) {
      return c.json({ error: "domain is required" }, 400);
    }

    const raw = body.domain.trim();
    const hasExplicitScheme = /^https?:\/\//i.test(raw);
    const withScheme = hasExplicitScheme ? raw : `https://${raw}`;
    let targetOrigin: string;
    let targetHost: string;
    let inputIssuer: string;
    try {
      const parsed = new URL(withScheme);
      if (parsed.username || parsed.password || parsed.search || parsed.hash) {
        return c.json({ error: "Issuer URL cannot contain credentials, a query, or a fragment." }, 400);
      }
      targetOrigin =
        localApp && isLoopbackHostname(parsed.hostname)
          ? hasExplicitScheme
            ? parsed.origin
            : `http://${parsed.host}`
          : `https://${parsed.host}`;
      targetHost = parsed.host.toLowerCase();
      inputIssuer = `${targetOrigin}${parsed.pathname === "/" ? "" : parsed.pathname}`;
    } catch {
      return c.json({ error: "Invalid domain or URL" }, 400);
    }
    const allowHttpLoopback =
      localApp && isLoopbackHostname(new URL(targetOrigin).hostname);

    const smartFetch = async (url: string, init?: RequestInit): Promise<Response> => {
      const parsed = new URL(url);
      if (parsed.host.toLowerCase() === selfHost || parsed.origin === localFrontendOrigin) {
        return selfDispatch(new Request(url, init), c.env);
      }
      return fetchExternalHttps(url, init);
    };

    const issues: ValidationIssue[] = [];
    const checks: Array<{
      id: string;
      label: string;
      status: "pass" | "warn" | "fail" | "skip";
      detail: string;
    }> = [];

    let poppyDoc: PoppyDiscovery | null = null;
    let prmDoc: OAuthProtectedResourceMetadata | null = null;
    let asDoc: OAuthAuthorizationServerMetadata | null = null;
    let jwksDoc: { keys?: JWK[] } | null = null;
    let oidcDoc: OpenIDProviderMetadata | null = null;
    let oidcJwksDoc: { keys?: JWK[] } | null = null;

    // 1. Fetch /.well-known/poppy.json
    const poppyUrl = `${targetOrigin}/.well-known/poppy.json`;
    try {
      const res = await smartFetch(poppyUrl, { headers: { accept: "application/json" } });
      if (!res.ok) {
        checks.push({
          id: "discovery.poppy",
          label: "GET /.well-known/poppy.json",
          status: "fail",
          detail: `HTTP ${res.status} from ${poppyUrl}`,
        });
      } else {
        poppyDoc = await readLimitedResponseJson<PoppyDiscovery>(res);
        const val = validatePoppyJson(poppyDoc, {
          expectedHost: targetHost,
          allowHttpLoopback,
        });
        issues.push(...val.issues);
        checks.push({
          id: "discovery.poppy",
          label: "GET /.well-known/poppy.json",
          status: val.valid ? "pass" : "fail",
          detail: val.valid
            ? `Valid PAP ${poppyDoc.protocol_version} manifest for ${poppyDoc.organization.name}.`
            : `${val.issues.filter((i) => i.level === "error").length} schema error(s).`,
        });
      }
    } catch (err) {
      checks.push({
        id: "discovery.poppy",
        label: "GET /.well-known/poppy.json",
        status: "fail",
        detail: err instanceof Error ? err.message : "Fetch failed",
      });
    }

    // 2. Fetch /.well-known/oauth-protected-resource
    const prmUrl = `${targetOrigin}/.well-known/oauth-protected-resource`;
    try {
      const res = await smartFetch(prmUrl, { headers: { accept: "application/json" } });
      if (!res.ok) {
        checks.push({
          id: "discovery.prm",
          label: "GET /.well-known/oauth-protected-resource",
          status: poppyDoc?.auth?.issuer ? "fail" : "warn",
          detail: `HTTP ${res.status} (optional only for issuerless companies)`,
        });
      } else {
        prmDoc = await readLimitedResponseJson<OAuthProtectedResourceMetadata>(res);
        const prmVal = validateProtectedResourceMetadata(prmDoc, { allowHttpLoopback });
        issues.push(...prmVal.issues);
        const resourceMatch = prmDoc.resource === targetOrigin;
        if (!resourceMatch) {
          issues.push({
            level: "error",
            code: "prm.resource_mismatch",
            path: "$.resource",
            message: `PRM resource (${prmDoc.resource}) must equal ${targetOrigin}.`,
          });
        }
        checks.push({
          id: "discovery.prm",
          label: "GET /.well-known/oauth-protected-resource",
          status: prmVal.valid && resourceMatch ? "pass" : "fail",
          detail: `resource=${prmDoc.resource}, authorization_servers=${(prmDoc.authorization_servers ?? []).join(", ") || "none"}`,
        });
      }
    } catch (err) {
      checks.push({
        id: "discovery.prm",
        label: "GET /.well-known/oauth-protected-resource",
        status: "warn",
        detail: err instanceof Error ? err.message : "Fetch failed",
      });
    }

    // 3. Determine & fetch OAuth AS metadata
    const issuerCandidate = poppyDoc?.auth?.issuer || prmDoc?.authorization_servers?.[0];
    let issuer = inputIssuer;
    if (issuerCandidate) {
      try {
        validateSameOriginOrExternalHttpsUrl(issuerCandidate, origin);
        issuer = issuerCandidate;
      } catch (err) {
        issues.push({
          level: "error",
          code: "issuer.invalid",
          path: "$.auth.issuer",
          message: err instanceof Error ? err.message : "The published issuer URL is invalid.",
        });
      }
    }
    if (issuer) {
      try {
        const issuerUrl = new URL(issuer);
        if (issuerUrl.search || issuerUrl.hash) throw new Error("The issuer URL cannot contain a query or fragment.");
        const asUrl = `${issuerUrl.origin}/.well-known/oauth-authorization-server${issuerUrl.pathname.replace(/\/+$/, "")}`;
        const res = await smartFetch(asUrl, { headers: { accept: "application/json" } });
        if (!res.ok) {
          checks.push({
            id: "discovery.as",
            label: "GET /.well-known/oauth-authorization-server",
            status: "fail",
            detail: `HTTP ${res.status} from ${asUrl}`,
          });
        } else {
          asDoc = await readLimitedResponseJson<OAuthAuthorizationServerMetadata>(res);
          const requiresPoppyResourceBinding = Boolean(poppyDoc?.auth?.issuer);
          const asVal = validateAuthorizationServerMetadata(asDoc, {
            allowHttpLoopback,
            requirePoppyExtensions: requiresPoppyResourceBinding,
          });
          issues.push(...asVal.issues);
          const issuerMatches = asDoc.issuer === issuer;
          if (!issuerMatches) {
            issues.push({
              level: "error",
              code: "as.issuer_mismatch",
              path: "$.issuer",
              message: `AS issuer (${asDoc.issuer}) must exactly match the discovered issuer (${issuer}).`,
            });
          }
          const includesTarget = !requiresPoppyResourceBinding || asDoc.protected_resources?.includes(targetOrigin) === true;
          if (requiresPoppyResourceBinding && !includesTarget) {
            issues.push({
              level: "error",
              code: "as.protected_resources_missing_target",
              path: "$.protected_resources",
              message: `AS protected_resources must include ${targetOrigin}.`,
            });
          }
          checks.push({
            id: "discovery.as",
            label: "GET /.well-known/oauth-authorization-server",
            status: asVal.valid && includesTarget && issuerMatches ? "pass" : "fail",
            detail: `grants=${asDoc.grant_types_supported?.join(", ") || "none"}`,
          });

          if (issuerMatches && typeof asDoc.jwks_uri === "string") {
            const jwksUrl = validateSameOriginOrExternalHttpsUrl(asDoc.jwks_uri, origin);
            const jRes = await smartFetch(jwksUrl.toString(), { headers: { accept: "application/json" } });
            if (jRes.ok) {
              const fetchedJwks = await readLimitedResponseJson<{ keys?: unknown[] }>(jRes, 256_000);
              const publicJwks = selectPublicJwks(fetchedJwks.keys);
              const duplicateKids = findDuplicateJwkKids(publicJwks.keys);
              if (!publicJwks.containsPrivateMaterial) jwksDoc = { keys: publicJwks.keys };
              if (duplicateKids.length > 0) {
                issues.push({
                  level: "error",
                  code: "as.jwks_duplicate_kid",
                  path: "$.jwks.keys",
                  message: `JWKS contains duplicate kid values: ${duplicateKids.join(", ")}.`,
                });
              }
              checks.push({
                id: "discovery.jwks",
                label: "Authorization Server JWKS",
                status: publicJwks.containsPrivateMaterial || duplicateKids.length > 0
                  ? "fail"
                  : publicJwks.keys.length > 0
                    ? "pass"
                    : "warn",
                detail: publicJwks.containsPrivateMaterial
                  ? "JWKS contains private key material; it was not returned to the browser."
                  : duplicateKids.length > 0
                    ? `Duplicate kid values: ${duplicateKids.join(", ")}.`
                    : `${publicJwks.keys.length} public key(s) published.`,
              });
            }
          }
        }
      } catch (err) {
        checks.push({
          id: "discovery.as",
          label: "GET /.well-known/oauth-authorization-server",
          status: "fail",
          detail: err instanceof Error ? err.message : "Fetch failed",
        });
      }
    } else {
      checks.push({
        id: "discovery.as",
        label: "OAuth Authorization Server",
        status: "skip",
        detail: "No issuer declared (signed-out / issuerless discovery).",
      });
    }

    // 4. Optional OpenID Provider Discovery. OIDC has its own well-known path and is
    // reported independently so an OAuth-only issuer remains a valid result.
    if (issuer) {
      try {
        const oidcUrl = openIdConfigurationUrl(issuer).toString();
        const res = await smartFetch(oidcUrl, { headers: { accept: "application/json" } });
        if (!res.ok) {
          checks.push({
            id: "discovery.oidc",
            label: "OpenID Provider Discovery",
            status: "warn",
            detail: `HTTP ${res.status}; OpenID Connect metadata is optional for OAuth-only issuers.`,
          });
        } else {
          try {
            oidcDoc = await readLimitedResponseJson<OpenIDProviderMetadata>(res, 256_000);
            const oidcValidation = validateOpenIDProviderMetadata(oidcDoc, {
              expectedIssuer: issuer,
              allowHttpLoopback,
            });
            issues.push(...oidcValidation.issues);
            const issuerMatches = oidcDoc.issuer === issuer;
            const codeSupported = oidcDoc.response_types_supported?.includes("code") === true;
            const metadataStatus = !oidcValidation.valid || !issuerMatches
              ? "fail"
              : codeSupported
                ? "pass"
                : "warn";
            checks.push({
              id: "discovery.oidc",
              label: "OpenID Provider Discovery",
              status: metadataStatus,
              detail: `issuer=${oidcDoc.issuer}; code response=${codeSupported ? "supported" : "not advertised"}`,
            });

            if (oidcValidation.valid && issuerMatches) {
              const jwksUrl = validateSameOriginOrExternalHttpsUrl(oidcDoc.jwks_uri, origin);
              const jwksRes = await smartFetch(jwksUrl.toString(), {
                headers: { accept: "application/json" },
              });
              if (!jwksRes.ok) {
                checks.push({
                  id: "discovery.oidc-jwks",
                  label: "OpenID Provider JWKS",
                  status: "fail",
                  detail: `HTTP ${jwksRes.status} from the advertised JWKS URI.`,
                });
              } else {
                const fetchedJwks = await readLimitedResponseJson<{ keys?: unknown[] }>(jwksRes, 256_000);
                const publicJwks = selectPublicJwks(fetchedJwks.keys);
                const duplicateKids = findDuplicateJwkKids(publicJwks.keys);
                if (publicJwks.containsPrivateMaterial) {
                  checks.push({
                    id: "discovery.oidc-jwks",
                    label: "OpenID Provider JWKS",
                    status: "fail",
                    detail: "The advertised JWKS contains private key material; it was not returned to the browser.",
                  });
                } else {
                  oidcJwksDoc = { keys: publicJwks.keys };
                  if (duplicateKids.length > 0) {
                    issues.push({
                      level: "error",
                      code: "oidc.jwks_duplicate_kid",
                      path: "$.jwks.keys",
                      message: `OpenID Provider JWKS contains duplicate kid values: ${duplicateKids.join(", ")}.`,
                    });
                  }
                  checks.push({
                    id: "discovery.oidc-jwks",
                    label: "OpenID Provider JWKS",
                    status: duplicateKids.length > 0
                      ? "fail"
                      : (oidcJwksDoc.keys?.length ?? 0) > 0
                        ? "pass"
                        : "warn",
                    detail: duplicateKids.length > 0
                      ? `Duplicate kid values: ${duplicateKids.join(", ")}.`
                      : `${oidcJwksDoc.keys?.length ?? 0} public key(s) published.`,
                  });
                }
              }
            }
          } catch (err) {
            checks.push({
              id: "discovery.oidc",
              label: "OpenID Provider Discovery",
              status: "fail",
              detail: err instanceof Error ? err.message : "OpenID Provider metadata could not be read.",
            });
          }
        }
      } catch (err) {
        checks.push({
          id: "discovery.oidc",
          label: "OpenID Provider Discovery",
          status: "warn",
          detail: err instanceof Error ? err.message : "OpenID Provider Discovery could not be fetched.",
        });
      }
    } else {
      checks.push({
        id: "discovery.oidc",
        label: "OpenID Provider Discovery",
        status: "skip",
        detail: "No issuer was declared, so OpenID Provider Discovery was not attempted.",
      });
    }

    // 5. Optional live Session header probe
    if (body.runProbe && poppyDoc) {
      const convEndpoint = poppyDoc.agent?.protocols?.find((p) => p.type === "poppy")?.endpoint;
      if (convEndpoint) {
        const probeUrl = `${convEndpoint.replace(/\/+$/, "")}/cnv_probe_${randomUrlSafeId(6)}/events`;
        try {
          const ring = await getOrCreateKeyRing(c.get("store"));
          const delegated = await generateKeyPairJwk("ES256");
          const clientId = `${origin}/agent/client.json`;
          const dlg = await signDelegation({
            rootPrivateJwk: ring.agentEs256.privateJwk,
            rootAlg: "ES256",
            rootKid: ring.agentEs256.kid,
            delegatedPublicJwk: delegated.publicJwk,
            iss: clientId,
          });
          const aud = issuer ?? targetOrigin;
          const sessionJwt = await signSessionJwt({
            delegatedPrivateJwk: delegated.privateJwk,
            delegatedPublicJwk: delegated.publicJwk,
            delegationJwt: dlg,
            iss: clientId,
            aud,
            sid: randomUrlSafeId(20),
            sub: `sub_${randomUrlSafeId(12)}`,
            htm: "GET",
            htu: probeUrl,
          });

          const [noHeaderRes, validHeaderRes] = await Promise.all([
            smartFetch(probeUrl, { headers: { "Poppy-Version": poppyDoc.protocol_version } }),
            smartFetch(probeUrl, {
              headers: {
                "Poppy-Version": poppyDoc.protocol_version,
                "Poppy-Session": sessionJwt,
              },
            }),
          ]);

          const missingOk = noHeaderRes.status === 400;
          const acceptedOk = validHeaderRes.status === 404 || validHeaderRes.ok;
          checks.push({
            id: "probe.session",
            label: "Live Poppy-Session Probe",
            status: missingOk && acceptedOk ? "pass" : "warn",
            detail: `Without header: HTTP ${noHeaderRes.status}; With valid Poppy-Session: HTTP ${validHeaderRes.status}`,
          });
        } catch (err) {
          checks.push({
            id: "probe.session",
            label: "Live Poppy-Session Probe",
            status: "warn",
            detail: err instanceof Error ? err.message : "Probe failed",
          });
        }
      }
    }

    return c.json({
      targetOrigin,
      checks,
      issues,
      documents: {
        poppy: poppyDoc,
        protectedResource: prmDoc,
        authorizationServer: asDoc,
        jwks: jwksDoc,
        openIdProvider: oidcDoc,
        openIdJwks: oidcJwksDoc,
      },
    });
  });

  // Read a public OpenAPI document declared by a same-origin Poppy site.
  router.post("/api/playground/fetch-openapi", async (c) => {
    const appOrigin = c.get("origin");
    const body = (await c.req.json().catch(() => null)) as {
      url?: string;
      targetOrigin?: string;
    } | null;
    if (!body?.url || !body.targetOrigin) {
      return c.json({ error: "url and targetOrigin are required" }, 400);
    }

    let target: URL;
    let expectedOrigin: string;
    try {
      target = new URL(body.url);
      expectedOrigin = new URL(body.targetOrigin).origin;
    } catch {
      return c.json({ error: "Invalid OpenAPI URL or target origin" }, 400);
    }

    const host = target.hostname.toLowerCase();
    const localSelf = expectedOrigin === new URL(appOrigin).origin && isLoopbackHostname(host);
    const privateIpv4 =
      /^(10\.|127\.|169\.254\.|192\.168\.)/.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host);
    if (
      (target.protocol !== "https:" && !localSelf) ||
      target.origin !== expectedOrigin ||
      (isLoopbackHostname(host) && !localSelf) ||
      privateIpv4 ||
      host.endsWith(".local") ||
      host.endsWith(".internal")
    ) {
      return c.json(
        { error: "Only public HTTPS OpenAPI documents on the selected site can be read." },
        400,
      );
    }

    try {
      const request = new Request(target.toString(), {
        headers: { accept: "application/json" },
        redirect: "manual",
      });
      const response = localSelf
        ? await selfDispatch(request, c.env)
        : await fetchExternalHttps(request);
      const text = await readLimitedResponseText(response, 1_000_000);
      let responseBody: unknown = text;
      try {
        responseBody = JSON.parse(text);
      } catch {
        // Preserve non-JSON responses so the inspector can explain them.
      }
      return c.json({
        url: target.toString(),
        status: response.status,
        statusText: response.statusText,
        contentType: response.headers.get("content-type"),
        body: responseBody,
      });
    } catch (error) {
      return c.json(
        {
          error: "openapi_fetch_failed",
          detail: error instanceof Error ? error.message : "The OpenAPI document could not be fetched.",
        },
        502,
      );
    }
  });

  // Verify any pasted Poppy-Session JWT or poppy_dlg JWT or validate JSON
  router.post("/api/playground/verify-jwt", async (c) => {
    const store = c.get("store");
    const origin = c.get("origin");
    const body = (await c.req.json().catch(() => null)) as {
      token?: string;
      htm?: string;
      htu?: string;
      aud?: string;
      accessToken?: string;
      protocolVersion?: string;
    } | null;

    if (!body?.token) {
      return c.json({ error: "token is required" }, 400);
    }

    const decoded = decodeJwtUnverified(body.token.trim());
    if (!decoded) {
      return c.json({ error: "Invalid JWT format (expected header.payload.signature)" }, 400);
    }

    if (decoded.header.typ === "poppy-delegation+jwt") {
      const struct = validateDelegationJwtStructure(decoded.header, decoded.payload, {
        allowHttpLoopback: isLoopbackHostname(new URL(origin).hostname),
      });
      return c.json({
        kind: "poppy-delegation+jwt",
        decoded,
        structure: struct,
        verification: null,
      });
    }

    const iss = typeof decoded.payload.iss === "string" ? decoded.payload.iss : "";
    const decodedDlg =
      typeof decoded.header.poppy_dlg === "string"
        ? decodeJwtUnverified(decoded.header.poppy_dlg)
        : null;

    const htm = body.htm || String(decoded.payload.htm || "GET");
    const htu = body.htu || String(decoded.payload.htu || `${origin}/api/demo/catalog`);
    const aud = body.aud || String(decoded.payload.aud || origin);

    const verified = await verifySessionJwt({
      sessionJwt: body.token.trim(),
      expectedHtm: htm,
      expectedHtu: htu,
      expectedAud: aud,
      accessToken: body.accessToken || undefined,
      protocolVersion: body.protocolVersion || "1.0",
        allowHttpLoopback: isLoopbackHostname(new URL(origin).hostname),
      resolveClient: createClientResolver(store, origin),
    });

    return c.json({
      kind: "poppy-session+jwt",
      decoded,
      decodedDelegation: decodedDlg,
      verification: verified,
    });
  });

  router.post("/api/playground/verify-oidc-token", async (c) => {
    const body = (await c.req.json().catch(() => null)) as {
      token?: string;
      issuer?: string;
      clientId?: string;
      nonce?: string;
      jwks?: unknown;
    } | null;
    if (
      !body ||
      typeof body.token !== "string" ||
      typeof body.issuer !== "string" ||
      typeof body.clientId !== "string" ||
      !body.token.trim() ||
      !body.issuer.trim() ||
      !body.clientId.trim()
    ) {
      return c.json({ error: "token, issuer, and clientId are required" }, 400);
    }
    if (
      body.token.length > 64_000 ||
      body.issuer.length > 2_048 ||
      body.clientId.length > 2_048 ||
      (body.nonce !== undefined && (typeof body.nonce !== "string" || body.nonce.length > 256))
    ) {
      return c.json({ error: "input_limit_exceeded" }, 413);
    }
    if (JSON.stringify(body.jwks ?? null).length > 256_000) {
      return c.json({ error: "jwks_too_large" }, 413);
    }

    const result = await verifyOpenIDIdToken({
      token: body.token.trim(),
      issuer: body.issuer,
      clientId: body.clientId,
      nonce: body.nonce,
      jwks: body.jwks,
    });
    return c.json({
      kind: "openid-connect-id-token",
      verified: result.ok,
      decodedUnverified: result.decoded,
      verifiedClaims: result.verifiedClaims,
      checks: result.checks,
    });
  });

  // Validate pasted JSON document (poppy.json | client-metadata | as-metadata | prm-metadata)
  router.post("/api/playground/validate-json", async (c) => {
    const body = (await c.req.json().catch(() => null)) as {
      kind?: "poppy" | "client-metadata" | "authorization-server" | "protected-resource" | "openid-provider";
      json?: unknown;
    } | null;

    if (!body?.kind || body.json === undefined) {
      return c.json({ error: "kind and json are required" }, 400);
    }

    const result =
      body.kind === "poppy"
        ? validatePoppyJson(body.json)
        : body.kind === "client-metadata"
          ? validateClientMetadata(body.json)
          : body.kind === "authorization-server"
            ? validateAuthorizationServerMetadata(body.json)
            : body.kind === "protected-resource"
              ? validateProtectedResourceMetadata(body.json)
              : validateOpenIDProviderMetadata(body.json);

    return c.json(result);
  });

  // Sign & Send a real Poppy-Session request from the built-in Personal Agent
  router.post("/api/playground/agent/sign-and-send", async (c) => {
    const store = c.get("store");
    const origin = c.get("origin");
    const body = (await c.req.json().catch(() => null)) as {
      targetUrl?: string;
      method?: string;
      requestBody?: unknown;
      aud?: string;
      sid?: string;
      sub?: string;
      agentId?: string;
      delegationAlg?: "ES256" | "PS384";
      delegationTtl?: number;
      protocolVersion?: string;
      accessToken?: string;
      tokenType?: "Bearer" | "DPoP";
      dpopPrivateJwk?: JWK;
      dpopPublicJwk?: JWK;
      faultInjection?:
        | "none"
        | "missing_session"
        | "bad_typ"
        | "bad_thumbprint"
        | "expired_delegation"
        | "missing_version"
        | "bad_ath";
    } | null;

    if (!body?.targetUrl) {
      return c.json({ error: "targetUrl is required" }, 400);
    }

    let parsedTarget: URL;
    try {
      const target = body.targetUrl.startsWith("/")
        ? new URL(body.targetUrl, origin).toString()
        : body.targetUrl;
      parsedTarget = validateSameOriginOrExternalHttpsUrl(target, origin);
    } catch (error) {
      return c.json({
        error: "invalid_target_url",
        detail: error instanceof Error ? error.message : "targetUrl must be a same-origin path or public HTTPS URL.",
      }, 400);
    }
    const fullUrl = parsedTarget.toString();
    const isSelfTarget = parsedTarget.origin === new URL(origin).origin;

    const method = (body.method || "GET").toUpperCase();
    if (!["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      return c.json({ error: "unsupported_method" }, 400);
    }
    const fault = body.faultInjection || "none";
    const rpc = typeof body.requestBody === "object" && body.requestBody !== null && !Array.isArray(body.requestBody)
      ? body.requestBody as Record<string, unknown>
      : null;
    const externalToolsList =
      method === "POST" &&
      rpc?.jsonrpc === "2.0" &&
      rpc.method === "tools/list" &&
      !body.accessToken &&
      fault === "none";
    if (!isSelfTarget && !externalToolsList && method !== "GET" && method !== "HEAD") {
      return c.json({
        error: "external_write_requires_domain_verification",
        detail: "External writes and MCP tool calls are disabled; only published tools/list is allowed.",
      }, 403);
    }
    if (!isSelfTarget && fault !== "none") {
      return c.json({ error: "fault_injection_requires_local_target" }, 400);
    }
    let externalManifest: PoppyDiscovery | null = null;
    if (!isSelfTarget) {
      try {
        externalManifest = await discoverPoppyResource(parsedTarget.origin, origin, c.env, selfDispatch);
      } catch (error) {
        return c.json({
          error: "target_domain_not_verified",
          detail: error instanceof Error ? error.message : "The target must publish a valid Poppy discovery document.",
        }, 403);
      }
      if (externalToolsList) {
        const declaredMcpEndpoint = externalManifest.apis?.some(
          (api) => api.type === "mcp" && sameEndpoint(api.url, parsedTarget),
        );
        if (!declaredMcpEndpoint) {
          return c.json({ error: "mcp_endpoint_not_published" }, 403);
        }
      }
    }
    if (!isSelfTarget && body.accessToken) {
      const accessBinding = await store.get<OAuthEndpointBinding>(
        await oauthSecretKey("oauth_access", body.accessToken),
      );
      if (
        !accessBinding ||
        accessBinding.resource !== parsedTarget.origin ||
        accessBinding.issuer !== externalManifest?.auth?.issuer
      ) {
        return c.json({ error: "access_token_not_bound_to_target" }, 403);
      }
    }
    const aud = isSelfTarget ? origin : parsedTarget.origin;
    const sid = body.sid || randomUrlSafeId(20);
    const sub = body.sub || `sub_${randomUrlSafeId(12)}`;
    const agentId = body.agentId || "playground-assistant";
    const delegationAlg = body.delegationAlg === "PS384" ? "PS384" : "ES256";
    const protocolVersion = body.protocolVersion || "1.0";
    const requestedDelegationTtl =
      typeof body.delegationTtl === "number" && Number.isFinite(body.delegationTtl)
        ? Math.floor(body.delegationTtl)
        : 3600;
    const delegationTtl = Math.max(60, Math.min(3600, requestedDelegationTtl));

    const ring = await getOrCreateKeyRing(store);
    const rootKey = delegationAlg === "PS384" ? ring.agentPs384 : ring.agentEs256;
    const delegated = await generateKeyPairJwk("ES256");
    const clientId = `${origin}/agent/client.json`;

    const now = Math.floor(Date.now() / 1000);
    let delegationJwt = await signDelegation({
      rootPrivateJwk: rootKey.privateJwk,
      rootAlg: delegationAlg,
      rootKid: rootKey.kid,
      delegatedPublicJwk: delegated.publicJwk,
      iss: clientId,
      ttlSeconds: delegationTtl,
      now: fault === "expired_delegation" ? now - 7200 : now,
    });

    // If fault=expired_delegation, re-sign with exp in the past explicitly
    if (fault === "expired_delegation") {
      const { SignJWT } = await import("jose");
      const key = await importJWK(rootKey.privateJwk, delegationAlg);
      const { d, p, q, dp, dq, qi, k, ...pub } = delegated.publicJwk as Record<string, unknown>;
      void d; void p; void q; void dp; void dq; void qi; void k;
      delegationJwt = await new SignJWT({
        iss: clientId,
        cnf: { jwk: pub },
        iat: now - 7200,
        exp: now - 3600,
        jti: randomUrlSafeId(20),
      })
        .setProtectedHeader({ alg: delegationAlg, typ: "poppy-delegation+jwt", kid: rootKey.kid })
        .sign(key);
    }

    let sessionJwt = await signSessionJwt({
      delegatedPrivateJwk: delegated.privateJwk,
      delegatedPublicJwk: delegated.publicJwk,
      delegationJwt,
      iss: clientId,
      aud,
      sid,
      sub,
      agentId,
      htm: method,
      htu: fullUrl,
      accessToken:
        fault === "bad_ath"
          ? "tampered-token-for-ath-mismatch"
          : body.accessToken || undefined,
    });

    if (fault === "bad_typ" || fault === "bad_thumbprint") {
      const { SignJWT } = await import("jose");
      const key = await importJWK(delegated.privateJwk, "ES256");
      const decoded = decodeJwtUnverified(sessionJwt)!;
      sessionJwt = await new SignJWT(decoded.payload)
        .setProtectedHeader({
          typ: fault === "bad_typ" ? "JWT" : "poppy-session+jwt",
          alg: "ES256",
          kid: fault === "bad_thumbprint" ? "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" : String(decoded.header.kid),
          poppy_dlg: delegationJwt,
        })
        .sign(key);
    }

    const headers: Record<string, string> = {
      accept: "application/json",
    };
    if (rpc?.jsonrpc === "2.0") {
      headers.accept = "application/json, text/event-stream";
    }
    if (fault !== "missing_version") {
      headers["Poppy-Version"] = protocolVersion;
    }
    if (fault !== "missing_session") {
      headers["Poppy-Session"] = sessionJwt;
    }
    if (body.accessToken) {
      const scheme = body.tokenType === "DPoP" ? "DPoP" : "Bearer";
      headers["Authorization"] = `${scheme} ${body.accessToken}`;
      if (scheme === "DPoP" && body.dpopPrivateJwk && body.dpopPublicJwk) {
        headers["DPoP"] = await signDpopProof({
          dpopPrivateJwk: body.dpopPrivateJwk,
          dpopPublicJwk: body.dpopPublicJwk,
          htm: method,
          htu: fullUrl,
          accessToken: body.accessToken,
        });
      }
    }

    let serializedBody: string | undefined;
    if (body.requestBody !== undefined && method !== "GET" && method !== "HEAD") {
      headers["content-type"] = "application/json";
      serializedBody =
        typeof body.requestBody === "string"
          ? body.requestBody
          : JSON.stringify(body.requestBody);
    }

    const req = new Request(fullUrl, {
      method,
      headers,
      body: serializedBody,
    });

    const res = isSelfTarget
      ? await selfDispatch(req, c.env)
      : await fetchExternalHttps(req);

    let responseJson: unknown;
    if (rpc?.jsonrpc === "2.0") {
      try {
        responseJson = await readMcpJsonResponse(res);
      } catch (error) {
        responseJson = error instanceof Error ? error.message : "The MCP response could not be decoded.";
      }
    } else {
      const responseText = await readLimitedResponseText(res, 256_000);
      try {
        responseJson = JSON.parse(responseText);
      } catch {
        responseJson = responseText;
      }
    }

    const responseHeaders: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      responseHeaders[k] = /^(authorization|proxy-authorization|cookie|set-cookie|poppy-session|dpop)$/i.test(k)
        ? "[redacted]"
        : v;
    });

    return c.json({
      request: {
        method,
        url: fullUrl,
        htu: normalizeHtu(fullUrl),
        headers,
        body: body.requestBody ?? null,
      },
      response: {
        status: res.status,
        statusText: res.statusText,
        headers: responseHeaders,
        body: responseJson,
      },
      tokens: {
        sessionJwt: fault === "missing_session" ? null : sessionJwt,
        decodedSession: decodeJwtUnverified(sessionJwt),
        delegationJwt,
        decodedDelegation: decodeJwtUnverified(delegationJwt),
        dpopProof: headers["DPoP"] ?? null,
        decodedDpop: headers["DPoP"] ? decodeJwtUnverified(headers["DPoP"]) : null,
      },
    });
  });

  // Start Direct Sign-In (PKCE) or Device Sign-In or Mediated Sign-In from Built-in Personal Agent
  router.post("/api/playground/agent/oauth-start", async (c) => {
    const store = c.get("store");
    const origin = c.get("origin");
    const body = (await c.req.json().catch(() => null)) as {
      mode?: "direct" | "device" | "mediated";
      issuer?: string;
      authorizationEndpoint?: string;
      deviceAuthorizationEndpoint?: string;
      tokenEndpoint?: string;
      scopes?: string[];
      resource?: string;
      useDpop?: boolean;
      alg?: "ES256" | "PS384";
      email?: string;
      passcode?: string;
      callbackOrigin?: string;
    } | null;

    const mode = body?.mode || "direct";
    if (!["direct", "device", "mediated"].includes(mode)) {
      return c.json({ error: "unsupported_sign_in_mode" }, 400);
    }
    const issuer = body?.issuer || origin;
    let issuerOrigin: string;
    try {
      issuerOrigin = new URL(issuer).origin;
    } catch {
      return c.json({ error: "invalid_issuer" }, 400);
    }
    let resourceOrigin: string;
    try {
      const resourceUrl = validateSameOriginOrExternalHttpsUrl(body?.resource || origin, origin);
      if (resourceUrl.pathname !== "/" || resourceUrl.search || resourceUrl.hash) {
        return c.json({ error: "invalid_resource" }, 400);
      }
      resourceOrigin = resourceUrl.origin;
    } catch (error) {
      return c.json({
        error: "invalid_resource",
        detail: error instanceof Error ? error.message : "The resource must be an origin over HTTPS.",
      }, 400);
    }
    const appOrigin = new URL(origin).origin;
    if (resourceOrigin !== appOrigin || issuerOrigin !== appOrigin) {
      return c.json({
        error: "external_oauth_requires_domain_verification",
        detail: "External OAuth is disabled until this lab can verify target-domain control. Same-origin sandbox OAuth remains available.",
      }, 403);
    }
    let metadata: OAuthAuthorizationServerMetadata;
    try {
      metadata = await discoverAuthorizationServer(issuer, origin, c.env, selfDispatch);
    } catch (error) {
      return c.json({
        error: "authorization_server_invalid",
        detail: error instanceof Error ? error.message : "Authorization server discovery failed.",
      }, 400);
    }
    if (!metadata.protected_resources.includes(resourceOrigin)) {
      return c.json({ error: "resource_not_published" }, 400);
    }
    const requiredGrant = mode === "direct"
      ? "authorization_code"
      : mode === "device"
        ? "urn:ietf:params:oauth:grant-type:device_code"
        : "https://personalagentprotocol.org/grant/mediated-sign-in";
    if (!metadata.grant_types_supported.includes(requiredGrant)) {
      return c.json({ error: "grant_not_supported", grant_type: requiredGrant }, 400);
    }
    if (body?.scopes !== undefined && !Array.isArray(body.scopes)) {
      return c.json({ error: "invalid_scope" }, 400);
    }
    const requestedScopes = body?.scopes ?? [];
    if (requestedScopes.some((scope) => typeof scope !== "string" || scope.length > 128)) {
      return c.json({ error: "invalid_scope" }, 400);
    }
    if (requestedScopes.length > 30) return c.json({ error: "too_many_scopes" }, 400);
    const requestsOpenId = requestedScopes.includes("openid");
    if (requestsOpenId && mode !== "direct") {
      return c.json({ error: "openid_requires_authorization_code" }, 400);
    }
    if (
      metadata.scopes_supported?.length &&
      requestedScopes.some((scope) => scope !== "openid" && !metadata.scopes_supported!.includes(scope))
    ) {
      return c.json({ error: "unsupported_scope" }, 400);
    }
    let oidcMetadata: OpenIDProviderMetadata | null = null;
    if (requestsOpenId) {
      try {
        oidcMetadata = await discoverOpenIDProviderMetadata(issuer, origin, c.env, selfDispatch);
      } catch (error) {
        return c.json({
          error: "openid_provider_invalid",
          detail: error instanceof Error ? error.message : "OpenID Provider discovery failed.",
        }, 400);
      }
      if (
        (metadata.scopes_supported?.length && !metadata.scopes_supported.includes("openid")) ||
        (oidcMetadata.scopes_supported?.length && !oidcMetadata.scopes_supported.includes("openid"))
      ) {
        return c.json({ error: "openid_scope_not_supported" }, 400);
      }
      if (!oidcMetadata.response_types_supported.includes("code")) {
        return c.json({ error: "openid_code_flow_not_supported" }, 400);
      }
      if (
        oidcMetadata.authorization_endpoint !== metadata.authorization_endpoint ||
        oidcMetadata.token_endpoint !== metadata.token_endpoint
      ) {
        return c.json({ error: "openid_oauth_endpoint_mismatch" }, 400);
      }
    }
    const scope = requestedScopes.join(" ");
    const alg = body?.alg === "PS384" ? "PS384" : "ES256";
    const ring = await getOrCreateKeyRing(store);
    const rootKey = alg === "PS384" ? ring.agentPs384 : ring.agentEs256;
    const clientId = `${origin}/agent/client.json`;

    let dpopKeys: { privateJwk: JWK; publicJwk: JWK } | null = null;
    if (body?.useDpop) {
      const kp = await generateKeyPairJwk("ES256");
      dpopKeys = { privateJwk: kp.privateJwk, publicJwk: kp.publicJwk };
    }

    if (mode === "direct") {
      const { codeVerifier, codeChallenge } = await createPkcePair();
      const state = randomUrlSafeId(16);
      const authEndpoint = metadata.authorization_endpoint;
      if (!authEndpoint) return c.json({ error: "authorization_endpoint_missing" }, 400);
      const oidcNonce = requestsOpenId ? randomUrlSafeId(32) : undefined;
      let redirectUri = `${origin}/agent/callback`;
      const requestOrigin = c.req.header("Origin");
      if (body?.callbackOrigin !== undefined) {
        let callbackOrigin: URL;
        try {
          callbackOrigin = new URL(body.callbackOrigin);
        } catch {
          return c.json({ error: "invalid_callback_origin" }, 400);
        }
        const localWorker = isLoopbackHostname(new URL(origin).hostname);
        const localCallback = callbackOrigin.protocol === "http:" &&
          isLoopbackHostname(callbackOrigin.hostname) &&
          callbackOrigin.pathname === "/" &&
          !callbackOrigin.search &&
          !callbackOrigin.hash &&
          !callbackOrigin.username &&
          !callbackOrigin.password;
        const requestOriginMatches = !requestOrigin ||
          requestOrigin === origin ||
          requestOrigin === callbackOrigin.origin;
        if (!localWorker || !localCallback || !requestOriginMatches) {
          return c.json({ error: "invalid_callback_origin" }, 400);
        }
        redirectUri = `${callbackOrigin.origin}/agent/callback`;
      } else if (requestOrigin && isLoopbackHostname(new URL(origin).hostname)) {
        try {
          const localUiOrigin = new URL(requestOrigin).origin;
          const candidateRedirectUri = `${localUiOrigin}/agent/callback`;
          if (
            isLoopbackHostname(new URL(localUiOrigin).hostname) &&
            buildBuiltinAgentClientMetadata(origin).redirect_uris.includes(candidateRedirectUri)
          ) {
            redirectUri = candidateRedirectUri;
          }
        } catch {
          // Invalid or unregistered UI origins keep the Worker callback URI.
        }
      }
      const url = new URL(authEndpoint);
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", clientId);
      url.searchParams.set("redirect_uri", redirectUri);
      url.searchParams.set("resource", resourceOrigin);
      url.searchParams.set("scope", scope);
      url.searchParams.set("state", state);
      url.searchParams.set("code_challenge", codeChallenge);
      url.searchParams.set("code_challenge_method", "S256");
      if (oidcNonce) url.searchParams.set("nonce", oidcNonce);

      const pkceRecord: OAuthPkceStateRecord = {
        issuer,
        resource: resourceOrigin,
        token_endpoint: metadata.token_endpoint,
        redirect_uri: redirectUri,
        code_verifier: codeVerifier,
        oidc_nonce: oidcNonce,
      };
      await store.put(`oauth_pkce:${state}`, pkceRecord, 300);

      return c.json({
        mode: "direct",
        authorizeUrl: url.toString(),
        redirectUri,
        state,
        codeChallenge,
        dpopKeys,
      });
    }

    const clientAssertion = await signClientAssertion({
      rootPrivateJwk: rootKey.privateJwk,
      rootAlg: alg,
      rootKid: rootKey.kid,
      clientId,
      aud: issuer,
    });

    if (mode === "device") {
      const endpoint = metadata.device_authorization_endpoint;
      if (!endpoint) return c.json({ error: "device_authorization_endpoint_missing" }, 400);
      const form = new URLSearchParams({
        client_id: clientId,
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        client_assertion: clientAssertion,
        scope,
        resource: resourceOrigin,
      });
      const req = new Request(endpoint, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      });
      const res =
        new URL(endpoint).origin === new URL(origin).origin
          ? await selfDispatch(req, c.env)
          : await fetchExternalHttps(req);
      const json = await readLimitedResponseJson<Record<string, unknown>>(res, 256_000);
      if (res.ok && typeof json.device_code === "string") {
        const expiresIn = typeof json.expires_in === "number"
          ? Math.max(60, Math.min(1800, json.expires_in))
          : 600;
        await store.put(
          await oauthSecretKey("oauth_device", json.device_code),
          { issuer, resource: resourceOrigin, token_endpoint: metadata.token_endpoint } satisfies OAuthEndpointBinding,
          expiresIn,
        );
      }
      return c.json({
        mode: "device",
        status: res.status,
        deviceResponse: json,
        clientAssertion,
        decodedClientAssertion: decodeJwtUnverified(clientAssertion),
        dpopKeys,
      }, res.ok ? 200 : 400);
    }

    // Mediated Sign-In
    const tokenEndpoint = metadata.token_endpoint;
    const form = new URLSearchParams({
      grant_type: "https://personalagentprotocol.org/grant/mediated-sign-in",
      email: body?.email || "",
      passcode: body?.passcode || "",
      scope,
      resource: resourceOrigin,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: clientAssertion,
    });
    const headers: Record<string, string> = {
      "content-type": "application/x-www-form-urlencoded",
    };
    let dpopProof: string | null = null;
    if (dpopKeys) {
      dpopProof = await signDpopProof({
        dpopPrivateJwk: dpopKeys.privateJwk,
        dpopPublicJwk: dpopKeys.publicJwk,
        htm: "POST",
        htu: tokenEndpoint,
      });
      headers["DPoP"] = dpopProof;
    }

    const req = new Request(tokenEndpoint, {
      method: "POST",
      headers,
      body: form.toString(),
    });
    const res =
      new URL(tokenEndpoint).origin === new URL(origin).origin
        ? await selfDispatch(req, c.env)
        : await fetchExternalHttps(req);
    const json = await readLimitedResponseJson<Record<string, unknown>>(res, 256_000);
    if (res.ok && typeof json.access_token === "string") {
      const expiresIn = typeof json.expires_in === "number"
        ? Math.max(60, Math.min(86_400, Math.floor(json.expires_in)))
        : 3600;
      await store.put(
        await oauthSecretKey("oauth_access", json.access_token),
        { issuer, resource: resourceOrigin, token_endpoint: tokenEndpoint } satisfies OAuthEndpointBinding,
        expiresIn,
      );
    }
    if (res.ok && typeof json.refresh_token === "string") {
      await store.put(
        await oauthSecretKey("oauth_refresh", json.refresh_token),
        { issuer, resource: resourceOrigin, token_endpoint: tokenEndpoint } satisfies OAuthEndpointBinding,
        604_800,
      );
    }

    return c.json({
      mode: "mediated",
      status: res.status,
      tokenResponse: json,
      decodedAccessToken:
        typeof json.access_token === "string"
          ? decodeJwtUnverified(json.access_token)
          : null,
      clientAssertion,
      decodedClientAssertion: decodeJwtUnverified(clientAssertion),
      dpopKeys,
      dpopProof,
    }, res.ok ? 200 : 400);
  });

  // Exchange authorization code / poll device code / refresh token with private_key_jwt
  router.post("/api/playground/agent/oauth-exchange", async (c) => {
    const store = c.get("store");
    const origin = c.get("origin");
    const body = (await c.req.json().catch(() => null)) as {
      grantType?: "authorization_code" | "urn:ietf:params:oauth:grant-type:device_code" | "refresh_token";
      issuer?: string;
      tokenEndpoint?: string;
      state?: string;
      code?: string;
      redirectUri?: string;
      codeVerifier?: string;
      deviceCode?: string;
      refreshToken?: string;
      resource?: string;
      alg?: "ES256" | "PS384";
      dpopKeys?: { privateJwk: JWK; publicJwk: JWK } | null;
    } | null;

    if (!body?.grantType || !["authorization_code", "urn:ietf:params:oauth:grant-type:device_code", "refresh_token"].includes(body.grantType)) {
      return c.json({ error: "grantType is required" }, 400);
    }

    const grantType = body.grantType;
    let issuer = body.issuer || origin;
    let boundTokenEndpoint: string | undefined;
    let boundResource: string | undefined;
    let pkceStateKey: string | undefined;
    let pkceRecord: OAuthPkceStateRecord | null = null;
    let deviceStateKey: string | undefined;
    let refreshStateKey: string | undefined;

    if (grantType === "authorization_code") {
      if (!body.state || body.state.length > 256 || !body.code || body.code.length > 4096) {
        return c.json({ error: "authorization_state_required" }, 400);
      }
      pkceStateKey = "oauth_pkce:" + body.state;
      pkceRecord = await store.get<OAuthPkceStateRecord>(pkceStateKey);
      if (!pkceRecord) return c.json({ error: "authorization_state_expired_or_used" }, 400);
      if (body.issuer && body.issuer !== pkceRecord.issuer) {
        return c.json({ error: "issuer_mismatch" }, 400);
      }
      issuer = pkceRecord.issuer;
      boundTokenEndpoint = pkceRecord.token_endpoint;
      boundResource = pkceRecord.resource;
    } else if (grantType === "urn:ietf:params:oauth:grant-type:device_code") {
      if (!body.deviceCode || body.deviceCode.length > 4096) {
        return c.json({ error: "device_code_required" }, 400);
      }
      deviceStateKey = await oauthSecretKey("oauth_device", body.deviceCode);
      const binding = await store.get<OAuthEndpointBinding>(deviceStateKey);
      if (!binding) return c.json({ error: "device_flow_expired_or_unknown" }, 400);
      if (body.issuer && body.issuer !== binding.issuer) {
        return c.json({ error: "issuer_mismatch" }, 400);
      }
      issuer = binding.issuer;
      boundTokenEndpoint = binding.token_endpoint;
      boundResource = binding.resource;
    } else {
      if (!body.refreshToken || body.refreshToken.length > 4096) {
        return c.json({ error: "refresh_token_required" }, 400);
      }
      refreshStateKey = await oauthSecretKey("oauth_refresh", body.refreshToken);
      const binding = await store.get<OAuthEndpointBinding>(refreshStateKey);
      if (!binding) return c.json({ error: "refresh_token_unbound_or_expired" }, 400);
      if (body.issuer && body.issuer !== binding.issuer) {
        return c.json({ error: "issuer_mismatch" }, 400);
      }
      issuer = binding.issuer;
      boundTokenEndpoint = binding.token_endpoint;
      boundResource = binding.resource;
    }

    let metadata: OAuthAuthorizationServerMetadata;
    try {
      metadata = await discoverAuthorizationServer(issuer, origin, c.env, selfDispatch);
    } catch (error) {
      return c.json({
        error: "authorization_server_invalid",
        detail: error instanceof Error ? error.message : "Authorization server discovery failed.",
      }, 400);
    }
    if (!metadata.grant_types_supported.includes(grantType)) {
      return c.json({ error: "grant_not_supported", grant_type: grantType }, 400);
    }
    const tokenEndpoint = metadata.token_endpoint;
    if (boundTokenEndpoint && boundTokenEndpoint !== tokenEndpoint) {
      return c.json({ error: "token_endpoint_changed" }, 400);
    }
    if (body.resource && body.resource !== boundResource) {
      return c.json({ error: "resource_mismatch" }, 400);
    }
    if (boundResource && !metadata.protected_resources.includes(boundResource)) {
      return c.json({ error: "resource_not_published" }, 400);
    }
    const alg = body.alg === "PS384" ? "PS384" : "ES256";
    const ring = await getOrCreateKeyRing(store);
    const rootKey = alg === "PS384" ? ring.agentPs384 : ring.agentEs256;
    const clientId = `${origin}/agent/client.json`;

    const clientAssertion = await signClientAssertion({
      rootPrivateJwk: rootKey.privateJwk,
      rootAlg: alg,
      rootKid: rootKey.kid,
      clientId,
      aud: issuer,
    });

    const form = new URLSearchParams({
      grant_type: grantType,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: clientAssertion,
    });
    if (grantType === "authorization_code" && pkceRecord && body.code) {
      form.set("code", body.code);
      form.set("redirect_uri", pkceRecord.redirect_uri);
      form.set("code_verifier", pkceRecord.code_verifier);
    }
    if (grantType === "urn:ietf:params:oauth:grant-type:device_code" && body.deviceCode) {
      form.set("device_code", body.deviceCode);
    }
    if (grantType === "refresh_token" && body.refreshToken) {
      form.set("refresh_token", body.refreshToken);
    }
    if (boundResource) form.set("resource", boundResource);

    const headers: Record<string, string> = {
      "content-type": "application/x-www-form-urlencoded",
    };
    let dpopProof: string | null = null;
    if (body.dpopKeys) {
      dpopProof = await signDpopProof({
        dpopPrivateJwk: body.dpopKeys.privateJwk,
        dpopPublicJwk: body.dpopKeys.publicJwk,
        htm: "POST",
        htu: tokenEndpoint,
      });
      headers["DPoP"] = dpopProof;
    }

    const req = new Request(tokenEndpoint, {
      method: "POST",
      headers,
      body: form.toString(),
    });
    if (pkceStateKey) {
      const consumed = await store.take<OAuthPkceStateRecord>(pkceStateKey);
      if (
        !consumed ||
        consumed.issuer !== pkceRecord?.issuer ||
        consumed.token_endpoint !== pkceRecord.token_endpoint ||
        consumed.code_verifier !== pkceRecord.code_verifier
      ) {
        return c.json({ error: "authorization_state_expired_or_used" }, 400);
      }
    }
    const res =
      new URL(tokenEndpoint).origin === new URL(origin).origin
        ? await selfDispatch(req, c.env)
        : await fetchExternalHttps(req);
    const json = await readLimitedResponseJson<Record<string, unknown>>(res, 256_000);
    let oidcVerification: Awaited<ReturnType<typeof verifyOpenIDIdToken>> | null = null;
    if (res.ok && grantType === "authorization_code" && pkceRecord?.oidc_nonce) {
      if (typeof json.id_token !== "string") {
        return c.json({ error: "id_token_missing", detail: "The authorization-code response did not include the requested ID Token." }, 502);
      }
      try {
        const oidcMetadata = await discoverOpenIDProviderMetadata(issuer, origin, c.env, selfDispatch);
        if (oidcMetadata.token_endpoint !== tokenEndpoint) {
          return c.json({ error: "openid_token_endpoint_changed" }, 502);
        }
        const jwks = await fetchOpenIDProviderJwks(oidcMetadata, origin, c.env, selfDispatch);
        oidcVerification = await verifyOpenIDIdToken({
          token: json.id_token,
          issuer,
          clientId,
          nonce: pkceRecord.oidc_nonce,
          jwks,
        });
        if (!oidcVerification.ok) {
          return c.json({
            error: "id_token_verification_failed",
            detail: "The token endpoint response was rejected because its ID Token did not pass verification.",
            oidcVerification: {
              ok: false,
              decodedUnverified: oidcVerification.decoded,
              verifiedClaims: null,
              checks: oidcVerification.checks,
            },
          }, 502);
        }
      } catch (error) {
        return c.json({
          error: "id_token_verification_failed",
          detail: error instanceof Error ? error.message : "The ID Token could not be verified.",
        }, 502);
      }
    }
    if (res.ok && deviceStateKey) await store.del(deviceStateKey);
    if (res.ok && refreshStateKey) await store.del(refreshStateKey);
    if (res.ok && typeof json.access_token === "string") {
      const expiresIn = typeof json.expires_in === "number"
        ? Math.max(60, Math.min(86_400, Math.floor(json.expires_in)))
        : 3600;
      await store.put(
        await oauthSecretKey("oauth_access", json.access_token),
        { issuer, resource: boundResource, token_endpoint: tokenEndpoint } satisfies OAuthEndpointBinding,
        expiresIn,
      );
    }
    if (res.ok && typeof json.refresh_token === "string") {
      await store.put(
        await oauthSecretKey("oauth_refresh", json.refresh_token),
        { issuer, resource: boundResource, token_endpoint: tokenEndpoint } satisfies OAuthEndpointBinding,
        604_800,
      );
    }

    return c.json({
      status: res.status,
      tokenResponse: json,
      decodedAccessToken:
        typeof json.access_token === "string"
          ? decodeJwtUnverified(json.access_token)
          : null,
      oidcVerification: oidcVerification
        ? {
            ok: oidcVerification.ok,
            decodedUnverified: oidcVerification.decoded,
            verifiedClaims: oidcVerification.verifiedClaims,
            checks: oidcVerification.checks,
          }
        : null,
      clientAssertion,
      decodedClientAssertion: decodeJwtUnverified(clientAssertion),
      dpopProof,
    });
  });

  // Expose exported JWK utility sanity for builder
  router.get("/api/playground/generate-keypair", async (c) => {
    const alg = c.req.query("alg") === "PS384" ? "PS384" : "ES256";
    const kp = await generateKeyPairJwk(alg);
    return c.json(kp);
  });

  void exportJWK;
  return router;
}
