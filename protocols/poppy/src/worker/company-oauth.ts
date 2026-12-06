import { Hono } from "hono";
import { importJWK, SignJWT } from "jose";
import {
  randomUrlSafeId,
  sha256Base64Url,
  verifyClientAssertionJwt,
  verifyDpopProofJwt,
} from "@shared/poppy-crypto";
import {
  type AppBindings,
  type AppVariables,
  createClientResolver,
  escapeHtml,
  isLoopbackHostname,
  mintAccessTokenJwt,
} from "./helpers";
import {
  getOrCreateKeyRing,
  type AuthCodeRecord,
  type DeviceCodeRecord,
  type OAuthPkceStateRecord,
  type RefreshTokenRecord,
} from "./store";

export const DEMO_ACCOUNTS = [
  {
    id: "acct_alex",
    email: "alex@happierlabs.org",
    name: "Alex Rivera",
    tier: "Trailblazer Pro",
  },
  {
    id: "acct_sam",
    email: "sam@happierlabs.org",
    name: "Sam Chen",
    tier: "Standard Member",
  },
];

export const SCOPE_CATALOG: Record<
  string,
  { description: string; changes: "none" | "reversible" | "irreversible"; personal_data: boolean }
> = {
  "orders:read": {
    description: "View your demo storefront orders and fulfillment status",
    changes: "none",
    personal_data: true,
  },
  "orders:write": {
    description: "Create new demo storefront orders on your behalf",
    changes: "reversible",
    personal_data: true,
  },
  "profile:read": {
    description: "Read your demo account profile (name, email, membership tier)",
    changes: "none",
    personal_data: true,
  },
  "poppy:browser-sign-in": {
    description: "Join your signed-in account session in an agent browser",
    changes: "none",
    personal_data: true,
  },
  openid: {
    description: "Receive a signed OpenID Connect ID Token for this sign-in",
    changes: "none",
    personal_data: true,
  },
};

const MEDIATED_GRANT_TYPE = "https://personalagentprotocol.org/grant/mediated-sign-in";
const DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";

export function createCompanyOAuthRouter() {
  const router = new Hono<{ Bindings: AppBindings; Variables: AppVariables }>();

  router.get("/.well-known/oauth-protected-resource", (c) => {
    const origin = c.get("origin");
    return c.json({
      resource: origin,
      authorization_servers: [origin],
      bearer_methods_supported: ["header"],
      scopes_supported: Object.keys(SCOPE_CATALOG),
    });
  });

  router.get("/.well-known/oauth-protected-resource/mcp", (c) => {
    const origin = c.get("origin");
    return c.json({
      resource: `${origin}/mcp`,
      authorization_servers: [origin],
      bearer_methods_supported: ["header"],
      scopes_supported: ["orders:read", "orders:write"],
    });
  });

  router.get("/.well-known/oauth-authorization-server", (c) => {
    const origin = c.get("origin");
    return c.json({
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      device_authorization_endpoint: `${origin}/oauth/device_authorization`,
      token_endpoint: `${origin}/oauth/token`,
      revocation_endpoint: `${origin}/oauth/revoke`,
      jwks_uri: `${origin}/.well-known/jwks.json`,
      response_types_supported: ["code"],
      grant_types_supported: [
        "authorization_code",
        "refresh_token",
        DEVICE_GRANT_TYPE,
        MEDIATED_GRANT_TYPE,
      ],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["private_key_jwt"],
      token_endpoint_auth_signing_alg_values_supported: ["ES256", "PS384"],
      dpop_signing_alg_values_supported: ["ES256"],
      scopes_supported: Object.keys(SCOPE_CATALOG),
      protected_resources: [origin, `${origin}/mcp`],
      authorization_response_iss_parameter_supported: true,
    });
  });

  router.get("/.well-known/openid-configuration", (c) => {
    const origin = c.get("origin");
    return c.json({
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/oauth/token`,
      jwks_uri: `${origin}/.well-known/jwks.json`,
      response_types_supported: ["code"],
      response_modes_supported: ["query", "form_post"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["ES256"],
      scopes_supported: Object.keys(SCOPE_CATALOG),
      claims_supported: ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce"],
      token_endpoint_auth_methods_supported: ["private_key_jwt"],
      token_endpoint_auth_signing_alg_values_supported: ["ES256", "PS384"],
      code_challenge_methods_supported: ["S256"],
      request_parameter_supported: false,
      request_uri_parameter_supported: false,
    }, 200, { "Cache-Control": "public, max-age=60" });
  });

  router.get("/.well-known/jwks.json", async (c) => {
    const ring = await getOrCreateKeyRing(c.get("store"));
    return c.json({ keys: [ring.companyEs256.publicJwk] });
  });

  // Direct Sign-In GET consent page
  router.get("/oauth/authorize", async (c) => {
    const origin = c.get("origin");
    const store = c.get("store");
    const q = c.req.query();
    const clientId = q.client_id ?? "";
    const redirectUri = q.redirect_uri ?? "";
    const state = q.state ?? "";
    const scopeStr = q.scope ?? "orders:read profile:read";
    const codeChallenge = q.code_challenge ?? "";
    const codeChallengeMethod = q.code_challenge_method ?? "S256";
    const responseType = q.response_type ?? "code";
    const resource = q.resource ?? "";
    const nonce = q.nonce ?? "";

    if (responseType !== "code" || !clientId || !redirectUri || !codeChallenge) {
      return c.html(
        renderOAuthErrorPage(
          "Invalid authorization request",
          "Missing required OAuth 2.0 PKCE parameters (client_id, redirect_uri, response_type=code, code_challenge).",
        ),
        400,
      );
    }

    let agentName = clientId;
    let agentHost = "";
    try {
      const resolver = createClientResolver(store, origin);
      const resolved = await resolver(clientId);
      agentName = resolved.metadata.client_name || clientId;
      agentHost = new URL(clientId).host;
      let isBoundLoopbackRedirect = false;
      if (clientId === `${origin}/agent/client.json` && isLoopbackHostname(new URL(origin).hostname)) {
        try {
          const candidate = new URL(redirectUri);
          const loopbackCallback =
            candidate.protocol === "http:" &&
            isLoopbackHostname(candidate.hostname) &&
            candidate.pathname === "/agent/callback" &&
            !candidate.search &&
            !candidate.hash &&
            !candidate.username &&
            !candidate.password;
          if (loopbackCallback && state) {
            const pkce = await store.get<OAuthPkceStateRecord>(`oauth_pkce:${state}`);
            isBoundLoopbackRedirect = pkce?.redirect_uri === redirectUri;
          }
        } catch {
          isBoundLoopbackRedirect = false;
        }
      }
      if (!resolved.metadata.redirect_uris.includes(redirectUri) && !isBoundLoopbackRedirect) {
        return c.html(
          renderOAuthErrorPage(
            "Unregistered redirect_uri",
            `redirect_uri "${redirectUri}" is not listed in ${clientId}.`,
          ),
          400,
        );
      }
    } catch (err) {
      return c.html(
        renderOAuthErrorPage(
          "Could not verify Personal Agent",
          err instanceof Error ? err.message : "Failed to fetch client metadata.",
        ),
        400,
      );
    }

    const requestedScopes = scopeStr.split(/\s+/).filter(Boolean);
    if (requestedScopes.includes("openid") && (!nonce || nonce.length > 256)) {
      return c.html(
        renderOAuthErrorPage(
          "Invalid OpenID Connect request",
          'An "openid" authorization request must include a nonce of at most 256 characters.',
        ),
        400,
      );
    }
    const csrf = randomUrlSafeId(16);
    await store.put(
      `oauth_csrf:${csrf}`,
      {
        client_id: clientId,
        redirect_uri: redirectUri,
        state,
        scope: requestedScopes.join(" "),
        code_challenge: codeChallenge,
        code_challenge_method: codeChallengeMethod,
        resource,
        nonce: requestedScopes.includes("openid") ? nonce : undefined,
      },
      600,
    );

    const html = renderConsentPage({
      title: `Allow ${agentName} to access Poppy Demo Store?`,
      subtitle: `Continue only if you asked ${agentName} (${agentHost}) to connect to your account.`,
      actionUrl: `${origin}/oauth/authorize`,
      csrf,
      agentName,
      agentHost,
      clientId,
      scopes: requestedScopes,
      submitLabel: "Approve & Sign In",
    });
    return c.html(html, 200, {
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy": "frame-ancestors 'none'",
    });
  });

  // Direct Sign-In POST consent
  router.post("/oauth/authorize", async (c) => {
    const origin = c.get("origin");
    const store = c.get("store");
    const form = await c.req.parseBody();
    const csrf = String(form.csrf ?? "");
    const decision = String(form.decision ?? "approve");
    const accountId = String(form.account_id ?? "acct_alex");

    const pending = await store.take<{
      client_id: string;
      redirect_uri: string;
      state: string;
      scope: string;
      code_challenge: string;
      code_challenge_method: string;
      resource?: string;
      nonce?: string;
    }>(`oauth_csrf:${csrf}`);

    if (!pending) {
      return c.html(
        renderOAuthErrorPage("Consent session expired", "Please restart Direct Sign-In."),
        400,
      );
    }
    const redirect = new URL(pending.redirect_uri);
    redirect.searchParams.set("iss", origin);
    if (pending.state) redirect.searchParams.set("state", pending.state);

    if (decision !== "approve") {
      redirect.searchParams.set("error", "access_denied");
      redirect.searchParams.set("error_description", "The user declined consent.");
      return c.redirect(redirect.toString(), 303);
    }

    const code = `pac_${randomUrlSafeId(24)}`;
    const record: AuthCodeRecord = {
      code,
      client_id: pending.client_id,
      redirect_uri: pending.redirect_uri,
      code_challenge: pending.code_challenge,
      code_challenge_method: pending.code_challenge_method,
      scope: pending.scope,
      nonce: pending.nonce,
      account_id: DEMO_ACCOUNTS.some((a) => a.id === accountId) ? accountId : "acct_alex",
      resource: pending.resource || undefined,
      expires_at: Math.floor(Date.now() / 1000) + 300,
      used: false,
    };
    await store.put(`auth_code:${code}`, record, 300);

    redirect.searchParams.set("code", code);
    return c.redirect(redirect.toString(), 303);
  });

  // Device Authorization Endpoint (RFC 8628)
  router.post("/oauth/device_authorization", async (c) => {
    const origin = c.get("origin");
    const store = c.get("store");
    const body = await c.req.parseBody();
    const clientAssertion = String(body.client_assertion ?? "");
    const assertionType = String(body.client_assertion_type ?? "");

    if (
      assertionType !== "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" ||
      !clientAssertion
    ) {
      return c.json(
        {
          error: "invalid_client",
          error_description: "private_key_jwt client_assertion is required.",
        },
        401,
      );
    }

    const verifiedClient = await verifyClientAssertionJwt({
      assertion: clientAssertion,
      expectedIssuer: origin,
      resolveClient: createClientResolver(store, origin),
      allowHttpLoopback: isLoopbackHostname(new URL(origin).hostname),
    });
    if (!verifiedClient.ok) {
      return c.json(
        { error: "invalid_client", error_description: verifiedClient.error },
        401,
      );
    }

    const deviceCode = `dev_${randomUrlSafeId(24)}`;
    const rawCode = randomUrlSafeId(6).toUpperCase().replace(/[^A-Z0-9]/g, "X").slice(0, 8);
    const userCode = `${rawCode.slice(0, 4)}-${rawCode.slice(4, 8)}`;
    const scope = String(body.scope ?? "orders:read profile:read");
    const resource = body.resource ? String(body.resource) : undefined;

    const record: DeviceCodeRecord = {
      device_code: deviceCode,
      user_code: userCode,
      client_id: verifiedClient.clientId,
      scope,
      resource,
      approved: false,
      denied: false,
      expires_at: Math.floor(Date.now() / 1000) + 600,
    };
    await store.put(`device_code:${deviceCode}`, record, 600);
    await store.put(`user_code:${userCode}`, deviceCode, 600);

    return c.json(
      {
        device_code: deviceCode,
        user_code: userCode,
        verification_uri: `${origin}/oauth/device`,
        verification_uri_complete: `${origin}/oauth/device?user_code=${encodeURIComponent(userCode)}`,
        expires_in: 600,
        interval: 2,
      },
      200,
      { "Cache-Control": "no-store" },
    );
  });

  // Device Sign-In Verification Page
  router.get("/oauth/device", async (c) => {
    const origin = c.get("origin");
    const store = c.get("store");
    const userCode = (c.req.query("user_code") ?? "").trim().toUpperCase();

    if (!userCode) {
      return c.html(renderDeviceCodeEntryPage(origin), 200, {
        "Cache-Control": "no-store",
      });
    }

    const deviceCode = await store.get<string>(`user_code:${userCode}`);
    const record = deviceCode ? await store.get<DeviceCodeRecord>(`device_code:${deviceCode}`) : null;
    if (!record) {
      return c.html(
        renderOAuthErrorPage("Unknown or expired code", `Device code "${userCode}" was not found.`),
        400,
      );
    }

    let agentName = record.client_id;
    let agentHost = "";
    try {
      const resolved = await createClientResolver(store, origin)(record.client_id);
      agentName = resolved.metadata.client_name || record.client_id;
      agentHost = new URL(record.client_id).host;
    } catch {
      // keep fallback name
    }

    const csrf = randomUrlSafeId(16);
    await store.put(`device_csrf:${csrf}`, { device_code: record.device_code }, 600);

    return c.html(
      renderConsentPage({
        title: `Device Sign-In (${userCode}): ${agentName}`,
        subtitle: `Confirm you entered code ${userCode} on ${agentName} (${agentHost}). Opening this link does not approve access until you submit.`,
        actionUrl: `${origin}/oauth/device`,
        csrf,
        agentName,
        agentHost,
        clientId: record.client_id,
        scopes: record.scope.split(/\s+/).filter(Boolean),
        submitLabel: "Authorize Device",
      }),
      200,
      {
        "Cache-Control": "no-store",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "frame-ancestors 'none'",
      },
    );
  });

  router.post("/oauth/device", async (c) => {
    const store = c.get("store");
    const form = await c.req.parseBody();
    const csrf = String(form.csrf ?? "");
    const decision = String(form.decision ?? "approve");
    const accountId = String(form.account_id ?? "acct_alex");

    const pending = await store.get<{ device_code: string }>(`device_csrf:${csrf}`);
    if (!pending) {
      return c.html(
        renderOAuthErrorPage("Session expired", "Please re-open the device verification link."),
        400,
      );
    }
    await store.del(`device_csrf:${csrf}`);

    const record = await store.get<DeviceCodeRecord>(`device_code:${pending.device_code}`);
    if (!record) {
      return c.html(
        renderOAuthErrorPage("Code expired", "The device authorization code expired."),
        400,
      );
    }

    if (decision === "approve") {
      record.approved = true;
      record.account_id = DEMO_ACCOUNTS.some((a) => a.id === accountId) ? accountId : "acct_alex";
    } else {
      record.denied = true;
    }
    await store.put(`device_code:${record.device_code}`, record, 600);

    return c.html(
      renderSuccessPage(
        record.approved ? "Device Authorized" : "Authorization Declined",
        record.approved
          ? "You can return to your Personal Agent. It will complete polling automatically."
          : "Access was declined. You may close this window.",
      ),
      200,
      { "Cache-Control": "no-store" },
    );
  });

  // OAuth Token Endpoint
  router.post("/oauth/token", async (c) => {
    const origin = c.get("origin");
    const store = c.get("store");
    const body = await c.req.parseBody();
    const grantType = String(body.grant_type ?? "");
    const clientAssertion = String(body.client_assertion ?? "");
    const assertionType = String(body.client_assertion_type ?? "");

    if (
      assertionType !== "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" ||
      !clientAssertion
    ) {
      return c.json(
        {
          error: "invalid_client",
          error_description: "private_key_jwt client_assertion is required.",
        },
        401,
        { "Cache-Control": "no-store" },
      );
    }

    let clientId: string;
    try {
      const verified = await verifyClientAssertionJwt({
        assertion: clientAssertion,
        expectedIssuer: origin,
        resolveClient: createClientResolver(store, origin),
        allowHttpLoopback: isLoopbackHostname(new URL(origin).hostname),
      });
      if (!verified.ok) {
        return c.json(
          { error: "invalid_client", error_description: verified.error },
          401,
          { "Cache-Control": "no-store" },
        );
      }
      const jtiKey = `client_assertion_jti:${verified.clientId}:${verified.jti}`;
      if (await store.get(jtiKey)) {
        return c.json(
          { error: "invalid_client", error_description: "Replayed client_assertion jti." },
          401,
          { "Cache-Control": "no-store" },
        );
      }
      await store.put(jtiKey, true, 180);
      clientId = verified.clientId;
    } catch (err) {
      return c.json(
        {
          error: "invalid_client",
          error_description: err instanceof Error ? err.message : "Client assertion error",
        },
        401,
        { "Cache-Control": "no-store" },
      );
    }

    // Optional DPoP proof
    let dpopJkt: string | undefined;
    const dpopHeader = c.req.header("DPoP");
    if (dpopHeader) {
      const dpopRes = await verifyDpopProofJwt({
        dpopHeader,
        expectedHtm: "POST",
        expectedHtu: `${origin}/oauth/token`,
      });
      if (!dpopRes.ok) {
        return c.json(
          { error: "invalid_dpop_proof", error_description: dpopRes.error },
          400,
          { "Cache-Control": "no-store" },
        );
      }
      dpopJkt = dpopRes.jkt;
    }

    const requestedResource = body.resource ? String(body.resource) : undefined;
    if (
      requestedResource &&
      requestedResource !== origin &&
      requestedResource !== `${origin}/mcp`
    ) {
      return c.json(
        {
          error: "invalid_target",
          error_description: `Unknown resource "${requestedResource}".`,
        },
        400,
        { "Cache-Control": "no-store" },
      );
    }

    let accountId = "";
    let grantedScope = "";
    let oidcNonce: string | undefined;

    if (grantType === "authorization_code") {
      const code = String(body.code ?? "");
      const redirectUri = String(body.redirect_uri ?? "");
      const codeVerifier = String(body.code_verifier ?? "");
      const record = await store.get<AuthCodeRecord>(`auth_code:${code}`);
      if (!record || record.used || record.expires_at < Math.floor(Date.now() / 1000)) {
        return c.json(
          { error: "invalid_grant", error_description: "Invalid or expired authorization code." },
          400,
          { "Cache-Control": "no-store" },
        );
      }
      if (record.client_id !== clientId || record.redirect_uri !== redirectUri) {
        return c.json(
          { error: "invalid_grant", error_description: "client_id or redirect_uri mismatch." },
          400,
          { "Cache-Control": "no-store" },
        );
      }
      const computedChallenge = await sha256Base64Url(codeVerifier);
      if (computedChallenge !== record.code_challenge) {
        return c.json(
          { error: "invalid_grant", error_description: "PKCE code_verifier mismatch." },
          400,
          { "Cache-Control": "no-store" },
        );
      }
      record.used = true;
      await store.put(`auth_code:${code}`, record, 60);
      accountId = record.account_id;
      grantedScope = record.scope;
      oidcNonce = record.nonce;
    } else if (grantType === DEVICE_GRANT_TYPE) {
      const deviceCode = String(body.device_code ?? "");
      const record = await store.get<DeviceCodeRecord>(`device_code:${deviceCode}`);
      if (!record || record.expires_at < Math.floor(Date.now() / 1000)) {
        return c.json(
          { error: "expired_token", error_description: "Device code expired or unknown." },
          400,
          { "Cache-Control": "no-store" },
        );
      }
      if (record.client_id !== clientId) {
        return c.json(
          { error: "invalid_grant", error_description: "client_id mismatch." },
          400,
          { "Cache-Control": "no-store" },
        );
      }
      if (record.denied) {
        return c.json(
          { error: "access_denied", error_description: "User denied device authorization." },
          400,
          { "Cache-Control": "no-store" },
        );
      }
      if (!record.approved || !record.account_id) {
        return c.json(
          { error: "authorization_pending", error_description: "Waiting for user approval." },
          400,
          { "Cache-Control": "no-store" },
        );
      }
      await store.del(`device_code:${deviceCode}`);
      accountId = record.account_id;
      grantedScope = record.scope;
    } else if (grantType === "refresh_token") {
      const refreshToken = String(body.refresh_token ?? "");
      const record = await store.get<RefreshTokenRecord>(`refresh_token:${refreshToken}`);
      if (
        !record ||
        record.revoked ||
        record.expires_at < Math.floor(Date.now() / 1000) ||
        record.client_id !== clientId
      ) {
        return c.json(
          { error: "invalid_grant", error_description: "Invalid or revoked refresh token." },
          400,
          { "Cache-Control": "no-store" },
        );
      }
      if (record.dpop_jkt && record.dpop_jkt !== dpopJkt) {
        return c.json(
          { error: "invalid_dpop_proof", error_description: "Refresh token bound to another DPoP key." },
          400,
          { "Cache-Control": "no-store" },
        );
      }
      accountId = record.account_id;
      grantedScope = record.scope;
    } else if (grantType === MEDIATED_GRANT_TYPE) {
      const email = String(body.email ?? "").trim().toLowerCase();
      const passcode = String(body.passcode ?? "");
      const account = DEMO_ACCOUNTS.find((a) => a.email === email);
      if (!account || passcode !== "poppy-demo-2026") {
        return c.json(
          {
            error: "invalid_grant",
            error_description: "Invalid credentials (demo: alex@happierlabs.org / poppy-demo-2026).",
          },
          400,
          { "Cache-Control": "no-store" },
        );
      }
      accountId = account.id;
      grantedScope = String(body.scope ?? "orders:read profile:read");
    } else {
      return c.json(
        { error: "unsupported_grant_type", error_description: `Unsupported grant_type "${grantType}".` },
        400,
        { "Cache-Control": "no-store" },
      );
    }

    const aud = requestedResource ?? origin;
    const accessToken = await mintAccessTokenJwt({
      store,
      issuer: origin,
      aud,
      accountId,
      clientId,
      scope: grantedScope,
      dpopJkt,
      expiresIn: 3600,
    });

    let idToken: string | undefined;
    if (grantType === "authorization_code" && grantedScope.split(/\s+/).includes("openid")) {
      if (!oidcNonce) {
        return c.json(
          { error: "invalid_grant", error_description: "The OpenID Connect nonce is missing from the authorization transaction." },
          400,
          { "Cache-Control": "no-store" },
        );
      }
      const ring = await getOrCreateKeyRing(store);
      const signingKey = await importJWK(ring.companyEs256.privateJwk, "ES256");
      const now = Math.floor(Date.now() / 1000);
      const sub = `sub_${await sha256Base64Url(`${clientId}:${accountId}`)}`;
      idToken = await new SignJWT({
        iss: origin,
        sub,
        aud: clientId,
        iat: now,
        exp: now + 3600,
        auth_time: now,
        nonce: oidcNonce,
      })
        .setProtectedHeader({ alg: "ES256", typ: "JWT", kid: ring.companyEs256.kid })
        .sign(signingKey);
    }

    const newRefresh = `prt_${randomUrlSafeId(28)}`;
    const refreshRecord: RefreshTokenRecord = {
      token: newRefresh,
      client_id: clientId,
      account_id: accountId,
      scope: grantedScope,
      dpop_jkt: dpopJkt,
      revoked: false,
      expires_at: Math.floor(Date.now() / 1000) + 86400 * 7,
    };
    await store.put(`refresh_token:${newRefresh}`, refreshRecord, 86400 * 7);

    return c.json(
      {
        access_token: accessToken,
        token_type: dpopJkt ? "DPoP" : "Bearer",
        expires_in: 3600,
        scope: grantedScope,
        refresh_token: newRefresh,
        ...(idToken ? { id_token: idToken } : {}),
      },
      200,
      { "Cache-Control": "no-store" },
    );
  });

  // Token Revocation (RFC 7009)
  router.post("/oauth/revoke", async (c) => {
    const store = c.get("store");
    const body = await c.req.parseBody();
    const token = String(body.token ?? "");
    if (token) {
      const record = await store.get<RefreshTokenRecord>(`refresh_token:${token}`);
      if (record) {
        record.revoked = true;
        await store.put(`refresh_token:${token}`, record, 3600);
      }
    }
    return c.body(null, 200);
  });

  return router;
}

function renderConsentPage(params: {
  title: string;
  subtitle: string;
  actionUrl: string;
  csrf: string;
  agentName: string;
  agentHost: string;
  clientId: string;
  scopes: string[];
  submitLabel: string;
}): string {
  const scopeItems = params.scopes
    .map((scope) => {
      const meta = SCOPE_CATALOG[scope] ?? {
        description: `Access permission "${scope}"`,
        changes: "none",
        personal_data: true,
      };
      const changeLabel = meta.changes === "irreversible"
        ? "May be permanent"
        : meta.changes === "reversible"
          ? "Can make changes"
          : "Read only";
      const riskClass = meta.changes === "irreversible" ? "risk-high" : meta.changes === "reversible" ? "risk-change" : "risk-read";
      return `<li class="permission-item">
        <div class="permission-top"><code>${escapeHtml(scope)}</code><span class="${riskClass}">${changeLabel}</span></div>
        <p>${escapeHtml(meta.description)}</p>
        ${meta.personal_data ? `<span class="data-note">Includes personal data</span>` : ""}
      </li>`;
    })
    .join("");

  const accountOptions = DEMO_ACCOUNTS.map(
    (acct, idx) => `<label class="account-option">
      <input type="radio" name="account_id" value="${escapeHtml(acct.id)}" ${idx === 0 ? "checked" : ""} />
      <span class="radio-mark" aria-hidden="true"></span>
      <span class="account-copy"><strong>${escapeHtml(acct.name)}</strong><span>${escapeHtml(acct.email)}</span><small>${escapeHtml(acct.tier)}</small></span>
    </label>`,
  ).join("");

  const content = `<p class="lede">${escapeHtml(params.subtitle)}</p>
  <section class="agent-card"><span class="agent-avatar" aria-hidden="true">${escapeHtml(params.agentName.slice(0, 1).toUpperCase())}</span><div><span class="agent-label">Personal agent</span><strong>${escapeHtml(params.agentName)}</strong><span class="agent-host">${escapeHtml(params.agentHost)}</span></div></section>
  <details class="client-details"><summary>Registered client details</summary><code>${escapeHtml(params.clientId)}</code></details>
  <form method="POST" action="${escapeHtml(params.actionUrl)}"><input type="hidden" name="csrf" value="${escapeHtml(params.csrf)}" />
    <fieldset><legend>Choose a demo account</legend><div class="account-list">${accountOptions}</div></fieldset>
    <fieldset class="permission-fieldset"><legend>Access this agent is requesting</legend><ul class="permission-list">${scopeItems}</ul></fieldset>
    <p class="consent-note">Review the access above. You can deny now or change permissions later.</p>
    <div class="auth-actions"><button type="submit" name="decision" value="approve" class="allow-button">${escapeHtml(params.submitLabel)}</button><button type="submit" name="decision" value="deny" class="deny-button">Deny</button></div>
  </form>`;
  return renderAuthDocument(params.title, content);
}

function renderDeviceCodeEntryPage(origin: string): string {
  return renderAuthDocument(
    "Connect your personal agent",
    `<p class="lede">Enter the one-time code shown in your agent to review and approve its access.</p><form class="device-form" method="GET" action="${escapeHtml(origin)}/oauth/device"><label for="user-code">One-time code</label><input id="user-code" name="user_code" placeholder="ABCD-EFGH" autocomplete="one-time-code" autocapitalize="characters" required /><button class="allow-button" type="submit">Continue</button></form><p class="privacy-note">Only continue if you started this sign-in in your own personal agent.</p>`,
  );
}

function renderOAuthErrorPage(title: string, message: string): string {
  return renderAuthDocument(title, `<p class="lede">${escapeHtml(message)}</p><a class="allow-button auth-link" href="/">Return to the lab</a>`);
}

function renderSuccessPage(title: string, message: string): string {
  return renderAuthDocument(title, `<p class="lede">${escapeHtml(message)}</p><a class="allow-button auth-link" href="/">Continue to the lab</a>`);
}

function renderAuthDocument(title: string, content: string) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width,initial-scale=1" /><meta name="color-scheme" content="light" /><title>${escapeHtml(title)} · Personal Agent Protocol Lab</title>
  <style>
    :root{font-family:"Avenir Next","Segoe UI Variable",system-ui,-apple-system,sans-serif;color:#171a15;background:#f4f2ec;font-synthesis:none;text-rendering:optimizeLegibility}*{box-sizing:border-box}body{margin:0;min-width:320px;min-height:100vh;background:radial-gradient(ellipse at 8% 0%,rgba(224,92,45,.06),transparent 34rem),#f4f2ec}
    header{height:68px;display:flex;align-items:center;justify-content:space-between;padding:0 max(22px,calc((100vw - 1120px)/2));border-bottom:1px solid #e4e0d7;background:rgba(255,255,255,.92)}header a{color:#171a15;text-decoration:none;font-size:15px;font-weight:750;letter-spacing:-.035em}header span{color:#77786f;font-size:12px;font-weight:600}
    main{width:min(100% - 36px,540px);margin:clamp(32px,7vh,72px) auto;padding:clamp(22px,5vw,36px);border:1px solid #e4e0d7;border-radius:18px;background:#fff;box-shadow:0 14px 45px rgba(38,34,25,.045)}.eyebrow{margin:0 0 12px;color:#d45b35;font-size:10px;font-weight:750;letter-spacing:.14em;text-transform:uppercase}.eyebrow:before{content:"";display:inline-block;width:16px;height:2px;margin:0 9px 3px 0;background:currentColor}h1{margin:0;color:#171a15;font-size:clamp(26px,5vw,32px);font-weight:760;letter-spacing:-.055em;line-height:1.08}.lede{margin:12px 0 20px;color:#66675f;font-size:14px;line-height:1.65}
    .agent-card{display:flex;align-items:center;gap:12px;padding:13px;border:1px solid #e6e1d7;border-radius:12px;background:#faf9f6}.agent-avatar{display:grid;width:38px;height:38px;flex:none;place-items:center;border-radius:50%;background:#f8e7df;color:#a74929;font-weight:750}.agent-card>div{display:grid;gap:2px}.agent-label{color:#8a8a81;font-size:10px;font-weight:650;text-transform:uppercase;letter-spacing:.08em}.agent-card strong{color:#252820;font-size:13px}.agent-host{color:#72736b;font-size:11px}.client-details{margin:12px 0 20px}.client-details summary{color:#75766e;font-size:11px;cursor:pointer}.client-details code{display:block;margin-top:8px;padding:9px;border-radius:8px;background:#f6f5f1;color:#66675f;font-size:10px;overflow-wrap:anywhere}
    fieldset{margin:0;padding:0;border:0}.permission-fieldset{margin-top:20px}legend{margin-bottom:9px;color:#55574f;font-size:11px;font-weight:750;letter-spacing:.045em}.account-list{display:grid;gap:8px}.account-option{position:relative;display:flex;align-items:center;gap:11px;padding:11px 12px;border:1px solid #e5e2da;border-radius:10px;background:#fff;cursor:pointer;transition:border-color 150ms ease,background 150ms ease}.account-option:has(input:checked){border-color:#d45b35;background:#fffaf7}.account-option input{position:absolute;width:1px;height:1px;opacity:0}.radio-mark{width:16px;height:16px;flex:none;border:1px solid #b6b5ab;border-radius:50%;background:#fff}.account-option input:checked+.radio-mark{border:5px solid #d45b35}.account-option:focus-within{outline:3px solid rgba(224,92,45,.3);outline-offset:2px}.account-copy{display:grid;grid-template-columns:1fr auto;align-items:baseline;gap:2px 8px}.account-copy strong{font-size:12px}.account-copy>span{color:#74756d;font-size:11px}.account-copy small{grid-column:1/-1;color:#888980;font-size:10px}
    .permission-list{display:grid;gap:8px;margin:0;padding:0;list-style:none}.permission-item{padding:11px 12px;border:1px solid #e6e1d7;border-radius:10px;background:#faf9f6}.permission-top{display:flex;align-items:center;justify-content:space-between;gap:8px}.permission-top code{color:#252820;font-size:11px;font-weight:700}.risk-read,.risk-change,.risk-high,.data-note{padding:3px 7px;border-radius:999px;font-size:9px;font-weight:700}.risk-read{background:#eaf2e9;color:#47764f}.risk-change{background:#fbf2dc;color:#8b641f}.risk-high{background:#f8e6e1;color:#a34433}.permission-item p{margin:6px 0 0;color:#66675f;font-size:11px;line-height:1.5}.data-note{display:inline-block;margin-top:7px;background:#efeee9;color:#75766e;font-size:9px}
    .consent-note,.privacy-note{margin:13px 0;color:#85867e;font-size:10px;line-height:1.5}.auth-actions{display:flex;gap:9px;margin-top:16px}.allow-button,.deny-button{display:flex;min-height:42px;align-items:center;justify-content:center;padding:11px 15px;border:0;border-radius:8px;font:inherit;font-size:12px;font-weight:700;text-decoration:none;cursor:pointer;transition:transform 150ms ease,background 150ms ease}.allow-button{flex:1;background:#171a15;color:#fff}.allow-button:hover{background:#353a31;transform:translateY(-1px)}.deny-button{padding-inline:19px;border:1px solid #dedbd3;background:#fff;color:#5d5e57}.deny-button:hover{background:#f5f3ee}.auth-link{width:100%}.device-form{display:grid;gap:9px}.device-form label{color:#55574f;font-size:11px;font-weight:700}.device-form input{width:100%;height:48px;padding:0 13px;border:1px solid #d8d5cd;border-radius:9px;background:#fff;color:#22251f;font:700 17px "SFMono-Regular",Consolas,monospace;letter-spacing:.12em;text-transform:uppercase}.device-form input:focus{border-color:#d45b35;box-shadow:0 0 0 3px rgba(224,92,45,.13);outline:none}.device-form .allow-button{margin-top:5px}
    @media(max-width:520px){header{height:60px;padding:0 18px}.account-copy{grid-template-columns:1fr}.account-copy>span{grid-row:2}.auth-actions{flex-direction:column-reverse}.deny-button{min-height:40px}}@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;animation-duration:.01ms!important;transition-duration:.01ms!important}}
  </style></head><body><header><a href="/">Personal Agent Protocol Lab</a><span>Sandbox sign-in</span></header><main><p class="eyebrow">Personal Agent Protocol</p><h1>${escapeHtml(title)}</h1>${content}</main></body></html>`;
}
