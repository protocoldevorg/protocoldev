import { describe, expect, it, vi } from "vitest";
import {
  createPkcePair,
  generateKeyPairJwk,
  randomUrlSafeId,
  signClientAssertion,
  signDelegation,
  signDpopProof,
  signSessionJwt,
} from "../src/shared/poppy-crypto";
import {
  validateAuthorizationServerMetadata,
  validateClientMetadata,
  validatePoppyJson,
  validateProtectedResourceMetadata,
} from "../src/shared/schemas";
import { createPoppyApp } from "../src/worker/app";
import { resolveUniqueToolDefinition } from "../src/worker/mcp-inspector";
import { redactSecrets } from "../src/client/components/PlaygroundTab";
import { validateCatalog } from "../src/client/components/McpInspectorTab";
import {
  fetchExternalHttps,
  readLimitedResponseText,
  validateExternalHttpsUrl,
  validateSameOriginOrExternalHttpsUrl,
} from "../src/worker/helpers";
import { MemoryStoreBackend } from "../src/worker/store";

const BASE = "https://poppy.protocoldev.org";

function createTestClient() {
  const store = new MemoryStoreBackend();
  const app = createPoppyApp({ storeOverride: store });
  const req = (path: string, init?: RequestInit) =>
    app.fetch(new Request(`${BASE}${path}`, init), { PUBLIC_ORIGIN: BASE });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const json = async (res: Response): Promise<any> => res.json();
  return { app, store, req, json };
}

function createMemoryDurableObjectNamespace() {
  const store = new MemoryStoreBackend();
  const stub = {
    async fetch(input: RequestInfo | URL, init?: RequestInit) {
      const request = new Request(input, init);
      const body = (await request.json()) as {
        op: "get" | "take" | "put" | "del" | "rate_limit";
        key: string;
        value?: unknown;
        ttlSeconds?: number;
        limit?: number;
        windowSeconds?: number;
      };
      if (body.op === "get") {
        const value = await store.get(body.key);
        return Response.json({ found: value !== null, value });
      }
      if (body.op === "take") {
        const value = await store.take(body.key);
        return Response.json({ found: value !== null, value });
      }
      if (body.op === "put") {
        await store.put(body.key, body.value, body.ttlSeconds);
        return Response.json({ ok: true });
      }
      if (body.op === "rate_limit") {
        return Response.json(await store.consumeRateLimit(
          body.key,
          body.limit ?? 1,
          body.windowSeconds ?? 60,
        ));
      }
      await store.del(body.key);
      return Response.json({ ok: true });
    },
  };
  return {
    idFromName: () => "global",
    get: () => stub,
  } as unknown as DurableObjectNamespace;
}

describe("Personal Agent Protocol (Poppy) Playground & Reference Server", () => {
  it("redacts bearer credentials and JWTs from camelCase trace fields", () => {
    const redacted = redactSecrets({
      headers: { Authorization: "Bearer bearer-secret", DPoP: "proof-secret" },
      tokens: {
        sessionJwt: "session-secret",
        delegationJwt: "delegation-secret",
        dpopProof: "proof-secret",
      },
      body: "Authorization: Bearer inline-secret eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.signature_payload",
      extensionFields: [{ name: "passcode", secret: true }],
      credentials: { passcode: "demo-passcode" },
    }) as {
      headers: Record<string, string>;
      tokens: Record<string, string>;
      body: string;
      extensionFields: Array<Record<string, string | boolean>>;
      credentials: Record<string, string>;
    };

    expect(redacted.headers.Authorization).toBe("[hidden]");
    expect(redacted.headers.DPoP).toBe("[hidden]");
    expect(redacted.tokens.sessionJwt).toBe("[hidden]");
    expect(redacted.tokens.delegationJwt).toBe("[hidden]");
    expect(redacted.tokens.dpopProof).toBe("[hidden]");
    expect(redacted.body).not.toContain("inline-secret");
    expect(redacted.body).not.toContain("eyJhbGciOiJIUzI1NiJ9");
    expect(redacted.credentials.passcode).toBe("[hidden]");
  });

  it("does not treat duplicate MCP tool names as a unique executable catalog entry", () => {
    expect(resolveUniqueToolDefinition([
      { name: "lookup", annotations: { readOnlyHint: true } },
      { name: "lookup", annotations: { readOnlyHint: true, openWorldHint: true } },
    ], "lookup")).toEqual({ definition: undefined, duplicate: true });
    expect(resolveUniqueToolDefinition([
      { name: "lookup", annotations: { readOnlyHint: true } },
    ], "lookup")).toMatchObject({ duplicate: false, definition: { name: "lookup" } });
  });

  it("bounds MCP catalog previews and omits malformed or duplicate entries", () => {
    const catalog = validateCatalog("tools", {
      tools: [
        { name: "lookup", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } },
        { name: "lookup", inputSchema: { type: "object", properties: {} } },
        { name: "invalid-schema", inputSchema: { type: "string" } },
      ],
    });
    expect(catalog.entries.map((entry) => entry.name)).toEqual(["lookup"]);
    expect(catalog.findings.some((finding) => finding.includes("duplicate name"))).toBe(true);
    expect(catalog.findings.some((finding) => finding.includes("inputSchema"))).toBe(true);

    const oversized = validateCatalog("prompts", {
      prompts: Array.from({ length: 201 }, (_, index) => ({ name: `prompt-${index}` })),
    });
    expect(oversized.entries).toHaveLength(0);
    expect(oversized.findings[0]).toContain("preview limit");
  });

  it("serves valid discovery documents matching PAP schemas", async () => {
    const { req, json } = createTestClient();

    const poppyRes = await req("/.well-known/poppy.json");
    expect(poppyRes.status).toBe(200);
    const poppy = await json(poppyRes);
    const poppyCheck = validatePoppyJson(poppy, {
      expectedHost: "poppy.protocoldev.org",
    });
    expect(poppyCheck.valid).toBe(true);

    const prmRes = await req("/.well-known/oauth-protected-resource");
    expect(prmRes.status).toBe(200);
    const prm = await json(prmRes);
    expect(validateProtectedResourceMetadata(prm).valid).toBe(true);
    expect(prm.resource).toBe(BASE);

    const asRes = await req("/.well-known/oauth-authorization-server");
    expect(asRes.status).toBe(200);
    const asMeta = await json(asRes);
    expect(validateAuthorizationServerMetadata(asMeta).valid).toBe(true);
    expect(asMeta.protected_resources).toContain(BASE);

    const cimdRes = await req("/agent/client.json");
    expect(cimdRes.status).toBe(200);
    const cimd = await json(cimdRes);
    expect(validateClientMetadata(cimd, `${BASE}/agent/client.json`).valid).toBe(true);
    expect(cimd.client_name).toContain("Non-Production");
    expect(cimd.redirect_uris).toEqual([`${BASE}/agent/callback`]);
  });

  it("consumes one-time OAuth state atomically", async () => {
    const store = new MemoryStoreBackend();
    await store.put("state:single-use", { value: "bound" }, 60);
    const results = await Promise.all([
      store.take<{ value: string }>("state:single-use"),
      store.take<{ value: string }>("state:single-use"),
    ]);
    expect(results.filter(Boolean)).toHaveLength(1);
    expect(await store.take("state:single-use")).toBeNull();
  });

  it("limits arbitrary egress to public HTTPS hosts and blocks redirects", async () => {
    expect(validateExternalHttpsUrl("https://shop.example.com/api").origin).toBe(
      "https://shop.example.com",
    );
    expect(
      validateSameOriginOrExternalHttpsUrl("http://localhost:8787/oauth/token", "http://localhost:8787").origin,
    ).toBe("http://localhost:8787");
    expect(() =>
      validateSameOriginOrExternalHttpsUrl("http://shop.example.com/oauth/token", "https://poppy.example.org"),
    ).toThrow();
    for (const url of [
      "http://shop.example.com",
      "https://127.0.0.1",
      "https://169.254.169.254",
      "https://[::1]",
      "https://metadata.internal",
      "https://shop.example.com:8443",
      "https://user:pass@shop.example.com",
    ]) {
      expect(() => validateExternalHttpsUrl(url)).toThrow();
    }

    const fetchStub = vi.fn(async (input: RequestInfo | URL) => {
      const request = input instanceof Request ? input : new Request(input);
      const url = new URL(request.url);
      if (url.hostname === "cloudflare-dns.com") {
        return Response.json({
          Status: 0,
          Answer: url.searchParams.get("type") === "1"
            ? [{ type: 1, data: "93.184.216.34" }]
            : [],
        });
      }
      return new Response(null, {
        status: 302,
        headers: { location: "http://127.0.0.1/" },
      });
    });
    vi.stubGlobal("fetch", fetchStub);
    try {
      await expect(fetchExternalHttps("https://shop.example.com/api")).rejects.toThrow(
        /redirects are blocked/i,
      );
      expect(fetchStub).toHaveBeenCalledTimes(3);
      expect((fetchStub.mock.calls[2]?.[0] as Request).redirect).toBe("manual");
    } finally {
      vi.unstubAllGlobals();
    }

    await expect(readLimitedResponseText(new Response("123456"), 4)).rejects.toThrow(
      /exceeds the 4-byte limit/i,
    );
  });

  it("rejects hostnames with private DNS answers before fetching the target", async () => {
    const fetchStub = vi.fn(async (input: RequestInfo | URL) => {
      const request = input instanceof Request ? input : new Request(input);
      const url = new URL(request.url);
      if (url.hostname === "cloudflare-dns.com") {
        return Response.json({
          Status: 0,
          Answer: url.searchParams.get("type") === "1"
            ? [{ type: 1, data: "10.0.0.12" }]
            : [],
        });
      }
      return Response.json({ ok: true });
    });
    vi.stubGlobal("fetch", fetchStub);
    try {
      await expect(fetchExternalHttps("https://shop.example.com/api")).rejects.toThrow(
        /private or reserved IP/i,
      );
      expect(fetchStub).toHaveBeenCalledTimes(2);
      expect(fetchStub.mock.calls.every(([request]) => new URL((request as Request).url).hostname === "cloudflare-dns.com")).toBe(true);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("keeps external agent calls read-only and derives the Poppy audience from the target", async () => {
    const { req, json, store } = createTestClient();
    const blockedWrite = await req("/api/playground/agent/sign-and-send", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        targetUrl: "https://shop.example.com/api/orders",
        method: "POST",
        requestBody: { action: "delete" },
      }),
    });
    expect(blockedWrite.status).toBe(403);
    expect(await json(blockedWrite)).toMatchObject({
      error: "external_write_requires_domain_verification",
    });

    const fetchStub = vi.fn(async (input: RequestInfo | URL) => {
      const request = input instanceof Request ? input : new Request(input);
      const url = new URL(request.url);
      if (url.hostname === "cloudflare-dns.com") {
        return Response.json({
          Status: 0,
          Answer: url.searchParams.get("type") === "1"
            ? [{ type: 1, data: "93.184.216.34" }]
            : [],
        });
      }
      if (url.hostname === "shop.example.com" && url.pathname === "/.well-known/poppy.json") {
        return Response.json({
          protocol_version: "1.0",
          organization: { name: "Shop Example", domain: "shop.example.com" },
          auth: { issuer: "https://shop.example.com" },
          apis: [{ type: "mcp", url: "https://shop.example.com/mcp", description: "Read-only tools endpoint" }],
        });
      }
      if (url.hostname === "shop.example.com" && url.pathname === "/mcp") {
        return new Response('data: {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"browse_catalog"}]}}\n\n', {
          headers: {
            "content-type": "text/event-stream",
            authorization: "Bearer response-secret",
            "set-cookie": "session=response-secret",
          },
        });
      }
      return new Response(JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        result: { tools: [{ name: "browse_catalog" }] },
      }), {
        headers: {
          authorization: "Bearer response-secret",
          "set-cookie": "session=response-secret",
        },
      });
    });
    vi.stubGlobal("fetch", fetchStub);
    try {
      const response = await req("/api/playground/agent/sign-and-send", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          targetUrl: "https://shop.example.com/api/catalog",
          method: "GET",
          aud: "https://attacker.example",
        }),
      });
      expect(response.status).toBe(200);
      const result = await json(response);
      expect(result.tokens.decodedSession.payload.aud).toBe("https://shop.example.com");
      expect(result.response.headers.authorization).toBe("[redacted]");
      expect(result.response.headers["set-cookie"]).toBe("[redacted]");

      const targetCallsBeforeUnboundToken = fetchStub.mock.calls.filter(([input]) => {
        const request = input instanceof Request ? input : new Request(input);
        const url = new URL(request.url);
        return url.hostname === "shop.example.com" && url.pathname === "/api/catalog";
      }).length;
      const unboundToken = await req("/api/playground/agent/sign-and-send", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          targetUrl: "https://shop.example.com/api/catalog",
          method: "GET",
          accessToken: "stolen-or-unbound-token",
        }),
      });
      expect(unboundToken.status).toBe(403);
      expect(await json(unboundToken)).toMatchObject({ error: "access_token_not_bound_to_target" });
      const targetCallsAfterUnboundToken = fetchStub.mock.calls.filter(([input]) => {
        const request = input instanceof Request ? input : new Request(input);
        const url = new URL(request.url);
        return url.hostname === "shop.example.com" && url.pathname === "/api/catalog";
      }).length;
      expect(targetCallsAfterUnboundToken).toBe(targetCallsBeforeUnboundToken);

      const boundAccessToken = "bound-access-token";
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(boundAccessToken));
      const digestHex = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
      await store.put(`oauth_access:${digestHex}`, {
        issuer: "https://shop.example.com",
        resource: "https://shop.example.com",
        token_endpoint: "https://shop.example.com/oauth/token",
      }, 3600);
      const boundRequest = await req("/api/playground/agent/sign-and-send", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          targetUrl: "https://shop.example.com/api/catalog",
          method: "GET",
          accessToken: boundAccessToken,
        }),
      });
      expect(boundRequest.status).toBe(200);
      const targetRequests = fetchStub.mock.calls
        .map(([input]) => input instanceof Request ? input : new Request(input))
        .filter((request) => new URL(request.url).hostname === "shop.example.com" && new URL(request.url).pathname === "/api/catalog");
      const lastTargetCall = targetRequests.at(-1);
      expect(lastTargetCall?.headers.get("authorization")).toBe(`Bearer ${boundAccessToken}`);

      const toolsList = await req("/api/playground/agent/sign-and-send", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          targetUrl: "https://shop.example.com/mcp",
          method: "POST",
          requestBody: { jsonrpc: "2.0", id: 1, method: "tools/list" },
        }),
      });
      expect(toolsList.status).toBe(200);
      expect((await json(toolsList)).response.body.result.tools).toEqual([
        { name: "browse_catalog" },
      ]);
      const mcpRequest = fetchStub.mock.calls
        .map(([input]) => input instanceof Request ? input : new Request(input))
        .filter((request) => new URL(request.url).hostname === "shop.example.com" && new URL(request.url).pathname === "/mcp")
        .at(-1);
      expect(mcpRequest?.headers.get("accept")).toContain("text/event-stream");
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("fails closed before network access for unverified external OAuth issuers or resources", async () => {
    const { req, json } = createTestClient();
    const fetchStub = vi.fn(async () => new Response("unexpected network request", { status: 500 }));
    vi.stubGlobal("fetch", fetchStub);
    try {
      for (const body of [
        { mode: "direct", issuer: "https://shop.example.com", resource: "https://shop.example.com" },
        { mode: "direct", issuer: BASE, resource: "https://shop.example.com" },
        { mode: "direct", issuer: "https://attacker.example", resource: BASE },
      ]) {
        const response = await req("/api/playground/agent/oauth-start", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });
        expect(response.status).toBe(403);
        expect(await json(response)).toMatchObject({ error: "external_oauth_requires_domain_verification" });
      }
      expect(fetchStub).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("rejects cross-origin playground control requests and sets HTML security headers", async () => {
    const { req } = createTestClient();
    const callback = await req("/agent/callback");
    expect(callback.headers.get("Content-Security-Policy")).toContain("script-src 'self'");
    expect(callback.headers.get("X-Content-Type-Options")).toBe("nosniff");

    const accepted = await req("/api/playground/validate-json", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        Origin: BASE,
      },
      body: JSON.stringify({ kind: "poppy", json: {} }),
    });
    expect(accepted.status).toBe(200);

    const denied = await req("/api/playground/validate-json", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        Origin: "https://attacker.example",
      },
      body: JSON.stringify({ kind: "poppy", json: {} }),
    });
    expect(denied.status).toBe(403);

    const localApp = createPoppyApp({ storeOverride: new MemoryStoreBackend() });
    const localDevRequest = await localApp.fetch(
      new Request("http://localhost:8787/api/playground/validate-json", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          Origin: "http://127.0.0.1:5173",
        },
        body: JSON.stringify({ kind: "poppy", json: {} }),
      }),
      { PUBLIC_ORIGIN: "http://localhost:8787" },
    );
    expect(localDevRequest.status).toBe(200);

    const localDiscovery = await localApp.fetch(
      new Request("http://localhost:8787/api/playground/inspect-domain", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          Origin: "http://127.0.0.1:5173",
        },
        body: JSON.stringify({ domain: "http://127.0.0.1:5173", runProbe: false }),
      }),
      { PUBLIC_ORIGIN: "http://localhost:8787" },
    );
    const localDiscoveryResult = await localDiscovery.json() as {
      checks: Array<{ id: string; status: string }>;
      documents: { poppy: unknown };
    };
    expect(localDiscoveryResult.checks.find((check) => check.id === "discovery.poppy")?.status).toBe("pass");
    expect(localDiscoveryResult.documents.poppy).toBeTruthy();

    const localOAuthStart = await localApp.fetch(
      new Request("http://localhost:8787/api/playground/agent/oauth-start", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          Origin: "http://127.0.0.1:5173",
        },
        body: JSON.stringify({ mode: "direct", issuer: "http://localhost:8787", scopes: ["orders:read"] }),
      }),
      { PUBLIC_ORIGIN: "http://localhost:8787" },
    );
    expect(localOAuthStart.status).toBe(200);
    expect(await localOAuthStart.json()).toMatchObject({ redirectUri: "http://127.0.0.1:5173/agent/callback" });
  });

  it("caps streamed request bodies and rejects deeply nested JSON", async () => {
    const { req } = createTestClient();
    const oversized = await req("/api/playground/validate-json", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ kind: "poppy", json: "x".repeat(256_100) }),
    });
    expect(oversized.status).toBe(413);

    const deepJson = `${"[".repeat(49)}0${"]".repeat(49)}`;
    const tooDeep = await req("/api/playground/validate-json", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ kind: "poppy", json: JSON.parse(deepJson) }),
    });
    expect(tooDeep.status).toBe(400);
    expect(await tooDeep.json()).toMatchObject({ error: "json_nesting_too_deep", limit_depth: 48 });

    const untypedTooDeep = await req("/api/playground/validate-json", {
      method: "POST",
      body: deepJson,
    });
    expect(untypedTooDeep.status).toBe(400);
    expect(await untypedTooDeep.json()).toMatchObject({ error: "json_nesting_too_deep", limit_depth: 48 });
  });

  it("applies IP quotas to OAuth and discovery routes", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-05T12:00:00.000Z"));
    try {
      const { req } = createTestClient();
      let lastOAuth: Response | undefined;
      for (let attempt = 0; attempt < 31; attempt += 1) {
        lastOAuth = await req("/oauth/authorize");
      }
      expect(lastOAuth?.status).toBe(429);
      expect(lastOAuth?.headers.get("retry-after")).toBeTruthy();

      const { req: discoveryReq } = createTestClient();
      let lastDiscovery: Response | undefined;
      for (let attempt = 0; attempt < 121; attempt += 1) {
        lastDiscovery = await discoveryReq("/.well-known/poppy.json");
      }
      expect(lastDiscovery?.status).toBe(429);
    } finally {
      vi.useRealTimers();
    }
  });

  it("applies an atomic fixed-window quota in the shared store", async () => {
    const store = new MemoryStoreBackend();
    expect(await store.consumeRateLimit("test-key", 2, 60)).toMatchObject({ allowed: true, remaining: 1 });
    expect(await store.consumeRateLimit("test-key", 2, 60)).toMatchObject({ allowed: true, remaining: 0 });
    expect(await store.consumeRateLimit("test-key", 2, 60)).toMatchObject({ allowed: false, retryAfterSeconds: expect.any(Number) });
  });

  it("rejects missing/bad Poppy-Session and Poppy-Version per spec 5.3", async () => {
    const { req, json } = createTestClient();

    const noVer = await req("/api/demo/catalog");
    expect(noVer.status).toBe(400);
    expect((await json(noVer)).error).toBe("version_unsupported");

    const badVer = await req("/api/demo/catalog", {
      headers: { "Poppy-Version": "9.9" },
    });
    expect(badVer.status).toBe(400);
    expect((await json(badVer)).error).toBe("version_unsupported");

    const noSess = await req("/api/demo/catalog", {
      headers: { "Poppy-Version": "1.0" },
    });
    expect(noSess.status).toBe(400);
    expect((await json(noSess)).error).toBe("invalid_session");
  });

  it("executes full signed-out -> mediated DPoP sign-in -> orders/MCP/conversation -> end session", async () => {
    const { req, json } = createTestClient();
    const sid = randomUrlSafeId(20);
    const sub = `sub_${randomUrlSafeId(12)}`;

    // 1. Signed-out catalog request via playground sign-and-send
    const catRes = await req("/api/playground/agent/sign-and-send", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        targetUrl: "/api/demo/catalog",
        method: "GET",
        sid,
        sub,
        delegationAlg: "PS384",
      }),
    });
    expect(catRes.status).toBe(200);
    const catData = await json(catRes);
    expect(catData.response.status).toBe(200);
    expect(catData.response.body.signed_in).toBe(false);
    expect(catData.response.body.items.length).toBeGreaterThan(0);

    // 2. Protected endpoint without token returns 401 WWW-Authenticate
    const unauthOrders = await req("/api/playground/agent/sign-and-send", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        targetUrl: "/api/demo/orders",
        method: "GET",
        sid,
        sub,
      }),
    });
    const unauthData = await json(unauthOrders);
    expect(unauthData.response.status).toBe(401);
    expect(unauthData.response.headers["www-authenticate"]).toContain('scope="orders:read"');

    // 3. Mediated Sign-In with DPoP
    const authRes = await req("/api/playground/agent/oauth-start", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        mode: "mediated",
        useDpop: true,
        scopes: ["orders:read", "orders:write", "profile:read", "poppy:browser-sign-in"],
        email: "alex@happierlabs.org",
        passcode: "poppy-demo-2026",
      }),
    });
    expect(authRes.status).toBe(200);
    const authData = await json(authRes);
    expect(authData.tokenResponse.token_type).toBe("DPoP");
    const accessToken = authData.tokenResponse.access_token as string;
    const dpopKeys = authData.dpopKeys;

    // 4. Signed-in Orders GET + POST with DPoP & Poppy-Session (ath bound)
    const ordersRes = await req("/api/playground/agent/sign-and-send", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        targetUrl: "/api/demo/orders",
        method: "GET",
        sid,
        sub,
        accessToken,
        tokenType: "DPoP",
        dpopPrivateJwk: dpopKeys.privateJwk,
        dpopPublicJwk: dpopKeys.publicJwk,
      }),
    });
    const ordersData = await json(ordersRes);
    expect(ordersData.response.status).toBe(200);
    expect(ordersData.response.body.orders.length).toBeGreaterThanOrEqual(2);

    const invalidMcpRes = await req("/api/playground/agent/sign-and-send", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        targetUrl: "/mcp",
        method: "POST",
        sid,
        sub,
        accessToken,
        tokenType: "DPoP",
        dpopPrivateJwk: dpopKeys.privateJwk,
        dpopPublicJwk: dpopKeys.publicJwk,
        requestBody: {
          jsonrpc: "2.0",
          id: 8,
          method: "tools/call",
          params: { name: "create_order", arguments: {} },
        },
      }),
    });
    const invalidMcpData = await json(invalidMcpRes);
    expect(invalidMcpData.response.status).toBe(200);
    expect(invalidMcpData.response.body.error.code).toBe(-32602);
    expect(invalidMcpData.response.body.error.message).toContain("Missing required argument: sku");

    // 5. MCP tools/call create_order
    const mcpRes = await req("/api/playground/agent/sign-and-send", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        targetUrl: "/mcp",
        method: "POST",
        sid,
        sub,
        accessToken,
        tokenType: "DPoP",
        dpopPrivateJwk: dpopKeys.privateJwk,
        dpopPublicJwk: dpopKeys.publicJwk,
        requestBody: {
          jsonrpc: "2.0",
          id: 9,
          method: "tools/call",
          params: { name: "create_order", arguments: { sku: "SKU-PACK-03" } },
        },
      }),
    });
    const mcpData = await json(mcpRes);
    expect(mcpData.response.status).toBe(200);
    expect(mcpData.response.body.result.content[0].text).toContain("Alpine Ultralight Pack");

    // 6. Company Agent Conversation + Human Handoff
    const convRes = await req("/api/playground/agent/sign-and-send", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        targetUrl: "/api/poppy/conversations?wait=5",
        method: "POST",
        sid,
        sub,
        accessToken,
        tokenType: "DPoP",
        dpopPrivateJwk: dpopKeys.privateJwk,
        dpopPublicJwk: dpopKeys.publicJwk,
        requestBody: {
          id: "msg_1",
          message: { author: { type: "agent" }, text: "Check my orders please" },
        },
      }),
    });
    const convData = await json(convRes);
    expect(convData.response.status).toBe(201);
    const convId = convData.response.body.conversation_id;
    expect(convId).toBeTruthy();

    // 7. End Session -> subsequent requests return 400 session_ended
    const endRes = await req("/api/playground/agent/sign-and-send", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        targetUrl: "/api/poppy/session/end",
        method: "POST",
        sid,
        sub,
      }),
    });
    expect((await json(endRes)).response.status).toBe(200);

    const afterEndRes = await req("/api/playground/agent/sign-and-send", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        targetUrl: "/api/demo/catalog",
        method: "GET",
        sid,
        sub,
      }),
    });
    const afterEnd = await json(afterEndRes);
    expect(afterEnd.response.status).toBe(400);
    expect(afterEnd.response.body.error).toBe("session_ended");
  });

  it("supports Direct Sign-In PKCE + Browser Session 3-step join + Fault Injection", async () => {
    const { req, json } = createTestClient();

    // Fault injection: tampered thumbprint rejected with invalid_session
    const faultRes = await req("/api/playground/agent/sign-and-send", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        targetUrl: "/api/demo/catalog",
        faultInjection: "bad_thumbprint",
      }),
    });
    const faultData = await json(faultRes);
    expect(faultData.response.status).toBe(400);
    expect(faultData.response.body.error).toBe("invalid_session");

    // Direct Sign-In PKCE full HTML flow
    const agentClientId = BASE + "/agent/client.json";
    const startRes = await req("/api/playground/agent/oauth-start", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mode: "direct", issuer: BASE, scopes: ["orders:read", "poppy:browser-sign-in"] }),
    });
    const start = await json(startRes);
    expect(startRes.status).toBe(200);
    expect(start.codeVerifier).toBeUndefined();
    const authorizeUrl = new URL(start.authorizeUrl as string);
    const redirectUri = start.redirectUri as string;

    const authGet = await req(
      authorizeUrl.pathname + authorizeUrl.search,
    );
    expect(authGet.status).toBe(200);
    const html = await authGet.text();
    const csrfMatch = html.match(/name="csrf" value="([^"]+)"/);
    expect(csrfMatch).toBeTruthy();

    const authPost = await req("/oauth/authorize", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        csrf: csrfMatch![1],
        decision: "approve",
        account_id: "acct_sam",
      }).toString(),
    });
    expect(authPost.status).toBe(303);
    const loc = new URL(authPost.headers.get("location")!);
    const code = loc.searchParams.get("code")!;
    expect(code).toBeTruthy();

    const exRes = await req("/api/playground/agent/oauth-exchange", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        grantType: "authorization_code",
        issuer: BASE,
        state: start.state,
        code,
      }),
    });
    const exData = await json(exRes);
    expect(exData.status).toBe(200);
    const token = exData.tokenResponse.access_token as string;
    expect(exData.decodedAccessToken.payload.sub).toBe("acct_sam");
    expect(exData.decodedAccessToken.payload.act.sub).toBe(agentClientId);

    // Browser Session 3-step join
    const joinGet = await req("/poppy/browser-session");
    expect(joinGet.status).toBe(200);
    const setCookie = joinGet.headers.get("set-cookie")!;
    const joinCookie = setCookie.split(";")[0];
    const joinHtml = await joinGet.text();
    const joinCode = joinHtml.match(/name="code" value="([^"]+)"/)![1];

    const prematureJoin = await req("/poppy/browser-session", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: joinCookie,
      },
      body: new URLSearchParams({ code: joinCode }).toString(),
    });
    expect(prematureJoin.status).toBe(409);
    expect(await prematureJoin.text()).toContain("Waiting for your agent");

    const authorizeJoin = await req("/api/playground/agent/sign-and-send", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        targetUrl: "/poppy/browser-session/authorize",
        method: "POST",
        accessToken: token,
        tokenType: "Bearer",
        requestBody: { code: joinCode },
      }),
    });
    expect((await json(authorizeJoin)).response.status).toBe(204);

    const joinPost = await req("/poppy/browser-session", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: joinCookie,
      },
      body: new URLSearchParams({ code: joinCode }).toString(),
    });
    expect(joinPost.status).toBe(303);
    expect(joinPost.headers.get("set-cookie")).toContain("poppy_browser_sid=");
  });

  it("audits self domain via /api/playground/inspect-domain", async () => {
    const { req, json } = createTestClient();
    const res = await req("/api/playground/inspect-domain", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ domain: "poppy.protocoldev.org", runProbe: true }),
    });
    expect(res.status).toBe(200);
    const data = await json(res);
    expect(data.issues.filter((i: { level: string }) => i.level === "error")).toHaveLength(0);
    expect(data.checks.every((c: { status: string }) => c.status === "pass")).toBe(true);
  });

  it("verifies raw Poppy-Session JWT via /api/playground/verify-jwt", async () => {
    const { req, json } = createTestClient();
    const signed = await req("/api/playground/agent/sign-and-send", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ targetUrl: "/api/demo/catalog", delegationTtl: 86_400 }),
    });
    const { tokens } = await json(signed);
    expect(tokens.decodedDelegation.payload.exp - tokens.decodedDelegation.payload.iat).toBe(3600);
    const verifyRes = await req("/api/playground/verify-jwt", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: tokens.sessionJwt }),
    });
    const verified = await json(verifyRes);
    expect(verified.verification.ok).toBe(true);

    // Silence unused imports lint if needed
    expect(typeof signDelegation).toBe("function");
    expect(typeof signSessionJwt).toBe("function");
    expect(typeof signClientAssertion).toBe("function");
    expect(typeof signDpopProof).toBe("function");
    expect(typeof generateKeyPairJwk).toBe("function");
  });

  it("preserves Worker bindings for self-dispatch and runs the local HTTP preview", async () => {
    const app = createPoppyApp();
    const productionEnv = {
      PUBLIC_ORIGIN: BASE,
      POPPY_STORE: createMemoryDurableObjectNamespace(),
    };
    const productionRes = await app.fetch(
      new Request(`${BASE}/api/playground/agent/sign-and-send`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ targetUrl: "/api/demo/catalog" }),
      }),
      productionEnv,
    );
    const productionData = (await productionRes.json()) as {
      response: { status: number; body: { signed_in: boolean } };
    };
    expect(productionData.response.status).toBe(200);
    expect(productionData.response.body.signed_in).toBe(false);

    const localEnv = { ...productionEnv };
    const localHealth = await app.fetch(
      new Request("http://localhost:8787/api/health"),
      localEnv,
    );
    const healthData = (await localHealth.json()) as { origin: string };
    expect(healthData.origin).toBe("http://localhost:8787");

    const localRes = await app.fetch(
      new Request("http://localhost:8787/api/playground/agent/sign-and-send", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ targetUrl: "/api/demo/catalog" }),
      }),
      localEnv,
    );
    const localData = (await localRes.json()) as {
      response: { status: number; body: { signed_in: boolean } };
    };
    expect(localData.response.status).toBe(200);
    expect(localData.response.body.signed_in).toBe(false);

    const auditRes = await app.fetch(
      new Request("http://localhost:8787/api/playground/inspect-domain", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ domain: "localhost:8787", runProbe: true }),
      }),
      localEnv,
    );
    const auditData = (await auditRes.json()) as {
      targetOrigin: string;
      checks: Array<{ status: string }>;
    };
    expect(auditRes.status).toBe(200);
    expect(auditData.targetOrigin).toBe("http://localhost:8787");
    expect(auditData.checks.every((check) => check.status === "pass")).toBe(true);
  });

  it("binds a loopback Vite callback origin to the Direct PKCE transaction", async () => {
    const workerOrigin = "http://localhost:8787";
    const app = createPoppyApp({ storeOverride: new MemoryStoreBackend() });
    const localReq = (path: string, init?: RequestInit) =>
      app.fetch(new Request(`${workerOrigin}${path}`, init), { PUBLIC_ORIGIN: workerOrigin });
    const callbackOrigin = "http://127.0.0.1:5180";
    const startRes = await localReq("/api/playground/agent/oauth-start", {
      method: "POST",
      headers: { "content-type": "application/json", Origin: callbackOrigin },
      body: JSON.stringify({
        mode: "direct",
        issuer: workerOrigin,
        resource: workerOrigin,
        scopes: ["orders:read"],
        callbackOrigin,
      }),
    });
    const start = await startRes.json() as { authorizeUrl: string; redirectUri: string };
    expect(startRes.status).toBe(200);
    expect(start.redirectUri).toBe(`${callbackOrigin}/agent/callback`);

    const authorizeUrl = new URL(start.authorizeUrl);
    const authorizeRes = await localReq(`${authorizeUrl.pathname}${authorizeUrl.search}`);
    expect(authorizeRes.status).toBe(200);

    const rejectedOrigin = await localReq("/api/playground/agent/oauth-start", {
      method: "POST",
      headers: { "content-type": "application/json", Origin: "https://attacker.example" },
      body: JSON.stringify({
        mode: "direct",
        issuer: workerOrigin,
        resource: workerOrigin,
        scopes: ["orders:read"],
        callbackOrigin,
      }),
    });
    expect(rejectedOrigin.status).toBe(403);
    await expect(rejectedOrigin.json()).resolves.toMatchObject({ error: "same_origin_required" });

    const rejectedCallback = await localReq("/api/playground/agent/oauth-start", {
      method: "POST",
      headers: { "content-type": "application/json", Origin: callbackOrigin },
      body: JSON.stringify({
        mode: "direct",
        issuer: workerOrigin,
        resource: workerOrigin,
        scopes: ["orders:read"],
        callbackOrigin: "https://attacker.example",
      }),
    });
    expect(rejectedCallback.status).toBe(400);
    await expect(rejectedCallback.json()).resolves.toMatchObject({ error: "invalid_callback_origin" });
  });
});
