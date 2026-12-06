import { Hono } from "hono";
import { getCookie, setCookie, deleteCookie } from "hono/cookie";
import { randomUrlSafeId } from "@shared/poppy-crypto";
import type { ConversationEvent, ConversationRecord, PoppyDiscovery } from "@shared/types";
import { DEMO_ACCOUNTS, SCOPE_CATALOG } from "./company-oauth";
import {
  type AppBindings,
  type AppVariables,
  authenticatePoppyRequest,
  escapeHtml,
  requireScope,
} from "./helpers";
import {
  getConversation,
  getOrSeedOrders,
  saveConversation,
  DEMO_ORDER_TTL_SECONDS,
  type BrowserJoinCodeRecord,
} from "./store";

const DEMO_CATALOG = [
  {
    sku: "SKU-JACKET-01",
    name: "Summit Trail Jacket",
    price_usd: 189,
    in_stock: true,
    category: "Outerwear",
  },
  {
    sku: "SKU-MERINO-02",
    name: "Merino Base Layer Crew",
    price_usd: 94,
    in_stock: true,
    category: "Apparel",
  },
  {
    sku: "SKU-PACK-03",
    name: "Alpine Ultralight Pack 28L",
    price_usd: 155,
    in_stock: true,
    category: "Gear",
  },
];

const BROWSER_JOIN_TTL_SECONDS = 5 * 60;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

export function buildPoppyDiscoveryDoc(
  origin: string,
  version: "1.0" | "1.1" = "1.0",
  includeSupportedVersions = true,
): PoppyDiscovery {
  const host = new URL(origin).host;
  const doc: PoppyDiscovery = {
    protocol_version: version,
    organization: {
      name: "Poppy Playground & Demo Store (Happier Labs)",
      domain: host,
      logo_uri: `${origin}/favicon.svg`,
    },
    auth: {
      issuer: origin,
      scopes: Object.fromEntries(
        Object.entries(SCOPE_CATALOG).map(([k, v]) => [k, v.description]),
      ),
      scope_hints: Object.fromEntries(
        Object.entries(SCOPE_CATALOG).map(([k, v]) => [
          k,
          { changes: v.changes, personal_data: v.personal_data },
        ]),
      ),
    },
    agent: {
      protocols: [
        {
          type: "poppy",
          endpoint: `${origin}/api/poppy/conversations`,
          description:
            "Demo Company Agent for browsing catalog, checking order status, creating orders, and testing human handoff.",
          access: "session",
        },
      ],
    },
    web: {
      browser_session_endpoint: `${origin}/poppy/browser-session`,
    },
    apis: [
      {
        type: "openapi",
        url: `${origin}/openapi.json`,
        description:
          "Poppy Demo Store REST API (public catalog, scoped orders, profile, and session termination).",
      },
      {
        type: "mcp",
        url: `${origin}/mcp`,
        description:
          "Poppy Streamable HTTP MCP server exposing tools, the public product catalog resource, and catalog prompts.",
      },
    ],
    tasks: {
      endpoint: `${origin}/api/poppy/tasks`,
    },
    extensions: {
      "mediated-sign-in": [
        {
          version: "1",
          fields: [
            { name: "email", label: "Demo Email (alex@happierlabs.org)", secret: false },
            { name: "passcode", label: "Demo Passcode (poppy-demo-2026)", secret: true },
          ],
          scopes: ["orders:read", "orders:write", "profile:read"],
        },
      ],
    },
  };
  if (includeSupportedVersions) {
    doc.supported_versions = {
      "1.0": `${origin}/.well-known/poppy/1.0.json`,
      "1.1": `${origin}/.well-known/poppy/1.1.json`,
    };
  }
  return doc;
}

export function createCompanyChannelsRouter() {
  const router = new Hono<{ Bindings: AppBindings; Variables: AppVariables }>();

  // Discovery endpoints
  router.get("/.well-known/poppy.json", (c) => {
    const origin = c.get("origin");
    return c.json(buildPoppyDiscoveryDoc(origin, "1.0", true), 200, {
      "Cache-Control": "public, max-age=60",
    });
  });

  router.get("/.well-known/poppy/1.0.json", (c) => {
    const origin = c.get("origin");
    return c.json(buildPoppyDiscoveryDoc(origin, "1.0", false), 200, {
      "Cache-Control": "public, max-age=60",
    });
  });

  router.get("/.well-known/poppy/1.1.json", (c) => {
    const origin = c.get("origin");
    return c.json(buildPoppyDiscoveryDoc(origin, "1.1", false), 200, {
      "Cache-Control": "public, max-age=60",
    });
  });

  // OpenAPI 3.1 Document
  router.get("/openapi.json", (c) => {
    const origin = c.get("origin");
    return c.json({
      openapi: "3.1.0",
      info: {
        title: "Poppy Playground Demo Store API",
        version: "1.0.0",
        description:
          "Standards-compliant Personal Agent Protocol (Poppy) OpenAPI surface for testing signed-out and signed-in agent flows.",
      },
      servers: [{ url: origin }],
      components: {
        securitySchemes: {
          poppyOAuth: {
            type: "oauth2",
            flows: {
              authorizationCode: {
                authorizationUrl: `${origin}/oauth/authorize`,
                tokenUrl: `${origin}/oauth/token`,
                scopes: Object.fromEntries(
                  Object.entries(SCOPE_CATALOG).map(([k, v]) => [k, v.description]),
                ),
              },
            },
          },
        },
      },
      paths: {
        "/api/demo/catalog": {
          get: {
            summary: "Browse public product catalog (signed-out allowed)",
            responses: { "200": { description: "Product catalog items" } },
          },
        },
        "/api/demo/orders": {
          get: {
            summary: "List user orders",
            security: [{ poppyOAuth: ["orders:read"] }],
            responses: { "200": { description: "Orders list" }, "401": { description: "Sign-in required" } },
          },
          post: {
            summary: "Create a demo order",
            security: [{ poppyOAuth: ["orders:write"] }],
            responses: { "201": { description: "Order created" }, "403": { description: "Insufficient scope" } },
          },
        },
        "/api/demo/profile": {
          get: {
            summary: "Get signed-in user profile",
            security: [{ poppyOAuth: ["profile:read"] }],
            responses: { "200": { description: "Account profile" } },
          },
        },
        "/api/poppy/session/end": {
          post: {
            summary: "End the current Poppy Session (triggers session_ended on reuse)",
            responses: { "200": { description: "Session ended" } },
          },
        },
      },
    });
  });

  // Signed-out Demo Catalog
  router.get("/api/demo/catalog", async (c) => {
    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;
    const session = c.get("session")!;
    const auth = c.get("authAccount");

    return c.json({
      channel: "openapi",
      signed_in: Boolean(auth),
      session: {
        sid: session.sid,
        sub: session.sub,
        client_id: session.clientId,
        agent_id: session.agentId ?? null,
      },
      items: DEMO_CATALOG,
      verification: session.checks,
    });
  });

  // Protected Demo Orders
  router.get("/api/demo/orders", async (c) => {
    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;
    const scopeErr = requireScope(c, "orders:read");
    if (scopeErr) return scopeErr;

    const auth = c.get("authAccount")!;
    const session = c.get("session")!;
    const orders = await getOrSeedOrders(c.get("store"), auth.account_id);

    return c.json({
      channel: "openapi",
      account_id: auth.account_id,
      scopes: auth.scopes,
      sid: session.sid,
      orders,
      verification: session.checks,
    });
  });

  router.post("/api/demo/orders", async (c) => {
    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;
    const scopeErr = requireScope(c, "orders:write");
    if (scopeErr) return scopeErr;

    const store = c.get("store");
    const auth = c.get("authAccount")!;
    const session = c.get("session")!;
    const body = (await c.req.json().catch(() => ({}))) as { sku?: string; item?: string };
    const idempotencyKey = c.req.header("Idempotency-Key");
    if (idempotencyKey) {
      const cached = await store.get<Record<string, unknown>>(
        `idem:order:${auth.account_id}:${idempotencyKey}`,
      );
      if (cached) return c.json(cached, 201);
    }

    const catalogItem =
      DEMO_CATALOG.find((i) => i.sku === body.sku) ?? DEMO_CATALOG[0];
    const orders = await getOrSeedOrders(store, auth.account_id);
    const created = {
      id: `ord_${randomUrlSafeId(6)}`,
      account_id: auth.account_id,
      item: body.item || catalogItem.name,
      amount_usd: catalogItem.price_usd,
      status: "processing" as const,
      created_at: new Date().toISOString(),
    };
    const nextOrders = [created, ...orders];
    await store.put(`orders:${auth.account_id}`, nextOrders, DEMO_ORDER_TTL_SECONDS);

    const payload = {
      channel: "openapi",
      created,
      sid: session.sid,
      verification: session.checks,
    };
    if (idempotencyKey) {
      await store.put(`idem:order:${auth.account_id}:${idempotencyKey}`, payload, 3600);
    }
    return c.json(payload, 201);
  });

  router.get("/api/demo/profile", async (c) => {
    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;
    const scopeErr = requireScope(c, "profile:read");
    if (scopeErr) return scopeErr;

    const auth = c.get("authAccount")!;
    const session = c.get("session")!;
    const acct =
      DEMO_ACCOUNTS.find((a) => a.id === auth.account_id) ?? DEMO_ACCOUNTS[0];

    return c.json({
      channel: "openapi",
      account: acct,
      scopes: auth.scopes,
      sid: session.sid,
      verification: session.checks,
    });
  });

  router.post("/api/poppy/session/end", async (c) => {
    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;

    const store = c.get("store");
    const record = c.get("sessionRecord")!;
    record.ended = true;
    await store.put(record.key, record, 86400);

    return c.json({
      ended: true,
      sid: record.sid,
      message: "Session ended. Subsequent requests with this sid will return 400 session_ended.",
    });
  });

  router.get("/api/poppy/tasks", async (c) => {
    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;
    return c.json({
      protocol_version: "1.0",
      supported_tasks: ["browse_catalog", "order_lookup", "order_create", "support_chat"],
      excluded_tasks: ["account_deletion", "payment_method_update"],
    });
  });

  // Streamable HTTP MCP Server
  router.get("/mcp", (c) => c.body(null, 405, { Allow: "POST" }));
  router.post("/mcp", async (c) => {
    const accept = c.req.header("Accept")?.toLowerCase() ?? "";
    if (!accept.includes("application/json") || !accept.includes("text/event-stream")) {
      return c.json({ error: "not_acceptable", detail: "Streamable HTTP clients must accept application/json and text/event-stream." }, 406);
    }
    if (c.req.header("Content-Type")?.toLowerCase().split(";")[0].trim() !== "application/json") {
      return c.json({ error: "unsupported_media_type", detail: "Streamable HTTP requests must use application/json." }, 415);
    }

    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;

    const origin = c.get("origin");
    const store = c.get("store");
    const session = c.get("session")!;
    const auth = c.get("authAccount");
    const rpc = (await c.req.json().catch(() => null)) as {
      jsonrpc?: string;
      id?: string | number | null;
      method?: string;
      params?: Record<string, unknown>;
    } | null;

    if (!rpc || rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string" || rpc.id === null) {
      return c.json({ jsonrpc: "2.0", id: rpc?.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC request. Use a string or number id for requests; notifications omit id." } }, 400);
    }
    if (rpc.id === undefined && rpc.method !== "notifications/initialized") {
      return c.json({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Only notifications may omit a JSON-RPC id." } }, 400);
    }
    if (rpc.params !== undefined && (!rpc.params || typeof rpc.params !== "object" || Array.isArray(rpc.params))) {
      return c.json({ jsonrpc: "2.0", id: rpc.id ?? null, error: { code: -32602, message: "JSON-RPC params must be an object." } }, 400);
    }

    const requestId = rpc.id ?? null;
    const params = rpc.params ?? {};
    const modernVersion = (params._meta as Record<string, unknown> | undefined)?.["io.modelcontextprotocol/protocolVersion"];
    const hasModernMetadata = typeof modernVersion === "string";
    const isModern = modernVersion === "2026-07-28";
    const supportedModernVersions = ["2026-07-28"];
    const supportedLegacyVersions = ["2025-11-25", "2025-06-18", "2025-03-26"];
    const serverInfo = { name: "protocoldev-poppy-mcp", version: "1.1.0" };
    const capabilities = { tools: {}, resources: {}, prompts: {} };
    const modernRequestMeta = isModern ? params._meta as Record<string, unknown> : null;

    if (hasModernMetadata && !isModern) {
      return c.json({
        jsonrpc: "2.0",
        id: requestId,
        error: { code: -32022, message: "Unsupported protocol version.", data: { supported: supportedModernVersions, requested: modernVersion } },
      }, 400);
    }

    const rpcFailure = (code: number, message: string, data?: unknown, status: 200 | 400 = 200) =>
      c.json({ jsonrpc: "2.0", id: requestId, error: { code, message, ...(data === undefined ? {} : { data }) } }, status);
    const resultMeta = (result: Record<string, unknown>, cache = false) => isModern
      ? {
          ...result,
          resultType: "complete",
          ...(cache ? { ttlMs: 0, cacheScope: "private" } : {}),
          _meta: {
            ...(isPlainRecord(result._meta) ? result._meta : {}),
            "io.modelcontextprotocol/serverInfo": serverInfo,
          },
        }
      : result;
    const rpcResult = (result: Record<string, unknown>, cache = false) =>
      c.json({ jsonrpc: "2.0", id: requestId, result: resultMeta(result, cache) });

    if (isModern) {
      const versionHeader = c.req.header("MCP-Protocol-Version");
      const methodHeader = c.req.header("Mcp-Method");
      const clientCapabilities = modernRequestMeta?.["io.modelcontextprotocol/clientCapabilities"];
      if (versionHeader !== modernVersion || methodHeader !== rpc.method || !clientCapabilities || typeof clientCapabilities !== "object" || Array.isArray(clientCapabilities)) {
        return rpcFailure(-32020, "Modern Streamable HTTP headers or request metadata do not match the JSON-RPC body.", {
          expected: { "MCP-Protocol-Version": modernVersion, "Mcp-Method": rpc.method },
          received: { "MCP-Protocol-Version": versionHeader ?? null, "Mcp-Method": methodHeader ?? null },
        }, 400);
      }
      if (rpc.method === "tools/call" || rpc.method === "resources/read" || rpc.method === "prompts/get") {
        const expectedName = rpc.method === "resources/read" ? params.uri : params.name;
        if (typeof expectedName !== "string" || c.req.header("Mcp-Name") !== expectedName) {
          return rpcFailure(-32020, "Mcp-Name must match the selected tool, resource, or prompt in params.", { expected: expectedName ?? null, received: c.req.header("Mcp-Name") ?? null }, 400);
        }
      }
      if (rpc.method === "initialize" || rpc.method === "notifications/initialized") {
        return rpcFailure(-32601, "The 2026-07-28 lifecycle has no initialize handshake.");
      }
    } else if (rpc.method === "server/discover") {
      return rpcFailure(-32601, "server/discover uses the modern 2026-07-28 lifecycle. Use initialize for this legacy request.");
    }

    if (rpc.method === "initialize") {
      if (requestId === null) return rpcFailure(-32600, "initialize must include a JSON-RPC request id.", undefined, 400);
      const requested = typeof params.protocolVersion === "string" ? params.protocolVersion : "";
      const protocolVersion = supportedLegacyVersions.includes(requested) ? requested : supportedLegacyVersions[0];
      return c.json({
        jsonrpc: "2.0",
        id: requestId,
        result: {
          protocolVersion,
          serverInfo,
          capabilities,
          instructions: "Browse the synthetic public catalog; order tools require explicit Poppy authentication and scopes.",
          poppySession: { sid: session.sid, signedIn: Boolean(auth) },
        },
      });
    }

    if (rpc.method === "server/discover") {
      if (!isModern) return rpcFailure(-32601, "server/discover requires the 2026-07-28 per-request metadata lifecycle.");
      return rpcResult({
        resultType: "complete",
        supportedVersions: supportedModernVersions,
        capabilities,
        instructions: "Browse the synthetic public catalog; order tools require explicit Poppy authentication and scopes.",
        ttlMs: 0,
        cacheScope: "private",
      });
    }

    if (!isModern && rpc.method !== "notifications/initialized") {
      const versionHeader = c.req.header("MCP-Protocol-Version");
      if (versionHeader && !supportedLegacyVersions.includes(versionHeader)) {
        return rpcFailure(-32022, "Unsupported protocol version.", { supported: supportedLegacyVersions, requested: versionHeader }, 400);
      }
    }
    if (!isModern && rpc.method === "notifications/initialized") return c.body(null, 202);
    if (rpc.method === "ping") return rpcResult({});

    if (rpc.method === "tools/list") {
      return rpcResult({
        tools: [
          {
            name: "browse_catalog",
            description: "Browse the public synthetic product catalog (works signed out).",
            inputSchema: { type: "object", properties: {}, additionalProperties: false },
            annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
          },
          {
            name: "list_orders",
            description: "List demo orders for the signed-in user (requires orders:read).",
            inputSchema: { type: "object", properties: {}, additionalProperties: false },
            annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
          },
          {
            name: "create_order",
            description: "Create a synthetic demo order (requires orders:write).",
            inputSchema: {
              type: "object",
              properties: { sku: { type: "string", description: "SKU returned by browse_catalog." } },
              required: ["sku"],
              additionalProperties: false,
            },
            annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
          },
        ],
      }, true);
    }

    if (rpc.method === "resources/list") {
      return rpcResult({
        resources: [{
          uri: "poppy://catalog",
          name: "Synthetic product catalog",
          description: "Public sample catalog used by the Poppy MCP demo.",
          mimeType: "application/json",
        }],
      }, true);
    }

    if (rpc.method === "resources/read") {
      const uri = typeof params.uri === "string" ? params.uri : "";
      if (uri !== "poppy://catalog") return rpcFailure(-32602, "Unknown resource URI. Use resources/list to select a published resource.");
      return rpcResult({
        contents: [{ uri, mimeType: "application/json", text: JSON.stringify({ items: DEMO_CATALOG }, null, 2) }],
      }, true);
    }

    if (rpc.method === "resources/templates/list") return rpcResult({ resourceTemplates: [] }, true);

    if (rpc.method === "prompts/list") {
      return rpcResult({
        prompts: [{
          name: "catalog_question",
          description: "Compose a read-only question about the sample catalog.",
          arguments: [{ name: "query", description: "What to find in the catalog", required: true }],
        }],
      }, true);
    }

    if (rpc.method === "prompts/get") {
      const name = typeof params.name === "string" ? params.name : "";
      if (name !== "catalog_question") return rpcFailure(-32602, "Unknown prompt. Use prompts/list to select an available prompt.");
      const promptArgs = isPlainRecord(params.arguments) ? params.arguments : {};
      if (typeof promptArgs.query !== "string" || !promptArgs.query.trim()) return rpcFailure(-32602, "Missing required prompt argument: query.");
      return rpcResult({
        description: "A catalog question. The returned text is a prompt template, not an executed action.",
        messages: [{ role: "user", content: { type: "text", text: "Use the public product catalog to answer: " + promptArgs.query } }],
      });
    }

    if (rpc.method === "tools/call") {
      const toolName = typeof params.name === "string" ? params.name : "";
      const args = isPlainRecord(params.arguments) ? params.arguments : {};
      if (!toolName) return rpcFailure(-32602, "tools/call requires params.name.");

      if (toolName === "browse_catalog") {
        return rpcResult({
          content: [{ type: "text", text: JSON.stringify({ items: DEMO_CATALOG }, null, 2) }],
          _meta: { sid: session.sid, verification: session.checks },
        });
      }

      if (toolName === "list_orders") {
        if (!auth) {
          return c.json(
            { jsonrpc: "2.0", id: requestId, error: { code: -32001, message: "Sign-in required (orders:read)" } },
            401,
            { "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp", scope="orders:read"` },
          );
        }
        if (!auth.scopes.includes("orders:read")) {
          return c.json(
            { jsonrpc: "2.0", id: requestId, error: { code: -32003, message: "insufficient_scope: orders:read" } },
            403,
            { "WWW-Authenticate": `${auth.token_type} resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp", error="insufficient_scope", scope="orders:read"` },
          );
        }
        const orders = await getOrSeedOrders(store, auth.account_id);
        return rpcResult({
          content: [{ type: "text", text: JSON.stringify({ orders }, null, 2) }],
          _meta: { sid: session.sid, account_id: auth.account_id },
        });
      }

      if (toolName === "create_order") {
        if (!auth) {
          return c.json(
            { jsonrpc: "2.0", id: requestId, error: { code: -32001, message: "Sign-in required (orders:write)" } },
            401,
            { "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp", scope="orders:write"` },
          );
        }
        if (!auth.scopes.includes("orders:write")) {
          return c.json(
            { jsonrpc: "2.0", id: requestId, error: { code: -32003, message: "insufficient_scope: orders:write" } },
            403,
            { "WWW-Authenticate": `${auth.token_type} resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp", error="insufficient_scope", scope="orders:write"` },
          );
        }
        const item = typeof args.sku === "string" ? DEMO_CATALOG.find((candidate) => candidate.sku === args.sku) : undefined;
        if (!item) {
          return rpcFailure(-32602, typeof args.sku === "string"
            ? `Unknown SKU "${args.sku}". Choose an SKU from browse_catalog.`
            : "Missing required argument: sku. Choose an SKU from browse_catalog.");
        }
        const orders = await getOrSeedOrders(store, auth.account_id);
        const created = {
          id: `ord_${randomUrlSafeId(6)}`,
          account_id: auth.account_id,
          item: item.name,
          amount_usd: item.price_usd,
          status: "processing" as const,
          created_at: new Date().toISOString(),
        };
        await store.put(`orders:${auth.account_id}`, [created, ...orders], DEMO_ORDER_TTL_SECONDS);
        return rpcResult({ content: [{ type: "text", text: JSON.stringify({ created }, null, 2) }] });
      }
      return rpcFailure(-32602, `Unknown tool "${toolName}". Use tools/list to inspect available tools.`);
    }

    return rpcFailure(-32601, `Unsupported MCP method "${rpc.method}".`);
  });

  // Company Agent Conversations (spec section 8)
  router.post("/api/poppy/conversations", async (c) => {
    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;

    const store = c.get("store");
    const session = c.get("session")!;
    const auth = c.get("authAccount");
    const waitParam = c.req.query("wait");
    const body = (await c.req.json().catch(() => null)) as {
      id?: string;
      message?: { text?: string; author?: { type?: "agent" | "human"; name?: string } };
    } | null;

    if (!body?.id || !body.message) {
      return c.json(
        { error: "invalid_request", error_description: "id and message are required." },
        400,
      );
    }

    const dedupeKey = `conv_req:${session.clientId}:${session.sub}:${body.id}`;
    const existingConvId = await store.get<string>(dedupeKey);
    if (existingConvId) {
      const existing = await getConversation(store, existingConvId);
      if (existing) {
        return c.json(
          waitParam !== undefined
            ? formatEventsResponse(existing)
            : { conversation_id: existing.conversation_id },
          201,
        );
      }
    }

    const convId = `cnv_${randomUrlSafeId(12)}`;
    const now = new Date().toISOString();
    const userEvent: ConversationEvent = {
      id: `evt_${randomUrlSafeId(8)}`,
      type: "message",
      created_at: now,
      message: {
        id: body.id,
        role: "personal_agent",
        author: {
          type: body.message.author?.type ?? "agent",
          name: body.message.author?.name ?? "Personal Agent",
        },
        text: body.message.text ?? "",
      },
    };

    const reply = await buildCompanyAgentReply({
      store,
      text: body.message.text ?? "",
      accountId: auth?.account_id,
      scopes: auth?.scopes ?? [],
      asOfRequest: body.id,
    });

    const conv: ConversationRecord = {
      conversation_id: convId,
      client_id: session.clientId,
      sub: session.sub,
      account_id: auth?.account_id,
      protocol_version: session.protocolVersion,
      working: false,
      handoff: "none",
      responder: "agent",
      closed: false,
      events: [userEvent, ...reply.events],
      handledRequestIds: [body.id],
    };
    await saveConversation(store, conv);
    await store.put(dedupeKey, convId, 86400);

    return c.json(
      waitParam !== undefined
        ? formatEventsResponse(conv)
        : { conversation_id: conv.conversation_id },
      201,
    );
  });

  router.get("/api/poppy/conversations/:id/events", async (c) => {
    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;

    const conv = await loadOwnedConversation(c);
    if (conv instanceof Response) return conv;

    const cursor = c.req.query("cursor");
    return c.json(formatEventsResponse(conv, cursor));
  });

  router.post("/api/poppy/conversations/:id/messages", async (c) => {
    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;

    const store = c.get("store");
    const auth = c.get("authAccount");
    const conv = await loadOwnedConversation(c);
    if (conv instanceof Response) return conv;

    if (conv.closed) {
      return c.json({ error: "conversation_closed" }, 409);
    }

    const body = (await c.req.json().catch(() => null)) as {
      id?: string;
      message?: { text?: string; author?: { type?: "agent" | "human"; name?: string } };
    } | null;

    if (!body?.id || !body.message) {
      return c.json({ error: "invalid_request" }, 400);
    }

    if (!conv.handledRequestIds.includes(body.id)) {
      conv.handledRequestIds.push(body.id);
      if (auth?.account_id && !conv.account_id) {
        conv.account_id = auth.account_id;
      }
      conv.events.push({
        id: `evt_${randomUrlSafeId(8)}`,
        type: "message",
        created_at: new Date().toISOString(),
        message: {
          id: body.id,
          role: "personal_agent",
          author: {
            type: body.message.author?.type ?? "agent",
            name: body.message.author?.name,
          },
          text: body.message.text ?? "",
        },
      });
      const reply = await buildCompanyAgentReply({
        store,
        text: body.message.text ?? "",
        accountId: auth?.account_id,
        scopes: auth?.scopes ?? [],
        asOfRequest: body.id,
        responder: conv.responder,
      });
      conv.events.push(...reply.events);
      await saveConversation(store, conv);
    }

    const waitParam = c.req.query("wait");
    return c.json(
      waitParam !== undefined
        ? formatEventsResponse(conv)
        : { conversation_id: conv.conversation_id },
      202,
    );
  });

  router.post("/api/poppy/conversations/:id/handoff", async (c) => {
    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;
    const conv = await loadOwnedConversation(c);
    if (conv instanceof Response) return conv;

    conv.handoff = "none";
    conv.responder = "human";
    conv.events.push(
      {
        id: `evt_${randomUrlSafeId(8)}`,
        type: "state",
        created_at: new Date().toISOString(),
        handoff: "none",
        responder: "human",
        closed: conv.closed,
      },
      {
        id: `evt_${randomUrlSafeId(8)}`,
        type: "message",
        created_at: new Date().toISOString(),
        message: {
          id: `msg_${randomUrlSafeId(8)}`,
          role: "company",
          author: { type: "human", id: "rep_maya", name: "Maya (Live Specialist)" },
          text: "Hi! Maya from Happier Labs demo support joined the conversation.",
        },
      },
    );
    await saveConversation(c.get("store"), conv);
    return c.json(
      c.req.query("wait") !== undefined
        ? formatEventsResponse(conv)
        : { conversation_id: conv.conversation_id },
      202,
    );
  });

  router.post("/api/poppy/conversations/:id/handoff/cancel", async (c) => {
    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;
    const conv = await loadOwnedConversation(c);
    if (conv instanceof Response) return conv;

    conv.handoff = "none";
    conv.responder = "agent";
    conv.events.push({
      id: `evt_${randomUrlSafeId(8)}`,
      type: "state",
      created_at: new Date().toISOString(),
      handoff: "none",
      responder: "agent",
      closed: conv.closed,
    });
    await saveConversation(c.get("store"), conv);
    return c.json({ conversation_id: conv.conversation_id }, 202);
  });

  router.post("/api/poppy/conversations/:id/close", async (c) => {
    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;
    const conv = await loadOwnedConversation(c);
    if (conv instanceof Response) return conv;

    conv.closed = true;
    conv.events.push({
      id: `evt_${randomUrlSafeId(8)}`,
      type: "state",
      created_at: new Date().toISOString(),
      handoff: conv.handoff,
      responder: conv.responder,
      closed: true,
    });
    await saveConversation(c.get("store"), conv);
    return c.json({ conversation_id: conv.conversation_id }, 202);
  });

  // Browser Session Join (spec section 6)
  router.get("/poppy/browser-session", async (c) => {
    const store = c.get("store");
    const origin = c.get("origin");
    const isHttps = origin.startsWith("https://") && !origin.includes("127.0.0.1");
    const joinCookieName = isHttps ? "__Host-poppy_join" : "poppy_join";

    const code = randomUrlSafeId(20);
    const joinSecret = randomUrlSafeId(20);
    const record: BrowserJoinCodeRecord = {
      code,
      join_secret: joinSecret,
      expires_at: Math.floor(Date.now() / 1000) + BROWSER_JOIN_TTL_SECONDS,
      authorized: false,
      used: false,
    };
    await store.put(`browser_code:${code}`, record, BROWSER_JOIN_TTL_SECONDS);

    setCookie(c, joinCookieName, joinSecret, {
      httpOnly: true,
      secure: isHttps,
      sameSite: "Strict",
      path: "/",
      maxAge: BROWSER_JOIN_TTL_SECONDS,
    });

    const html = renderBrowserPage(
      "Connect this browser",
      `<p class="lede">Give this short-lived code to your personal agent. After the agent approves it, return here to finish connecting this browser.</p>
      <div class="code-panel"><div class="code-label">One-time join code <span>Expires in 5 minutes</span></div><div class="code-row"><code id="join-code">${escapeHtml(code)}</code><button class="copy" type="button" id="copy-code">Copy code</button></div><p id="copy-status" class="copy-status" aria-live="polite"></p></div>
      <ol class="steps"><li><span>1</span><p>Copy the code into your personal agent.</p></li><li><span>2</span><p>Once your agent confirms, finish the join on this browser.</p></li></ol>
      <form method="POST" action="${escapeHtml(origin)}/poppy/browser-session"><input type="hidden" name="code" value="${escapeHtml(code)}" /><button class="primary" type="submit">Finish browser join</button></form>
      <p class="privacy-note">This code is tied to this browser. Only share it with your personal agent.</p>
      <script src="/copy-code.js" defer></script>`,
    );

    return c.html(html, 200, {
      "Cache-Control": "no-store",
      "Content-Security-Policy": "frame-ancestors 'none'",
      "Cross-Origin-Opener-Policy": "same-origin",
    });
  });

  router.post("/poppy/browser-session/authorize", async (c) => {
    const errRes = await authenticatePoppyRequest(c);
    if (errRes) return errRes;

    const auth = c.get("authAccount");
    if (auth && !auth.scopes.includes("poppy:browser-sign-in")) {
      const origin = c.get("origin");
      return c.json(
        {
          error: "insufficient_scope",
          error_description: 'Access token requires "poppy:browser-sign-in" scope.',
        },
        403,
        {
          "WWW-Authenticate": `${auth.token_type} resource_metadata="${origin}/.well-known/oauth-protected-resource", error="insufficient_scope", scope="poppy:browser-sign-in"`,
        },
      );
    }

    const store = c.get("store");
    const session = c.get("session")!;
    const body = (await c.req.json().catch(() => null)) as { code?: string } | null;
    if (!body?.code) {
      return c.json({ error: "invalid_request", error_description: "Missing code." }, 400);
    }

    const record = await store.get<BrowserJoinCodeRecord>(`browser_code:${body.code}`);
    if (
      !record ||
      record.authorized ||
      record.used ||
      record.expires_at < Math.floor(Date.now() / 1000)
    ) {
      return c.json(
        { error: "invalid_request", error_description: "Unknown, expired, or used code." },
        400,
      );
    }

    record.authorized = true;
    record.client_id = session.clientId;
    record.sid = session.sid;
    record.sub = session.sub;
    record.account_id = auth?.account_id;
    record.scopes = auth?.scopes;
    await store.put(`browser_code:${body.code}`, record, BROWSER_JOIN_TTL_SECONDS);

    return c.body(null, 204);
  });

  router.post("/poppy/browser-session", async (c) => {
    const store = c.get("store");
    const origin = c.get("origin");
    const isHttps = origin.startsWith("https://") && !origin.includes("127.0.0.1");
    const joinCookieName = isHttps ? "__Host-poppy_join" : "poppy_join";
    const sessionCookieName = isHttps ? "__Host-poppy_browser_sid" : "poppy_browser_sid";

    const joinSecret = getCookie(c, joinCookieName);
    const form = await c.req.parseBody();
    const code = String(form.code ?? "");

    const record = code ? await store.get<BrowserJoinCodeRecord>(`browser_code:${code}`) : null;
    const now = Math.floor(Date.now() / 1000);
    if (!record || record.expires_at < now) {
      return c.html(renderBrowserPage("This join code expired", `<p class="lede">Start again to create a fresh code. Expired codes can’t connect a browser.</p><a class="primary link-button" href="${escapeHtml(origin)}/poppy/browser-session">Create a new code</a>`), 410);
    }
    if (record.used) {
      return c.html(renderBrowserPage("This code was already used", `<p class="lede">Each join code works once. Create a new code to connect another browser.</p><a class="primary link-button" href="${escapeHtml(origin)}/poppy/browser-session">Create a new code</a>`), 409);
    }
    if (!record.authorized) {
      return c.html(renderBrowserPage("Waiting for your agent", `<p class="lede">Your personal agent hasn’t approved this code yet. Leave this page open and try again after it confirms.</p><form method="POST" action="${escapeHtml(origin)}/poppy/browser-session"><input type="hidden" name="code" value="${escapeHtml(code)}" /><button class="primary" type="submit">Check again</button></form><p class="privacy-note">This code remains available for 5 minutes.</p>`), 409);
    }
    if (joinSecret !== record.join_secret) {
      return c.html(renderBrowserPage("Return to the original browser", `<p class="lede">This code is tied to the browser where it was created. Open the original join page and try again.</p><a class="primary link-button" href="${escapeHtml(origin)}/poppy/browser-session">Start over</a>`), 400);
    }

    record.used = true;
    await store.put(`browser_code:${code}`, record, 30);

    const browserSessionToken = randomUrlSafeId(24);
    await store.put(
      `browser_session:${browserSessionToken}`,
      {
        sid: record.sid,
        client_id: record.client_id,
        sub: record.sub,
        account_id: record.account_id,
        scopes: record.scopes ?? [],
      },
      3600,
    );

    deleteCookie(c, joinCookieName, { path: "/", secure: isHttps });
    setCookie(c, sessionCookieName, browserSessionToken, {
      httpOnly: true,
      secure: isHttps,
      sameSite: "Lax",
      path: "/",
      maxAge: 3600,
    });

    return c.redirect(`${origin}/poppy/browser-session/welcome`, 303);
  });

  router.get("/poppy/browser-session/welcome", async (c) => {
    const store = c.get("store");
    const origin = c.get("origin");
    const isHttps = origin.startsWith("https://") && !origin.includes("127.0.0.1");
    const sessionCookieName = isHttps ? "__Host-poppy_browser_sid" : "poppy_browser_sid";
    const token = getCookie(c, sessionCookieName);
    const data = token
      ? await store.get<{
          sid: string;
          client_id: string;
          sub: string;
          account_id?: string;
          scopes: string[];
        }>(`browser_session:${token}`)
      : null;

    if (!data) {
      return c.html("<h1>No active Poppy browser session cookie</h1>", 401);
    }

    return c.html(renderBrowserPage(
      "This browser is connected",
      `<p class="lede">The browser now shares the signed-in session approved by your personal agent.</p><div class="connected-card"><span class="connected-dot"></span><div><strong>Connected</strong><span>${escapeHtml(data.account_id ? "Signed-in demo account" : "Personal agent session")}</span></div></div><details class="session-details"><summary>Session details</summary><pre>${escapeHtml(JSON.stringify(data, null, 2))}</pre></details><p class="privacy-note">This browser session expires after one hour.</p>`,
    ));
  });

  return router;
}

function renderBrowserPage(title: string, content: string) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light" />
  <title>${escapeHtml(title)} · Personal Agent Protocol Lab</title>
  <style>
    :root{font-family:"Avenir Next","Segoe UI Variable",system-ui,-apple-system,sans-serif;color:#171a15;background:#f4f2ec;font-synthesis:none;text-rendering:optimizeLegibility}
    *{box-sizing:border-box}body{margin:0;min-width:320px;min-height:100vh;background:radial-gradient(ellipse at 8% 0%,rgba(224,92,45,.06),transparent 34rem),#f4f2ec}
    header{height:68px;display:flex;align-items:center;justify-content:space-between;padding:0 max(22px,calc((100vw - 1120px)/2));border-bottom:1px solid #e4e0d7;background:rgba(255,255,255,.92)}
    header a{color:#171a15;text-decoration:none;font-size:15px;font-weight:750;letter-spacing:-.035em}header span{color:#77786f;font-size:12px;font-weight:600}
    main{width:min(100% - 36px,560px);margin:clamp(48px,11vh,110px) auto 72px;padding:clamp(24px,5vw,40px);border:1px solid #e4e0d7;border-radius:18px;background:#fff;box-shadow:0 14px 45px rgba(38,34,25,.045)}
    .eyebrow{margin:0 0 12px;color:#d45b35;font-size:10px;font-weight:750;letter-spacing:.14em;text-transform:uppercase}.eyebrow:before{content:"";display:inline-block;width:16px;height:2px;margin:0 9px 3px 0;background:currentColor}
    h1{margin:0;color:#171a15;font-size:clamp(28px,6vw,36px);font-weight:760;letter-spacing:-.055em;line-height:1.08}.lede{margin:14px 0 24px;color:#66675f;font-size:14px;line-height:1.7}
    .code-panel{padding:16px;border:1px solid #e6e1d7;border-radius:12px;background:#faf9f6}.code-label{display:flex;justify-content:space-between;gap:12px;margin-bottom:10px;color:#66675f;font-size:11px;font-weight:650}.code-label span{color:#997638;font-weight:600}.code-row{display:flex;align-items:center;gap:12px}.code-row code{min-width:0;flex:1;overflow-wrap:anywhere;color:#252a23;font-family:"SFMono-Regular",Consolas,monospace;font-size:clamp(14px,3.3vw,18px);font-weight:700;letter-spacing:.045em}
    button,a.primary{min-height:42px;padding:11px 15px;border:0;border-radius:8px;background:#171a15;color:#fff;font:inherit;font-size:12px;font-weight:700;text-decoration:none;cursor:pointer;transition:transform 150ms ease,background 150ms ease}button:hover,a.primary:hover{transform:translateY(-1px);background:#353a31}.copy{min-height:36px;padding:8px 11px;border:1px solid #d9d5cc;background:#fff;color:#45473f}.copy:hover{background:#f4f2ec;color:#171a15}.copy-status{min-height:14px;margin:7px 0 0;color:#47764f;font-size:11px}
    .steps{display:grid;gap:12px;margin:22px 0;padding:0;list-style:none}.steps li{display:flex;align-items:center;gap:11px}.steps li>span{display:grid;width:25px;height:25px;flex:none;place-items:center;border-radius:50%;background:#f8e7df;color:#a74929;font-size:11px;font-weight:750}.steps p{margin:0;color:#55574f;font-size:12px;line-height:1.5}
    form{margin-top:20px}.primary{width:100%}.link-button{display:flex;align-items:center;justify-content:center}.privacy-note{margin:16px 0 0;color:#8a8a81;font-size:11px;line-height:1.6}.connected-card{display:flex;align-items:center;gap:12px;padding:15px;border:1px solid #dce8dd;border-radius:12px;background:#f6faf5}.connected-dot{width:10px;height:10px;border-radius:50%;background:#56875c;box-shadow:0 0 0 4px #e4f0e3}.connected-card div{display:grid;gap:3px}.connected-card strong{font-size:13px}.connected-card div span{color:#6d7169;font-size:11px}
    .session-details{margin-top:18px;border-top:1px solid #ece9e2;padding-top:14px}.session-details summary{color:#6b6c64;font-size:12px;cursor:pointer}.session-details pre{max-height:230px;overflow:auto;margin-top:12px;padding:13px;border-radius:9px;background:#f6f5f1;color:#45473f;font-size:11px;line-height:1.6}
    @media(max-width:520px){header{height:60px;padding:0 18px}.code-row{align-items:stretch;flex-direction:column}.copy{width:100%}.code-label{flex-direction:column;gap:4px}}
    @media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;animation-duration:.01ms!important;transition-duration:.01ms!important}}
  </style>
</head>
<body><header><a href="/">Personal Agent Protocol Lab</a><span>Browser session</span></header><main><p class="eyebrow">Personal Agent Protocol</p><h1>${escapeHtml(title)}</h1>${content}</main></body>
</html>`;
}

async function loadOwnedConversation(
  c: Parameters<typeof authenticatePoppyRequest>[0],
): Promise<ConversationRecord | Response> {
  const id = c.req.param("id") ?? "";
  const conv = id ? await getConversation(c.get("store"), id) : null;
  const session = c.get("session")!;
  const auth = c.get("authAccount");

  if (!conv) {
    return c.json({ error: "conversation_not_found" }, 404);
  }
  const matchesOwner =
    (conv.account_id && auth?.account_id && conv.account_id === auth.account_id) ||
    (conv.client_id === session.clientId && conv.sub === session.sub);
  if (!matchesOwner) {
    return c.json({ error: "conversation_not_found" }, 404);
  }
  return conv;
}

function formatEventsResponse(conv: ConversationRecord, cursor?: string) {
  let events = conv.events;
  if (cursor) {
    const idx = conv.events.findIndex((e) => e.id === cursor);
    events = idx >= 0 ? conv.events.slice(idx + 1) : [];
  }
  const nextCursor =
    events.length > 0 ? events[events.length - 1].id : (cursor ?? null);
  return {
    conversation_id: conv.conversation_id,
    events,
    cursor: nextCursor,
    has_more: false,
    working: conv.working,
    handoff: conv.handoff,
    responder: conv.responder,
    closed: conv.closed,
  };
}

async function buildCompanyAgentReply(params: {
  store: Parameters<typeof getOrSeedOrders>[0];
  text: string;
  accountId?: string;
  scopes: string[];
  asOfRequest: string;
  responder?: "agent" | "human";
}): Promise<{ events: ConversationEvent[] }> {
  const now = new Date().toISOString();
  const lower = params.text.toLowerCase();
  const events: ConversationEvent[] = [];

  if (lower.includes("order") && !params.accountId) {
    events.push({
      id: `evt_${randomUrlSafeId(8)}`,
      type: "authorization",
      created_at: now,
      error: "insufficient_scope",
      scope: "orders:read",
    });
    events.push({
      id: `evt_${randomUrlSafeId(8)}`,
      type: "message",
      created_at: now,
      message: {
        id: `msg_${randomUrlSafeId(8)}`,
        role: "company",
        author: { type: params.responder ?? "agent", name: "Poppy Store Concierge" },
        text: 'To look up your orders, please sign in and grant the "orders:read" scope.',
        as_of_request: params.asOfRequest,
      },
    });
    return { events };
  }

  let replyText =
    "Hi! I am the Poppy Demo Store Company Agent. Ask me about our catalog, your orders (requires orders:read), or request a human handoff.";
  if (lower.includes("catalog") || lower.includes("product") || lower.includes("jacket")) {
    replyText = `We currently have ${DEMO_CATALOG.map((i) => `${i.name} ($${i.price_usd})`).join(", ")} in stock.`;
  } else if (lower.includes("order") && params.accountId) {
    if (!params.scopes.includes("orders:read")) {
      events.push({
        id: `evt_${randomUrlSafeId(8)}`,
        type: "authorization",
        created_at: now,
        error: "insufficient_scope",
        scope: "orders:read",
      });
      replyText = 'Your session is signed in, but missing the "orders:read" scope.';
    } else {
      const orders = await getOrSeedOrders(params.store, params.accountId);
      replyText = `Found ${orders.length} order(s) for ${params.accountId}: ${orders.map((o) => `${o.id} (${o.item} - ${o.status})`).join("; ")}.`;
    }
  } else if (params.responder === "human") {
    replyText = `Maya (Live Specialist): Thanks for reaching out. I see your message "${params.text}" and I'm on it!`;
  }

  events.push({
    id: `evt_${randomUrlSafeId(8)}`,
    type: "message",
    created_at: now,
    message: {
      id: `msg_${randomUrlSafeId(8)}`,
      role: "company",
      author:
        params.responder === "human"
          ? { type: "human", id: "rep_maya", name: "Maya (Live Specialist)" }
          : { type: "agent", id: "cmp_concierge", name: "Poppy Store Concierge" },
      text: replyText,
      as_of_request: params.asOfRequest,
    },
  });
  return { events };
}
