import catalog from "../../../../site/protocols.json";

type CatalogEntry = {
  id: string;
  title: string;
  protocol: string;
  standard: string;
  summary: string;
  area: string;
  status: string;
  url: string;
};
const protocols = (catalog.protocols as CatalogEntry[]).filter((entry) => entry.status === "Live");
const jsonHeaders = { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "public, max-age=60, s-maxage=300" };
const tools = [
  {
    name: "list_live_protocols",
    description: "List live protocol workbenches published in the ProtocolDev catalog. This tool is read-only and returns current catalog entries.",
    inputSchema: { type: "object", properties: { area: { type: "string", description: "Optional exact area name, such as Identity & credentials." } }, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
  {
    name: "get_protocol_workbench",
    description: "Get one live ProtocolDev workbench by its catalog identifier, such as webauthn or ucp.",
    inputSchema: { type: "object", properties: { id: { type: "string", pattern: "^[a-z0-9][a-z0-9-]*$" } }, required: ["id"], additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
];

function json(data: unknown, status = 200, extra: Record<string, string> = {}) {
  return new Response(JSON.stringify(data), { status, headers: { ...jsonHeaders, ...extra } });
}
function rpcResult(id: unknown, result: unknown) {
  return json({ jsonrpc: "2.0", id, result }, 200, { "MCP-Protocol-Version": "2025-11-25" });
}
function rpcError(id: unknown, code: number, message: string) {
  return json({ jsonrpc: "2.0", id, error: { code, message } }, 200, { "MCP-Protocol-Version": "2025-11-25" });
}
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function manifest(baseOrigin: string) {
  return {
    protocol_version: "1.0",
    organization: { name: "ProtocolDev", domain: new URL(baseOrigin).host },
    apis: [
      { type: "openapi", url: `${baseOrigin}/openapi.json`, description: "Read-only ProtocolDev live protocol catalog API." },
      { type: "mcp", url: `${baseOrigin}/mcp`, description: "Read-only Streamable HTTP MCP access to the live protocol catalog." },
    ],
    agent: { protocols: [{ type: "mcp", endpoint: `${baseOrigin}/mcp`, description: "Read-only tools for discovering live ProtocolDev protocol workbenches." }] },
  };
}
function openapi(baseOrigin: string) {
  return {
    openapi: "3.1.0",
    info: { title: "ProtocolDev Live Catalog API", version: "1.0.0", description: "Read-only catalog of currently live ProtocolDev workbenches." },
    servers: [{ url: baseOrigin }],
    paths: {
      "/api/protocols": { get: { operationId: "listLiveProtocols", summary: "List live protocol workbenches", responses: { "200": { description: "Current live catalog entries." } } } },
      "/api/protocols/{id}": { get: { operationId: "getProtocolWorkbench", summary: "Get one live protocol workbench", parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { "200": { description: "A live catalog entry." }, "404": { description: "No live entry has this identifier." } } } },
    },
  };
}
function catalogList(area: string | null) {
  const entries = area ? protocols.filter((entry) => entry.area.toLowerCase() === area.toLowerCase()) : protocols;
  return { protocols: entries, count: entries.length };
}

async function handleMcp(request: Request): Promise<Response> {
  if (request.method !== "POST") return json({ error: "method_not_allowed", allowed: ["POST"] }, 405, { Allow: "POST, OPTIONS" });
  const declaredLength = Number(request.headers.get("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > 16_384) return json({ error: "request_too_large" }, 413);
  const raw = await request.text();
  if (new TextEncoder().encode(raw).byteLength > 16_384) return json({ error: "request_too_large" }, 413);
  let body: unknown;
  try { body = JSON.parse(raw); } catch { return json({ error: "invalid_json" }, 400); }
  if (!isRecord(body) || body.jsonrpc !== "2.0" || typeof body.method !== "string") return json({ error: "invalid_request" }, 400);
  const id = body.id;
  if (body.method === "notifications/initialized") return new Response(null, { status: 202, headers: { "MCP-Protocol-Version": "2025-11-25" } });
  if (body.method === "initialize") return rpcResult(id, {
    protocolVersion: "2025-11-25",
    capabilities: { tools: { listChanged: false } },
    serverInfo: { name: "ProtocolDev Poppy Catalog", version: "1.0.0" },
    instructions: "Read-only access to live ProtocolDev protocol workbenches. No tools mutate data or contact user-supplied endpoints.",
  });
  if (body.method !== "initialize" && request.headers.get("MCP-Protocol-Version") !== "2025-11-25") return rpcError(id, -32600, "MCP-Protocol-Version must be 2025-11-25 after initialization");
  if (body.method === "ping") return rpcResult(id, {});
  if (body.method === "tools/list") return rpcResult(id, { tools });
  if (body.method === "tools/call") {
    const params = isRecord(body.params) ? body.params : {};
    const args = isRecord(params.arguments) ? params.arguments : {};
    let result: unknown;
    if (params.name === "list_live_protocols") {
      const area = args.area;
      if (Object.keys(args).some((key) => key !== "area") || (area !== undefined && typeof area !== "string")) return rpcError(id, -32602, "arguments must contain only an optional string area");
      result = catalogList(typeof area === "string" ? area : null);
    } else if (params.name === "get_protocol_workbench") {
      if (Object.keys(args).length !== 1 || typeof args.id !== "string" || !/^[a-z0-9][a-z0-9-]*$/.test(args.id)) return rpcError(id, -32602, "arguments must contain only a lowercase catalog id");
      result = protocols.find((entry) => entry.id === args.id) ?? null;
      if (result === null) return rpcError(id, -32004, "No live protocol workbench has that identifier");
    } else return rpcError(id, -32602, "Unknown read-only catalog tool");
    const value = JSON.stringify(result);
    return rpcResult(id, { content: [{ type: "text", text: value }], structuredContent: result, isError: false });
  }
  return rpcError(id, -32601, "Method not found");
}

export default {
  async fetch(request: Request, env: { ASSETS?: { fetch(request: Request): Promise<Response> } }): Promise<Response> {
    const url = new URL(request.url);
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, MCP-Protocol-Version, Mcp-Method, Mcp-Name",
      "Access-Control-Expose-Headers": "MCP-Protocol-Version",
      "Vary": "Origin",
    };
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders });
    let response: Response;
    if (url.pathname === "/.well-known/poppy.json" && ["GET", "HEAD"].includes(request.method)) response = json(manifest(url.origin));
    else if (url.pathname === "/openapi.json" && ["GET", "HEAD"].includes(request.method)) response = json(openapi(url.origin));
    else if (url.pathname === "/api/protocols" && ["GET", "HEAD"].includes(request.method)) response = json(catalogList(url.searchParams.get("area")));
    else if (url.pathname.startsWith("/api/protocols/") && ["GET", "HEAD"].includes(request.method)) {
      const id = decodeURIComponent(url.pathname.slice("/api/protocols/".length));
      const entry = protocols.find((item) => item.id === id);
      response = entry ? json(entry) : json({ error: "not_found" }, 404);
    } else if (url.pathname === "/mcp") response = await handleMcp(request);
    else if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/.well-known/") || /^\/(?:oauth|agent|poppy)(?:\/|$)/u.test(url.pathname)) response = json({ error: "not_found" }, 404);
    else if (env.ASSETS) response = await env.ASSETS.fetch(request);
    else response = new Response("Not found", { status: 404 });
    const headers = new Headers(response.headers);
    for (const [key, value] of Object.entries(corsHeaders)) headers.set(key, value);
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "no-referrer");
    headers.set("X-Frame-Options", "DENY");
    headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    if (url.pathname === "/mcp" || url.pathname.startsWith("/api/")) headers.set("Cache-Control", "no-store");
    return new Response(request.method === "HEAD" ? null : response.body, { status: response.status, statusText: response.statusText, headers });
  },
};
