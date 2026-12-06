import { Hono } from "hono";
import { cors } from "hono/cors";
import { createCompanyChannelsRouter } from "./company-channels";
import { createCompanyOAuthRouter } from "./company-oauth";
import {
  type AppBindings,
  type AppVariables,
  enforceRateLimit,
  resolvePublicOrigin,
} from "./helpers";
import { createPlaygroundRouter } from "./playground-api";
import { createMcpInspectorRouter } from "./mcp-inspector";
import {
  DurableObjectStoreBackend,
  MemoryStoreBackend,
  type StoreBackend,
} from "./store";

const MAX_REQUEST_BODY_BYTES = 256_000;
const MAX_JSON_DEPTH = 48;

function rateLimitPolicy(method: string, pathname: string): Array<[string, number]> {
  if (pathname.startsWith("/api/playground/")) return [];
  if (pathname.startsWith("/.well-known/") || pathname.startsWith("/agent/") || pathname === "/openapi.json") {
    return [["public:discovery", 120]];
  }
  if (pathname.startsWith("/oauth/")) return [["oauth", 30]];
  if (pathname.startsWith("/poppy/browser-session")) return [["browser-join", 20]];
  if (pathname.startsWith("/api/poppy/") || pathname.startsWith("/api/demo/")) {
    return method === "GET" || method === "HEAD"
      ? [["poppy:ip", 120]]
      : [["poppy:ip", 120], ["poppy:write:ip", 30]];
  }
  if (pathname === "/mcp") return [["mcp:ip", 120]];
  if (pathname === "/api/demo/orders" && method !== "GET" && method !== "HEAD") {
    return [["demo:write:ip", 30]];
  }
  return [];
}

async function requestPayloadIssue(request: Request): Promise<"too_large" | "invalid_json" | "json_too_deep" | null> {
  const declaredLength = Number(request.headers.get("Content-Length"));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_REQUEST_BODY_BYTES) {
    return "too_large";
  }
  if (!request.body) return null;

  const reader = request.clone().body?.getReader();
  if (!reader) return null;
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > MAX_REQUEST_BODY_BYTES) {
        void reader.cancel().catch(() => undefined);
        void request.body?.cancel().catch(() => undefined);
        return "too_large";
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const text = new TextDecoder().decode(bytes);
  const declaredJson = request.headers.get("Content-Type")?.toLowerCase().includes("json") ?? false;
  const looksLikeJsonContainer = /^\s*[\[{]/.test(text);
  if (!declaredJson && !looksLikeJsonContainer) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return "invalid_json";
  }
  const pending: Array<{ value: unknown; depth: number }> = [{ value: parsed, depth: 0 }];
  while (pending.length > 0) {
    const current = pending.pop()!;
    if (current.depth > MAX_JSON_DEPTH) return "json_too_deep";
    if (current.value && typeof current.value === "object") {
      const children = Array.isArray(current.value)
        ? current.value
        : Object.values(current.value as Record<string, unknown>);
      for (const child of children) pending.push({ value: child, depth: current.depth + 1 });
    }
  }
  return null;
}

export function createPoppyApp(options?: { storeOverride?: StoreBackend }) {
  const app = new Hono<{ Bindings: AppBindings; Variables: AppVariables }>();
  const fallbackMemory = new MemoryStoreBackend();

  app.use(
    "/*",
    cors({
      origin: "*",
      allowMethods: ["GET", "POST", "OPTIONS"],
      allowHeaders: [
        "Content-Type",
        "Authorization",
        "DPoP",
        "Poppy-Session",
        "Poppy-Version",
        "Poppy-Extensions",
        "Idempotency-Key",
        "MCP-Protocol-Version",
        "Mcp-Method",
        "Mcp-Name",
        "Mcp-Session-Id",
        "Last-Event-ID",
      ],
      exposeHeaders: [
        "WWW-Authenticate",
        "X-Poppy-Session-Sid",
        "X-Poppy-Checks-Passed",
        "Mcp-Session-Id",
        "MCP-Protocol-Version",
      ],
    }),
  );

  app.use("/*", async (c, next) => {
    const store =
      options?.storeOverride ??
      (c.env?.POPPY_STORE
        ? new DurableObjectStoreBackend(
            c.env.POPPY_STORE.get(c.env.POPPY_STORE.idFromName("global")),
          )
        : fallbackMemory);
    c.set("store", store);
    c.set("origin", resolvePublicOrigin(c));
    await next();
  });

  app.use("/*", async (c, next) => {
    const pathname = new URL(c.req.url).pathname;
    for (const [scope, limit] of rateLimitPolicy(c.req.method.toUpperCase(), pathname)) {
      const limited = await enforceRateLimit(c, `ip:${scope}`, limit);
      if (limited) return limited;
    }
    await next();
  });

  app.use("/*", async (c, next) => {
    if (["POST", "PUT", "PATCH"].includes(c.req.method.toUpperCase())) {
      const issue = await requestPayloadIssue(c.req.raw);
      if (issue === "too_large") {
        return c.json({ error: "request_too_large", limit_bytes: MAX_REQUEST_BODY_BYTES }, 413);
      }
      if (issue === "json_too_deep") {
        return c.json({ error: "json_nesting_too_deep", limit_depth: MAX_JSON_DEPTH }, 400);
      }
      if (issue === "invalid_json") return c.json({ error: "invalid_json" }, 400);
    }
    await next();
  });

  app.use("/*", async (c, next) => {
    await next();
    c.header("X-Content-Type-Options", "nosniff");
    c.header("Referrer-Policy", "no-referrer");
    c.header("X-Frame-Options", "DENY");
    c.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    if (c.res.headers.get("content-type")?.includes("text/html")) {
      c.header(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
      );
    }
  });

  app.get("/api/health", (c) => {
    return c.json({ ok: true, origin: c.get("origin"), protocol: "poppy-1.0" });
  });

  app.route("/", createCompanyOAuthRouter());
  app.route("/", createCompanyChannelsRouter());
  app.route(
    "/",
    createPlaygroundRouter(async (req, env) => app.fetch(req, env ?? {})),
  );
  app.route(
    "/",
    createMcpInspectorRouter(async (req, env) => app.fetch(req, env ?? {})),
  );

  // Serve SPA static assets for UI routes
  app.all("*", async (c) => {
    if (c.env?.ASSETS) {
      const res = await c.env.ASSETS.fetch(c.req.raw);
      if (res.status !== 404) return res;
      // Fallback to index.html for client-side routes
      const url = new URL(c.req.url);
      url.pathname = "/index.html";
      return c.env.ASSETS.fetch(new Request(url.toString(), c.req.raw));
    }
    return c.notFound();
  });

  return app;
}
