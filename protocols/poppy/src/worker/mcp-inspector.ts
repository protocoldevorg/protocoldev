import { Hono } from "hono";
import {
  generateKeyPairJwk,
  randomUrlSafeId,
  signDelegation,
  signSessionJwt,
} from "@shared/poppy-crypto";
import {
  type AppBindings,
  type AppVariables,
  enforceRateLimit,
  fetchExternalHttps,
  isLoopbackHostname,
  readLimitedResponseText,
  validateSameOriginOrExternalHttpsUrl,
} from "./helpers";
import { getOrCreateKeyRing, type StoreBackend } from "./store";

type DispatchFn = (req: Request, env?: AppBindings) => Promise<Response>;
type JsonObject = Record<string, unknown>;
type InspectorMode = "modern" | "legacy";

const MODERN_VERSION = "2026-07-28";
const MAX_ENDPOINT_CHARS = 2048;
const MAX_USER_HEADERS = 16;
const MAX_HEADER_VALUE_CHARS = 8192;
const MAX_RESPONSE_BYTES = 256_000;
const ALLOWED_METHODS = new Set([
  "server/discover",
  "initialize",
  "notifications/initialized",
  "ping",
  "tools/list",
  "tools/call",
  "resources/list",
  "resources/read",
  "resources/templates/list",
  "prompts/list",
  "prompts/get",
]);
const BLOCKED_USER_HEADERS = new Set([
  "accept",
  "connection",
  "content-length",
  "content-type",
  "cookie",
  "host",
  "mcp-method",
  "mcp-name",
  "mcp-protocol-version",
  "mcp-session-id",
  "origin",
  "set-cookie",
  "transfer-encoding",
  "upgrade",
]);
const SENSITIVE_HEADERS = /^(authorization|proxy-authorization|dpop|cookie|set-cookie|.*token.*|.*secret.*|.*api[-_]key.*|poppy-session|mcp-session-id)$/i;

function isObject(value: unknown): value is JsonObject {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

export function resolveUniqueToolDefinition(
  definitions: unknown[],
  name: string,
): { definition?: JsonObject; duplicate: boolean } {
  const matches = definitions.filter((tool): tool is JsonObject => isObject(tool) && tool.name === name);
  return matches.length === 1
    ? { definition: matches[0], duplicate: false }
    : { definition: undefined, duplicate: matches.length > 1 };
}

function jsonRpcId(message: JsonObject): string | number | undefined {
  return typeof message.id === "string" || typeof message.id === "number" ? message.id : undefined;
}

function redactedHeaderMap(headers: Headers): Record<string, string> {
  const result: Record<string, string> = {};
  headers.forEach((value, name) => {
    result[name.toLowerCase()] = SENSITIVE_HEADERS.test(name) ? "[redacted]" : value;
  });
  return result;
}

function responseHeaderMap(headers: Headers): Record<string, string> {
  const result: Record<string, string> = {};
  const safe = new Set([
    "allow",
    "cache-control",
    "content-type",
    "mcp-session-id",
    "retry-after",
    "www-authenticate",
  ]);
  headers.forEach((value, name) => {
    const key = name.toLowerCase();
    if (safe.has(key)) result[key] = SENSITIVE_HEADERS.test(key) ? "[redacted]" : value;
  });
  return result;
}

function makeExchange(options: {
  status: number;
  statusText: string;
  headers?: Record<string, string>;
  body?: unknown;
  rawText?: string;
  error?: { code?: string; message: string };
  request?: { url?: string; headers?: Record<string, string>; body?: unknown };
  safetyCheck?: { toolName: string; allowed: boolean; annotations?: JsonObject; reason?: string };
  sessionId?: string;
  poppySid?: string;
}): JsonObject {
  return {
    status: options.status,
    statusText: options.statusText,
    headers: options.headers ?? {},
    body: options.body ?? null,
    ...(options.rawText ? { rawText: options.rawText } : {}),
    ...(options.error ? { error: options.error } : {}),
    ...(options.request ? { request: options.request } : {}),
    ...(options.safetyCheck ? { safetyCheck: options.safetyCheck } : {}),
    ...(options.sessionId ? { sessionId: options.sessionId } : {}),
    ...(options.poppySid ? { poppySid: options.poppySid } : {}),
  };
}

function parseEventStream(text: string, expectedId: string | number | undefined): unknown | null {
  const events = text.split(/\r?\n\r?\n/);
  for (const event of events) {
    const data = event
      .split(/\r?\n/)
      .filter((line) => line.startsWith("data:"))
      .map((line) => line.slice(5).replace(/^ /, ""))
      .join("\n");
    if (!data || data === "[DONE]") continue;
    try {
      const parsed: unknown = JSON.parse(data);
      if (!isObject(parsed)) continue;
      if (expectedId === undefined || parsed.id === expectedId) return parsed;
    } catch {
      // An SSE stream may carry comments or non-JSON events before its result.
    }
  }
  return null;
}

async function decodeResponse(
  response: Response,
  expectedId: string | number | undefined,
): Promise<{ body: unknown; rawText?: string; error?: { code?: string; message: string } }> {
  if (response.status === 202 || response.status === 204) return { body: null };
  let text: string;
  try {
    text = await readLimitedResponseText(response, MAX_RESPONSE_BYTES);
  } catch (error) {
    return {
      body: null,
      error: {
        code: "response_too_large_or_unreadable",
        message: error instanceof Error ? error.message : "The MCP response could not be read within the response limit.",
      },
    };
  }
  const contentType = response.headers.get("content-type")?.toLowerCase() ?? "";
  if (contentType.includes("text/event-stream")) {
    const eventBody = parseEventStream(text, expectedId);
    return eventBody === null
      ? { body: null, rawText: text, error: { code: "sse_response_missing", message: "The bounded SSE stream did not contain a JSON-RPC response matching this request id." } }
      : { body: eventBody };
  }
  if (contentType.includes("application/json") || contentType.includes("application/mcp+json")) {
    try {
      return { body: JSON.parse(text) as unknown };
    } catch {
      return { body: null, rawText: text, error: { code: "invalid_json_response", message: "The endpoint declared JSON but returned malformed JSON." } };
    }
  }
  return {
    body: null,
    rawText: text,
    error: { code: "unexpected_content_type", message: "Expected application/json or text/event-stream, received " + (contentType || "no Content-Type") + "." },
  };
}

function validateMessage(value: unknown): { message?: JsonObject; error?: { code: string; message: string } } {
  if (!isObject(value) || value.jsonrpc !== "2.0" || typeof value.method !== "string") {
    return { error: { code: "invalid_jsonrpc_request", message: "message must be a JSON-RPC 2.0 request with a method." } };
  }
  if (!ALLOWED_METHODS.has(value.method)) {
    return { error: { code: "unsupported_inspector_method", message: "The inspector does not forward method " + value.method + "." } };
  }
  if (value.id !== undefined && typeof value.id !== "string" && typeof value.id !== "number") {
    return { error: { code: "invalid_jsonrpc_id", message: "JSON-RPC request ids must be strings or numbers." } };
  }
  if (!isObject(value.params) && value.params !== undefined) {
    return { error: { code: "invalid_jsonrpc_params", message: "JSON-RPC params must be an object when present." } };
  }
  if (value.method === "notifications/initialized" && value.id !== undefined) {
    return { error: { code: "invalid_notification_id", message: "notifications/initialized must not contain a JSON-RPC id." } };
  }
  if (value.method !== "notifications/initialized" && value.id === undefined) {
    return { error: { code: "request_id_required", message: "This inspector operation requires a JSON-RPC request id." } };
  }
  return { message: value };
}

function createHeaders(
  supplied: unknown,
  mode: InspectorMode,
  protocolVersion: string,
  sessionId: string,
  message: JsonObject,
): Headers {
  const headers = new Headers({
    accept: "application/json, text/event-stream",
    "content-type": "application/json",
  });
  if (isObject(supplied)) {
    const entries = Object.entries(supplied);
    if (entries.length > MAX_USER_HEADERS) throw new Error("At most " + MAX_USER_HEADERS + " additional headers may be supplied.");
    for (const [name, value] of entries) {
      if (!/^[A-Za-z0-9!#$%&'*+.^_|~-]+$/.test(name)) throw new Error("Invalid HTTP header name: " + name);
      if (BLOCKED_USER_HEADERS.has(name.toLowerCase())) throw new Error("Header " + name + " is managed by the inspector and cannot be overridden.");
      if (typeof value !== "string" || value.length > MAX_HEADER_VALUE_CHARS || /[\r\n\u0000]/.test(value)) {
        throw new Error("Header values must be strings under " + MAX_HEADER_VALUE_CHARS + " characters without control characters.");
      }
      headers.set(name, value);
    }
  } else if (supplied !== undefined && supplied !== null) {
    throw new Error("headers must be a JSON object of string values.");
  }

  if (mode === "modern") {
    headers.set("MCP-Protocol-Version", MODERN_VERSION);
    headers.set("Mcp-Method", String(message.method));
    const params = isObject(message.params) ? message.params : {};
    const name = message.method === "tools/call" || message.method === "prompts/get"
      ? params.name
      : message.method === "resources/read"
        ? params.uri
        : undefined;
    if (typeof name === "string") headers.set("Mcp-Name", name);
  } else {
    if (message.method !== "initialize" && protocolVersion !== "2025-03-26") {
      headers.set("MCP-Protocol-Version", protocolVersion);
    }
    if (sessionId) headers.set("Mcp-Session-Id", sessionId);
  }
  return headers;
}

function addModernMetadata(message: JsonObject): JsonObject {
  const params = isObject(message.params) ? { ...message.params } : {};
  const priorMeta = isObject(params._meta) ? params._meta : {};
  params._meta = {
    ...priorMeta,
    "io.modelcontextprotocol/protocolVersion": MODERN_VERSION,
    "io.modelcontextprotocol/clientInfo": { name: "Poppy MCP Inspector", version: "1.0.0" },
    "io.modelcontextprotocol/clientCapabilities": {},
  };
  return { ...message, params };
}

async function sendUpstream(options: {
  endpoint: URL;
  origin: string;
  mode: InspectorMode;
  protocolVersion: string;
  sessionId: string;
  suppliedHeaders: unknown;
  message: JsonObject;
  dispatch: DispatchFn;
  store: StoreBackend;
  poppySid: string;
  env?: AppBindings;
}): Promise<JsonObject> {
  const message = options.mode === "modern" ? addModernMetadata(options.message) : options.message;
  const headers = createHeaders(
    options.suppliedHeaders,
    options.mode,
    options.protocolVersion,
    options.sessionId,
    message,
  );
  const localPoppyMcp = options.endpoint.origin === new URL(options.origin).origin && options.endpoint.pathname === "/mcp";
  if (localPoppyMcp && !headers.has("Poppy-Session")) {
    if (headers.has("Authorization")) {
      throw new Error("A signed Poppy-Session is required when an OAuth Authorization header is supplied. Use the Poppy Playground authorization flow for signed-in MCP requests.");
    }
    const poppyVersion = headers.get("Poppy-Version") ?? "1.0";
    if (poppyVersion !== "1.0" && poppyVersion !== "1.1") {
      throw new Error("Poppy-Version must be 1.0 or 1.1 when inspecting the built-in /mcp endpoint.");
    }
    headers.set("Poppy-Version", poppyVersion);
    const ring = await getOrCreateKeyRing(options.store);
    const delegated = await generateKeyPairJwk("ES256");
    const clientId = options.origin.replace(/\/+$/, "") + "/agent/client.json";
    const delegationJwt = await signDelegation({
      rootPrivateJwk: ring.agentEs256.privateJwk,
      rootAlg: "ES256",
      rootKid: ring.agentEs256.kid,
      delegatedPublicJwk: delegated.publicJwk,
      iss: clientId,
    });
    const sessionJwt = await signSessionJwt({
      delegatedPrivateJwk: delegated.privateJwk,
      delegatedPublicJwk: delegated.publicJwk,
      delegationJwt,
      iss: clientId,
      aud: options.origin,
      sid: options.poppySid,
      sub: "sub_" + options.poppySid,
      agentId: "poppy-mcp-inspector",
      htm: "POST",
      htu: options.endpoint.toString(),
    });
    headers.set("Poppy-Session", sessionJwt);
  }
  const messageId = jsonRpcId(message);
  const request = new Request(options.endpoint.toString(), {
    method: "POST",
    headers,
    body: JSON.stringify(message),
    redirect: "manual",
    signal: AbortSignal.timeout(5_000),
  });
  const response = options.endpoint.origin === new URL(options.origin).origin
    ? await options.dispatch(request, options.env)
    : await fetchExternalHttps(request);
  const decoded = await decodeResponse(response, messageId);
  const safeRequestBody = { ...message };
  const requestSummary = {
    url: options.endpoint.toString(),
    headers: redactedHeaderMap(headers),
    body: safeRequestBody,
  };
  return makeExchange({
    status: response.status,
    statusText: response.statusText,
    headers: responseHeaderMap(response.headers),
    body: decoded.body,
    rawText: decoded.rawText,
    error: decoded.error,
    request: requestSummary,
    sessionId: options.mode === "legacy" ? response.headers.get("Mcp-Session-Id")?.slice(0, 512) : undefined,
    poppySid: localPoppyMcp ? options.poppySid : undefined,
  });
}

function getRpcResult(exchange: JsonObject): JsonObject | null {
  if (!isObject(exchange.body) || !isObject(exchange.body.result)) return null;
  return exchange.body.result;
}

function safetyErrorExchange(
  reason: string,
  toolName: string,
  annotations?: JsonObject,
): JsonObject {
  return makeExchange({
    status: 403,
    statusText: "Tool call blocked",
    error: { code: "tool_not_declared_read_only", message: reason },
    safetyCheck: { toolName, allowed: false, annotations, reason },
  });
}

function hasAllowedOrigin(originHeader: string | undefined, appOrigin: string, requestOrigin: string): boolean {
  if (!originHeader || originHeader === appOrigin || originHeader === requestOrigin) return true;
  try {
    const app = new URL(appOrigin);
    return isLoopbackHostname(app.hostname) && isLoopbackHostname(new URL(originHeader).hostname);
  } catch {
    return false;
  }
}

export function createMcpInspectorRouter(selfDispatch: DispatchFn) {
  const router = new Hono<{ Bindings: AppBindings; Variables: AppVariables }>();

  router.post("/api/mcp-inspector/request", async (c) => {
    const requestOrigin = c.req.header("Origin");
    const appOrigin = c.get("origin");
    const requestUrlOrigin = new URL(c.req.url).origin;
    if (!hasAllowedOrigin(requestOrigin, appOrigin, requestUrlOrigin)) {
      return c.json({
        status: 403,
        statusText: "Request blocked",
        headers: {},
        body: null,
        error: { code: "same_origin_required", message: "Inspector proxy requests must come from the same application origin." },
      }, 403);
    }

    const limited = await enforceRateLimit(c, "mcp-inspector:request", 20);
    if (limited) {
      const detail = await limited.clone().json().catch(() => ({})) as JsonObject;
      const retry = limited.headers.get("Retry-After");
      return c.json({
        status: 429,
        statusText: "Too Many Requests",
        headers: retry ? { "retry-after": retry } : {},
        body: detail,
        error: { code: "rate_limited", message: "Inspector request rate limit reached. Wait and try again." },
      }, 429);
    }

    const body = await c.req.json().catch(() => null) as JsonObject | null;
    if (!body || typeof body.endpoint !== "string" || body.endpoint.length > MAX_ENDPOINT_CHARS) {
      return c.json({ status: 400, statusText: "Invalid setup", headers: {}, body: null, error: { code: "invalid_endpoint", message: "An endpoint URL under " + MAX_ENDPOINT_CHARS + " characters is required." } }, 400);
    }
    if (body.mode !== "modern" && body.mode !== "legacy") {
      return c.json({ status: 400, statusText: "Invalid setup", headers: {}, body: null, error: { code: "invalid_mode", message: "Request mode must be modern or legacy." } }, 400);
    }
    const mode = body.mode as InspectorMode;
    const protocolVersion = typeof body.protocolVersion === "string" ? body.protocolVersion : "";
    const legacyVersions = new Set(["2025-11-25", "2025-06-18", "2025-03-26"]);
    if ((mode === "modern" && protocolVersion !== MODERN_VERSION) || (mode === "legacy" && !legacyVersions.has(protocolVersion))) {
      return c.json({ status: 400, statusText: "Invalid setup", headers: {}, body: null, error: { code: "unsupported_protocol_version", message: "Choose a supported MCP protocol version for the selected lifecycle." } }, 400);
    }
    const validatedMessage = validateMessage(body.message);
    if (validatedMessage.error || !validatedMessage.message) {
      return c.json({ status: 400, statusText: "Invalid JSON-RPC request", headers: {}, body: null, error: validatedMessage.error ?? { code: "invalid_jsonrpc_request", message: "message is required." } }, 400);
    }
    const message = validatedMessage.message;
    if (mode === "modern" && (message.method === "initialize" || message.method === "notifications/initialized")) {
      return c.json({ status: 400, statusText: "Invalid lifecycle request", headers: {}, body: null, error: { code: "modern_handshake_removed", message: "The modern 2026-07-28 lifecycle has no initialize handshake." } }, 400);
    }
    if (mode === "legacy" && message.method === "server/discover") {
      return c.json({ status: 400, statusText: "Invalid lifecycle request", headers: {}, body: null, error: { code: "legacy_discovery_unsupported", message: "server/discover belongs to the modern 2026-07-28 lifecycle. Use initialize for legacy endpoints." } }, 400);
    }

    let endpoint: URL;
    try {
      endpoint = validateSameOriginOrExternalHttpsUrl(body.endpoint, appOrigin);
      if (endpoint.search || endpoint.hash) throw new Error("Endpoint URLs cannot contain a query string or fragment. Put credentials in a request header.");
      if (endpoint.origin === new URL(appOrigin).origin && endpoint.pathname !== "/mcp") {
        throw new Error("Same-origin inspection is limited to the Poppy MCP endpoint at /mcp.");
      }
    } catch (error) {
      const detail = error instanceof Error ? error.message : "Enter a valid same-origin or public HTTPS MCP endpoint.";
      return c.json({ status: 400, statusText: "Invalid endpoint", headers: {}, body: null, error: { code: "invalid_or_blocked_endpoint", message: detail } }, 400);
    }

    const sessionId = mode === "legacy" && typeof body.sessionId === "string" ? body.sessionId.slice(0, 512) : "";
    const requestedPoppySid = typeof body.poppySid === "string" && /^[A-Za-z0-9_-]{16,64}$/.test(body.poppySid)
      ? body.poppySid
      : randomUrlSafeId(20);
    try {
      let safetyCheck: JsonObject | undefined;
      if (message.method === "tools/call") {
        if (endpoint.origin !== new URL(appOrigin).origin) {
          const toolName = isObject(message.params) && typeof message.params.name === "string" ? message.params.name : "(unnamed tool)";
          return c.json(safetyErrorExchange(
            "Poppy disables remote MCP tool calls. Use catalogs and read previews for external endpoints, or a controlled same-origin /mcp endpoint.",
            toolName,
          ), 403);
        }
        const params = isObject(message.params) ? message.params : {};
        const toolName = typeof params.name === "string" ? params.name : "";
        if (!toolName) {
          return c.json({ status: 400, statusText: "Invalid tool call", headers: {}, body: null, error: { code: "tool_name_required", message: "tools/call requires params.name." } }, 400);
        }
        let cursor: string | undefined;
        const seenCursors = new Set<string>();
        const matchingDefinitions: JsonObject[] = [];
        let catalogComplete = false;
        let preflightExchange: JsonObject | null = null;
        for (let page = 0; page < 5; page += 1) {
          const preflightId = "poppy-inspector-safety-" + page + "-" + String(Date.now());
          const listMessage: JsonObject = { jsonrpc: "2.0", id: preflightId, method: "tools/list", ...(cursor ? { params: { cursor } } : {}) };
          preflightExchange = await sendUpstream({
            endpoint,
            origin: appOrigin,
            mode,
            protocolVersion,
            sessionId,
            suppliedHeaders: body.headers,
            message: listMessage,
            dispatch: selfDispatch,
            store: c.get("store"),
            poppySid: requestedPoppySid,
            env: c.env,
          });
          const listResult = getRpcResult(preflightExchange);
          if (!listResult || !Array.isArray(listResult.tools)) {
            const detail = "The worker could not verify the selected tool because tools/list did not return a valid tools array.";
            return c.json({
              ...safetyErrorExchange(detail, toolName),
              safetyCheck: { toolName, allowed: false, reason: detail },
              body: preflightExchange.body,
              request: preflightExchange.request,
              headers: preflightExchange.headers,
            }, 403);
          }
          matchingDefinitions.push(...(listResult.tools as unknown[]).filter((tool): tool is JsonObject => isObject(tool) && tool.name === toolName));
          if (listResult.nextCursor === undefined) {
            catalogComplete = true;
            break;
          }
          if (typeof listResult.nextCursor !== "string" || !listResult.nextCursor || listResult.nextCursor.length > 512 || /[\u0000-\u001f\u007f]/u.test(listResult.nextCursor)) {
            const detail = "The endpoint returned an invalid tools/list cursor. No tool call was sent.";
            const blocked = safetyErrorExchange(detail, toolName);
            blocked.body = preflightExchange.body;
            blocked.request = preflightExchange.request;
            blocked.headers = preflightExchange.headers;
            return c.json(blocked, 403);
          }
          if (seenCursors.has(listResult.nextCursor)) {
            const detail = "The endpoint repeated a tools/list cursor. No tool call was sent.";
            const blocked = safetyErrorExchange(detail, toolName);
            blocked.body = preflightExchange.body;
            blocked.request = preflightExchange.request;
            blocked.headers = preflightExchange.headers;
            return c.json(blocked, 403);
          }
          seenCursors.add(listResult.nextCursor);
          cursor = listResult.nextCursor;
        }
        if (!catalogComplete) {
          const detail = "The tool catalog exceeds the five-page safety preflight limit, so the selected tool could not be confirmed unique. No tool call was sent.";
          const blocked = safetyErrorExchange(detail, toolName);
          if (preflightExchange) {
            blocked.body = preflightExchange.body;
            blocked.request = preflightExchange.request;
            blocked.headers = preflightExchange.headers;
          }
          return c.json(blocked, 403);
        }
        const uniqueTool = resolveUniqueToolDefinition(matchingDefinitions, toolName);
        if (uniqueTool.duplicate) {
          const detail = "The tools/list catalog contains duplicate entries for this tool name. No tool call was sent.";
          const blocked = safetyErrorExchange(detail, toolName);
          if (preflightExchange) {
            blocked.body = preflightExchange.body;
            blocked.request = preflightExchange.request;
            blocked.headers = preflightExchange.headers;
          }
          return c.json(blocked, 403);
        }
        const definition = uniqueTool.definition;
        const annotations = definition && isObject(definition.annotations) ? definition.annotations : undefined;
        const safe = annotations?.readOnlyHint === true && annotations.destructiveHint !== true && annotations.openWorldHint !== true;
        if (!safe) {
          const detail = definition
            ? "The endpoint does not declare this tool read-only, non-destructive, and non-open-world. No tool call was sent."
            : "The selected tool was not present in the endpoint's current tools/list catalog. No tool call was sent.";
          const blocked = safetyErrorExchange(detail, toolName, annotations);
          if (preflightExchange) {
            blocked.body = preflightExchange.body;
            blocked.request = preflightExchange.request;
            blocked.headers = preflightExchange.headers;
          }
          return c.json(blocked, 403);
        }
        safetyCheck = { toolName, allowed: true, annotations };
      }

      const exchange = await sendUpstream({
        endpoint,
        origin: appOrigin,
        mode,
        protocolVersion,
        sessionId,
        suppliedHeaders: body.headers,
        message,
        dispatch: selfDispatch,
        store: c.get("store"),
        poppySid: requestedPoppySid,
        env: c.env,
      });
      if (safetyCheck) exchange.safetyCheck = safetyCheck;
      return c.json(exchange);
    } catch (error) {
      const detail = error instanceof Error ? error.message : "The MCP endpoint request failed.";
      const external = endpoint.origin !== new URL(appOrigin).origin;
      const code = /private|reserved|resolve|redirect|public DNS/i.test(detail) ? "destination_blocked" : external ? "upstream_request_failed" : "local_request_failed";
      return c.json({
        status: external ? 502 : 500,
        statusText: "MCP request failed",
        headers: {},
        body: null,
        error: { code, message: detail },
        request: { url: endpoint.toString() },
      }, external ? 502 : 500);
    }
  });

  return router;
}
