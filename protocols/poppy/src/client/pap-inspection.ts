export type EndpointKind = "openapi" | "mcp";
export type Trace = { method: "GET" | "POST"; url: string; status?: number; operation?: string };
type RecordValue = Record<string, unknown>;
type TraceSink = (trace: Trace) => void;

export const MAX_INSPECTION_BYTES = 256 * 1024;
const LOOPBACKS = new Set(["localhost", "127.0.0.1", "[::1]"]);
const OPENAPI_METHODS = new Set(["get", "put", "post", "delete", "options", "head", "patch", "trace", "query"]);
const MCP_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"];
const FETCH_OPTIONS: RequestInit = { mode: "cors", credentials: "omit", redirect: "error", referrerPolicy: "no-referrer" };

export const asRecord = (value: unknown): RecordValue | null =>
  value && typeof value === "object" && !Array.isArray(value) ? value as RecordValue : null;
export const text = (value: unknown): string => typeof value === "string" ? value : "";
const items = (value: unknown): unknown[] => Array.isArray(value) ? value : [];

export function endpointUrl(input: string): URL {
  const url = new URL(input.trim());
  if (url.protocol !== "https:" && !(url.protocol === "http:" && LOOPBACKS.has(url.hostname) && LOOPBACKS.has(location.hostname))) {
    throw new Error("Enter a public HTTPS URL.");
  }
  if (url.username || url.password || url.hash) throw new Error("Remove URL credentials and fragments before inspecting the endpoint.");
  return url;
}

export function discoveryEndpoints(manifest: RecordValue) {
  const entries = new Map<string, { type: string; url: string; description: string; role: string }>();
  const declared = [...items(manifest.apis).map(entry => ({ entry, role: "API" })),
    ...items(asRecord(manifest.agent)?.protocols).map(entry => ({ entry, role: "Agent" }))];
  for (const { entry, role } of declared) {
    const item = asRecord(entry);
    const type = text(item?.type).toLowerCase();
    const url = text(item?.[role === "API" ? "url" : "endpoint"]);
    if (!type || !url) continue;
    const key = type + " " + url;
    const current = entries.get(key);
    if (current) {
      if (current.role !== role) current.role = "API and agent";
      continue;
    }
    entries.set(key, { type, url, description: text(item?.description), role });
  }
  return [...entries.values()];
}

export async function readJson(url: URL, onTrace: TraceSink): Promise<unknown> {
  const trace: Trace = { method: "GET", url: url.href };
  onTrace(trace);
  const response = await fetch(url, { ...FETCH_OPTIONS, signal: AbortSignal.timeout(10_000), headers: { Accept: "application/json" } });
  onTrace({ ...trace, status: response.status });
  if (!response.ok) throw new Error(`HTTP ${response.status} while reading this document.`);
  const raw = await readBounded(response);
  try { return JSON.parse(raw); }
  catch { throw new Error("This endpoint did not return a JSON document."); }
}

async function readBounded<T>(response: Response, find: (raw: string, done: boolean) => T | undefined): Promise<T | undefined>;
async function readBounded(response: Response): Promise<string>;
async function readBounded<T>(response: Response, find?: (raw: string, done: boolean) => T | undefined) {
  if (Number(response.headers.get("content-length")) > MAX_INSPECTION_BYTES) {
    await response.body?.cancel().catch(() => {});
    throw new Error("The response exceeds the 256 KiB inspection limit.");
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error("The endpoint returned an empty response.");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let raw = "";
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        raw += decoder.decode();
        return find ? find(raw, true) : raw;
      }
      size += value.byteLength;
      if (size > MAX_INSPECTION_BYTES) throw new Error("The response exceeds the 256 KiB inspection limit.");
      raw += decoder.decode(value, { stream: true });
      const found = find?.(raw, false);
      if (found !== undefined) return found;
    }
  } finally {
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export function openApiOperations(document: unknown) {
  const root = asRecord(document);
  return Object.entries(asRecord(root?.paths) ?? {}).flatMap(([path, value]) => {
    const route = asRecord(value);
    return Object.entries(route ?? {}).flatMap(([method, value]) => {
      const operation = asRecord(value);
      if (!OPENAPI_METHODS.has(method) || !operation) return [];
      const parameters = new Map<string, unknown>();
      for (const parameter of [...items(route?.parameters), ...items(operation.parameters)]) {
        const entry = asRecord(parameter);
        if (!entry) continue;
        parameters.set(text(entry.$ref) || `${text(entry.in)}:${text(entry.name)}`, parameter);
      }
      return [{ path, method: method.toUpperCase(), operation, parameters: [...parameters.values()] }];
    });
  });
}

function readSseResponse(id: string) {
  let consumed = 0;
  return (raw: string, done: boolean): RecordValue | undefined => {
    const separator = /\r?\n\r?\n|\r\r/gu;
    separator.lastIndex = consumed;
    for (;;) {
      const match = separator.exec(raw);
      if (!match && !done) return undefined;
      const data = raw.slice(consumed, match?.index ?? raw.length).split(/\r\n|[\r\n]/u)
        .filter(line => line.startsWith("data:")).map(line => line.slice(5).replace(/^ /u, "")).join("\n");
      consumed = match ? separator.lastIndex : raw.length;
      if (data) {
        const message = asRecord(JSON.parse(data));
        if (message?.id === id) return message;
      }
      if (!match) return undefined;
    }
  };
}

export async function readMcp(url: URL, onTrace: TraceSink) {
  const headers = new Headers({ Accept: "application/json, text/event-stream", "Content-Type": "application/json" });
  const signal = AbortSignal.timeout(10_000);

  async function send(method: string, params: RecordValue, notification = false) {
    const id = crypto.randomUUID();
    const trace: Trace = { method: "POST", operation: method, url: url.href };
    onTrace(trace);
    const response = await fetch(url, {
      ...FETCH_OPTIONS, method: "POST", headers, signal,
      body: JSON.stringify({ jsonrpc: "2.0", ...(notification ? {} : { id }), method, params }),
    });
    onTrace({ ...trace, status: response.status });
    if (!response.ok || notification) {
      void response.body?.cancel().catch(() => {});
      if (!response.ok) throw new Error(`${method} returned HTTP ${response.status}.`);
      return { message: null, sessionId: null };
    }
    const contentType = response.headers.get("content-type")?.split(";")[0].toLowerCase();
    const message = contentType === "text/event-stream"
      ? await readBounded(response, readSseResponse(id))
      : asRecord(JSON.parse(await readBounded(response)));
    if (message?.jsonrpc !== "2.0" || message.id !== id) throw new Error(`${method} did not return a matching JSON-RPC response.`);
    const rpcError = asRecord(message.error);
    if (rpcError) throw new Error(`${method}: ${text(rpcError.message) || "JSON-RPC error"}`);
    if (!asRecord(message.result)) throw new Error(`${method} did not return a JSON-RPC result object.`);
    return { message, sessionId: response.headers.get("mcp-session-id") };
  }

  const initialized = await send("initialize", { protocolVersion: MCP_VERSIONS[0], capabilities: {},
    clientInfo: { name: "ProtocolDev Poppy Lab", version: "1.0.0" } });
  const result = asRecord(initialized.message?.result);
  const version = text(result?.protocolVersion);
  if (!MCP_VERSIONS.includes(version)) throw new Error(`Unsupported MCP protocol version: ${version || "missing"}.`);
  headers.set("MCP-Protocol-Version", version);
  if (initialized.sessionId) headers.set("Mcp-Session-Id", initialized.sessionId);
  try {
    await send("notifications/initialized", {}, true);
    const hasTools = Object.hasOwn(asRecord(result?.capabilities) ?? {}, "tools");
    const tools = hasTools ? (await send("tools/list", {})).message : null;
    return { initialize: initialized.message, tools };
  } catch (error) {
    return { initialize: initialized.message, tools: null, catalogError: error instanceof Error ? error.message : "The tool catalog could not be read." };
  }
}

export type McpInspection = Awaited<ReturnType<typeof readMcp>>;
