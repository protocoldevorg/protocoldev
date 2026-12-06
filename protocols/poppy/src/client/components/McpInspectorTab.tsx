import { useRef, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  Database,
  FileText,
  LoaderCircle,
  Play,
  RefreshCw,
  ShieldAlert,
  Wrench,
} from "lucide-react";

type Mode = "auto" | "modern" | "legacy";
type Era = "modern" | "legacy";
type CatalogKind = "tools" | "resources" | "prompts";
type JsonObject = Record<string, unknown>;

interface Exchange {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: unknown;
  rawText?: string;
  error?: { code?: string; message: string };
  request?: { url?: string; headers?: Record<string, string>; body?: unknown };
  findings: string[];
  safetyCheck?: { toolName: string; allowed: boolean; annotations?: JsonObject; reason?: string };
  sessionId?: string;
  poppySid?: string;
}

interface Connection {
  era: Era;
  protocolVersion: string;
  capabilities: JsonObject;
  serverInfo: JsonObject | null;
  instructions: string;
  sessionId: string;
}

interface CatalogState {
  entries: JsonObject[];
  nextCursor?: string;
  loaded: boolean;
  error?: string;
}

const LEGACY_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"];
const MODERN_VERSION = "2026-07-28";
const MAX_CATALOG_ENTRIES = 200;
const MAX_CATALOG_IDENTIFIER_CHARS = 512;
const EMPTY_CATALOGS: Record<CatalogKind, CatalogState> = {
  tools: { entries: [], loaded: false },
  resources: { entries: [], loaded: false },
  prompts: { entries: [], loaded: false },
};

function isObject(value: unknown): value is JsonObject {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function resultOf(exchange: Exchange): JsonObject | null {
  if (!isObject(exchange.body) || !isObject(exchange.body.result)) return null;
  return exchange.body.result;
}

function rpcErrorOf(exchange: Exchange): JsonObject | null {
  if (!isObject(exchange.body) || !isObject(exchange.body.error)) return null;
  return exchange.body.error;
}

function messageForError(exchange: Exchange): string | null {
  const error = rpcErrorOf(exchange);
  if (error) {
    const code = typeof error.code === "number" ? " (" + error.code + ")" : "";
    return (typeof error.message === "string" ? error.message : "JSON-RPC error") + code;
  }
  if (isObject(exchange.body) && typeof exchange.body.error === "string") {
    const description = typeof exchange.body.error_description === "string"
      ? exchange.body.error_description
      : typeof exchange.body.detail === "string"
        ? exchange.body.detail
        : "";
    return exchange.body.error + (description ? ": " + description : "");
  }
  if (exchange.error?.message) return exchange.error.message;
  return null;
}

function validateExchange(exchange: Exchange, expectedId?: string | number): string[] {
  const findings: string[] = [];
  if (exchange.error?.message) findings.push(exchange.error.message);
  if (exchange.status === 0) findings.push("The request was not sent.");
  if (exchange.status >= 300) {
    const challenge = exchange.headers["www-authenticate"];
    findings.push("HTTP " + exchange.status + " " + exchange.statusText + (challenge ? "; authentication challenge: " + challenge : ""));
  }
  if (exchange.status === 202 && expectedId === undefined) return findings;
  if (exchange.status < 200 || exchange.status >= 300) return findings;
  if (typeof exchange.body !== "object" || exchange.body === null || Array.isArray(exchange.body)) {
    findings.push(exchange.rawText ? "The endpoint returned non-JSON content; inspect the bounded raw preview." : "The response is not a JSON-RPC object.");
    return findings;
  }
  const body = exchange.body as JsonObject;
  if (body.jsonrpc !== "2.0") findings.push("$.jsonrpc must equal 2.0.");
  if (expectedId !== undefined && body.id !== expectedId) findings.push("$.id does not match the request id.");
  if (!isObject(body.result) && !isObject(body.error)) findings.push("The JSON-RPC response must contain either result or error.");
  if (isObject(body.result) && isObject(body.error)) findings.push("The response must not contain both result and error.");
  if (isObject(body.result) && exchange.request?.headers?.["mcp-protocol-version"] === MODERN_VERSION) {
    if (body.result.resultType === "input_required") {
      findings.push("The server requested a multi-round-trip input response; this inspector displays the request but does not complete MRTR.");
    } else if (body.result.resultType !== "complete") {
      findings.push("$.result.resultType must be complete or input_required for the modern protocol.");
    }
  }
  const rpcError = rpcErrorOf(exchange);
  if (rpcError) findings.push(messageForError(exchange) ?? "The server returned a JSON-RPC error.");
  return findings;
}

function parseHeaderJson(value: string): Record<string, string> {
  if (!value.trim()) return {};
  const parsed: unknown = JSON.parse(value);
  if (!isObject(parsed)) throw new Error("Additional headers must be a JSON object.");
  const headers: Record<string, string> = {};
  for (const [name, headerValue] of Object.entries(parsed)) {
    if (typeof headerValue !== "string") throw new Error("Every additional header value must be a string.");
    headers[name] = headerValue;
  }
  return headers;
}

function stringValue(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function pretty(value: unknown): string {
  return JSON.stringify(value, null, 2) ?? "";
}

function inertPreview(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(inertPreview);
  if (!isObject(value)) return value;
  const mimeType = stringValue(value.mimeType).toLowerCase();
  const media = stringValue(value.type).toLowerCase();
  const isBinary = media === "image" || media === "audio" || media === "blob" || (mimeType !== "" && !mimeType.startsWith("text/") && !mimeType.includes("json") && !mimeType.includes("xml"));
  const preview: JsonObject = {};
  for (const [key, item] of Object.entries(value)) {
    if ((key === "blob" || (key === "data" && isBinary)) && typeof item === "string") {
      preview[key] = "[binary preview omitted; " + item.length + " encoded characters]";
    } else {
      preview[key] = inertPreview(item);
    }
  }
  return preview;
}

function displayServerInfo(connection: Connection): string {
  if (!connection.serverInfo) return "Server identity not supplied";
  const name = stringValue(connection.serverInfo.name) || "Unnamed server";
  const version = stringValue(connection.serverInfo.version);
  return version ? name + " · " + version : name;
}

function isSafeTool(tool: JsonObject): boolean {
  const annotations = isObject(tool.annotations) ? tool.annotations : {};
  return annotations.readOnlyHint === true && annotations.destructiveHint !== true && annotations.openWorldHint !== true;
}

export function validateCatalog(kind: CatalogKind, result: JsonObject): { entries: JsonObject[]; cursor?: string; findings: string[] } {
  const findings: string[] = [];
  const key = kind;
  if (!Array.isArray(result[key])) return { entries: [], findings: ["$.result." + key + " must be an array."] };
  if (result[key].length > MAX_CATALOG_ENTRIES) {
    return { entries: [], findings: ["$.result." + key + " exceeds the " + MAX_CATALOG_ENTRIES + " entry preview limit."] };
  }
  const entries: JsonObject[] = [];
  const identifiers = new Set<string>();
  (result[key] as unknown[]).forEach((entry, index) => {
    if (!isObject(entry)) {
      findings.push("$.result." + key + "[" + index + "] must be an object.");
      return;
    }
    const required = kind === "tools" ? "name" : kind === "prompts" ? "name" : "uri";
    if (typeof entry[required] !== "string" || !entry[required] || entry[required].length > MAX_CATALOG_IDENTIFIER_CHARS || /[\u0000-\u001f\u007f]/u.test(entry[required])) {
      findings.push("$.result." + key + "[" + index + "]." + required + " must be a non-empty string under " + MAX_CATALOG_IDENTIFIER_CHARS + " characters without control characters.");
      return;
    }
    const identifier = entry[required] as string;
    if (identifiers.has(identifier)) {
      findings.push("$.result." + key + " contains duplicate " + required + " “" + identifier + "”; duplicate entries are not shown.");
      return;
    }
    identifiers.add(identifier);

    if (kind === "tools") {
      if (!isObject(entry.inputSchema) || entry.inputSchema.type !== "object" || (entry.inputSchema.properties !== undefined && !isObject(entry.inputSchema.properties)) || (entry.inputSchema.required !== undefined && (!Array.isArray(entry.inputSchema.required) || !entry.inputSchema.required.every((item) => typeof item === "string")))) {
        findings.push("$.result.tools[" + index + "].inputSchema must be an object JSON Schema with type object and valid properties/required fields.");
        return;
      }
      if (entry.annotations !== undefined) {
        const annotations = entry.annotations;
        if (!isObject(annotations)) {
          findings.push("$.result.tools[" + index + "].annotations must be an object with boolean hint values.");
          return;
        }
        const hasInvalidHint = ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"]
          .some((field) => annotations[field] !== undefined && typeof annotations[field] !== "boolean");
        if (hasInvalidHint) {
          findings.push("$.result.tools[" + index + "].annotations must be an object with boolean hint values.");
          return;
        }
      }
    } else if (kind === "resources") {
      if (entry.mimeType !== undefined && typeof entry.mimeType !== "string") {
        findings.push("$.result.resources[" + index + "].mimeType must be a string when present.");
        return;
      }
    } else {
      if (entry.arguments !== undefined && (!Array.isArray(entry.arguments) || entry.arguments.some((argument) => !isObject(argument) || typeof argument.name !== "string" || !argument.name || (argument.required !== undefined && typeof argument.required !== "boolean")))) {
        findings.push("$.result.prompts[" + index + "].arguments must be an array of named arguments with optional boolean required flags.");
        return;
      }
    }
    entries.push(entry);
  });
  if (result.nextCursor !== undefined && (typeof result.nextCursor !== "string" || result.nextCursor.length > MAX_CATALOG_IDENTIFIER_CHARS || /[\u0000-\u001f\u007f]/u.test(result.nextCursor))) {
    findings.push("$.result.nextCursor must be a string under " + MAX_CATALOG_IDENTIFIER_CHARS + " characters without control characters.");
  }
  return {
    entries,
    cursor: typeof result.nextCursor === "string" && result.nextCursor.length > 0 && result.nextCursor.length <= MAX_CATALOG_IDENTIFIER_CHARS && !/[\u0000-\u001f\u007f]/u.test(result.nextCursor) ? result.nextCursor : undefined,
    findings,
  };
}

export function McpInspectorTab() {
  const poppySid = useRef("");
  const [endpoint, setEndpoint] = useState("");
  const [mode, setMode] = useState<Mode>("auto");
  const [legacyVersion, setLegacyVersion] = useState(LEGACY_VERSIONS[0]);
  const [authorization, setAuthorization] = useState("");
  const [extraHeaders, setExtraHeaders] = useState("{}");
  const [connection, setConnection] = useState<Connection | null>(null);
  const [catalogs, setCatalogs] = useState<Record<CatalogKind, CatalogState>>(EMPTY_CATALOGS);
  const [exchanges, setExchanges] = useState<Exchange[]>([]);
  const [selectedTool, setSelectedTool] = useState("");
  const [toolArguments, setToolArguments] = useState("{}");
  const [selectedResource, setSelectedResource] = useState("");
  const [selectedPrompt, setSelectedPrompt] = useState("");
  const [promptArguments, setPromptArguments] = useState("{}");
  const [preview, setPreview] = useState<{ title: string; body: unknown } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const isSameOriginMcpEndpoint = (() => {
    try {
      const parsed = new URL(endpoint);
      return parsed.origin === window.location.origin && parsed.pathname === "/mcp" && !parsed.search && !parsed.hash;
    } catch {
      return false;
    }
  })();

  function endpointHeaders(): Record<string, string> {
    const headers = parseHeaderJson(extraHeaders);
    if (authorization.trim()) headers.Authorization = authorization.trim();
    return headers;
  }

  async function sendRpc(
    rpcMethod: string,
    params: JsonObject,
    selectedMode: Era,
    selectedVersion: string,
    sessionId = "",
    id: string | number | undefined = "poppy-inspector-" + String(Date.now()),
  ): Promise<Exchange> {
    const message: JsonObject = { jsonrpc: "2.0", method: rpcMethod };
    if (id !== undefined) message.id = id;
    if (Object.keys(params).length > 0) message.params = params;
    let headers: Record<string, string>;
    try {
      headers = endpointHeaders();
    } catch (caught) {
      const failure: Exchange = {
        status: 0,
        statusText: "Invalid setup",
        headers: {},
        body: null,
        error: { code: "invalid_headers", message: caught instanceof Error ? caught.message : "Invalid header configuration." },
        findings: [],
      };
      failure.findings = validateExchange(failure, id);
      setExchanges((current) => [failure, ...current].slice(0, 12));
      return failure;
    }

    try {
      const response = await fetch("/api/mcp-inspector/request", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          endpoint,
          mode: selectedMode,
          protocolVersion: selectedVersion,
          sessionId,
          poppySid: poppySid.current,
          headers,
          message,
        }),
      });
      const decoded: unknown = await response.json().catch(() => null);
      let exchange: Exchange;
      if (isObject(decoded) && typeof decoded.status === "number" && isObject(decoded.headers)) {
        exchange = {
          status: decoded.status,
          statusText: stringValue(decoded.statusText),
          headers: decoded.headers as Record<string, string>,
          body: decoded.body,
          rawText: typeof decoded.rawText === "string" ? decoded.rawText : undefined,
          error: isObject(decoded.error) && typeof decoded.error.message === "string" ? decoded.error as Exchange["error"] : undefined,
          request: isObject(decoded.request) ? decoded.request as Exchange["request"] : undefined,
          safetyCheck: isObject(decoded.safetyCheck) ? decoded.safetyCheck as Exchange["safetyCheck"] : undefined,
          sessionId: typeof decoded.sessionId === "string" ? decoded.sessionId : undefined,
          poppySid: typeof decoded.poppySid === "string" ? decoded.poppySid : undefined,
          findings: [],
        };
        if (exchange.poppySid) poppySid.current = exchange.poppySid;
      } else {
        exchange = {
          status: response.status,
          statusText: response.statusText,
          headers: {},
          body: decoded,
          error: { code: "proxy_response_invalid", message: "The inspector API returned an invalid response." },
          findings: [],
        };
      }
      exchange.findings = validateExchange(exchange, id);
      setExchanges((current) => [exchange, ...current].slice(0, 12));
      return exchange;
    } catch (caught) {
      const failure: Exchange = {
        status: 0,
        statusText: "Request failed",
        headers: {},
        body: null,
        error: { code: "proxy_unavailable", message: caught instanceof Error ? caught.message : "The inspector request failed." },
        findings: [],
      };
      failure.findings = validateExchange(failure, id);
      setExchanges((current) => [failure, ...current].slice(0, 12));
      return failure;
    }
  }

  async function loadCatalog(kind: CatalogKind, cursor?: string) {
    if (!connection) return;
    const method = kind + "/list";
    const params: JsonObject = cursor ? { cursor } : {};
    const exchange = await sendRpc(method, params, connection.era, connection.protocolVersion, connection.sessionId);
    const result = resultOf(exchange);
    if (!result) {
      const detail = messageForError(exchange) || "The catalog response did not contain a result object.";
      setCatalogs((current) => ({ ...current, [kind]: { ...current[kind], loaded: true, error: detail } }));
      return;
    }
    const validated = validateCatalog(kind, result);
    if (validated.findings.length) {
      const malformed = { ...exchange, findings: [...exchange.findings, ...validated.findings] };
      setExchanges((current) => current.map((item, index) => index === 0 ? malformed : item));
    }
    setCatalogs((current) => ({
      ...current,
      [kind]: {
        entries: cursor ? [...current[kind].entries, ...validated.entries] : validated.entries,
        nextCursor: validated.cursor,
        loaded: true,
        error: validated.findings.length ? validated.findings.join(" ") : undefined,
      },
    }));
  }

  async function loadAdvertisedCatalogs(nextConnection: Connection) {
    const nextCatalogs: Record<CatalogKind, CatalogState> = {
      tools: { entries: [], loaded: false },
      resources: { entries: [], loaded: false },
      prompts: { entries: [], loaded: false },
    };
    for (const kind of ["tools", "resources", "prompts"] as CatalogKind[]) {
      if (isObject(nextConnection.capabilities[kind])) {
        const method = kind + "/list";
        const exchange = await sendRpc(method, {}, nextConnection.era, nextConnection.protocolVersion, nextConnection.sessionId);
        const result = resultOf(exchange);
        if (!result) {
          nextCatalogs[kind] = { entries: [], loaded: true, error: messageForError(exchange) || "The catalog response did not contain a result object." };
          continue;
        }
        const validated = validateCatalog(kind, result);
        if (validated.findings.length) {
          const latest = { ...exchange, findings: [...exchange.findings, ...validated.findings] };
          setExchanges((current) => current.map((item, index) => index === 0 ? latest : item));
        }
        nextCatalogs[kind] = {
          entries: validated.entries,
          nextCursor: validated.cursor,
          loaded: true,
          error: validated.findings.length ? validated.findings.join(" ") : undefined,
        };
      } else {
        nextCatalogs[kind] = { entries: [], loaded: true, error: "This capability was not advertised." };
      }
    }
    setCatalogs(nextCatalogs);
    setSelectedTool(stringValue(nextCatalogs.tools.entries[0]?.name));
    setSelectedResource(stringValue(nextCatalogs.resources.entries[0]?.uri));
    setSelectedPrompt(stringValue(nextCatalogs.prompts.entries[0]?.name));
  }

  async function connectLegacy() {
    const initId = "poppy-inspector-initialize";
    const exchange = await sendRpc(
      "initialize",
      {
        protocolVersion: legacyVersion,
        capabilities: {},
        clientInfo: { name: "Poppy MCP Inspector", version: "1.0.0" },
      },
      "legacy",
      legacyVersion,
      "",
      initId,
    );
    const result = resultOf(exchange);
    if (!result || typeof result.protocolVersion !== "string" || !isObject(result.capabilities)) {
      setError(messageForError(exchange) || "The initialize response is missing protocolVersion or capabilities.");
      return;
    }
    const negotiated = result.protocolVersion;
    if (!LEGACY_VERSIONS.includes(negotiated)) {
      setError("The endpoint selected unsupported legacy version " + negotiated + ".");
      return;
    }
    const sessionId = exchange.sessionId || "";
    const initialized = await sendRpc("notifications/initialized", {}, "legacy", negotiated, sessionId, undefined);
    if (initialized.status >= 400) {
      setError(messageForError(initialized) || "The server rejected notifications/initialized.");
      return;
    }
    const nextConnection: Connection = {
      era: "legacy",
      protocolVersion: negotiated,
      capabilities: result.capabilities,
      serverInfo: isObject(result.serverInfo) ? result.serverInfo : null,
      instructions: stringValue(result.instructions),
      sessionId,
    };
    setConnection(nextConnection);
    await loadAdvertisedCatalogs(nextConnection);
  }

  async function connectModern() {
    const exchange = await sendRpc(
      "server/discover",
      {},
      "modern",
      MODERN_VERSION,
      "",
      "poppy-inspector-discover",
    );
    const result = resultOf(exchange);
    if (!result) return { exchange, connection: null as Connection | null };
    if (!Array.isArray(result.supportedVersions) || !isObject(result.capabilities)) {
      setError("The modern discovery result must include supportedVersions and capabilities.");
      return { exchange, connection: null as Connection | null };
    }
    if (!(result.supportedVersions as unknown[]).includes(MODERN_VERSION)) {
      setError("The endpoint does not advertise the inspector's modern version. Supported versions: " + (result.supportedVersions as unknown[]).join(", "));
      return { exchange, connection: null as Connection | null };
    }
    const meta = isObject(result._meta) ? result._meta : {};
    const nextConnection: Connection = {
      era: "modern",
      protocolVersion: MODERN_VERSION,
      capabilities: result.capabilities,
      serverInfo: isObject(meta["io.modelcontextprotocol/serverInfo"]) ? meta["io.modelcontextprotocol/serverInfo"] as JsonObject : null,
      instructions: stringValue(result.instructions),
      sessionId: "",
    };
    return { exchange, connection: nextConnection };
  }

  async function handleConnect() {
    setBusy(true);
    setError("");
    setConnection(null);
    setCatalogs(EMPTY_CATALOGS);
    setPreview(null);
    poppySid.current = "";
    try {
      new URL(endpoint);
      endpointHeaders();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Enter a valid endpoint URL and header object.");
      setBusy(false);
      return;
    }
    if (mode !== "legacy") {
      const modern = await connectModern();
      if (modern.connection) {
        setConnection(modern.connection);
        await loadAdvertisedCatalogs(modern.connection);
        setBusy(false);
        return;
      }
      const rpcError = rpcErrorOf(modern.exchange);
      const modernErrorCodes = [-32020, -32021, -32022];
      const errorCode = typeof rpcError?.code === "number" ? rpcError.code : null;
      const recognizedModernError = errorCode !== null && modernErrorCodes.includes(errorCode);
      const fallback = mode === "auto" && modern.exchange.status === 400 && !recognizedModernError;
      if (!fallback) {
        if (recognizedModernError) {
          const rpcError = rpcErrorOf(modern.exchange);
          const detail = rpcError && typeof rpcError.message === "string" ? rpcError.message : "Modern discovery returned a protocol error.";
          setError(detail + " Inspect the response details or choose a supported modern version.");
        } else if (!error) {
          setError(messageForError(modern.exchange) || "Modern discovery failed. Inspect the response details and choose legacy mode if the endpoint uses initialize.");
        }
        setBusy(false);
        return;
      }
    }
    await connectLegacy();
    setBusy(false);
  }

  async function readResource() {
    if (!connection || !selectedResource) return;
    setBusy(true);
    setPreview(null);
    const exchange = await sendRpc("resources/read", { uri: selectedResource }, connection.era, connection.protocolVersion, connection.sessionId);
    const result = resultOf(exchange);
    if (!result || !Array.isArray(result.contents)) {
      setError(messageForError(exchange) || "The resources/read response must include a contents array.");
    } else {
      const findings = (result.contents as unknown[]).flatMap((content, index) => {
        if (!isObject(content)) return ["$.result.contents[" + index + "] must be an object."];
        if (typeof content.uri !== "string") return ["$.result.contents[" + index + "].uri must be a string."];
        if ((typeof content.text === "string") === (typeof content.blob === "string")) return ["$.result.contents[" + index + "] must include exactly one of text or blob content."];
        return [];
      });
      if (findings.length) {
        exchange.findings = [...exchange.findings, ...findings];
        setExchanges((current) => current.map((item) => item === exchange ? { ...exchange } : item));
      }
      setPreview({ title: "Resource preview · " + selectedResource, body: inertPreview(result.contents) });
    }
    setBusy(false);
  }

  async function getPrompt() {
    if (!connection || !selectedPrompt) return;
    setBusy(true);
    setPreview(null);
    let args: unknown;
    try {
      args = JSON.parse(promptArguments || "{}");
      if (!isObject(args)) throw new Error("Prompt arguments must be a JSON object.");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Prompt arguments are invalid JSON.");
      setBusy(false);
      return;
    }
    const exchange = await sendRpc("prompts/get", { name: selectedPrompt, arguments: args }, connection.era, connection.protocolVersion, connection.sessionId);
    const result = resultOf(exchange);
    if (!result || !Array.isArray(result.messages)) {
      setError(messageForError(exchange) || "The prompts/get response must include a messages array.");
    } else {
      const findings = (result.messages as unknown[]).flatMap((message, index) => {
        if (!isObject(message)) return ["$.result.messages[" + index + "] must be an object."];
        if (message.role !== "user" && message.role !== "assistant") return ["$.result.messages[" + index + "].role must be user or assistant."];
        if (!isObject(message.content) && !Array.isArray(message.content)) return ["$.result.messages[" + index + "].content must be an object or content array."];
        return [];
      });
      if (findings.length) {
        exchange.findings = [...exchange.findings, ...findings];
        setExchanges((current) => current.map((item) => item === exchange ? { ...exchange } : item));
      }
      setPreview({ title: "Prompt preview · " + selectedPrompt, body: inertPreview(result.messages) });
    }
    setBusy(false);
  }

  async function callTool() {
    if (!connection || !selectedTool) return;
    const tool = catalogs.tools.entries.find((entry) => entry.name === selectedTool);
    if (!tool || !isSafeTool(tool)) {
      setError("This tool is not eligible for invocation under the inspector's read-only policy.");
      return;
    }
    let args: unknown;
    try {
      args = JSON.parse(toolArguments || "{}");
      if (!isObject(args)) throw new Error("Tool arguments must be a JSON object.");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Tool arguments are invalid JSON.");
      return;
    }
    setBusy(true);
    setError("");
    const exchange = await sendRpc("tools/call", { name: selectedTool, arguments: args }, connection.era, connection.protocolVersion, connection.sessionId);
    const result = resultOf(exchange);
    if (!result) setError(messageForError(exchange) || "The tool call did not return a result object.");
    else setPreview({ title: "Tool result · " + selectedTool, body: result });
    setBusy(false);
  }

  const latestExchange = exchanges[0];
  const capabilities = connection ? Object.keys(connection.capabilities).filter((key) => isObject(connection.capabilities[key])) : [];
  const safeTool = catalogs.tools.entries.find((tool) => tool.name === selectedTool && isSafeTool(tool));

  return (
    <section className="mx-auto max-w-6xl px-4 py-6 sm:px-6 lg:px-8">
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-emerald-300">Streamable HTTP · JSON-RPC 2.0</p>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight text-white">MCP endpoint inspector</h1>
          <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-300">Inspect modern discovery or legacy initialize, validate server catalogs, and preview resources or prompts. This lab sends JSON-RPC POST requests and reads bounded JSON or SSE responses; it does not open server-initiated GET streams or send DELETE.</p>
        </div>
        {connection && <span className="rounded-full border border-emerald-700 bg-emerald-950/70 px-3 py-1 text-xs font-medium text-emerald-200">Connected · {connection.era} · {connection.protocolVersion}</span>}
      </div>

      <div className="mb-5 grid gap-4 rounded-2xl border border-amber-700/70 bg-amber-950/35 p-4 sm:grid-cols-[auto_1fr]">
        <ShieldAlert className="mt-0.5 h-5 w-5 text-amber-300" aria-hidden="true" />
        <div className="text-sm leading-6 text-amber-100">
          <strong className="font-semibold">Network and tool-call limits.</strong> External requests use public-HTTPS checks, DNS private/reserved-address rejection, redirect blocking, timeouts, and response-size caps. The Worker does not pin its connection to the address checked by DNS, so external endpoint probing is not ready for public release. Remote tool calls are disabled. The same-origin Poppy /mcp endpoint accepts a tool call only when its complete catalog has one matching entry that declares the tool read-only, non-destructive, and non-open-world; those server annotations are unverified and cannot guarantee that a call has no side effects.
        </div>
      </div>

      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(300px,0.75fr)]">
        <div className="space-y-5">
          <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-4 sm:p-5">
            <div className="mb-4 flex items-center gap-2"><Database className="h-4 w-4 text-emerald-300" aria-hidden="true" /><h2 className="text-base font-semibold text-white">Endpoint setup</h2></div>
            <label className="block text-sm font-medium text-slate-200" htmlFor="mcp-endpoint">Streamable HTTP endpoint URL</label>
            <input id="mcp-endpoint" value={endpoint} onChange={(event) => setEndpoint(event.target.value)} placeholder="https://mcp.example.com/mcp" spellCheck={false} autoComplete="url" className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/20" />

            <div className="mt-4 grid gap-3 sm:grid-cols-2">
              <label className="block text-sm font-medium text-slate-200">Lifecycle mode
                <select value={mode} onChange={(event) => setMode(event.target.value as Mode)} className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none">
                  <option value="auto">Automatic · modern probe, then legacy</option>
                  <option value="modern">Modern · 2026-07-28</option>
                  <option value="legacy">Legacy · initialize handshake</option>
                </select>
              </label>
              <label className="block text-sm font-medium text-slate-200">Legacy protocol version
                <select value={legacyVersion} onChange={(event) => setLegacyVersion(event.target.value)} disabled={mode === "modern"} className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none disabled:opacity-50">
                  {LEGACY_VERSIONS.map((version) => <option key={version} value={version}>{version}</option>)}
                </select>
              </label>
            </div>

            <label className="mt-4 block text-sm font-medium text-slate-200" htmlFor="mcp-authorization">Authorization header <span className="font-normal text-slate-500">(optional; forwarded only to this endpoint)</span></label>
            <input id="mcp-authorization" type="password" autoComplete="off" value={authorization} onChange={(event) => setAuthorization(event.target.value)} placeholder="Bearer …" className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-emerald-500 focus:outline-none" />
            <details className="mt-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <summary className="flex cursor-pointer list-none items-center justify-between text-sm font-medium text-slate-300"><span>Additional headers</span><ChevronDown className="h-4 w-4" aria-hidden="true" /></summary>
              <label className="mt-3 block text-xs text-slate-400" htmlFor="mcp-extra-headers">JSON object, values are held in page memory only</label>
              <textarea id="mcp-extra-headers" value={extraHeaders} onChange={(event) => setExtraHeaders(event.target.value)} rows={3} spellCheck={false} className="mt-1.5 w-full resize-y rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-2 font-mono text-xs text-slate-200 focus:border-emerald-500 focus:outline-none" />
            </details>

            <div className="mt-4 flex flex-wrap items-center gap-3">
              <button type="button" disabled={busy} onClick={() => void handleConnect()} className="inline-flex items-center gap-2 rounded-lg bg-emerald-400 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-emerald-300 disabled:cursor-wait disabled:opacity-60">
                {busy ? <LoaderCircle className="h-4 w-4 animate-spin" aria-hidden="true" /> : <RefreshCw className="h-4 w-4" aria-hidden="true" />}
                {busy ? "Inspecting…" : "Connect and inspect"}
              </button>
              <span className="text-xs text-slate-500">No endpoint, token, or session state is stored across reloads.</span>
            </div>
            {isSameOriginMcpEndpoint && <p className="mt-3 text-xs leading-5 text-slate-400">For the same-origin `/mcp` demo, the worker creates an ephemeral signed-out Poppy session for the inspection. It does not grant account scopes. OAuth-protected order tools still require the Poppy sign-in flow.</p>}
          </section>

          {error && <div role="alert" className="flex gap-3 rounded-xl border border-rose-800 bg-rose-950/60 p-4 text-sm text-rose-100"><AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" /><span>{error}</span></div>}

          {connection && (
            <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-4 sm:p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div><p className="text-xs font-semibold uppercase tracking-[0.15em] text-slate-500">Server reported identity</p><h2 className="mt-1 text-lg font-semibold text-white">{displayServerInfo(connection)}</h2></div>
                <span className="rounded-md border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-emerald-200">{connection.protocolVersion}</span>
              </div>
              <div className="mt-4 flex flex-wrap gap-2" aria-label="Advertised capabilities">
                {capabilities.length ? capabilities.map((capability) => <span key={capability} className="rounded-full border border-slate-700 px-2.5 py-1 text-xs text-slate-300">{capability}</span>) : <span className="text-sm text-slate-500">No capabilities advertised.</span>}
              </div>
              {connection.instructions && <p className="mt-4 rounded-lg bg-slate-950/80 p-3 text-sm leading-6 text-slate-300">{connection.instructions}</p>}
              <p className="mt-3 text-xs text-slate-500">Identity and capabilities are self-reported by the endpoint.</p>
            </section>
          )}

          {connection && (
            <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-4 sm:p-5">
              <div className="mb-4 flex items-center justify-between gap-3"><h2 className="text-base font-semibold text-white">Catalogs</h2><span className="text-xs text-slate-500">Loaded only when advertised</span></div>
              <div className="grid gap-4 xl:grid-cols-3">
                {(["tools", "resources", "prompts"] as CatalogKind[]).map((kind) => (
                  <div key={kind} className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                    <div className="flex items-center justify-between"><h3 className="font-medium capitalize text-slate-100">{kind} <span className="text-xs text-slate-500">({catalogs[kind].entries.length})</span></h3><button type="button" disabled={busy || !isObject(connection.capabilities[kind])} onClick={() => void loadCatalog(kind)} className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white disabled:opacity-40" aria-label={"Reload " + kind}><RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /></button></div>
                    {catalogs[kind].error && <p className="mt-2 text-xs leading-5 text-amber-300">{catalogs[kind].error}</p>}
                    {!catalogs[kind].error && catalogs[kind].entries.length === 0 && <p className="mt-2 text-xs text-slate-500">{catalogs[kind].loaded ? "No entries returned." : "Not advertised."}</p>}
                    <ul className="mt-2 max-h-48 space-y-1 overflow-auto">
                      {catalogs[kind].entries.map((entry, index) => {
                        const itemName = stringValue(entry.name || entry.uri) || "Unnamed entry";
                        const selected = kind === "tools" ? selectedTool === itemName : kind === "resources" ? selectedResource === itemName : selectedPrompt === itemName;
                        return <li key={itemName + "-" + index}><button type="button" onClick={() => {
                          if (kind === "tools") setSelectedTool(itemName);
                          if (kind === "resources") setSelectedResource(itemName);
                          if (kind === "prompts") setSelectedPrompt(itemName);
                        }} className={"w-full rounded-md px-2 py-1.5 text-left text-xs " + (selected ? "bg-emerald-950 text-emerald-200" : "text-slate-300 hover:bg-slate-900")}><span className="block truncate font-mono">{itemName}</span><span className="mt-0.5 block truncate text-slate-500">{stringValue(entry.description) || stringValue(entry.mimeType) || ""}</span></button></li>;
                      })}
                    </ul>
                    {catalogs[kind].nextCursor && <button type="button" disabled={busy} onClick={() => void loadCatalog(kind, catalogs[kind].nextCursor)} className="mt-2 text-xs font-medium text-emerald-300 hover:text-emerald-200">Load next page</button>}
                  </div>
                ))}
              </div>
            </section>
          )}

          {connection && (
            <section className="grid gap-4 md:grid-cols-3">
              <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-4">
                <div className="mb-3 flex items-center gap-2"><Wrench className="h-4 w-4 text-emerald-300" aria-hidden="true" /><h2 className="font-semibold text-white">Tool call</h2></div>
                <label className="text-xs text-slate-400" htmlFor="mcp-tool-select">Tool</label>
                <select id="mcp-tool-select" value={selectedTool} onChange={(event) => setSelectedTool(event.target.value)} className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-2 font-mono text-xs text-slate-100"><option value="">Choose a tool</option>{catalogs.tools.entries.map((tool, index) => <option key={stringValue(tool.name) + index} value={stringValue(tool.name)}>{stringValue(tool.name)}</option>)}</select>
                <textarea aria-label="Tool arguments JSON" value={toolArguments} onChange={(event) => setToolArguments(event.target.value)} rows={3} spellCheck={false} className="mt-2 w-full resize-y rounded-lg border border-slate-800 bg-slate-950 px-2 py-2 font-mono text-xs text-slate-200" />
                {selectedTool && <p className="mt-2 text-xs leading-5 text-slate-400">{safeTool ? "Server currently declares this tool read-only and non-destructive. The claim is not verified; invocation is limited to the same-origin /mcp endpoint." : "Invocation blocked: external endpoints and tools without safe read-only annotations cannot be called."}</p>}
                <button type="button" disabled={busy || !safeTool || !isSameOriginMcpEndpoint} onClick={() => void callTool()} className="mt-3 inline-flex items-center gap-2 rounded-lg border border-emerald-800 px-3 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-950 disabled:cursor-not-allowed disabled:opacity-40"><Play className="h-3.5 w-3.5" aria-hidden="true" />Invoke declared read-only tool</button>
              </div>

              <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-4">
                <div className="mb-3 flex items-center gap-2"><Database className="h-4 w-4 text-sky-300" aria-hidden="true" /><h2 className="font-semibold text-white">Resource preview</h2></div>
                <label className="text-xs text-slate-400" htmlFor="mcp-resource-select">Resource URI</label>
                <select id="mcp-resource-select" value={selectedResource} onChange={(event) => setSelectedResource(event.target.value)} className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-2 font-mono text-xs text-slate-100"><option value="">Choose a resource</option>{catalogs.resources.entries.map((resource, index) => <option key={stringValue(resource.uri) + index} value={stringValue(resource.uri)}>{stringValue(resource.uri)}</option>)}</select>
                <button type="button" disabled={busy || !selectedResource} onClick={() => void readResource()} className="mt-3 inline-flex items-center gap-2 rounded-lg border border-sky-800 px-3 py-2 text-xs font-semibold text-sky-200 hover:bg-sky-950 disabled:opacity-40"><FileText className="h-3.5 w-3.5" aria-hidden="true" />Read inert preview</button>
              </div>

              <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-4">
                <div className="mb-3 flex items-center gap-2"><FileText className="h-4 w-4 text-violet-300" aria-hidden="true" /><h2 className="font-semibold text-white">Prompt preview</h2></div>
                <label className="text-xs text-slate-400" htmlFor="mcp-prompt-select">Prompt</label>
                <select id="mcp-prompt-select" value={selectedPrompt} onChange={(event) => setSelectedPrompt(event.target.value)} className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-2 font-mono text-xs text-slate-100"><option value="">Choose a prompt</option>{catalogs.prompts.entries.map((prompt, index) => <option key={stringValue(prompt.name) + index} value={stringValue(prompt.name)}>{stringValue(prompt.name)}</option>)}</select>
                <label className="sr-only" htmlFor="mcp-prompt-arguments">Prompt arguments JSON</label>
                <textarea id="mcp-prompt-arguments" value={promptArguments} onChange={(event) => setPromptArguments(event.target.value)} rows={2} spellCheck={false} className="mt-2 w-full resize-y rounded-lg border border-slate-800 bg-slate-950 px-2 py-2 font-mono text-xs text-slate-200" />
                <button type="button" disabled={busy || !selectedPrompt} onClick={() => void getPrompt()} className="mt-2 inline-flex items-center gap-2 rounded-lg border border-violet-800 px-3 py-2 text-xs font-semibold text-violet-200 hover:bg-violet-950 disabled:opacity-40"><Play className="h-3.5 w-3.5" aria-hidden="true" />Get prompt</button>
              </div>
            </section>
          )}

          {preview && <section className="rounded-2xl border border-slate-700 bg-slate-900/80 p-4"><div className="mb-3 flex items-center justify-between gap-3"><h2 className="font-semibold text-white">{preview.title}</h2><span className="text-xs text-slate-500">Rendered as inert data</span></div><pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-950 p-3 text-xs leading-5 text-slate-200">{pretty(preview.body)}</pre></section>}
        </div>

        <aside className="space-y-5">
          <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-4 sm:p-5">
            <div className="mb-3 flex items-center justify-between gap-3"><h2 className="text-base font-semibold text-white">Latest exchange</h2>{latestExchange && <span className={"rounded-md px-2 py-1 text-xs " + (latestExchange.status >= 200 && latestExchange.status < 300 ? "bg-emerald-950 text-emerald-200" : "bg-rose-950 text-rose-200")}>{latestExchange.status ? "HTTP " + latestExchange.status : "Not sent"}</span>}</div>
            {!latestExchange && <p className="text-sm text-slate-500">Connect to an endpoint to inspect its first exchange.</p>}
            {latestExchange && <>
              {latestExchange.findings.length > 0 && <ul className="mb-3 space-y-1 rounded-lg border border-amber-800/70 bg-amber-950/40 p-3 text-xs leading-5 text-amber-100">{latestExchange.findings.map((finding, index) => <li key={finding + index} className="flex gap-2"><AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300" aria-hidden="true" />{finding}</li>)}</ul>}
              {latestExchange.findings.length === 0 && <p className="mb-3 flex items-center gap-2 text-xs text-emerald-300"><CheckCircle2 className="h-4 w-4" aria-hidden="true" />Response envelope checks passed.</p>}
              {latestExchange.request && <div className="mb-3"><p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Request</p><pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-slate-950 p-3 text-[11px] leading-5 text-slate-300">{pretty({ url: latestExchange.request.url, headers: latestExchange.request.headers, body: latestExchange.request.body })}</pre></div>}
              {latestExchange.safetyCheck && <p className="mb-3 rounded-lg border border-amber-800/70 bg-amber-950/40 p-3 text-xs leading-5 text-amber-100">{latestExchange.safetyCheck.allowed ? "Tool annotation check passed for " : "Tool annotation check blocked "}{latestExchange.safetyCheck.toolName}. Server metadata is unverified.</p>}
              <div><p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Response</p><pre className="mt-1 max-h-[32rem] overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-950 p-3 text-[11px] leading-5 text-slate-300">{latestExchange.rawText || pretty(latestExchange.body || { statusText: latestExchange.statusText, headers: latestExchange.headers })}</pre></div>
            </>}
          </section>

          <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-4">
            <h2 className="text-sm font-semibold text-white">Recent exchanges</h2>
            <ol className="mt-3 space-y-2">
              {exchanges.slice(0, 6).map((exchange, index) => <li key={index} className="flex items-start justify-between gap-3 rounded-lg bg-slate-950/80 px-3 py-2"><span className="min-w-0"><span className="block truncate text-xs font-medium text-slate-200">{stringValue(exchange.request?.body && isObject(exchange.request.body) ? exchange.request.body.method : "Request") || "Request"}</span><span className="block truncate text-[10px] text-slate-500">{exchange.request?.url || exchange.error?.code || ""}</span></span><span className="shrink-0 text-[10px] text-slate-400">{exchange.status ? "HTTP " + exchange.status : "Not sent"}</span></li>)}
              {exchanges.length === 0 && <li className="text-xs text-slate-500">No requests sent yet.</li>}
            </ol>
          </section>
        </aside>
      </div>
    </section>
  );
}
