export type JsonObject = Record<string, unknown>;
export const A2A_SPEC_RELEASE = "1.0.1";
export const A2A_WIRE_VERSION = "1.0";

export interface AgentInterface {
  url?: string;
  protocolBinding?: string;
  protocolVersion?: string;
  tenant?: string;
}

export interface AgentCard extends JsonObject {
  name?: string;
  description?: string;
  url?: string;
  version?: string;
  supportedInterfaces?: AgentInterface[];
  capabilities?: JsonObject;
  skills?: Array<JsonObject>;
  securitySchemes?: JsonObject;
  security?: unknown;
  defaultInputModes?: string[];
  defaultOutputModes?: string[];
  signatures?: unknown;
}

export const METHOD_GUIDE: Record<string, string> = {
  SendMessage: "Params: tenant, message, configuration, metadata. Configuration options: acceptedOutputModes, taskPushNotificationConfig, historyLength, returnImmediately. Response contains exactly one of task or message.",
  SendStreamingMessage: "Params: tenant, message, configuration, metadata. Receives task, status, artifact, or message events over SSE. returnImmediately does not affect streaming.",
  GetTask: "Params: id (required), historyLength, tenant. Retrieves the task and optional recent history.",
  ListTasks: "Params: contextId, status (TASK_STATE_*), pageSize (1–100), pageToken, historyLength, statusTimestampAfter (ISO 8601), includeArtifacts, tenant.",
  CancelTask: "Params: id (required), tenant, metadata. Requests cancellation of a task.",
  SubscribeToTask: "Params: id (required), tenant. Opens an SSE stream for updates to an existing task.",
  CreateTaskPushNotificationConfig: "Params: taskId, config, tenant. Uses a callback receiver you operate and secure; do not use the sample URL without replacing it.",
  GetTaskPushNotificationConfig: "Params: taskId, id, tenant. Retrieves one registered push configuration.",
  ListTaskPushNotificationConfigs: "Params: taskId, pageSize, pageToken, tenant. Lists registered configurations.",
  DeleteTaskPushNotificationConfig: "Params: taskId, id, tenant. Deletes a registered configuration.",
  GetExtendedAgentCard: "Params: tenant. Fetches an authenticated extended Agent Card when the agent advertises that capability.",
};

export const A2A_METHODS = Object.keys(METHOD_GUIDE);

export function discoveryUrl(input: string): string {
  const url = new URL(input.trim());
  if (url.username || url.password) throw new Error("Remove username and password from the Agent Card URL; use the authentication controls where required.");
  if (url.protocol !== "https:" && !isLoopback(url.hostname)) throw new Error("Use HTTPS for Agent Card discovery. HTTP is allowed only for localhost development.");
  if (url.pathname.endsWith("/.well-known/agent-card.json")) return url.toString();
  if (url.pathname.endsWith("/")) url.pathname += ".well-known/agent-card.json";
  else url.pathname += "/.well-known/agent-card.json";
  url.search = "";
  url.hash = "";
  return url.toString();
}

export function validateAgentCard(value: unknown): { card: AgentCard | null; findings: string[] } {
  const findings: string[] = [];
  if (!isObject(value)) return { card: null, findings: ["Agent Card must be a JSON object."] };
  const card = value as AgentCard;
  if (typeof card.name !== "string" || !card.name.trim()) findings.push("Required field `name` is missing or empty.");
  if (typeof card.description !== "string") findings.push("Required field `description` is missing or not a string.");
  if (typeof card.version !== "string" || !card.version.trim()) findings.push("Required field `version` is missing or empty.");
  if (!Array.isArray(card.supportedInterfaces) || card.supportedInterfaces.length === 0) {
    findings.push("`supportedInterfaces` must contain at least one advertised interface.");
  } else {
    card.supportedInterfaces.forEach((item, index) => {
      if (!isObject(item)) findings.push(`supportedInterfaces[${index}] must be an object.`);
      else {
        if (typeof item.url !== "string" || !item.url.trim()) findings.push(`supportedInterfaces[${index}].url is required.`);
        if (typeof item.protocolBinding !== "string" || !item.protocolBinding.trim()) findings.push(`supportedInterfaces[${index}].protocolBinding is required.`);
        if (typeof item.protocolVersion !== "string" || !item.protocolVersion.trim()) findings.push(`supportedInterfaces[${index}].protocolVersion is required.`);
      }
    });
  }
  if (!isObject(card.capabilities)) findings.push("`capabilities` must be an object.");
  if (!Array.isArray(card.skills)) findings.push("`skills` must be an array.");
  else card.skills.forEach((skill, index) => { if (!isObject(skill)) findings.push(`skills[${index}] must be an object.`); });
  if (!Array.isArray(card.defaultInputModes) || !card.defaultInputModes.every((item) => typeof item === "string")) findings.push("`defaultInputModes` must be an array of media types.");
  if (!Array.isArray(card.defaultOutputModes) || !card.defaultOutputModes.every((item) => typeof item === "string")) findings.push("`defaultOutputModes` must be an array of media types.");
  return { card, findings };
}

export function advertisedBrowserInterfaces(card: AgentCard): AgentInterface[] {
  return (card.supportedInterfaces ?? []).filter((item): item is AgentInterface => isObject(item) && typeof item.protocolBinding === "string" && /jsonrpc|http\+json/i.test(item.protocolBinding));
}

export function interfaceBinding(item: AgentInterface | undefined): "JSONRPC" | "HTTP+JSON" | null {
  if (/jsonrpc/i.test(item?.protocolBinding ?? "")) return "JSONRPC";
  if (/http\+json/i.test(item?.protocolBinding ?? "")) return "HTTP+JSON";
  return null;
}

export function buildRequest(method: string, params: JsonObject, id: string | number): string {
  return JSON.stringify({ jsonrpc: "2.0", id, method, params }, null, 2);
}

function randomId(prefix: string): string {
  const cryptoApi = globalThis.crypto;
  if (cryptoApi && typeof cryptoApi.randomUUID === "function") return cryptoApi.randomUUID();
  return `${prefix}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

export function requestTemplate(method: string, id = randomId("request"), binding: "JSONRPC" | "HTTP+JSON" = "JSONRPC"): string {
  const makeId = () => randomId("message");
  const message = {
    messageId: makeId(),
    role: "ROLE_USER",
    parts: [{ text: "Replace this text with your request." }],
  };
  const templates: Record<string, JsonObject> = {
    SendMessage: { message },
    SendStreamingMessage: { message },
    GetTask: { id: "task-id", historyLength: 10 },
    ListTasks: { pageSize: 20, includeArtifacts: true },
    CancelTask: { id: "task-id" },
    SubscribeToTask: { id: "task-id" },
    CreateTaskPushNotificationConfig: { taskId: "task-id", config: { url: "https://your-receiver.example/a2a", authentication: { scheme: "Bearer", credentials: "" } } },
    GetTaskPushNotificationConfig: { taskId: "task-id", id: "config-id" },
    ListTaskPushNotificationConfigs: { taskId: "task-id", pageSize: 20 },
    DeleteTaskPushNotificationConfig: { taskId: "task-id", id: "config-id" },
    GetExtendedAgentCard: {},
  };
  return binding === "JSONRPC" ? buildRequest(method, templates[method] ?? {}, id) : JSON.stringify(templates[method] ?? {}, null, 2);
}

export interface HttpJsonCall {
  url: string;
  method: "GET" | "POST" | "DELETE";
  body?: string;
}

export function buildHttpJsonCall(endpoint: string, method: string, params: JsonObject): HttpJsonCall {
  const base = new URL(endpoint);
  if (base.username || base.password) throw new Error("Remove username and password from the endpoint URL.");
  const id = typeof params.id === "string" ? params.id : "";
  const taskId = typeof params.taskId === "string" ? params.taskId : "";
  const pathId = (value: string, label: string) => {
    if (!value) throw new Error(`${label} is required for ${method}.`);
    return encodeURIComponent(value);
  };
  const configsPath = (task: string) => `/tasks/${pathId(task, "taskId")}/pushNotificationConfigs`;
  let path: string;
  let verb: HttpJsonCall["method"];
  let body: unknown;
  let query: Record<string, unknown> = {};
  switch (method) {
    case "SendMessage": path = "/message:send"; verb = "POST"; body = params; break;
    case "SendStreamingMessage": path = "/message:stream"; verb = "POST"; body = params; break;
    case "GetTask": path = `/tasks/${pathId(id, "id")}`; verb = "GET"; query = omit(params, ["id"]); break;
    case "ListTasks": path = "/tasks"; verb = "GET"; query = params; break;
    case "CancelTask": path = `/tasks/${pathId(id, "id")}:cancel`; verb = "POST"; body = omit(params, ["id"]); break;
    case "SubscribeToTask": path = `/tasks/${pathId(id, "id")}:subscribe`; verb = "POST"; body = omit(params, ["id"]); break;
    case "CreateTaskPushNotificationConfig": {
      path = configsPath(taskId); verb = "POST";
      body = isObject(params.config) ? { ...params.config, ...(typeof params.tenant === "string" ? { tenant: params.tenant } : {}) } : omit(params, ["taskId"]);
      break;
    }
    case "GetTaskPushNotificationConfig": path = `${configsPath(taskId)}/${pathId(id, "id")}`; verb = "GET"; query = omit(params, ["taskId", "id"]); break;
    case "ListTaskPushNotificationConfigs": path = configsPath(taskId); verb = "GET"; query = omit(params, ["taskId"]); break;
    case "DeleteTaskPushNotificationConfig": path = `${configsPath(taskId)}/${pathId(id, "id")}`; verb = "DELETE"; query = omit(params, ["taskId", "id"]); break;
    case "GetExtendedAgentCard": path = "/extendedAgentCard"; verb = "GET"; query = params; break;
    default: throw new Error(`The HTTP+JSON binding does not define a route for ${method}.`);
  }
  base.pathname = `${base.pathname.replace(/\/+$/u, "")}${path}`;
  base.search = "";
  base.hash = "";
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || typeof value === "object") throw new Error(`${key} cannot be represented as an HTTP+JSON query parameter.`);
    base.searchParams.append(key, String(value));
  }
  return { url: base.toString(), method: verb, ...(body === undefined ? {} : { body: JSON.stringify(body, null, 2) }) };
}

function omit(object: JsonObject, keys: string[]): JsonObject {
  return Object.fromEntries(Object.entries(object).filter(([key]) => !keys.includes(key)));
}

export function applyTaskToRequestParams(method: string, params: JsonObject, task: JsonObject): JsonObject {
  const id = typeof task.id === "string" ? task.id : "";
  if (!id) throw new Error("The selected task has no task ID.");
  if (method === "SendMessage" || method === "SendStreamingMessage") {
    const message = isObject(params.message) ? params.message : { messageId: randomId("message"), role: "ROLE_USER", parts: [{ text: "Replace this text with your request." }] };
    return { ...params, message: { ...message, taskId: id, ...(typeof task.contextId === "string" ? { contextId: task.contextId } : {}) } };
  }
  if (method === "ListTasks") return typeof task.contextId === "string" ? { ...params, contextId: task.contextId } : params;
  if (/^(Create|Get|List|Delete)TaskPushNotificationConfig/u.test(method)) return { ...params, taskId: id };
  return { ...params, id };
}

export interface SseRecord {
  event?: string;
  id?: string;
  retry?: number;
  data: string;
  raw: string;
}

export function parseSseBlock(block: string): SseRecord | null {
  let event: string | undefined;
  let id: string | undefined;
  let retry: number | undefined;
  const data: string[] = [];
  for (const line of block.split(/\r?\n/)) {
    if (!line || line.startsWith(":")) continue;
    const colon = line.indexOf(":");
    const field = colon < 0 ? line : line.slice(0, colon);
    const value = colon < 0 ? "" : line.slice(colon + 1).replace(/^ /, "");
    if (field === "data") data.push(value);
    else if (field === "event") event = value;
    else if (field === "id" && !value.includes("\0")) id = value;
    else if (field === "retry" && /^\d+$/.test(value)) retry = Number(value);
  }
  if (data.length === 0) return null;
  return { ...(event ? { event } : {}), ...(id ? { id } : {}), ...(retry !== undefined ? { retry } : {}), data: data.join("\n"), raw: block };
}

export function redactHeaders(headers: Headers): Record<string, string> {
  const result: Record<string, string> = {};
  headers.forEach((value, key) => {
    result[key] = /authorization|cookie|token|secret|credential|api.?key/i.test(key) ? "[redacted]" : value;
  });
  return result;
}

export function extractTasks(value: unknown): JsonObject[] {
  const out: JsonObject[] = [];
  const visit = (item: unknown) => {
    if (!isObject(item)) return;
    if (typeof item.id === "string" && isObject(item.status) && typeof item.status.state === "string") out.push(item);
    if (isObject(item.task)) visit(item.task);
    if (Array.isArray(item.tasks)) item.tasks.forEach(visit);
    if (isObject(item.result)) visit(item.result);
    for (const key of ["statusUpdate", "artifactUpdate"]) if (isObject(item[key])) visit(item[key]);
  };
  visit(value);
  return out;
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isLoopback(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}
