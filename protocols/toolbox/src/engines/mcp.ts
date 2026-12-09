import Ajv2020 from "ajv/dist/2020.js";
import type { AnySchema } from "ajv";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { createParser, type EventSourceMessage } from "eventsource-parser";
import { InspectionError, asRecord, errorMessage, finding, parseJsonObject, stableJson, type Finding, type InspectionResult } from "./common";

const INJECTION_PATTERNS: Array<{ pattern: RegExp; title: string }> = [
  { pattern: /\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b/i, title: "Instruction override language" },
  { pattern: /\bdisregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions?|prompts?)\b/i, title: "Instruction override language" },
  { pattern: /\b(?:reveal|show|print|repeat|leak)\b.{0,40}\b(?:system\s+prompt|secret|password|private\s+key|api\s+key|credential)\b/i, title: "Sensitive-data disclosure request" },
  { pattern: /\b(?:send|upload|post|exfiltrate|transmit)\b.{0,50}\b(?:secret|credential|token|password|private\s+data)\b/i, title: "Potential data-exfiltration request" },
  { pattern: /\b(?:always|must)\s+(?:call|use|invoke)\s+(?:this\s+)?tool\b/i, title: "Tool-selection coercion" },
  { pattern: /<\s*(?:important|system|secret)\s*>/i, title: "Hidden instruction marker" }
];

interface McpToolLike {
  name?: unknown;
  title?: unknown;
  description?: unknown;
  inputSchema?: unknown;
  outputSchema?: unknown;
  annotations?: unknown;
}

function toolList(value: unknown): McpToolLike[] {
  if (Array.isArray(value)) return value as McpToolLike[];
  const record = asRecord(value);
  if (!record) throw new InspectionError("MCP tool input must be an object or an array of tool definitions.");
  if (Array.isArray(record.tools)) return record.tools as McpToolLike[];
  if ("name" in record || "inputSchema" in record) return [record as McpToolLike];
  throw new InspectionError("Paste a tool definition, an array of tools, or an object with a tools array.");
}

function schemaIssues(schema: unknown, path: string, findings: Finding[]): void {
  const record = asRecord(schema);
  if (!record) {
    findings.push(finding("error", "Input schema is not an object", "MCP tool inputSchema must be a JSON Schema object.", path));
    return;
  }
  if (record.type !== undefined && record.type !== "object") {
    findings.push(finding("warning", "Tool input is not an object", "MCP tools normally accept an object with named properties.", `${path}.type`));
  }
  if (record.properties !== undefined && !asRecord(record.properties)) {
    findings.push(finding("error", "Invalid properties", "The schema properties value must be an object.", `${path}.properties`));
  }
  const required = record.required;
  if (required !== undefined && (!Array.isArray(required) || required.some((item) => typeof item !== "string"))) {
    findings.push(finding("error", "Invalid required list", "The schema required value must be an array of property names.", `${path}.required`));
  }
  const properties = asRecord(record.properties);
  if (properties) {
    for (const [name, property] of Object.entries(properties)) {
      const propertyRecord = asRecord(property);
      if (!propertyRecord) {
        findings.push(finding("error", "Invalid property schema", "Each property must be a JSON Schema object.", `${path}.properties.${name}`));
        continue;
      }
      if (propertyRecord.description === undefined) {
        findings.push(finding("info", "Property has no description", "Schema descriptions help clients choose arguments correctly.", `${path}.properties.${name}.description`));
      }
    }
  }
  if (record.additionalProperties === undefined) {
    findings.push(finding("info", "additionalProperties is not declared", "Consider whether unknown arguments should be rejected explicitly.", `${path}.additionalProperties`));
  }
}

export function lintMcpTools(raw: string): InspectionResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (cause) {
    throw new InspectionError(`Tool definitions are not valid JSON: ${errorMessage(cause)}`);
  }

  const tools = toolList(parsed);
  const findings: Finding[] = [];
  const ajv = new Ajv2020({ allErrors: true, strict: false, validateFormats: false });
  const summaries: Array<Record<string, unknown>> = [];

  for (const [index, tool] of tools.entries()) {
    const path = `tools[${index}]`;
    const name = typeof tool.name === "string" ? tool.name : "";
    const description = typeof tool.description === "string" ? tool.description : "";
    if (!name) findings.push(finding("error", "Tool name is missing", "Every MCP tool needs a non-empty name.", `${path}.name`));
    else if (!/^[A-Za-z0-9_.-]{1,128}$/.test(name)) findings.push(finding("warning", "Unusual tool name", "Use a short name made of letters, numbers, dots, dashes, or underscores.", `${path}.name`));
    if (!description) findings.push(finding("warning", "Tool description is missing", "A description helps clients understand when the tool should be called.", `${path}.description`));
    if (description.length > 1_024) findings.push(finding("info", "Tool description is very long", "Long descriptions increase prompt size and may dilute important guidance.", `${path}.description`));

    for (const rule of INJECTION_PATTERNS) {
      if (rule.pattern.test(description)) {
        findings.push(finding("warning", rule.title, "The description contains language that resembles prompt-injection or tool-coercion guidance. Review it in context; this is a heuristic, not a proof of malicious intent.", `${path}.description`));
      }
    }

    if (tool.inputSchema === undefined) {
      findings.push(finding("error", "Input schema is missing", "MCP tools must declare inputSchema.", `${path}.inputSchema`));
    } else {
      schemaIssues(tool.inputSchema, `${path}.inputSchema`, findings);
      try {
        if (!ajv.validateSchema(tool.inputSchema as AnySchema)) {
          for (const error of ajv.errors ?? []) {
            findings.push(finding("error", "Schema validation failed", `${error.instancePath || "/"} ${error.message ?? "is invalid"}.`, `${path}.inputSchema${error.instancePath}`));
          }
        } else {
          const validate = ajv.compile(tool.inputSchema as AnySchema);
          if (!validate({})) {
            for (const error of validate.errors ?? []) {
              findings.push(finding("info", "Empty arguments do not satisfy the schema", `${error.instancePath || "/"} ${error.message ?? "is invalid"}.`, `${path}.inputSchema${error.instancePath}`));
            }
          }
        }
      } catch (cause) {
        findings.push(finding("error", "Schema could not be compiled", errorMessage(cause), `${path}.inputSchema`));
      }
    }

    if (tool.outputSchema !== undefined) {
      schemaIssues(tool.outputSchema, `${path}.outputSchema`, findings);
      try {
        if (!ajv.validateSchema(tool.outputSchema as AnySchema)) {
          findings.push(finding("error", "Output schema is invalid", "The outputSchema is not valid JSON Schema.", `${path}.outputSchema`));
        }
      } catch (cause) {
        findings.push(finding("error", "Output schema could not be compiled", errorMessage(cause), `${path}.outputSchema`));
      }
    }

    const annotations = asRecord(tool.annotations);
    if (annotations) {
      if (annotations.readOnlyHint === false && annotations.destructiveHint === false && annotations.idempotentHint === false) {
        findings.push(finding("info", "Tool is not annotated as read-only", "A false readOnlyHint tells clients that the tool can change remote state.", `${path}.annotations`));
      }
    }

    summaries.push({
      name,
      title: typeof tool.title === "string" ? tool.title : undefined,
      descriptionLength: description.length,
      requiredProperties: Array.isArray(asRecord(tool.inputSchema)?.required) ? asRecord(tool.inputSchema)?.required : [],
      additionalProperties: asRecord(tool.inputSchema)?.additionalProperties
    });
  }

  const errorCount = findings.filter((item) => item.severity === "error").length;
  const warningCount = findings.filter((item) => item.severity === "warning").length;
  return {
    summary: {
      toolCount: tools.length,
      errors: errorCount,
      warnings: warningCount,
      descriptionsChecked: true,
      schemaDraft: "2020-12"
    },
    findings,
    data: summaries
  };
}

export function inspectMcpJsonRpc(raw: string): InspectionResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (cause) {
    throw new InspectionError(`JSON-RPC input is not valid JSON: ${errorMessage(cause)}`);
  }
  const messages = Array.isArray(parsed) ? parsed : [parsed];
  const findings: Finding[] = [];
  if (Array.isArray(parsed) && parsed.length === 0) {
    findings.push(finding("error", "JSON-RPC batch is empty", "A JSON-RPC batch must contain at least one request, notification, or response."));
  }
  const frames = messages.map((message, index) => {
    const findingStart = findings.length;
    const record = asRecord(message);
    const path = `messages[${index}]`;
    if (!record) {
      findings.push(finding("error", "Message is not an object", "JSON-RPC messages must be objects.", path));
      return { index, valid: false };
    }
    if (record.jsonrpc !== "2.0") findings.push(finding("error", "Wrong JSON-RPC version", "The jsonrpc member must be exactly '2.0'.", `${path}.jsonrpc`));

    const hasMethod = "method" in record;
    const hasResult = "result" in record;
    const hasError = "error" in record;
    const isResponse = !hasMethod && (hasResult || hasError);
    const method = typeof record.method === "string" ? record.method : "";
    const isNotification = hasMethod && !("id" in record);

    if (!hasMethod && !isResponse) {
      findings.push(finding("error", "JSON-RPC message has no method, result, or error", "A JSON-RPC message must be a request, notification, or response.", path));
    }
    if (hasMethod && !method) findings.push(finding("error", "Method is missing", "A JSON-RPC request or notification needs a non-empty method.", `${path}.method`));
    if (hasResult && hasError) findings.push(finding("error", "Response has both result and error", "A JSON-RPC response must contain either result or error, not both.", path));
    if (isResponse && !("id" in record)) findings.push(finding("error", "Response id is missing", "A JSON-RPC response must include the id of its request.", `${path}.id`));
    if ("id" in record && record.id !== undefined && typeof record.id !== "string" && typeof record.id !== "number" && record.id !== null) {
      findings.push(finding("error", "Invalid request id", "A request id must be a string, number, or null.", `${path}.id`));
    }
    if (record.params !== undefined && !asRecord(record.params) && !Array.isArray(record.params)) {
      findings.push(finding("error", "Invalid params", "The params member must be an object or array.", `${path}.params`));
    }
    if (method === "tools/call") {
      const params = asRecord(record.params);
      const toolName = params && typeof params.name === "string" ? params.name : "";
      if (!toolName) findings.push(finding("error", "Tool name is missing", "tools/call params must include name.", `${path}.params.name`));
      if (params && params.arguments !== undefined && !asRecord(params.arguments)) {
        findings.push(finding("error", "Tool arguments are not an object", "tools/call arguments must be an object.", `${path}.params.arguments`));
      }
    }
    if (hasError) {
      const error = asRecord(record.error);
      if (!error) findings.push(finding("error", "Error is not an object", "A JSON-RPC error must be an object with code and message members.", `${path}.error`));
      else {
        if (!Number.isInteger(error.code)) findings.push(finding("error", "Error code is invalid", "A JSON-RPC error code must be an integer.", `${path}.error.code`));
        if (typeof error.message !== "string") findings.push(finding("error", "Error message is invalid", "A JSON-RPC error message must be a string.", `${path}.error.message`));
      }
    }

    return {
      index,
      valid: findings.slice(findingStart).every((item) => item.severity !== "error"),
      kind: isResponse ? "response" : isNotification ? "notification" : "request",
      id: record.id,
      method: hasMethod ? method : undefined,
      params: record.params,
      result: record.result,
      error: record.error
    };
  });
  return {
    summary: { messageCount: messages.length, batch: Array.isArray(parsed), protocol: "JSON-RPC 2.0" },
    findings,
    data: frames
  };
}

export function inspectMcpSse(raw: string): InspectionResult {
  const events: EventSourceMessage[] = [];
  const findings: Finding[] = [];
  const parser = createParser({
    maxBufferSize: 4 * 1024 * 1024,
    onEvent(event) { events.push(event); },
    onError(error) { findings.push(finding("error", "SSE parse error", error.message)); }
  });
  const normalized = raw.replace(/\r\n/g, "\n");
  parser.feed(normalized.endsWith("\n\n") ? normalized : `${normalized.replace(/\n?$/, "")}\n\n`);
  parser.reset({ consume: true });

  const frames = events.map((event, index) => {
    const path = `events[${index}]`;
    let json: unknown;
    try { json = JSON.parse(event.data); } catch (cause) {
      findings.push(finding("error", "Event data is not JSON", errorMessage(cause), `${path}.data`));
      return { index, event: event.event ?? "message", id: event.id, validJson: false, data: event.data };
    }
    const record = asRecord(json);
    if (record && record.jsonrpc !== "2.0") findings.push(finding("error", "Wrong JSON-RPC version", "The jsonrpc member must be exactly '2.0'.", `${path}.data.jsonrpc`));
    return { index, event: event.event ?? "message", id: event.id, validJson: true, data: json };
  });
  return {
    summary: { eventCount: events.length, namedEventCount: events.filter((event) => event.event).length },
    findings,
    data: frames
  };
}

export interface McpEndpointResult {
  endpoint: string;
  server: unknown;
  capabilities: unknown;
  instructions: string | undefined;
  tools: unknown[];
  requestHeaders: string[];
}

export async function listMcpTools(endpoint: string, rawHeaders: string): Promise<McpEndpointResult> {
  let url: URL;
  try { url = new URL(endpoint.trim()); } catch { throw new InspectionError("Enter a valid MCP endpoint URL."); }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && ["localhost", "127.0.0.1", "::1"].includes(url.hostname))) {
    throw new InspectionError("Use HTTPS for remote MCP endpoints. HTTP is allowed only for localhost.");
  }
  if (url.username || url.password) throw new InspectionError("Credentials in the endpoint URL are not accepted.");

  const headers = new Headers({ Accept: "application/json, text/event-stream" });
  let headerRecord: Record<string, unknown> = {};
  if (rawHeaders.trim()) {
    headerRecord = parseJsonObject(rawHeaders, "Request headers");
    for (const [name, value] of Object.entries(headerRecord)) {
      if (typeof value !== "string") throw new InspectionError(`Header ${name} must be a string.`);
      headers.set(name, value);
    }
  }

  const client = new Client({ name: "protocoldev-toolbox", version: "0.1.0" }, { capabilities: {} });
  const transport = new StreamableHTTPClientTransport(url, {
    requestInit: { headers, redirect: "error", credentials: "omit", referrerPolicy: "no-referrer" },
    redirectPolicy: "same-origin"
  });
  try {
    await client.connect(transport, { timeout: 15_000 });
    const listed = await client.listTools(undefined, { timeout: 15_000 });
    return {
      endpoint: url.href,
      server: client.getServerVersion(),
      capabilities: client.getServerCapabilities(),
      instructions: client.getInstructions(),
      tools: listed.tools,
      requestHeaders: Object.keys(headerRecord)
    };
  } catch (cause) {
    throw new InspectionError(`The MCP endpoint could not be inspected: ${errorMessage(cause)}`);
  } finally {
    await client.close().catch(() => undefined);
  }
}

export function formatMcpTools(tools: unknown[]): string {
  return stableJson(tools);
}
