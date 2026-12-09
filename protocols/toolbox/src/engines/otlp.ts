/**
 * Inspector for the OpenTelemetry payloads that the OTLP exporters send to a
 * collector.
 *
 * The engine decodes the protobuf and the JSON encoding of the trace, metric,
 * and log export requests, summarizes the spans, metrics, and log records,
 * and builds the tree of the spans so that the parent and child relations
 * and the duration of every span are visible.
 */

import protobuf from "protobufjs";
import { finding, InspectionError, type Finding, type InspectionResult } from "./common";
import { OTLP_PROTO_SOURCES } from "../proto/otlp";

const MAX_INPUT = 8 * 1024 * 1024;

export interface OtlpInput {
  /** The OTLP payload as hexadecimal, Base64, or the JSON encoding. */
  payload: string;
}

interface OtlpAttribute {
  key: string;
  value: unknown;
}

interface OtlpSpan {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  kind: string;
  startTime?: string;
  endTime?: string;
  durationMs?: number;
  statusCode: string;
  statusMessage?: string;
  attributes: OtlpAttribute[];
  events: Array<{ name: string; time?: string; attributes: OtlpAttribute[] }>;
  service: string;
  scope: string;
  depth: number;
}

interface OtlpMetricPoint {
  name: string;
  description?: string;
  unit?: string;
  type: string;
  points: Array<{ value: string; timestamp?: string; attributes: OtlpAttribute[] }>;
}

interface OtlpLogRecord {
  timestamp?: string;
  severity?: string;
  body: string;
  traceId?: string;
  spanId?: string;
  attributes: OtlpAttribute[];
}

const SPAN_KINDS: Record<number, string> = {
  0: "unspecified",
  1: "internal",
  2: "server",
  3: "client",
  4: "producer",
  5: "consumer"
};

const STATUS_CODES: Record<number, string> = {
  0: "unset",
  1: "ok",
  2: "error"
};

const SEVERITY_NUMBERS: Record<number, string> = {
  1: "trace",
  2: "trace2",
  3: "trace3",
  4: "trace4",
  5: "debug",
  6: "debug2",
  7: "debug3",
  8: "debug4",
  9: "info",
  10: "info2",
  11: "info3",
  12: "info4",
  13: "warn",
  14: "warn2",
  15: "warn3",
  16: "warn4",
  17: "error",
  18: "error2",
  19: "error3",
  20: "error4",
  21: "fatal",
  22: "fatal2",
  23: "fatal3",
  24: "fatal4"
};

let cachedRoot: protobuf.Root | undefined;

function loadProtoRoot(): protobuf.Root {
  if (cachedRoot) return cachedRoot;
  const root = new protobuf.Root();
  for (const entry of OTLP_PROTO_SOURCES) {
    // The imports are resolved by the order of the sources, so the import
    // statements themselves are not needed.
    const source = entry.source.replace(/^\s*import\s+"[^"]+";\s*$/gmu, "");
    protobuf.parse(source, root, { alternateCommentMode: true });
  }
  cachedRoot = root;
  return root;
}

function decodeHex(value: string): Uint8Array | undefined {
  const cleaned = value.replace(/0x/giu, "").replace(/[\s:,_-]/gu, "");
  if (cleaned.length === 0 || !/^[0-9a-f]*$/iu.test(cleaned) || cleaned.length % 2 !== 0) return undefined;
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(cleaned.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function decodeBase64(value: string): Uint8Array | undefined {
  const cleaned = value.replace(/\s+/gu, "");
  if (!/^[A-Za-z0-9+/=]+$/u.test(cleaned) || cleaned.length % 4 !== 0) return undefined;
  try {
    const binary = atob(cleaned);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  } catch {
    return undefined;
  }
}

function attributeValue(value: unknown): unknown {
  if (!value || typeof value !== "object") return value;
  const record = value as Record<string, unknown>;
  if ("stringValue" in record) return record.stringValue;
  if ("boolValue" in record) return record.boolValue;
  if ("intValue" in record) return record.intValue;
  if ("doubleValue" in record) return record.doubleValue;
  if ("arrayValue" in record) {
    const array = (record.arrayValue as { values?: unknown[] })?.values ?? [];
    return array.map((item) => attributeValue(item));
  }
  if ("kvlistValue" in record) {
    const values = (record.kvlistValue as { values?: unknown[] })?.values ?? [];
    return values.map((item) => {
      const entry = item as { key?: string; value?: unknown };
      return [entry.key ?? "", attributeValue(entry.value)];
    });
  }
  if ("bytesValue" in record) return record.bytesValue;
  return record;
}

function normalizeAttributes(attributes: unknown): OtlpAttribute[] {
  if (!Array.isArray(attributes)) return [];
  return attributes.map((entry) => {
    const record = (entry ?? {}) as Record<string, unknown>;
    return { key: String(record.key ?? ""), value: attributeValue(record.value) };
  });
}

function normalizeUnixNano(value: unknown): string | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  const numeric = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(numeric)) return undefined;
  if (numeric === 0) return undefined;
  return new Date(numeric / 1e6).toISOString();
}

function normalizeSpanId(value: unknown): string {
  if (typeof value === "string") return value;
  if (value instanceof Uint8Array) return Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("");
  if (Array.isArray(value)) return value.map((byte) => Number(byte).toString(16).padStart(2, "0")).join("");
  if (value && typeof value === "object" && "toString" in value) return String(value);
  return "";
}

function resourceAttributes(resource: unknown): OtlpAttribute[] {
  if (!resource || typeof resource !== "object") return [];
  return normalizeAttributes((resource as { attributes?: unknown }).attributes);
}

function serviceNameOf(resource: unknown): string {
  const attributes = resourceAttributes(resource);
  return attributes.find((attribute) => attribute.key === "service.name")?.value ? String(attributes.find((attribute) => attribute.key === "service.name")?.value) : "unknown service";
}

/** Converts the decoded OTLP trace request into the span list. */
function spansFromRequest(request: Record<string, unknown>): OtlpSpan[] {
  const spans: OtlpSpan[] = [];
  const resourceSpans = (request.resourceSpans ?? []) as Array<Record<string, unknown>>;
  for (const resourceSpan of resourceSpans) {
    const resource = resourceSpan.resource;
    const service = serviceNameOf(resource);
    const scopeSpans = (resourceSpan.scopeSpans ?? []) as Array<Record<string, unknown>>;
    for (const scopeSpan of scopeSpans) {
      const scope = scopeSpan.scope as { name?: string; version?: string } | undefined;
      const scopeName = scope?.name ? `${scope.name}${scope.version ? ` ${scope.version}` : ""}` : "";
      const entries = (scopeSpan.spans ?? []) as Array<Record<string, unknown>>;
      for (const entry of entries) {
        const start = normalizeUnixNano(entry.startTimeUnixNano);
        const end = normalizeUnixNano(entry.endTimeUnixNano);
        const status = (entry.status ?? {}) as { code?: number; message?: string };
        spans.push({
          traceId: normalizeSpanId(entry.traceId),
          spanId: normalizeSpanId(entry.spanId),
          ...(normalizeSpanId(entry.parentSpanId) ? { parentSpanId: normalizeSpanId(entry.parentSpanId) } : {}),
          name: String(entry.name ?? ""),
          kind: SPAN_KINDS[Number(entry.kind ?? 0)] ?? "unspecified",
          ...(start ? { startTime: start } : {}),
          ...(end ? { endTime: end } : {}),
          ...(start && end ? { durationMs: Math.round((Date.parse(end) - Date.parse(start)) * 1000) / 1000 } : {}),
          statusCode: STATUS_CODES[Number(status.code ?? 0)] ?? "unset",
          ...(status.message ? { statusMessage: status.message } : {}),
          attributes: normalizeAttributes(entry.attributes),
          events: ((entry.events ?? []) as Array<Record<string, unknown>>).map((event) => ({
            name: String(event.name ?? ""),
            ...(normalizeUnixNano(event.timeUnixNano) ? { time: normalizeUnixNano(event.timeUnixNano) } : {}),
            attributes: normalizeAttributes(event.attributes)
          })),
          service,
          scope: scopeName,
          depth: 0
        });
      }
    }
  }
  assignDepth(spans);
  return spans;
}

/** Assigns the depth of every span in the tree of the trace. */
function assignDepth(spans: OtlpSpan[]): void {
  const byId = new Map(spans.map((span) => [span.spanId, span]));
  const depthOf = (span: OtlpSpan, seen: Set<string>): number => {
    if (!span.parentSpanId) return 0;
    if (seen.has(span.spanId)) return 0;
    seen.add(span.spanId);
    const parent = byId.get(span.parentSpanId);
    if (!parent) return 0;
    return depthOf(parent, seen) + 1;
  };
  for (const span of spans) span.depth = depthOf(span, new Set<string>());
}

function metricsFromRequest(request: Record<string, unknown>): OtlpMetricPoint[] {
  const metrics: OtlpMetricPoint[] = [];
  const resourceMetrics = (request.resourceMetrics ?? []) as Array<Record<string, unknown>>;
  for (const resourceMetric of resourceMetrics) {
    const scopeMetrics = (resourceMetric.scopeMetrics ?? []) as Array<Record<string, unknown>>;
    for (const scopeMetric of scopeMetrics) {
      const entries = (scopeMetric.metrics ?? []) as Array<Record<string, unknown>>;
      for (const entry of entries) {
        const metric: OtlpMetricPoint = {
          name: String(entry.name ?? ""),
          ...(entry.description ? { description: String(entry.description) } : {}),
          ...(entry.unit ? { unit: String(entry.unit) } : {}),
          type: "unknown",
          points: []
        };
        const sum = entry.sum as Record<string, unknown> | undefined;
        const gauge = entry.gauge as Record<string, unknown> | undefined;
        const histogram = entry.histogram as Record<string, unknown> | undefined;
        if (sum) {
          metric.type = `sum (${sum.aggregationTemporality ?? "unknown"})`;
          metric.points = pointsFrom(sum.dataPoints);
        } else if (gauge) {
          metric.type = "gauge";
          metric.points = pointsFrom(gauge.dataPoints);
        } else if (histogram) {
          metric.type = "histogram";
          metric.points = pointsFrom(histogram.dataPoints);
        }
        metrics.push(metric);
      }
    }
  }
  return metrics;
}

function pointsFrom(dataPoints: unknown): OtlpMetricPoint["points"] {
  if (!Array.isArray(dataPoints)) return [];
  return dataPoints.map((entry) => {
    const record = (entry ?? {}) as Record<string, unknown>;
    let value = "unknown";
    if (record.asDouble !== undefined) value = String(record.asDouble);
    else if (record.asInt !== undefined) value = String(record.asInt);
    else if (record.sum !== undefined) value = String(record.sum);
    else if (record.count !== undefined) value = `${record.count} values, sum ${record.sum ?? 0}`;
    else if (record.gauge !== undefined) value = String(record.gauge);
    return {
      value,
      ...(normalizeUnixNano(record.timeUnixNano) ? { timestamp: normalizeUnixNano(record.timeUnixNano) } : {}),
      attributes: normalizeAttributes(record.attributes)
    };
  });
}

function logsFromRequest(request: Record<string, unknown>): OtlpLogRecord[] {
  const records: OtlpLogRecord[] = [];
  const resourceLogs = (request.resourceLogs ?? []) as Array<Record<string, unknown>>;
  for (const resourceLog of resourceLogs) {
    const scopeLogs = (resourceLog.scopeLogs ?? []) as Array<Record<string, unknown>>;
    for (const scopeLog of scopeLogs) {
      const entries = (scopeLog.logRecords ?? []) as Array<Record<string, unknown>>;
      for (const entry of entries) {
        const body = attributeValue(entry.body);
        records.push({
          ...(normalizeUnixNano(entry.timeUnixNano) ? { timestamp: normalizeUnixNano(entry.timeUnixNano) } : {}),
          ...(entry.severityNumber !== undefined
            ? { severity: SEVERITY_NUMBERS[Number(entry.severityNumber)] ?? String(entry.severityNumber) }
            : {}),
          body: typeof body === "string" ? body : JSON.stringify(body),
          ...(normalizeSpanId(entry.traceId) ? { traceId: normalizeSpanId(entry.traceId) } : {}),
          ...(normalizeSpanId(entry.spanId) ? { spanId: normalizeSpanId(entry.spanId) } : {}),
          attributes: normalizeAttributes(entry.attributes)
        });
      }
    }
  }
  return records;
}

function looksLikeJson(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.startsWith("{") || trimmed.startsWith("[");
}

function parseJsonPayload(value: string): unknown {
  try {
    return JSON.parse(value);
  } catch (cause) {
    throw new InspectionError(
      `The payload is not valid JSON: ${cause instanceof Error ? cause.message : "parse error"}`
    );
  }
}

export function inspectOtlp(input: OtlpInput): InspectionResult {
  const raw = (input.payload ?? "").trim();
  if (!raw) throw new InspectionError("Paste an OTLP payload as hexadecimal, Base64, or JSON.");
  if (raw.length > MAX_INPUT) throw new InspectionError("The payload is larger than the 8 MiB safety limit.");

  const findings: Finding[] = [];
  let request: Record<string, unknown>;
  let encoding = "protobuf";

  if (looksLikeJson(raw)) {
    encoding = "JSON";
    const parsed = parseJsonPayload(raw);
    request = (parsed && typeof parsed === "object" ? parsed : {}) as Record<string, unknown>;
  } else {
    const bytes = decodeHex(raw) ?? decodeBase64(raw);
    if (!bytes || bytes.length === 0) {
      throw new InspectionError("The payload is neither hexadecimal, Base64, nor JSON.");
    }
    const root = loadProtoRoot();
    const types = [
      { name: "trace", type: "opentelemetry.proto.collector.trace.v1.ExportTraceServiceRequest" },
      { name: "metrics", type: "opentelemetry.proto.collector.metrics.v1.ExportMetricsServiceRequest" },
      { name: "logs", type: "opentelemetry.proto.collector.logs.v1.ExportLogsServiceRequest" }
    ];
    let decoded: Record<string, unknown> | undefined;
    for (const entry of types) {
      const type = root.lookupType(entry.type);
      try {
        const message = type.decode(bytes);
        const object = type.toObject(message, {
          longs: String,
          bytes: Array,
          defaults: true,
          arrays: true,
          objects: true
        }) as Record<string, unknown>;
        const hasContent = Object.values(object).some((value) => Array.isArray(value) && value.length > 0);
        if (hasContent || decoded === undefined) {
          decoded = object;
          if (hasContent) break;
        }
      } catch {
        // Try the next request type.
      }
    }
    if (!decoded) throw new InspectionError("The payload does not match any OTLP request.");
    request = decoded;
  }

  const spans = spansFromRequest(request);
  const metrics = metricsFromRequest(request);
  const logs = logsFromRequest(request);

  if (spans.length === 0 && metrics.length === 0 && logs.length === 0) {
    findings.push(
      finding("warning", "The payload contains no telemetry", "The request has neither spans, nor metrics, nor log records.", "otlp")
    );
  }

  const errors = spans.filter((span) => span.statusCode === "error");
  if (errors.length > 0) {
    findings.push(
      finding(
        "warning",
        `${errors.length} span${errors.length === 1 ? "" : "s"} report an error`,
        errors.map((span) => `${span.name}: ${span.statusMessage ?? "no message"}`).join("; "),
        "otlp"
      )
    );
  }
  const orphaned = spans.filter((span) => span.parentSpanId && !spans.some((other) => other.spanId === span.parentSpanId));
  if (orphaned.length > 0) {
    findings.push(
      finding(
        "info",
        `${orphaned.length} span${orphaned.length === 1 ? "" : "s"} reference a parent outside the payload`,
        "The parent span belongs to another batch of the same trace.",
        "otlp"
      )
    );
  }
  const services = [...new Set(spans.map((span) => span.service))];
  const traces = [...new Set(spans.map((span) => span.traceId))];
  if (traces.length > 1) {
    findings.push(
      finding("info", `The payload contains ${traces.length} traces`, "The spans of every trace are listed below.", "otlp")
    );
  }

  const waterfall = spans
    .slice()
    .sort((left, right) => {
      if (left.traceId !== right.traceId) return left.traceId.localeCompare(right.traceId);
      if (left.depth !== right.depth) return left.depth - right.depth;
      return (left.startTime ?? "").localeCompare(right.startTime ?? "");
    })
    .map((span) => ({
      depth: span.depth,
      name: span.name,
      kind: span.kind,
      service: span.service,
      spanId: span.spanId,
      parentSpanId: span.parentSpanId ?? "",
      startTime: span.startTime ?? "",
      durationMs: span.durationMs ?? 0,
      status: span.statusCode,
      attributes: span.attributes
    }));

  return {
    summary: {
      encoding,
      spans: spans.length,
      metrics: metrics.length,
      logRecords: logs.length,
      services: services.join(", "),
      traces: traces.length,
      errors: errors.length
    },
    findings,
    data: { spans: waterfall, metrics, logs }
  };
}
