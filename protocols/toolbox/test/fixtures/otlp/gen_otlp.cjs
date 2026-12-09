"use strict";

/**
 * Generates the OTLP trace fixture of the toolbox with the OpenTelemetry
 * JavaScript packages (Apache License 2.0). The serializer of
 * @opentelemetry/otlp-transformer writes the same protobuf payload that an
 * OTLP exporter sends to a collector.
 *
 *     npm install @opentelemetry/otlp-transformer@0.302.0
 *     node gen_otlp.cjs
 */

const fs = require("node:fs");
const path = require("node:path");
const { ProtobufTraceSerializer } = require("@opentelemetry/otlp-transformer");

const TRACE_ID = "5b8efff798038103d269b633813fc60c";
const ROOT_SPAN_ID = "eee19b7ec3c1b174";
const CHILD_SPAN_ID = "a2fb4a1d1a96d312";
const OTHER_SPAN_ID = "b1c2d3e4f5061728";

const resource = {
  attributes: {
    "service.name": "protocoldev-api",
    "service.version": "2.4.1",
    "deployment.environment": "production",
    "host.name": "api-7f9c8d"
  },
  schemaUrl: "https://opentelemetry.io/schemas/1.30.0"
};

const scope = { name: "protocoldev.toolbox", version: "1.0.0" };

function spanContext(traceId, spanId) {
  return () => ({ traceId, spanId, traceFlags: 1, isRemote: false });
}

const start = [1770000000, 120000000];
const spans = [
  {
    name: "GET /api/protocols",
    kind: 1,
    spanContext: spanContext(TRACE_ID, ROOT_SPAN_ID),
    parentSpanContext: undefined,
    startTime: start,
    endTime: [1770000000, 480000000],
    attributes: {
      "http.request.method": "GET",
      "url.path": "/api/protocols",
      "http.response.status_code": 200,
      "user_agent.original": "Mozilla/5.0"
    },
    events: [],
    links: [],
    status: { code: 2, message: "upstream timeout" },
    resource,
    instrumentationScope: scope
  },
  {
    name: "postgres.query",
    kind: 2,
    spanContext: spanContext(TRACE_ID, CHILD_SPAN_ID),
    parentSpanContext: { spanId: ROOT_SPAN_ID, traceId: TRACE_ID, traceFlags: 1, isRemote: false },
    startTime: [1770000000, 150000000],
    endTime: [1770000000, 390000000],
    attributes: {
      "db.system.name": "postgresql",
      "db.query.text": "SELECT id, title FROM protocols WHERE status = $1",
      "db.operation.name": "SELECT"
    },
    events: [],
    links: [],
    status: { code: 0 },
    resource,
    instrumentationScope: scope
  },
  {
    name: "cache.get",
    kind: 2,
    spanContext: spanContext(TRACE_ID, OTHER_SPAN_ID),
    parentSpanContext: { spanId: ROOT_SPAN_ID, traceId: TRACE_ID, traceFlags: 1, isRemote: false },
    startTime: [1770000000, 160000000],
    endTime: [1770000000, 175000000],
    attributes: { "cache.system": "redis", "cache.hit": false },
    events: [],
    links: [],
    status: { code: 0 },
    resource,
    instrumentationScope: scope
  }
];

const buffer = ProtobufTraceSerializer.serializeRequest(spans);
fs.writeFileSync(path.join(__dirname, "trace-request.hex"), `${buffer.toString("hex")}\n`);
console.log(`trace-request.hex: ${buffer.length} bytes, ${spans.length} spans`);
