/**
 * The OpenTelemetry protocol definitions.
 *
 * The files are the proto definitions of the OpenTelemetry protocol
 * (Apache License 2.0), taken from the opentelemetry-proto repository. They
 * are bundled as text so that the toolbox can decode the OTLP payloads in the
 * browser without a network request.
 */

import common from "./opentelemetry/proto/common/v1/common.proto?raw";
import resource from "./opentelemetry/proto/resource/v1/resource.proto?raw";
import trace from "./opentelemetry/proto/trace/v1/trace.proto?raw";
import metrics from "./opentelemetry/proto/metrics/v1/metrics.proto?raw";
import logs from "./opentelemetry/proto/logs/v1/logs.proto?raw";
import traceService from "./opentelemetry/proto/collector/trace/v1/trace_service.proto?raw";
import metricsService from "./opentelemetry/proto/collector/metrics/v1/metrics_service.proto?raw";
import logsService from "./opentelemetry/proto/collector/logs/v1/logs_service.proto?raw";

/** The proto sources in the order in which they have to be parsed. */
export const OTLP_PROTO_SOURCES: Array<{ name: string; source: string }> = [
  { name: "opentelemetry/proto/common/v1/common.proto", source: common },
  { name: "opentelemetry/proto/resource/v1/resource.proto", source: resource },
  { name: "opentelemetry/proto/trace/v1/trace.proto", source: trace },
  { name: "opentelemetry/proto/metrics/v1/metrics.proto", source: metrics },
  { name: "opentelemetry/proto/logs/v1/logs.proto", source: logs },
  { name: "opentelemetry/proto/collector/trace/v1/trace_service.proto", source: traceService },
  { name: "opentelemetry/proto/collector/metrics/v1/metrics_service.proto", source: metricsService },
  { name: "opentelemetry/proto/collector/logs/v1/logs_service.proto", source: logsService }
];
