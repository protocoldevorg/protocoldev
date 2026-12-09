# OpenTelemetry fixtures

`trace-request.hex` is the body of an OTLP trace export request. It was
produced with the OpenTelemetry JavaScript packages (Apache License 2.0): the
serializer of `@opentelemetry/otlp-transformer` writes the same protobuf
payload that an OTLP exporter sends to a collector.

The payload contains three spans of one trace:

| Span | Kind | Duration | Parent |
| --- | --- | --- | --- |
| `GET /api/protocols` | server | 360 ms | none |
| `postgres.query` | client | 240 ms | `eee19b7ec3c1b174` |
| `cache.get` | client | 15 ms | `eee19b7ec3c1b174` |

The root span carries the status `error` with the message `upstream timeout`,
and the resource attributes of the service `protocoldev-api` version `2.4.1`.

## Regenerating the fixture

```sh
npm install @opentelemetry/otlp-transformer@0.302.0
node gen_otlp.cjs
```

The script writes the payload as hexadecimal into `trace-request.hex`.

## Expected results

| Fixture | Expected result |
| --- | --- |
| `trace-request.hex` | Three spans of the trace `5b8efff798038103d269b633813fc60c`, the service `protocoldev-api`, one span with the status `error`, and the span tree with the root span at the depth 0 and its two children at the depth 1. |
