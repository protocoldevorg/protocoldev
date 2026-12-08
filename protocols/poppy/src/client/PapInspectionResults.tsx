import { asRecord, openApiOperations, text, type McpInspection, type Trace } from "./pap-inspection";

export type Inspection =
  | { kind: "openapi"; trace: Trace[]; value?: unknown; error?: string }
  | { kind: "mcp"; trace: Trace[]; value?: McpInspection; error?: string };

export function RawJson({ label, value }: { label: string; value: unknown }) {
  let display;
  try { display = JSON.stringify(value, null, 2); }
  catch { display = "The document is too deeply nested to format."; }
  return <details className="pap-raw"><summary>{label}</summary><pre className="pd-json">{display}</pre></details>;
}

function TransportTrace({ entries }: { entries: Trace[] }) {
  if (!entries.length) return null;
  return <ol className="pap-transport-trace" aria-label="HTTP exchange">
    {entries.map(({ method, operation, url, status }) => <li key={operation ?? url}>
      <code>{method} {url}</code>{operation && <> · <code>{operation}</code></>}{status !== undefined && <> · HTTP {status}</>}
    </li>)}
  </ol>;
}

function OpenApiResult({ value }: { value: unknown }) {
  const document = asRecord(value);
  const info = asRecord(document?.info);
  const operations = openApiOperations(value);
  const version = text(document?.openapi) || text(document?.swagger);
  return <>
    <h3>OpenAPI operations</h3>
    {text(info?.title) && <p className="pap-catalog-summary"><strong>{text(info?.title)}</strong>{version && <> · OpenAPI {version}</>}</p>}
    {operations.length ? <ul className="pap-wire-list">
      {operations.map(({ path, method, operation, parameters }) => {
        const summary = text(operation.summary) || text(operation.operationId);
        const description = text(operation.description);
        return <li key={method + path}>
          <details>
            <summary><span className="pap-method">{method}</span> <code>{path}</code>{summary && <span className="pap-wire-summary">{summary}</span>}</summary>
            {description && <p>{description}</p>}
            {text(operation.operationId) && <p>Operation ID <code>{text(operation.operationId)}</code></p>}
            {parameters.length > 0 && <RawJson label="Parameters" value={parameters} />}
            {operation.requestBody !== undefined && <RawJson label="Request body" value={operation.requestBody} />}
            {operation.responses !== undefined && <RawJson label="Responses" value={operation.responses} />}
            <RawJson label="Operation JSON" value={operation} />
          </details>
        </li>;
      })}
    </ul> : <p className="pap-note">{version ? "This document declares no HTTP operations in paths." : "The response does not identify an OpenAPI or Swagger document."}</p>}
    <RawJson label="OpenAPI document JSON" value={value} />
  </>;
}

function McpResult({ value }: { value: McpInspection }) {
  const result = asRecord(value.initialize?.result);
  const server = asRecord(result?.serverInfo);
  const listed = asRecord(value.tools?.result);
  const tools = Array.isArray(listed?.tools) ? listed.tools.map(asRecord).filter(tool => tool && text(tool.name)) : [];
  return <>
    <h3>MCP server and tools</h3>
    <p className="pap-catalog-summary">{text(server?.name) && <strong>{text(server?.name)}</strong>} · MCP {text(result?.protocolVersion)}</p>
    {text(result?.instructions) && <p>{text(result?.instructions)}</p>}
    {"catalogError" in value && value.catalogError && <p className="pap-alert" role="alert">{value.catalogError}</p>}
    {tools.length > 0 && <ul className="pap-wire-list">
      {tools.map((tool, index) => <li key={text(tool?.name) + index}>
        <details>
          <summary><code>{text(tool?.name)}</code>{text(tool?.title) && <span className="pap-wire-summary">{text(tool?.title)}</span>}</summary>
          {text(tool?.description) && <p>{text(tool?.description)}</p>}
          {tool?.inputSchema !== undefined && <RawJson label="Input schema" value={tool.inputSchema} />}
          {tool?.outputSchema !== undefined && <RawJson label="Output schema" value={tool.outputSchema} />}
          <RawJson label="Tool JSON" value={tool} />
        </details>
      </li>)}
    </ul>}
    {listed && !tools.length && <p className="pap-note">The server returned an empty tool list.</p>}
    {!listed && !("catalogError" in value) && <p className="pap-note">The server did not advertise a tool catalog.</p>}
    {text(listed?.nextCursor) && <p className="pap-note">The response includes a cursor for additional tools.</p>}
    <RawJson label="MCP initialization JSON" value={value.initialize} />
    {value.tools && <RawJson label="MCP tool catalog JSON" value={value.tools} />}
  </>;
}

export function InspectionResult({ result }: { result: Inspection }) {
  return <section className="pap-endpoint-result" aria-label={result.kind === "openapi" ? "OpenAPI result" : "MCP result"}>
    <TransportTrace entries={result.trace} />
    {result.error && <p className="pap-alert" role="alert">{result.error}</p>}
    {result.kind === "openapi" && result.value !== undefined && <OpenApiResult value={result.value} />}
    {result.kind === "mcp" && result.value && <McpResult value={result.value} />}
  </section>;
}
