import { useMemo, useState, type FormEvent } from "react";
import { BookOpen } from "lucide-react";
import { validatePoppyJson } from "@shared/schemas";
import { InspectionResult, RawJson, type Inspection } from "./PapInspectionResults";
import { MAX_INSPECTION_BYTES, asRecord, discoveryEndpoints, endpointUrl, readJson, readMcp, text, type EndpointKind, type Trace } from "./pap-inspection";
import "./pap.css";

const tabs = [
  { id: "discover", label: "Discover" },
  { id: "validate", label: "Validate" },
  { id: "endpoints", label: "Test endpoints" },
  { id: "builder", label: "Manifest" },
] as const;
type Tab = (typeof tabs)[number]["id"];
const blankManifest = {
  protocol_version: "1.0",
  organization: { name: "", domain: "" },
  apis: [{ type: "openapi", url: "", description: "" }],
};

function Validation({ report }: { report?: ReturnType<typeof validatePoppyJson> }) {
  if (!report) return null;
  return <div className={`pap-validation ${report.valid ? "is-valid" : "is-invalid"}`}>
    <strong>{report.valid ? "Manifest passes the current checks." : "Manifest has validation findings."}</strong>
    {report.issues.length > 0 && <ul>{report.issues.map((item, index) =>
      <li key={`${item.code}-${index}`}><code>{item.path}</code> {item.message}</li>)}</ul>}
  </div>;
}

export function App() {
  const [tab, setTab] = useState<Tab>("discover");
  const [origin, setOrigin] = useState("https://poppy.protocoldev.org");
  const [manifest, setManifest] = useState<Record<string, unknown> | null>(null);
  const [rawManifest, setRawManifest] = useState("");
  const [trace, setTrace] = useState<Trace>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [pending, setPending] = useState<EndpointKind>();
  const [results, setResults] = useState<Partial<Record<EndpointKind, Inspection>>>({});
  const [mcpEndpoint, setMcpEndpoint] = useState("");
  const [openApiEndpoint, setOpenApiEndpoint] = useState("");
  const [openApiDraft, setOpenApiDraft] = useState("");
  const [showOpenApiPaste, setShowOpenApiPaste] = useState(false);
  const [manifestDraft, setManifestDraft] = useState(JSON.stringify(blankManifest, null, 2));
  const [builderReport, setBuilderReport] = useState<ReturnType<typeof validatePoppyJson>>();

  const rawValidation = useMemo(() => {
    if (!rawManifest.trim()) return undefined;
    try {
      const source = endpointUrl(trace?.url ?? origin);
      return validatePoppyJson(JSON.parse(rawManifest), { expectedHost: source.host, allowHttpLoopback: source.protocol === "http:" });
    } catch {
      return { valid: false, issues: [{ level: "error" as const, code: "json.parse", path: "$", message: "Check that the manifest is valid JSON and the service origin is a valid URL." }] };
    }
  }, [rawManifest, origin, trace]);

  async function inspectEndpoint(kind: EndpointKind, target: string) {
    setPending(kind);
    const entries: Trace[] = [];
    function onTrace(entry: Trace) {
      if (entry.status === undefined) entries.push(entry);
      else entries[entries.length - 1] = entry;
      setResults(current => ({ ...current, [kind]: { kind, trace: [...entries] } }));
    }
    try {
      const url = endpointUrl(target);
      if (kind === "openapi") {
        const value = await readJson(url, onTrace);
        setResults(current => ({ ...current, openapi: { kind, trace: entries, value } }));
      } else {
        const value = await readMcp(url, onTrace);
        setResults(current => ({ ...current, mcp: { kind, trace: entries, value } }));
      }
    } catch (cause) {
      const message = cause instanceof TypeError
        ? "The browser could not read the endpoint. Check HTTPS and whether the server allows this origin through CORS."
        : cause instanceof Error ? cause.message : "The endpoint could not be read.";
      setResults(current => ({ ...current, [kind]: { kind, trace: entries, error: message } }));
    } finally {
      setPending(undefined);
    }
  }

  async function discover(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setManifest(null);
    setRawManifest("");
    setTrace(undefined);
    setResults({});
    setOpenApiEndpoint("");
    setMcpEndpoint("");
    try {
      const url = endpointUrl(origin);
      if (url.search) throw new Error("Enter the service origin without a query string.");
      url.pathname = "/.well-known/poppy.json";
      const value = await readJson(url, setTrace);
      setRawManifest(JSON.stringify(value, null, 2));
      const doc = asRecord(value);
      if (!doc) throw new Error("The response is not a JSON object.");
      setManifest(doc);
      const declarations = discoveryEndpoints(doc);
      const openapi = declarations.filter(endpoint => endpoint.type === "openapi");
      const sameOrigin = openapi.find(endpoint => URL.canParse(endpoint.url) && new URL(endpoint.url).origin === url.origin);
      const mcp = declarations.find(endpoint => endpoint.type === "mcp");
      setOpenApiEndpoint((sameOrigin ?? openapi[0])?.url ?? "");
      setMcpEndpoint(mcp?.url ?? "");
      // Other documents and MCP handshakes require an explicit click.
      if (sameOrigin) await inspectEndpoint("openapi", sameOrigin.url);
    } catch (cause) {
      setError(cause instanceof TypeError
        ? "The browser could not read this service. Check its URL and whether the manifest allows this origin through CORS."
        : cause instanceof Error ? cause.message : "Discovery failed.");
    } finally {
      setBusy(false);
    }
  }

  function inspectPastedOpenApi(event: FormEvent) {
    event.preventDefault();
    let result: Inspection;
    try {
      if (new TextEncoder().encode(openApiDraft).byteLength > MAX_INSPECTION_BYTES) throw new Error("The document exceeds the 256 KiB inspection limit.");
      result = { kind: "openapi", trace: [], value: JSON.parse(openApiDraft) };
    } catch (cause) {
      result = { kind: "openapi", trace: [], error: cause instanceof SyntaxError ? "Enter a valid OpenAPI JSON document." : cause instanceof Error ? cause.message : "The document could not be read." };
    }
    setResults(current => ({ ...current, openapi: result }));
  }

  function validateBuilder(event: FormEvent) {
    event.preventDefault();
    try {
      setBuilderReport(validatePoppyJson(JSON.parse(manifestDraft), { allowHttpLoopback: ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname) }));
    } catch {
      setBuilderReport({ valid: false, issues: [{ level: "error", code: "json.parse", path: "$", message: "Enter a valid JSON document." }] });
    }
  }

  function downloadManifest() {
    const blob = new Blob([manifestDraft], { type: "application/json" });
    const href = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = href;
    anchor.download = "poppy.json";
    anchor.click();
    URL.revokeObjectURL(href);
  }

  const endpointResults = (["openapi", "mcp"] as const).map(kind => {
    const result = results[kind];
    return result ? <InspectionResult key={kind} result={result} /> : null;
  });
  const declarations = manifest ? discoveryEndpoints(manifest) : [];
  const organization = asRecord(manifest?.organization);

  return <div className="pap-shell">
    <header className="pd-global-header">
      <div className="pd-global-header-inner">
        <div className="pd-workbench-identity">
          <a className="pd-platform-home" href="https://protocoldev.org/" aria-label="ProtocolDev platform home"><span className="pd-wordmark">protocol<span className="pd-wordmark-slash">/</span>dev</span></a>
          
        </div>
        <nav className="pd-global-header-nav" aria-label="Platform navigation"><a className="pd-global-header-link" href="https://protocoldev.org/#protocols">Protocols</a><a className="pd-global-header-link" href="https://protocoldev.org/discussions/">Discussions</a></nav>
      </div>
    </header>
    <main className="pap-main">
      <section className="pap-heading" aria-labelledby="pap-title">
        <p className="pap-kicker">Personal Agent Protocol</p>
        <h1 id="pap-title">Inspect a real PAP service.</h1>
        <p>Discover what a site publishes, read its API operations and MCP tools, and validate its manifest.</p>
        <nav className="pd-spec-links" aria-label="Specifications">
          <span className="pd-spec-links-label">Specs</span>
          <a href="https://personalagentprotocol.org/docs/1.0/spec" target="_blank" rel="noreferrer">PAP 1.0 specification <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a>
        </nav>
      </section>
      <nav className="pap-tabs" aria-label="Poppy Lab tools">
        {tabs.map(({ id, label }) => <button key={id} type="button" aria-pressed={tab === id} onClick={() => setTab(id)}>{label}</button>)}
      </nav>

      {tab === "discover" && <section className="pap-card pd-silk-panel" aria-labelledby="pap-discover-heading">
        <h2 id="pap-discover-heading">Discover a service</h2>
        <form className="pap-form" onSubmit={discover}>
          <label htmlFor="pap-origin">Service origin</label>
          <div className="pap-input-row">
            <input id="pap-origin" type="url" value={origin} onChange={event => setOrigin(event.target.value)} placeholder="https://service.example" required />
            <button className="pap-primary" type="submit" disabled={busy || Boolean(pending)}>{busy ? "Reading…" : "Read poppy.json"}</button>
          </div>
        </form>
        <p className="pap-note">Reads <code>/.well-known/poppy.json</code> and the first same-origin OpenAPI document. Remote services must allow browser CORS.</p>
        {trace && <p className="pap-trace">GET <code>{trace.url}</code>{trace.status !== undefined && <> · HTTP {trace.status}</>}</p>}
        {error && <p className="pap-alert" role="alert">{error}</p>}
        {manifest && <div className="pap-result">
          <div className="pap-result-title">
            <div>
              {text(manifest.protocol_version) && <p className="pap-version">PAP {text(manifest.protocol_version)}</p>}
              <h3>{text(organization?.name) || new URL(trace?.url ?? origin).hostname}</h3>
              {text(organization?.domain) && <p>{text(organization?.domain)}</p>}
            </div>
            <a href={trace?.url} target="_blank" rel="noreferrer">Open published manifest ↗</a>
          </div>
          {rawValidation && !rawValidation.valid && <p className="pap-alert">The published manifest has validation findings. <button type="button" className="pap-text-button" onClick={() => setTab("validate")}>Review findings</button></p>}
          {declarations.length > 0 && <ul className="pap-capabilities">
            {declarations.map(({ type, url, role, description }) => <li key={type + url}>
              <div>
                <strong>{type === "openapi" ? "OpenAPI" : type.toUpperCase()} <span className="pap-note">· {role}</span></strong>
                {description && <p>{description}</p>}
                <code>{url}</code>
              </div>
              {(type === "openapi" || type === "mcp") && <button type="button" disabled={busy || Boolean(pending)} onClick={() => {
                if (type === "openapi") setOpenApiEndpoint(url);
                else setMcpEndpoint(url);
                void inspectEndpoint(type, url);
              }}>{type === "openapi" ? "Read operations" : "List MCP tools"}</button>}
            </li>)}
          </ul>}
          {results.openapi?.error && <button type="button" onClick={() => { setShowOpenApiPaste(true); setTab("endpoints"); }}>Paste OpenAPI JSON</button>}
          {endpointResults}
          <RawJson label="Manifest JSON" value={manifest} />
        </div>}
      </section>}

      {tab === "validate" && <section className="pap-card" aria-labelledby="pap-validate-heading">
        <h2 id="pap-validate-heading">Validate a manifest</h2>
        <p className="pap-note">Paste the JSON published at <code>/.well-known/poppy.json</code>. Validation runs in this tab.</p>
        <textarea className="pap-code-input" aria-label="Poppy manifest JSON" value={rawManifest} onChange={event => setRawManifest(event.target.value)} placeholder="Paste a Poppy manifest" spellCheck={false} />
        <Validation report={rawValidation} />
      </section>}

      {tab === "endpoints" && <section className="pap-card" aria-labelledby="pap-endpoints-heading">
        <h2 id="pap-endpoints-heading">Test published endpoints</h2>
        <p className="pap-note">Read an OpenAPI document or initialize a Streamable HTTP MCP server and list its advertised tools.</p>
        <label htmlFor="pap-openapi">OpenAPI document URL</label>
        <div className="pap-input-row">
          <input id="pap-openapi" type="url" value={openApiEndpoint} onChange={event => setOpenApiEndpoint(event.target.value)} placeholder="https://service.example/openapi.json" />
          <button type="button" onClick={() => inspectEndpoint("openapi", openApiEndpoint)} disabled={busy || Boolean(pending) || !openApiEndpoint}>Read document</button>
        </div>
        <details className="pap-raw" open={showOpenApiPaste}
          onToggle={event => setShowOpenApiPaste(event.currentTarget.open)}>
          <summary>Paste OpenAPI JSON</summary>
          <form onSubmit={inspectPastedOpenApi}>
            <label htmlFor="pap-openapi-draft">OpenAPI JSON</label>
            <textarea id="pap-openapi-draft" className="pap-code-input" value={openApiDraft} required
              onChange={event => setOpenApiDraft(event.target.value)} spellCheck={false} />
            <button type="submit" disabled={busy || Boolean(pending)}>Inspect pasted document</button>
          </form>
        </details>
        <label htmlFor="pap-mcp">MCP Streamable HTTP endpoint</label>
        <div className="pap-input-row">
          <input id="pap-mcp" type="url" value={mcpEndpoint} onChange={event => setMcpEndpoint(event.target.value)} placeholder="https://service.example/mcp" />
          <button type="button" onClick={() => inspectEndpoint("mcp", mcpEndpoint)} disabled={busy || Boolean(pending) || !mcpEndpoint}>List MCP tools</button>
        </div>
        {endpointResults}
      </section>}

      {tab === "builder" && <section className="pap-card" aria-labelledby="pap-builder-heading">
        <h2 id="pap-builder-heading">Build a manifest</h2>
        <p className="pap-note">Describe the service you operate, validate the JSON, and download your manifest.</p>
        <form onSubmit={validateBuilder}>
          <textarea className="pap-code-input pap-builder" aria-label="Poppy manifest editor" value={manifestDraft} onChange={event => setManifestDraft(event.target.value)} spellCheck={false} />
          <div className="pap-actions">
            <button className="pap-primary" type="submit">Validate manifest</button>
            <button type="button" onClick={downloadManifest}>Download poppy.json</button>
          </div>
        </form>
        <Validation report={builderReport} />
      </section>}
    </main>
    <footer className="pap-footer"><a href="https://personalagentprotocol.org/docs/1.0/spec" target="_blank" rel="noreferrer">PAP 1.0 specification <BookOpen aria-hidden="true" /></a></footer>

      <footer className="site-footer">
        <div className="footer-inner">
          <a className="wordmark footer-wordmark" href="https://protocoldev.org/"><span>protocol</span><span className="wordmark-slash">/</span><span>dev</span></a>
          <p>Open workbenches and reference implementations for developers working on protocols.</p>
        </div>
      </footer>
  </div>;
}

export default App;
