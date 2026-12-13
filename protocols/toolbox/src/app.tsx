import { useEffect, useMemo, useState } from "react";
import { errorMessage, stableJson, type InspectionResult } from "./engines/common";
import { basePath, indexPath, toolIdFromLocation, toolPath } from "./router";
import { toolById, tools, type ToolDefinition, type ToolField } from "./tools";

function initialValues(tool: ToolDefinition): Record<string, string> {
  return Object.fromEntries(tool.fields.map((field) => [field.name, field.defaultValue ?? ""]));
}

function Field({ field, value, values, onChange }: { field: ToolField; value: string; values: Record<string, string>; onChange: (value: string) => void }) {
  if (field.visibleWhen) {
    const current = values[field.visibleWhen.field] ?? "";
    if (!field.visibleWhen.equals.includes(current)) return null;
  }
  if (field.kind === "select") {
    return <label className="pd-field">
      <span className="pd-field-label">{field.label}</span>
      <select className="pd-select" value={value} onChange={(event) => onChange(event.target.value)}>
        {field.options?.map((option) => <option value={option.value} key={option.value}>{option.label}</option>)}
      </select>
      {field.hint && <small>{field.hint}</small>}
    </label>;
  }
  if (field.kind === "file") {
    return <label className="pd-field">
      <span className="pd-field-label">{field.label}</span>
      <input className="pd-input" type="file" onChange={async (event) => {
        const file = event.target.files?.[0];
        if (!file) {
          onChange("");
          return;
        }
        // The file is read in the browser and passed on as Base64.
        const bytes = new Uint8Array(await file.arrayBuffer());
        let binary = "";
        const chunk = 0x8000;
        for (let index = 0; index < bytes.length; index += chunk) {
          binary += String.fromCharCode(...bytes.subarray(index, index + chunk));
        }
        onChange(btoa(binary));
      }} />
      {value && <small>{value.length} Base64 characters loaded</small>}
      {field.hint && <small>{field.hint}</small>}
    </label>;
  }
  if (field.kind === "textarea") {
    return <label className="pd-field">
      <span className="pd-field-label">{field.label}</span>
      <textarea className="pd-textarea" rows={field.rows ?? 8} value={value} placeholder={field.placeholder} spellCheck={false} onChange={(event) => onChange(event.target.value)} />
      {field.hint && <small>{field.hint}</small>}
    </label>;
  }
  return <label className="pd-field">
    <span className="pd-field-label">{field.label}</span>
    <input className="pd-input" type={field.kind === "number" ? "number" : "text"} value={value} placeholder={field.placeholder} onChange={(event) => onChange(event.target.value)} />
    {field.hint && <small>{field.hint}</small>}
  </label>;
}

function Summary({ summary }: { summary: Record<string, unknown> }) {
  const entries = Object.entries(summary).filter(([, value]) => value !== undefined);
  if (!entries.length) return null;
  return <details className="pd-json-wrap" open>
    <summary className="pd-json-label">Inspection summary</summary>
    <dl>
      {entries.map(([key, value]) => <div key={key}>
        <dt><strong>{key.replace(/([A-Z])/g, " $1")}</strong></dt>
        <dd><code style={{ display: "inline-block", maxWidth: "100%", whiteSpace: "pre-wrap", overflowWrap: "anywhere", wordBreak: "break-word" }}>{typeof value === "string" ? value : JSON.stringify(value)}</code></dd>
      </div>)}
    </dl>
  </details>;
}

function Result({ result }: { result: InspectionResult }) {
  const [copied, setCopied] = useState(false);
  const json = stableJson({ summary: result.summary, findings: result.findings, data: result.data });
  async function copy() {
    await navigator.clipboard.writeText(json);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1_500);
  }
  return <>
    <Summary summary={result.summary} />
    {result.findings.length > 0 && <section aria-labelledby="findings-title">
      <h3 id="findings-title" className="pd-panel-title">Findings</h3>
      <ul>
        {result.findings.map((item, index) => <li key={`${item.title}-${index}`}>
          <span className={`pd-pill ${item.severity === "error" ? "pd-pill-bad" : item.severity === "warning" ? "pd-pill-bad" : item.severity === "ok" ? "pd-pill-ok" : "pd-pill"}`}>{item.severity}</span>
          <strong>{item.title}</strong>
          <p>{item.detail}</p>
          {item.path && <code>{item.path}</code>}
        </li>)}
      </ul>
    </section>}
    <section aria-labelledby="decoded-title">
      <div className="pd-page-head" style={{ alignItems: "center" }}>
        <h3 id="decoded-title" className="pd-panel-title" style={{ margin: 0 }}>Inspection JSON</h3>
        <button className="pd-button pd-button-secondary" type="button" onClick={copy}>{copied ? "Copied" : "Copy JSON"}</button>
      </div>
      <pre className="pd-json" style={{ maxWidth: "100%", overflowX: "auto", whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{json}</pre>
    </section>
  </>;
}

function setMeta(name: string, content: string) {
  let tag = document.querySelector<HTMLMetaElement>(`meta[name="${name}"]`);
  if (!tag) {
    tag = document.createElement("meta");
    tag.setAttribute("name", name);
    document.head.appendChild(tag);
  }
  tag.setAttribute("content", content);
}

function setCanonical(href: string) {
  let link = document.querySelector<HTMLLinkElement>('link[rel="canonical"]');
  if (!link) {
    link = document.createElement("link");
    link.setAttribute("rel", "canonical");
    document.head.appendChild(link);
  }
  link.setAttribute("href", href);
}

/**
 * The Toolbox landing page. The tools themselves are found with the search
 * box in the shared header, so this page only explains what the Toolbox is.
 */
function ToolIndex() {
  return <main className="pd-page" style={{ width: "min(1080px, calc(100% - 30px))", margin: "0 auto" }}>
    <header className="pd-page-head">
      <div className="pd-page-head-text">
        <p className="pd-eyebrow">CLIENT-SIDE PROTOCOL INSPECTION</p>
        <h1 className="pd-page-title">Protocol Toolbox</h1>
        <p className="pd-page-lede">{tools.length} private, browser-based tools for inspecting protocol messages, schemas, certificates, policies, streams, and schedules. Every tool has its own page and nothing is ever uploaded.</p>
      </div>
      <nav className="pd-spec-links pd-spec-links-top" aria-label="Specification">
        <span className="pd-spec-links-label">Tools</span>
        <span className="pd-pill">{tools.length}</span>
      </nav>
    </header>

    <div className="pd-notice"><strong>Find a tool with the search box in the header.</strong> Search for a protocol, a file type, or a message name and the matching tool opens on its own page. The MCP endpoint tool is the only tool that reaches the network, and only after you ask it to.</div>
  </main>;
}

export function App() {
  const [toolId, setToolId] = useState<string | null>(() => toolIdFromLocation());
  const tool = toolId ? toolById.get(toolId) ?? null : null;
  // The inputs are kept per tool so switching tools never clears the values of
  // the tool that is open.
  const [valuesByTool, setValuesByTool] = useState<Record<string, Record<string, string>>>({});
  const values = tool ? valuesByTool[tool.id] ?? initialValues(tool) : {};
  const [result, setResult] = useState<InspectionResult | null>(null);
  const [status, setStatus] = useState<{ kind: "info" | "success" | "error"; text: string } | null>(null);
  const [running, setRunning] = useState(false);

  const base = useMemo(() => basePath(), []);

  useEffect(() => {
    const onPopState = () => setToolId(toolIdFromLocation());
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    if (!tool) {
      document.title = "Protocol Toolbox · ProtocolDev";
      setMeta("description", "Private, browser-based protocol inspection tools from ProtocolDev.");
      setCanonical(`${window.location.origin}${indexPath(base)}`);
      return;
    }
    document.title = `${tool.label} · Protocol Toolbox · ProtocolDev`;
    setMeta("description", tool.description);
    setCanonical(`${window.location.origin}${toolPath(tool.id, base)}`);
    setResult(null);
    setStatus(null);
  }, [tool, base]);

  function navigate(id: string | null) {
    const target = id ? toolPath(id, base) : indexPath(base);
    window.history.pushState({ tool: id }, "", target);
    setToolId(id);
    window.scrollTo({ top: 0 });
  }

  async function run() {
    if (!tool) return;
    setRunning(true);
    setStatus(null);
    try {
      const next = await tool.run(values);
      setResult(next);
      const errors = next.findings.filter((item) => item.severity === "error").length;
      const warnings = next.findings.filter((item) => item.severity === "warning").length;
      setStatus({ kind: errors ? "error" : "success", text: `Inspection complete: ${errors} error(s), ${warnings} warning(s).` });
    } catch (cause) {
      setResult(null);
      setStatus({ kind: "error", text: errorMessage(cause) });
    } finally {
      setRunning(false);
    }
  }

  if (!tool) return <ToolIndex />;

  return <main className="pd-page" style={{ width: "min(1080px, calc(100% - 30px))", margin: "0 auto" }}>
    <header className="pd-page-head">
      <div className="pd-page-head-text">
        <p className="pd-eyebrow">PROTOCOL TOOLBOX</p>
        <h1 className="pd-page-title">{tool.label}</h1>
        <p className="pd-page-lede">{tool.description}</p>
        <p className="pd-tool-back"><a href={indexPath(base)} onClick={(event) => {
          if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
          event.preventDefault();
          navigate(null);
        }}>← Protocol Toolbox</a></p>
      </div>
      <nav className="pd-spec-links pd-spec-links-top" aria-label="Specification">
        <span className="pd-spec-links-label">Spec</span>
        <a href={tool.spec.url} target="_blank" rel="noreferrer">{tool.spec.label} <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a>
      </nav>
    </header>

    <div className="pd-notice"><strong>Private by default.</strong> This tool runs locally in your browser. Nothing is logged or saved. All {tools.length} toolbox tools run locally in this page; only the MCP endpoint tool reaches the network, and only after you ask it to.</div>

    <section className="pd-panel" aria-labelledby="input-title">
      <h2 id="input-title" className="pd-panel-title">Input</h2>
      {tool.fields.map((field) => <Field key={field.name} field={field} value={values[field.name] ?? ""} values={values} onChange={(value) => setValuesByTool((current) => ({
        ...current,
        [tool.id]: { ...(current[tool.id] ?? initialValues(tool)), [field.name]: value }
      }))} />)}
      <button className="pd-button pd-button-primary" type="button" onClick={run} disabled={running}>{running ? "Inspecting…" : tool.id === "mcp" && (values.endpoint ?? "").trim() ? "Inspect endpoint" : "Run inspection"}</button>
    </section>

    {status && <div className="pd-notice" role={status.kind === "error" ? "alert" : "status"}>{status.text}</div>}

    {result && <section className="pd-panel" aria-labelledby="result-title">
      <h2 id="result-title" className="pd-panel-title">Result</h2>
      <Result result={result} />
    </section>}
  </main>;
}
