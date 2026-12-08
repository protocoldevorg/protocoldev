import { useMemo, useRef, useState, type FormEvent } from "react";
import {
  A2A_METHODS,
  A2A_SPEC_RELEASE,
  A2A_WIRE_VERSION,
  METHOD_GUIDE,
  applyTaskToRequestParams,
  advertisedBrowserInterfaces,
  buildHttpJsonCall,
  discoveryUrl,
  extractTasks,
  interfaceBinding,
  parseSseBlock,
  redactHeaders,
  requestTemplate,
  validateAgentCard,
  type AgentCard,
  type AgentInterface,
  type JsonObject,
} from "./protocol/workbench";

type Trace = { id: number; kind: "request" | "response" | "event" | "error"; title: string; detail: string; raw: string };
type TaskSnapshot = JsonObject & { id: string; status: JsonObject & { state: string }; artifacts?: JsonObject[] };
const SPEC = `https://a2a-protocol.org/v${A2A_SPEC_RELEASE}/specification/`;

function pretty(value: unknown, replacer?: (key: string, value: unknown) => unknown): string {
  return replacer ? JSON.stringify(value, (key, item) => replacer(key, item), 2) : JSON.stringify(value, null, 2);
}
function redactText(raw: string): string {
  try {
    return pretty(JSON.parse(raw), (key: string, value: unknown) => /authorization|credential|secret|token|password|api.?key|private.?key/i.test(key) ? "[redacted]" : value);
  } catch {
    return raw
      .replace(/(Bearer\s+)[^\s"']+/gi, "$1[redacted]")
      .replace(/("(?:authorization|credential|secret|token|password|api.?key|private.?key)"\s*:\s*")[^"]*(")/gi, "$1[redacted]$2")
      .slice(0, 100_000);
  }
}
function isObject(value: unknown): value is JsonObject { return typeof value === "object" && value !== null && !Array.isArray(value); }
function displayUrl(url: URL): string {
  const visible = new URL(url.href);
  for (const [key] of visible.searchParams) if (/auth|token|secret|key|credential|password/i.test(key)) visible.searchParams.set(key, "[redacted]");
  return visible.href;
}
function maskHeaderJson(raw: string): string {
  try { return pretty(JSON.parse(raw), (key: string, value: unknown) => /authorization|cookie|token|secret|credential|api.?key/i.test(key) ? "[redacted]" : value); }
  catch { return raw; }
}
async function readBoundedBody(response: Response, limit = 2_000_000): Promise<string> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    while (total < limit) {
      const { value, done } = await reader.read();
      if (value) {
        const remaining = limit - total;
        const part = value.byteLength > remaining ? value.slice(0, remaining) : value;
        chunks.push(part); total += part.byteLength;
        if (part.byteLength < value.byteLength) { truncated = true; await reader.cancel(); break; }
      }
      if (done) break;
    }
    if (total >= limit) { truncated = true; await reader.cancel(); }
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder().decode(bytes) + (truncated ? "\n[Response truncated at 2 MB.]" : "");
}

export function App() {
  const [origin, setOrigin] = useState("");
  const [cardUrl, setCardUrl] = useState("");
  const [cardJson, setCardJson] = useState("");
  const [card, setCard] = useState<AgentCard | null>(null);
  const [cardFindings, setCardFindings] = useState<string[]>([]);
  const [selectedInterface, setSelectedInterface] = useState("");
  const [discoveryState, setDiscoveryState] = useState("");
  const [loadingCard, setLoadingCard] = useState(false);
  const [method, setMethod] = useState("SendMessage");
  const [endpoint, setEndpoint] = useState("");
  const [wireVersion, setWireVersion] = useState(A2A_WIRE_VERSION);
  const [contentType, setContentType] = useState("application/json");
  const [authScheme, setAuthScheme] = useState("Bearer");
  const [authCredential, setAuthCredential] = useState("");
  const [extensions, setExtensions] = useState("");
  const [extraHeaders, setExtraHeaders] = useState("{}");
  const [requestBody, setRequestBody] = useState(() => requestTemplate("SendMessage"));
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [responseStatus, setResponseStatus] = useState<number | null>(null);
  const [responseHeaders, setResponseHeaders] = useState<Record<string, string> | null>(null);
  const [responseBody, setResponseBody] = useState("");
  const [traces, setTraces] = useState<Trace[]>([]);
  const [tasks, setTasks] = useState<TaskSnapshot[]>([]);
  const [selectedTask, setSelectedTask] = useState("");
  const controller = useRef<AbortController | null>(null);
  const nextTrace = useRef(0);
  const browserInterfaces = useMemo(() => card ? advertisedBrowserInterfaces(card) : [], [card]);
  const activeInterface: AgentInterface | undefined = browserInterfaces[Number(selectedInterface)] ?? browserInterfaces[0];
  const binding = interfaceBinding(activeInterface) ?? "JSONRPC";

  function addTrace(kind: Trace["kind"], title: string, detail: string, raw: string) {
    setTraces((current) => [...current, { id: ++nextTrace.current, kind, title, detail, raw }].slice(-100));
  }

  function applyCard(raw: string, source: string) {
    try {
      const parsed: unknown = JSON.parse(raw);
      const result = validateAgentCard(parsed);
      setCardJson(pretty(parsed));
      setCard(result.card);
      setCardFindings(result.findings);
      if (result.card) {
        const interfaces = advertisedBrowserInterfaces(result.card);
        const selected = interfaces[0];
        setSelectedInterface("0");
        if (selected?.url) setEndpoint(selected.url);
        if (selected?.protocolVersion) setWireVersion(selected.protocolVersion);
        if (selected) setContentType(interfaceBinding(selected) === "HTTP+JSON" ? "application/a2a+json" : "application/json");
        setRequestBody(requestTemplate(method, undefined, interfaceBinding(selected) ?? "JSONRPC"));
        setDiscoveryState(`${source}: parsed ${result.card.name ?? "Agent Card"}; ${interfaces.length} supported browser interface${interfaces.length === 1 ? "" : "s"} found. ${result.card.supportedInterfaces?.some((item) => /grpc/i.test(item.protocolBinding ?? "")) ? "gRPC is advertised but cannot be called from this browser workbench." : ""}`);
      } else setDiscoveryState(`${source}: this is not an Agent Card JSON object.`);
    } catch (error) {
      setCard(null);
      setCardFindings([error instanceof Error ? error.message : "Could not parse JSON."]);
      setDiscoveryState(`${source}: could not parse the card.`);
    }
  }

  async function discover(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoadingCard(true);
    setDiscoveryState("");
    try {
      const url = discoveryUrl(origin);
      setCardUrl(url);
      const response = await fetch(url, { headers: { Accept: "application/json, application/a2a+json" }, credentials: "omit", redirect: "error", mode: "cors", cache: "no-store" });
      const body = await readBoundedBody(response);
      addTrace(response.ok ? "response" : "error", "Agent Card discovery", `GET ${displayUrl(new URL(url))} · HTTP ${response.status}`, redactText(body));
      if (!response.ok) throw new Error(`Agent Card request returned HTTP ${response.status}.`);
      applyCard(body, `Fetched ${url}`);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Card fetch failed.";
      setDiscoveryState(`${message} Cross-origin servers must allow browser CORS. You can paste the card JSON below.`);
    } finally { setLoadingCard(false); }
  }

  function chooseInterface(value: string) {
    setSelectedInterface(value);
    const selected = browserInterfaces[Number(value)];
    if (selected?.url) setEndpoint(selected.url);
    if (selected?.protocolVersion) setWireVersion(selected.protocolVersion);
    const selectedBinding = interfaceBinding(selected) ?? "JSONRPC";
    setContentType(selectedBinding === "HTTP+JSON" ? "application/a2a+json" : "application/json");
    const template = requestTemplate(method, undefined, selectedBinding);
    setRequestBody(template);
    if (selected?.tenant) {
      try {
        const request = JSON.parse(template) as JsonObject;
        const params = selectedBinding === "JSONRPC" ? (isObject(request.params) ? request.params : {}) : request;
        const next = { ...params, tenant: selected.tenant };
        setRequestBody(pretty(selectedBinding === "JSONRPC" ? { ...request, params: next } : next));
      } catch { /* leave an in-progress raw edit untouched */ }
    }
  }

  function selectMethod(value: string) {
    setMethod(value);
    setRequestBody(requestTemplate(value, undefined, binding));
    setStatus(`Loaded editable ${value} request template.`);
  }

  function applySelectedTask() {
    if (!chosenTask) return;
    try {
      const request = JSON.parse(requestBody) as JsonObject;
      const params = binding === "JSONRPC" ? (isObject(request.params) ? request.params : {}) : request;
      const nextParams = applyTaskToRequestParams(method, params, chosenTask);
      setRequestBody(pretty(binding === "JSONRPC" ? { ...request, params: nextParams } : nextParams));
      setStatus(`Inserted task ${chosenTask.id} into the editable ${method} request.`);
    } catch (error) { setStatus(error instanceof Error ? error.message : "Could not update request JSON."); }
  }

  function addTasks(value: unknown) {
    const incoming = extractTasks(value) as TaskSnapshot[];
    const statusUpdates: TaskSnapshot[] = [];
    const visitUpdates = (item: unknown) => {
      if (!isObject(item)) return;
      if (isObject(item.statusUpdate) && typeof item.statusUpdate.taskId === "string" && isObject(item.statusUpdate.status)) {
        if (typeof item.statusUpdate.status.state === "string") statusUpdates.push({ id: item.statusUpdate.taskId, contextId: item.statusUpdate.contextId, status: item.statusUpdate.status as TaskSnapshot["status"] } as TaskSnapshot);
      }
      if (isObject(item.artifactUpdate) && typeof item.artifactUpdate.taskId === "string") {
        statusUpdates.push({ id: item.artifactUpdate.taskId, contextId: item.artifactUpdate.contextId, artifactPatch: { artifact: item.artifactUpdate.artifact, append: item.artifactUpdate.append === true } } as unknown as TaskSnapshot);
      }
      if (isObject(item.result)) visitUpdates(item.result);
    };
    visitUpdates(value);
    const updates = [...incoming, ...statusUpdates];
    if (!updates.length) return;
    if (!selectedTask) setSelectedTask(updates[0].id);
    setTasks((current) => {
      const byId = new Map(current.map((task) => [task.id, task]));
      for (const task of updates) {
        const previous = byId.get(task.id);
        const next = { ...previous, ...task, status: task.status ?? previous?.status, artifacts: task.artifacts ?? previous?.artifacts } as TaskSnapshot & { artifactPatch?: { artifact: JsonObject; append: boolean } };
        if (task.artifactPatch && isObject(task.artifactPatch) && isObject(task.artifactPatch.artifact)) {
          const incomingArtifact = task.artifactPatch.artifact;
          const artifacts = [...(previous?.artifacts ?? [])];
          const artifactIndex = artifacts.findIndex((item) => item.artifactId === incomingArtifact.artifactId);
          if (artifactIndex < 0) artifacts.push(incomingArtifact);
          else if (task.artifactPatch.append === true && Array.isArray(incomingArtifact.parts)) {
            const currentArtifact = artifacts[artifactIndex];
            artifacts[artifactIndex] = { ...currentArtifact, ...incomingArtifact, parts: [...(Array.isArray(currentArtifact.parts) ? currentArtifact.parts : []), ...incomingArtifact.parts] };
          } else artifacts[artifactIndex] = incomingArtifact;
          next.artifacts = artifacts;
        }
        byId.set(task.id, next);
      }
      return [...byId.values()].slice(-50);
    });
  }

  async function consumeSse(response: Response, signal: AbortSignal): Promise<boolean> {
    if (!response.body) throw new Error("The server returned an empty streaming response.");
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let visible = "";
    let received = 0;
    let truncated = false;
    const process = (block: string) => {
      const event = parseSseBlock(block);
      if (!event) return;
      const safeFrame = [event.event ? `event: ${event.event}` : "", event.id ? `id: ${event.id}` : "", ...redactText(event.data).split("\n").map((line) => `data: ${line}`)].filter(Boolean).join("\n");
      visible += `${safeFrame}\n\n`;
      let parsed: unknown = event.data;
      try { parsed = JSON.parse(event.data); } catch { /* preserve non-JSON SSE data */ }
      addTasks(parsed);
      addTrace("event", event.event ? `SSE · ${event.event}` : "SSE data", `${event.id ? `id ${event.id} · ` : ""}event-stream frame`, redactText(event.data));
      setResponseBody(visible);
    };
    try {
      while (true) {
        if (signal.aborted) throw new DOMException("Request stopped.", "AbortError");
        const { value, done } = await reader.read();
        const remaining = 2_000_000 - received;
        const chunk = value && value.byteLength > remaining ? value.slice(0, remaining) : value;
        truncated = Boolean(value && chunk && chunk.byteLength < value.byteLength);
        received += chunk?.byteLength ?? 0;
        buffer += decoder.decode(chunk, { stream: !done && !truncated });
        const blocks = buffer.split(/\r?\n\r?\n/);
        buffer = blocks.pop() ?? "";
        blocks.forEach(process);
        if (truncated || (!done && received >= 2_000_000)) { truncated = true; await reader.cancel(); break; }
        if (done) break;
      }
      if (buffer.trim()) process(buffer);
      if (truncated) { visible += "[SSE display stopped at 2 MB; stream closed by the browser.]"; setResponseBody(visible); }
      return truncated;
    } finally { reader.releaseLock(); }
  }

  async function sendRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setStatus(""); setResponseStatus(null); setResponseHeaders(null); setResponseBody("");
    let payload: unknown;
    let custom: unknown;
    try {
      payload = JSON.parse(requestBody);
      if (!isObject(payload)) throw new Error("Request body must be a JSON object.");
      custom = JSON.parse(extraHeaders);
      if (!isObject(custom) || Object.entries(custom).some(([key, value]) => !key.trim() || typeof value !== "string")) throw new Error("Additional headers must be a JSON object with string values.");
    } catch (error) { setStatus(error instanceof Error ? error.message : "Invalid request JSON."); return; }
    if (!endpoint.trim()) { setStatus("Choose an Agent Card request interface or enter an endpoint manually."); return; }
    let target: URL;
    try {
      target = new URL(endpoint);
      if (target.username || target.password) throw new Error("Remove username and password from the endpoint URL; use the authentication controls instead.");
      if (target.protocol !== "https:" && !(target.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(target.hostname))) throw new Error("Use HTTPS. HTTP is allowed only for localhost development.");
    } catch (error) { setStatus(error instanceof Error ? error.message : "Enter a valid endpoint URL."); return; }
    for (const key of Object.keys(custom as JsonObject)) {
      if (["accept", "content-type", "a2a-version", "a2a-extensions", "authorization", "host", "content-length", "origin", "cookie"].includes(key.toLowerCase())) {
        setStatus(`Set ${key} using its dedicated control, or remove it because browsers control that header.`); return;
      }
    }
    if (activeInterface?.tenant && isObject(payload)) {
      const params = binding === "JSONRPC" ? (isObject(payload.params) ? payload.params : {}) : payload;
      const withTenant = { ...params, tenant: activeInterface.tenant };
      payload = binding === "JSONRPC" ? { ...payload, params: withTenant } : withTenant;
      setRequestBody(pretty(payload));
      setStatus("Applied the selected Agent Card tenant to the request.");
    }
    let wireMethod = "POST";
    let wireBody: string | undefined;
    if (binding === "JSONRPC") wireBody = pretty(payload);
    else {
      try {
        const params = payload as JsonObject;
        const call = buildHttpJsonCall(target.toString(), method, params);
        target = new URL(call.url);
        wireMethod = call.method;
        wireBody = call.body;
      } catch (error) { setStatus(error instanceof Error ? error.message : "Could not build the HTTP+JSON request."); return; }
    }
    const headers = new Headers({ Accept: "text/event-stream, application/a2a+json, application/json", "A2A-Version": wireVersion });
    if (wireBody !== undefined) headers.set("Content-Type", binding === "HTTP+JSON" ? "application/a2a+json" : contentType);
    if (extensions.trim()) headers.set("A2A-Extensions", extensions.trim());
    for (const [key, value] of Object.entries(custom as JsonObject)) headers.set(key, value as string);
    if (authCredential.trim()) headers.set("Authorization", `${authScheme.trim() || "Bearer"} ${authCredential.trim()}`);
    const rawHeaders = pretty(Object.fromEntries(headers.entries()));
    addTrace("request", "HTTP request", `${wireMethod} ${displayUrl(target)} · headers ${maskHeaderJson(rawHeaders)}`, wireBody ? redactText(wireBody) : "(no request body)");
    const aborter = new AbortController(); controller.current = aborter;
    setBusy(true); setStatus("Sending request from this browser. The target must permit cross-origin access.");
    try {
      const response = await fetch(target, { method: wireMethod, headers, ...(wireBody === undefined ? {} : { body: wireBody }), signal: aborter.signal, credentials: "omit", redirect: "error", mode: "cors", cache: "no-store" });
      setResponseStatus(response.status);
      const visibleHeaders = redactHeaders(response.headers);
      setResponseHeaders(visibleHeaders);
      const summary = `HTTP ${response.status} ${response.statusText || ""} · ${response.headers.get("content-type") ?? "content type not exposed"}`;
      addTrace(response.ok ? "response" : "error", "HTTP response", summary, pretty(visibleHeaders));
      let streamTruncated = false;
      if ((response.headers.get("content-type") ?? "").toLowerCase().includes("text/event-stream")) {
        streamTruncated = await consumeSse(response, aborter.signal);
      } else {
        const text = await readBoundedBody(response);
        setResponseBody(redactText(text));
        try { addTasks(JSON.parse(text)); } catch { /* raw body remains visible */ }
        addTrace(response.ok ? "response" : "error", "Response body", summary, redactText(text));
      }
      setStatus(streamTruncated ? "SSE display stopped at 2 MB; the stream was closed by the browser." : response.ok ? "Response received." : `The endpoint returned HTTP ${response.status}. Inspect the response body for protocol error details.`);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Request failed.";
      if (error instanceof DOMException && error.name === "AbortError") setStatus("Request stopped.");
      else setStatus(`${message} A browser CORS or TLS error can prevent the response from being read; no server-side proxy is used.`);
      addTrace("error", "Network error", message, "The browser did not expose a readable HTTP response.");
    } finally { controller.current = null; setBusy(false); }
  }

  const chosenTask = tasks.find((task) => task.id === selectedTask);
  const cardFindingsAreErrors = cardFindings.length > 0;

  return <>
    <header className="pd-global-header"><div className="pd-global-header-inner">
      <div className="pd-workbench-identity"><a className="pd-platform-home" href="https://protocoldev.org/" aria-label="ProtocolDev platform home"><span className="pd-wordmark">protocol<span className="pd-wordmark-slash">/</span>dev</span></a></div>
      <nav className="pd-global-header-nav" aria-label="Platform navigation"><a className="pd-global-header-link" href="https://protocoldev.org/#protocols">Protocols</a><a className="pd-global-header-link" href="https://protocoldev.org/discussions/">Discussions</a></nav>
    </div></header>
    <main className="shell">
      <section className="intro"><div><div className="eyebrow">Agent2Agent protocol · live endpoint inspector</div><h1>Inspect an agent.<br /><em>Follow every event.</em></h1><p>Discover a real Agent Card, call its advertised JSON-RPC or HTTP+JSON interface, and inspect task updates from the endpoint.</p><nav className="pd-spec-links" aria-label="Specifications"><span className="pd-spec-links-label">Specs</span><a href={SPEC} target="_blank" rel="noreferrer">A2A v{A2A_SPEC_RELEASE} specification <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a><a href={`https://a2a-protocol.org/v${A2A_SPEC_RELEASE}/topics/streaming-and-async/`} target="_blank" rel="noreferrer">Streaming & async <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a><a href={`https://a2a-protocol.org/v${A2A_SPEC_RELEASE}/topics/task-model/`} target="_blank" rel="noreferrer">Task model <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a></nav><div className="intro-links"><span>Requests run directly from your browser</span></div></div><div className="intro-state"><div className="orbit" /><div className="orbit orbit-inner" /><strong>A2A</strong><span>LIVE INSPECTOR</span></div></section>
      <aside className="notice" role="note"><strong>Real requests, direct from your browser.</strong><span>Use an endpoint you trust. Cross-origin agents must allow CORS. Credentials stay in this tab and are not saved. The browser may hide response headers unless the server exposes them.</span></aside>

      <section className="panel discovery-panel pd-silk-panel" aria-labelledby="discovery-title">
        <div className="panel-heading"><div><div className="section-kicker">01 · DISCOVERY</div><h2 id="discovery-title">Find an Agent Card</h2></div><span className="state-pill">A2A v{A2A_SPEC_RELEASE}</span></div>
        <form className="discovery-form" onSubmit={discover}><label htmlFor="agent-origin">Agent origin or Agent Card URL</label><div className="input-action"><input id="agent-origin" value={origin} onChange={(event) => setOrigin(event.target.value)} placeholder="https://agent.example" autoComplete="url" /><button className="button button-primary" type="submit" disabled={loadingCard}>{loadingCard ? "Fetching…" : "Fetch Agent Card"}</button></div><p className="hint">Fetches <code>/.well-known/agent-card.json</code>. You can also paste a card below if browser CORS blocks discovery.</p></form>
        {discoveryState && <p className="notice-inline" role="status">{discoveryState}</p>}
        {card && <div className="card-summary"><div><strong>{card.name || "Unnamed agent"}</strong><p>{card.description || "No description provided."}</p></div><span>{card.skills?.length ?? 0} skills</span></div>}
        {cardFindingsAreErrors && <div className="findings" role="status"><strong>Agent Card findings</strong><ul>{cardFindings.map((finding) => <li key={finding}>{finding}</li>)}</ul></div>}
        {card && browserInterfaces.length === 0 && <p className="findings" role="status">This Agent Card does not advertise a browser-supported JSON-RPC or HTTP+JSON interface. gRPC is not supported by this browser workbench.</p>}
        {card && browserInterfaces.length > 0 && <div className="card-inspector"><div className="grid-two"><div className="field"><label htmlFor="card-url">Discovered card URL</label><input id="card-url" value={cardUrl} onChange={(event) => setCardUrl(event.target.value)} placeholder="Optional direct card URL" readOnly /></div><div className="field"><label htmlFor="interface-select">Advertised request interface</label><select id="interface-select" value={selectedInterface} onChange={(event) => chooseInterface(event.target.value)}>{browserInterfaces.map((item, index) => <option key={`${item.url}-${index}`} value={index}>{interfaceBinding(item)} · v{item.protocolVersion ?? "?"} · {item.url}</option>)}</select></div></div><div className="capability-row"><span>Binding {binding}</span><span>Streaming {card.capabilities?.streaming === true ? "supported" : card.capabilities?.streaming === false ? "not advertised" : "unknown"}</span><span>Push {card.capabilities?.pushNotifications === true ? "supported" : card.capabilities?.pushNotifications === false ? "not advertised" : "unknown"}</span><span>Extended card {card.capabilities?.extendedAgentCard === true ? "supported" : card.capabilities?.extendedAgentCard === false ? "not advertised" : "unknown"}</span>{Array.isArray(card.defaultInputModes) && <span>Input: {card.defaultInputModes.join(", ")}</span>}{Array.isArray(card.defaultOutputModes) && <span>Output: {card.defaultOutputModes.join(", ")}</span>}</div>{activeInterface?.tenant && <p className="hint">This interface requires tenant <code>{activeInterface.tenant}</code>; it is applied to each {binding === "JSONRPC" ? "JSON-RPC params" : "HTTP+JSON request"}.</p>}{card.securitySchemes && <details className="security-card"><summary>Advertised authentication schemes</summary><pre>{pretty({ securitySchemes: card.securitySchemes, security: card.security ?? [] })}</pre></details>}{Array.isArray(card.skills) && card.skills.length > 0 && <div className="skills"><strong>Skills</strong>{card.skills.map((skill, index) => <details key={isObject(skill) ? String(skill.id ?? index) : index}><summary>{isObject(skill) ? String(skill.name ?? skill.id ?? `Skill ${index + 1}`) : `Invalid skill ${index + 1}`}</summary><pre>{pretty(skill)}</pre></details>)}</div>}</div>}
        <details className="raw-card"><summary>{card ? "Edit raw Agent Card JSON" : "Paste Agent Card JSON"}</summary><label htmlFor="agent-card-json">Agent Card JSON</label><textarea id="agent-card-json" className="code-input" rows={10} value={cardJson} onChange={(event) => setCardJson(event.target.value)} placeholder={'{\n  "name": "Example agent",\n  "supportedInterfaces": []\n}'} spellCheck={false} /><button className="button button-secondary" type="button" onClick={() => applyCard(cardJson, "Pasted card")}>Validate and use card</button><p className="hint">Validation checks required v{A2A_SPEC_RELEASE} Agent Card fields. It does not verify JWS signatures or prove the endpoint conforms.</p></details>
      </section>

      <section className="main-grid" aria-label="A2A request and response inspector">
        <article className="panel request-panel pd-silk-panel"><div className="panel-heading"><div><div className="section-kicker">02 · REQUEST</div><h2>Build an A2A request</h2></div><span className="state-pill">{binding}</span></div>
          <form onSubmit={sendRequest}>
            <div className="grid-two"><div className="field"><label htmlFor="rpc-method">Method</label><select id="rpc-method" value={method} onChange={(event) => selectMethod(event.target.value)}>{A2A_METHODS.map((item) => <option key={item}>{item}</option>)}</select></div><div className="field"><label htmlFor="rpc-endpoint">Request endpoint</label><input id="rpc-endpoint" value={endpoint} onChange={(event) => setEndpoint(event.target.value)} placeholder="https://agent.example/a2a" required /></div></div>
            <p className="method-guide">{METHOD_GUIDE[method]} {binding === "HTTP+JSON" ? "The workbench maps this method to the HTTP+JSON route and query fields." : "Sent as a JSON-RPC 2.0 envelope."}</p>
            <p className="hint">Message fields: <code>messageId</code> (required), <code>role</code> (<code>ROLE_USER</code> or <code>ROLE_AGENT</code>), and <code>parts</code>. Each Part selects exactly one of <code>text</code>, <code>raw</code>, <code>url</code>, or <code>data</code>; optional fields include <code>taskId</code>, <code>contextId</code>, <code>metadata</code>, <code>extensions</code>, and <code>referenceTaskIds</code>. Edit all fields in the JSON below.</p>
            <div className="grid-three"><div className="field"><label htmlFor="wire-version">A2A-Version</label><input id="wire-version" value={wireVersion} onChange={(event) => setWireVersion(event.target.value)} /></div><div className="field"><label htmlFor="content-type">Content-Type</label><select id="content-type" value={contentType} onChange={(event) => setContentType(event.target.value)} disabled={binding === "HTTP+JSON"}><option>application/json</option><option>application/a2a+json</option></select><span className="hint">{binding === "HTTP+JSON" ? "HTTP+JSON uses application/a2a+json." : "JSON-RPC uses application/json by default."}</span></div><div className="field"><label htmlFor="extensions">A2A-Extensions <span>comma separated</span></label><input id="extensions" value={extensions} onChange={(event) => setExtensions(event.target.value)} placeholder="extension URI, …" /></div></div>
            <details className="auth-fields"><summary>Authentication and additional headers</summary><div className="grid-two"><div className="field"><label htmlFor="auth-scheme">HTTP auth scheme</label><input id="auth-scheme" value={authScheme} onChange={(event) => setAuthScheme(event.target.value)} placeholder="Bearer" /></div><div className="field"><label htmlFor="auth-credential">Credential <span>memory only</span></label><input id="auth-credential" type="password" value={authCredential} onChange={(event) => setAuthCredential(event.target.value)} autoComplete="off" /></div></div><div className="field"><label htmlFor="extra-headers">Additional HTTP headers · JSON object</label><textarea id="extra-headers" className="code-input compact-code" value={extraHeaders} onChange={(event) => setExtraHeaders(event.target.value)} spellCheck={false} rows={4} /></div><p className="hint">The Agent Card declares accepted authentication schemes. Credentials are attached only to this request and redacted from displayed traces.</p></details>
            <div className="field"><div className="field-line"><label htmlFor="request-json">Request body · fully editable JSON</label><div className="field-actions"><button type="button" className="text-button" onClick={() => setRequestBody(requestTemplate(method, undefined, binding))}>Reset to method template</button>{chosenTask && <button type="button" className="text-button" onClick={applySelectedTask}>Use selected task</button>}</div></div><textarea id="request-json" className="code-input request-code" value={requestBody} onChange={(event) => setRequestBody(event.target.value)} spellCheck={false} rows={14} /></div>
            <div className="actions"><button className="button button-primary" type="submit" disabled={busy}>Send request</button>{busy && <button className="button button-secondary" type="button" onClick={() => controller.current?.abort()}>Stop stream</button>}<span className="hint">{binding === "HTTP+JSON" ? `${method} · HTTP+JSON route` : "POST · JSON-RPC 2.0"}</span></div>
          </form>{status && <p className="notice-inline" role="status">{status}</p>}
        </article>

        <div className="response-column">
          <article className="panel response-panel"><div className="panel-heading"><div><div className="section-kicker">03 · RESPONSE</div><h2>HTTP result</h2></div>{responseStatus !== null && <span className={`state-pill ${responseStatus < 400 ? "ok" : "bad"}`}>HTTP {responseStatus}</span>}</div>
            {responseHeaders && <details open><summary>Response headers visible to this browser</summary><pre className="response-data">{pretty(responseHeaders)}</pre><p className="hint">Some headers are hidden unless the endpoint sends Access-Control-Expose-Headers.</p></details>}
            <label htmlFor="response-body">Response body / SSE data</label><pre id="response-body" className="response-data response-body">{responseBody || "The real response will appear here."}</pre>
          </article>
          <article className="panel task-panel"><div className="panel-heading"><div><div className="section-kicker">04 · TASK STATE</div><h2>Tasks observed</h2></div><span className="state-pill">{tasks.length} tracked</span></div>
            {tasks.length ? <><label htmlFor="task-select">Task</label><select id="task-select" value={selectedTask} onChange={(event) => setSelectedTask(event.target.value)}>{tasks.map((task) => <option key={task.id} value={task.id}>{task.id} · {String(task.status.state)}</option>)}</select><pre className="response-data">{pretty(chosenTask)}</pre></> : <p className="hint">Task objects are collected from real JSON responses and SSE events. Message-only responses do not create a task.</p>}
          </article>
        </div>
      </section>

      <section className="panel trace-panel"><div className="panel-heading"><div><div className="section-kicker">05 · TRACE</div><h2>Request and event history</h2></div><div className="trace-tools"><span className="state-pill">{traces.length} entries</span><button className="text-button" type="button" onClick={() => setTraces([])}>Clear trace</button></div></div>{traces.length ? <ol className="trace-list">{traces.map((trace) => <li key={trace.id} className={`trace-item trace-${trace.kind}`}><div><strong>{trace.title}</strong><span>{trace.detail}</span></div><details><summary>Raw data</summary><pre>{trace.raw}</pre></details></li>)}</ol> : <p className="hint">Discovery results, actual HTTP exchanges, and SSE frames will appear here. Secrets in request headers are redacted.</p>}</section>

      <details className="release-notes"><summary>Scope and current limitations</summary><ul><li>This browser client supports A2A JSON-RPC and HTTP+JSON over HTTP(S), including SSE when an endpoint returns <code>text/event-stream</code>. It does not implement gRPC.</li><li>Agent Card JWS signatures are displayed as raw card data but are not cryptographically verified.</li><li>Push notification configuration CRUD can be sent, but this workbench does not provide a public callback receiver. Do not configure a callback URL unless you operate and secure that receiver.</li><li>Network requests run directly in your browser. CORS, mixed-content rules, TLS, browser policy, and the agent's authentication requirements apply. There is no server-side proxy.</li></ul></details>
      <footer className="page-footer"><span>Agent2Agent Protocol · live endpoint inspector</span><a href={`https://a2a-protocol.org/v${A2A_SPEC_RELEASE}/topics/streaming-and-async/`} target="_blank" rel="noreferrer">Streaming and asynchronous operations ↗</a></footer>

      <footer className="site-footer">
        <div className="footer-inner">
          <a className="wordmark footer-wordmark" href="https://protocoldev.org/"><span>protocol</span><span className="wordmark-slash">/</span><span>dev</span></a>
          <p>Open workbenches and reference implementations for developers working on protocols.</p>
        </div>
      </footer>
    </main>
  </>;
}
