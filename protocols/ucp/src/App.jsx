import React, { useState } from "react";
import { blueprintProfile, fetchProfile, profileUrl } from "./discovery.js";
import { compareSharedCapabilities, parseDocument, schemaOptions, supportedVersion, validateDocument } from "./protocol.js";

function ValidationResult({ result, label }) {
  if (!result) return null;
  return (
    <div className={result.valid ? "result success" : "result failure"} role="status">
      <strong>{result.valid ? `${label} passes validation` : `${label} has ${result.errorCount} ${result.errorCount === 1 ? "finding" : "findings"}`}</strong>
      {!result.valid && (
        <ul className="findings">
          {result.errors.map(({ path, message }, index) => <li key={index}><code>{path}</code> {message}</li>)}
          {result.errorCount > result.errors.length && <li>Showing the first {result.errors.length} findings.</li>}
        </ul>
      )}
    </div>
  );
}

function Registry({ title, entries, show }) {
  return (
    <details className="registry">
      <summary>{title} <span>{Object.keys(entries).length}</span></summary>
      {Object.keys(entries).length ? (
        <dl className="entries">
          {Object.entries(entries).map(([name, declarations]) => (
            <React.Fragment key={name}>
              <dt><code>{name}</code></dt>
              <dd>{declarations.map((declaration, index) => <div key={index}>{show(declaration)}</div>)}</dd>
            </React.Fragment>
          ))}
        </dl>
      ) : <p className="muted">None advertised.</p>}
    </details>
  );
}

function PlatformComparison({ business }) {
  const [raw, setRaw] = useState("");
  const [result, setResult] = useState(null);
  const [shared, setShared] = useState(null);
  function compare(event) {
    event.preventDefault();
    const next = parseDocument(raw, "platformProfile");
    setResult(next);
    setShared(next.valid ? compareSharedCapabilities(business, next.value) : null);
  }
  return (
    <details className="registry">
      <summary>Compare with a platform profile</summary>
      <form onSubmit={compare}>
        <label htmlFor="platform-json">Platform profile JSON</label>
        <textarea id="platform-json" spellCheck={false} rows={7} value={raw} onChange={(event) => { setRaw(event.target.value); setResult(null); setShared(null); }} required />
        <button className="button secondary" type="submit">Compare declared versions</button>
      </form>
      <ValidationResult result={result} label="Platform profile" />
      {shared && (
        <section className="comparison" aria-live="polite">
          <h3>{shared.length ? "Shared capability versions" : "No shared capability versions"}</h3>
          {shared.length > 0 && <ul>{shared.map(({ name, version }) => <li key={`${name} ${version}`}><code>{name}</code> · {version}</li>)}</ul>}
          <p className="muted">Compares exact versions and declared parents. It does not evaluate negotiation constraints.</p>
        </section>
      )}
    </details>
  );
}

function ProfileResult({ result, source, attempt }) {
  const profile = result.value;
  const ucp = result.valid ? profile.ucp : null;
  return (
    <section className="panel" aria-labelledby="profile-heading">
      <h2 id="profile-heading">Business profile</h2>
      <p className="source"><code>{source}</code></p>
      <ValidationResult result={result} label="Business profile" />
      {ucp && <>
        <p className="profile-version">Advertised version <strong>{ucp.version}</strong></p>
        {ucp.version !== supportedVersion && <p className="muted">Validation uses the {supportedVersion} schema.</p>}
        <Registry title="Services" entries={ucp.services} show={(service) => <>{service.transport} · {service.version}{service.endpoint && <> · <code>{service.endpoint}</code></>}</>} />
        <Registry title="Capabilities" entries={ucp.capabilities ?? {}} show={(capability) => <>{capability.version}{capability.extends && <> · extends <code>{[capability.extends].flat().join(", ")}</code></>}</>} />
        <Registry title="Payment handlers" entries={ucp.payment_handlers} show={(handler) => <><code>{handler.id}</code> · {handler.version}</>} />
        <details className="registry">
          <summary>Other advertised versions and public keys</summary>
          <dl className="entries">
            {Object.entries(ucp.supported_versions ?? {}).map(([version, url]) => <React.Fragment key={version}><dt>{version}</dt><dd><code>{url}</code></dd></React.Fragment>)}
            <dt>Signing keys</dt><dd>{profile.keys?.length ?? 0}</dd>
          </dl>
        </details>
        <PlatformComparison key={attempt} business={profile} />
      </>}
      <details className="registry">
        <summary>Profile JSON</summary>
        <pre className="json"><code>{JSON.stringify(profile, null, 2)}</code></pre>
      </details>
    </section>
  );
}

export default function App() {
  const [input, setInput] = useState("");
  const [discovery, setDiscovery] = useState(null);
  const [loading, setLoading] = useState(false);
  const [failure, setFailure] = useState("");
  const [schema, setSchema] = useState("profile");
  const [raw, setRaw] = useState("");
  const [validation, setValidation] = useState(null);
  const [attempt, setAttempt] = useState(0);

  async function inspect(value) {
    if (loading) return;
    setLoading(true);
    setDiscovery(null);
    setFailure("");
    try {
      const url = profileUrl(value);
      setInput(url.href);
      const { url: source, profile } = await fetchProfile(url.href);
      setDiscovery({ ...validateDocument("profile", profile), value: profile, source });
      setAttempt((count) => count + 1);
    } catch (error) {
      setFailure(error.message);
    } finally {
      setLoading(false);
    }
  }

  function validate(event) {
    event.preventDefault();
    const result = parseDocument(raw, schema);
    setValidation(result);
    if (schema !== "profile") return;
    setDiscovery(result.parsed ? { ...result, source: "Pasted JSON" } : null);
    setAttempt((count) => count + 1);
  }

  return <>
    <header className="pd-global-header">
      <div className="pd-global-header-inner">
        <div className="pd-workbench-identity">
          <a className="pd-platform-home" href="https://protocoldev.org/" aria-label="ProtocolDev home"><span className="pd-wordmark">protocol<span className="pd-wordmark-slash">/</span>dev</span></a>
          <span className="pd-workbench-label">UCP Workbench</span>
        </div>
        <nav className="pd-global-header-nav" aria-label="Platform navigation"><a className="pd-global-header-link" href="https://protocoldev.org/#protocols">Protocols</a><a className="pd-global-header-link" href="https://protocoldev.org/discussions/">Discussions</a></nav>
      </div>
    </header>
    <main className="shell">
      <h1>UCP profile inspector</h1>
      <p className="intro">Fetch a merchant’s public profile and see which services, capabilities, and payment handlers it advertises.</p>
      <nav className="pd-spec-links" aria-label="Specifications">
        <span className="pd-spec-links-label">Specs</span>
        <a href="https://ucp.dev/specification" target="_blank" rel="noreferrer">UCP specification <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a>
        <a href="https://ucp.dev/" target="_blank" rel="noreferrer">Universal Commerce Protocol <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a>
      </nav>
      <section className="panel pd-silk-panel" aria-label="Merchant discovery">
        <form onSubmit={(event) => { event.preventDefault(); void inspect(input); }}>
          <label htmlFor="business-url">Merchant site or profile URL</label>
          <div className="fetch-row">
            <input id="business-url" type="url" value={input} maxLength={2048} onChange={(event) => setInput(event.target.value)} placeholder="https://merchant.example" required />
            <button className="button primary" type="submit" disabled={loading}>{loading ? "Fetching…" : "Fetch profile"}</button>
            <button className="button secondary" type="button" disabled={loading} onClick={() => void inspect(blueprintProfile)}>Try Blueprint’s live profile</button>
          </div>
        </form>
        {failure && <p className="result failure" role="alert">{failure}</p>}
        <p className="muted">Reads <code>/.well-known/ucp</code> from your browser. Only the profile URL is requested.</p>
      </section>
      {discovery && <ProfileResult result={discovery} source={discovery.source} attempt={attempt} />}
      <details className="panel paste" id="local-validator">
        <summary>Validate pasted JSON</summary>
        <form onSubmit={validate}>
          <label htmlFor="schema">Document type</label>
          <select id="schema" value={schema} onChange={(event) => { setSchema(event.target.value); setValidation(null); }}>
            {Object.entries(schemaOptions).map(([key, { label }]) => <option key={key} value={key}>{label}</option>)}
          </select>
          <label htmlFor="document">JSON document</label>
          <textarea id="document" spellCheck={false} rows={9} value={raw} onChange={(event) => { setRaw(event.target.value); setValidation(null); }} required />
          <button className="button primary" type="submit">Validate JSON</button>
          <p className="muted">Uses the {supportedVersion} profile schemas. Checkout and order checks cover core fields. Pasted data stays in this tab.</p>
        </form>
        <ValidationResult result={validation} label={schemaOptions[schema].label} />
      </details>
      <footer><a href={`https://ucp.dev/${supportedVersion}/specification/overview/`} target="_blank" rel="noreferrer">UCP {supportedVersion} specification ↗</a></footer>

      <footer className="site-footer">
        <div className="footer-inner">
          <a className="wordmark footer-wordmark" href="https://protocoldev.org/"><span>protocol</span><span className="wordmark-slash">/</span><span>dev</span></a>
          <p>Open workbenches and reference implementations for developers working on protocols.</p>
        </div>
      </footer>
    </main>
  </>;
}
