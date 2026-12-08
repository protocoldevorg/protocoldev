import { useEffect, useState, type FormEvent } from "react";
import {
  discoveryUrl, getPublicJson, inspectJwks, inspectMetadata, parseBoundedJson, type DiscoveryKind,
} from "@shared/issuer-inspector";
import { verifyOpenIDIdToken } from "@shared/openid";
import {
  authorizationCode, exchangeAuthorizationCode, issuerCallback, prepareAuthorization, type AuthorizationTransaction,
} from "@shared/authorization-workbench";

type Keys = ReturnType<typeof inspectJwks>;
type TokenResult = Awaited<ReturnType<typeof verifyOpenIDIdToken>>;
type Source = { issuer: string; kind: DiscoveryKind; document: Record<string, unknown>; keys?: Keys };
type Screen = "discovery" | "token" | "authorization";
const googleIssuer = "https://accounts.google.com";
const microsoftIssuer = "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0";
const tabs: { key: Screen; label: string }[] = [
  { key: "discovery", label: "Discovery" },
  { key: "token", label: "Verify ID token" },
  { key: "authorization", label: "Authorization code" },
];

function errorText(error: unknown, fallback: string) {
  return error instanceof Error ? error.message : fallback;
}

function discoveryReadError(issuer: string) {
  try {
    const url = new URL(issuer);
    if (url.hostname === "microsoftonline.com" ||
        (url.hostname === "login.microsoftonline.com" && url.pathname === "/")) {
      return "Microsoft OIDC discovery needs a tenant-scoped issuer, such as https://login.microsoftonline.com/<tenant-id>/v2.0. The microsoftonline.com homepage is not an issuer. Use Try Microsoft for a working example.";
    }
  } catch { /* The URL validator below supplies the specific input error. */ }
  return "The browser couldn’t fetch this endpoint. Confirm it is the provider’s exact issuer URL and allows browser CORS, or paste the metadata.";
}

function JsonDetails({ label, value }: { label: string; value: unknown }) {
  return <details className="issuer-details"><summary>{label}</summary><pre><code>{JSON.stringify(value, null, 2)}</code></pre></details>;
}

function ClientHeader() {
  return <header className="pd-global-header">
    <div className="pd-global-header-inner">
      <div className="pd-workbench-identity">
        <a className="pd-platform-home" href="https://protocoldev.org/" aria-label="ProtocolDev home">
          <span className="pd-wordmark">protocol<span className="pd-wordmark-slash">/</span>dev</span>
        </a>
        
      </div>
      <nav className="pd-global-header-nav" aria-label="Platform navigation">
        <a className="pd-global-header-link" href="https://protocoldev.org/#protocols">Protocols</a><a className="pd-global-header-link" href="https://protocoldev.org/discussions/">Discussions</a>
      </nav>
    </div>
  </header>;
}

function DiscoveryScreen({ open }: { open: (screen: Screen, source: Source) => void }) {
  const [kind, setKind] = useState<DiscoveryKind>("openid");
  const [issuer, setIssuer] = useState("");
  const [mode, setMode] = useState<"fetch" | "paste">("fetch");
  const [pasted, setPasted] = useState("");
  const [pastedKeys, setPastedKeys] = useState("");
  const [trace, setTrace] = useState<{ url: string; status?: number }>();
  const [keyTrace, setKeyTrace] = useState<{ url: string; status?: number }>();
  const [report, setReport] = useState<ReturnType<typeof inspectMetadata>>();
  const [document, setDocument] = useState<unknown>();
  const [keys, setKeys] = useState<Keys>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [keyError, setKeyError] = useState("");

  function clear() {
    setDocument(undefined);
    setReport(undefined);
    setTrace(undefined);
    setKeyTrace(undefined);
    setKeyError("");
    setKeys(undefined);
    setError("");
  }

  async function discover(value = issuer.trim(), type = kind, usePaste = mode === "paste") {
    clear();
    setBusy(true);
    try {
      const url = discoveryUrl(value, type);
      let data: unknown;
      if (usePaste) data = parseBoundedJson(pasted);
      else {
        setTrace({ url: url.href });
        const response = await getPublicJson(url);
        setTrace({ url: url.href, status: response.status });
        if (!("document" in response)) throw new Error(`Discovery returned HTTP ${response.status}.`);
        data = response.document;
      }
      setReport(inspectMetadata(type, value, data));
      setDocument(data);
    } catch (failure) {
      setError(failure instanceof TypeError ? discoveryReadError(issuer.trim()) :
        errorText(failure, "Provider discovery failed."));
    } finally { setBusy(false); }
  }

  async function fetchKeys() {
    if (!report?.jwksUrl) return;
    setKeyError("");
    setKeys(undefined);
    setBusy(true);
    const url = report.jwksUrl;
    setKeyTrace({ url: url.href });
    try {
      const response = await getPublicJson(url);
      setKeyTrace({ url: url.href, status: response.status });
      if (!("document" in response)) throw new Error(`Signing keys returned HTTP ${response.status}.`);
      setKeys(inspectJwks(response.document));
    } catch (failure) {
      setKeyError(failure instanceof TypeError ? "The browser couldn’t read the key set. Check CORS or paste the JWKS." :
        errorText(failure, "Could not read the signing keys."));
    } finally { setBusy(false); }
  }

  function readPastedKeys(event: FormEvent) {
    event.preventDefault();
    setKeys(undefined);
    setKeyError("");
    setKeyTrace(undefined);
    try { setKeys(inspectJwks(parseBoundedJson(pastedKeys))); }
    catch (failure) { setKeyError(errorText(failure, "Invalid JWKS.")); }
  }

  const source = report?.valid && document && typeof document === "object" && !Array.isArray(document)
    ? { issuer: issuer.trim(), kind, document: document as Record<string, unknown>, keys }
    : undefined;
  const traceText = (request: { url: string; status?: number }) => <>GET <code>{request.url}</code>{request.status && <> · HTTP {request.status}</>}</>;

  return <>
    <section className="issuer-panel pd-silk-panel" aria-labelledby="discovery-heading">
      <h2 id="discovery-heading">Inspect an issuer</h2>
      <form onSubmit={(event) => { event.preventDefault(); void discover(); }}>
        <div className="issuer-fields">
          <label>Issuer URL<input type="url" placeholder="https://accounts.google.com" value={issuer} required maxLength={2048}
            disabled={busy} onChange={(event) => { setIssuer(event.target.value); clear(); }} /></label>
          <label>Metadata<select value={kind} disabled={busy}
            onChange={(event) => { setKind(event.target.value as DiscoveryKind); clear(); }}>
            <option value="openid">OpenID Connect Discovery</option><option value="oauth">OAuth 2.0 · RFC 8414</option>
          </select></label>
        </div>
        {mode === "paste" && <label>Metadata JSON<textarea rows={7} value={pasted} spellCheck={false} disabled={busy} required
          onChange={(event) => { setPasted(event.target.value); clear(); }} /></label>}
        <div className="issuer-actions">
          <button className="issuer-primary" type="submit" disabled={busy}>{mode === "fetch" ? "Fetch metadata" : "Validate metadata"}</button>
          {mode === "fetch" && <button type="button" disabled={busy} onClick={() => {
            setKind("openid"); setIssuer(googleIssuer); void discover(googleIssuer, "openid", false);
          }}>Try Google</button>}
          {mode === "fetch" && <button type="button" disabled={busy} onClick={() => {
            setKind("openid"); setIssuer(microsoftIssuer); void discover(microsoftIssuer, "openid", false);
          }}>Try Microsoft</button>}
          <button type="button" disabled={busy} onClick={() => { clear(); setMode(mode === "fetch" ? "paste" : "fetch"); }}>
            {mode === "fetch" ? "Paste metadata" : "Fetch from issuer"}
          </button>
        </div>
      </form>
      <p className="issuer-muted">Fetches the well-known document directly from your browser.</p>
      {trace && <p className="issuer-trace" role="status">{traceText(trace)}</p>}
      {error && <p className="issuer-error" role="alert">{error}</p>}
    </section>
    {report && <section className="issuer-panel" aria-labelledby="metadata-heading">
      <h2 id="metadata-heading">Provider metadata</h2>
      <p className={report.valid ? "issuer-good" : "issuer-error"} role="status">
        {report.valid ? "Metadata validated for the exact issuer." : "Metadata has validation findings."}
      </p>
      {!report.valid && <p className="issuer-muted" role="note">The endpoint returned JSON, but it failed the selected metadata checks. Enter the issuer URL published by the provider. A website homepage may not identify an OAuth or OpenID Connect issuer.</p>}
      {report.issues.length > 0 && <ul className="issuer-findings">
        {report.issues.map(({ code, level, message, path }, index) => <li key={`${code}-${index}`}>
          <code>{path}</code> {level === "warning" ? "Warning · " : ""}{message}
        </li>)}
      </ul>}
      <JsonDetails label="Metadata JSON" value={document} />
      {source && <>
        <div className="issuer-actions">
          {report.jwksUrl && <button type="button" disabled={busy} onClick={() => { void fetchKeys(); }}>Fetch signing keys</button>}
          {trace?.status === 200 && Array.isArray(source.document.response_types_supported) && source.document.response_types_supported.includes("code") &&
            <button type="button" disabled={busy} onClick={() => open("authorization", source)}>Set up an authorization request</button>}
        </div>
        {keyTrace && <p className="issuer-trace" role="status">{traceText(keyTrace)}</p>}
        <details className="issuer-details">
          <summary>Paste a JWKS</summary>
          <form onSubmit={readPastedKeys}>
            <label>Public key set JSON<textarea rows={6} value={pastedKeys} spellCheck={false} required disabled={busy}
              onChange={(event) => setPastedKeys(event.target.value)} /></label>
            <button type="submit" disabled={busy}>Validate public keys</button>
          </form>
        </details>
        {keyError && <p className="issuer-error" role="alert">{keyError}</p>}
        {keys && <>
          <p className="issuer-good" role="status">{keys.keys.length} public {keys.keys.length === 1 ? "key" : "keys"} available.</p>
          <JsonDetails label="Signing keys JSON" value={keys} />
          <div className="issuer-actions"><button type="button" onClick={() => open("token", source)}>Use keys to verify an ID token</button></div>
        </>}
      </>}
    </section>}
  </>;
}

function TokenFindings({ result }: { result: TokenResult }) {
  return <div className="issuer-findings">
    <p className={result.ok ? "issuer-good" : "issuer-error"} role="status">
      {result.ok ? "Signature and checked claims verified." : "ID token verification failed."}
    </p>
    <ul>{result.checks.map(({ id, label, passed, detail }) => <li key={id}>{passed ? "✓" : "✕"} <strong>{label}</strong> · {detail}</li>)}</ul>
    {result.verifiedClaims ? <JsonDetails label="Verified claims" value={result.verifiedClaims} /> :
      result.decoded && <JsonDetails label="Decoded claims (unverified)" value={result.decoded.payload} />}
  </div>;
}

function TokenScreen({ source }: { source?: Source }) {
  const [result, setResult] = useState<TokenResult>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setResult(undefined);
    setError("");
    setBusy(true);
    try {
      const values = new FormData(event.currentTarget);
      const token = String(values.get("token")).trim();
      const issuer = String(values.get("issuer")).trim();
      const clientId = String(values.get("clientId")).trim();
      const nonce = String(values.get("nonce"));
      discoveryUrl(issuer, "openid");
      if (!token || token.length > 64_000 || !clientId) throw new Error("Enter a compact ID token and the expected client ID.");
      const jwks = inspectJwks(parseBoundedJson(String(values.get("jwks"))));
      setResult(await verifyOpenIDIdToken({ token, issuer, clientId, nonce, jwks }));
    } catch (failure) { setError(errorText(failure, "Token verification failed.")); }
    finally { setBusy(false); }
  }
  return <section className="issuer-panel pd-silk-panel" aria-labelledby="verify-heading">
    <h2 id="verify-heading">Verify an ID token</h2>
    <p className="issuer-muted">ES256 and RS256. The token and keys stay in this tab.</p>
    <form onSubmit={verify} onChange={() => { setResult(undefined); setError(""); }}>
      <fieldset disabled={busy}>
        <label>Compact ID token<textarea name="token" rows={3} required spellCheck={false} autoComplete="off" maxLength={64_000} /></label>
        <div className="issuer-fields">
          <label>Expected issuer<input name="issuer" type="url" defaultValue={source?.issuer} maxLength={2048} required /></label>
          <label>Expected client ID<input name="clientId" maxLength={2048} required /></label>
        </div>
        <label>Expected nonce <span className="issuer-muted">optional</span><input name="nonce" maxLength={256} /></label>
        <label>Public JWKS JSON<textarea name="jwks" rows={6} spellCheck={false} defaultValue={source?.keys ? JSON.stringify(source.keys, null, 2) : undefined} required /></label>
        <div className="issuer-actions"><button className="issuer-primary" type="submit">Verify ID token</button></div>
      </fieldset>
    </form>
    {error && <p className="issuer-error" role="alert">{error}</p>}
    {result && <TokenFindings result={result} />}
  </section>;
}

function AuthorizationScreen({ source }: { source?: Source }) {
  const [redirect, setRedirect] = useState("");
  const [callback, setCallback] = useState("");
  const [transaction, setTransaction] = useState<AuthorizationTransaction>();
  const [tokenResult, setTokenResult] = useState<TokenResult>();
  const [exchange, setExchange] = useState<{ endpoint: string; status: number }>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!source) return;
    let active = true;
    void issuerCallback(location.origin, source.issuer).then((url) => { if (active) setRedirect(url); });
    return () => { active = false; };
  }, [source]);

  if (!source) return <section className="issuer-panel">
    <h2>Test authorization code with PKCE</h2>
    <p>Start in Discovery and select a provider’s validated metadata to configure the request.</p>
  </section>;

  async function prepare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!source) return;
    const form = new FormData(event.currentTarget);
    setTransaction(undefined);
    setCallback("");
    setTokenResult(undefined);
    setExchange(undefined);
    setError("");
    setBusy(true);
    try {
      const scope = String(form.get("scope")).trim();
      if (scope.split(/\s+/u).includes("openid") && !source.keys) {
        throw new Error("Fetch or paste the provider’s signing keys in Discovery before requesting an OpenID token.");
      }
      setTransaction(await prepareAuthorization({
        metadata: source.document, issuer: source.issuer, clientId: String(form.get("clientId")).trim(),
        scope, redirect: redirect.trim(), site: location.origin,
      }));
    } catch (failure) { setError(errorText(failure, "Could not prepare the request.")); }
    finally { setBusy(false); }
  }

  async function redeem(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!transaction || busy) return;
    setError("");
    setBusy(true);
    try {
      const code = authorizationCode(transaction, callback.trim());
      setTransaction(undefined);
      setCallback("");
      const result = await exchangeAuthorizationCode(transaction, code);
      if (typeof result.token.access_token !== "string" || !result.token.access_token ||
          typeof result.token.token_type !== "string" || !result.token.token_type) {
        throw new Error("The token response is missing an access token or token type.");
      }
      if (transaction.nonce) {
        if (typeof result.token.id_token !== "string") throw new Error("The OpenID request returned no ID token.");
        if (result.token.id_token.length > 64_000) throw new Error("The returned ID token is too large to verify.");
        const verification = await verifyOpenIDIdToken({
          token: result.token.id_token, issuer: transaction.issuer, clientId: transaction.clientId,
          nonce: transaction.nonce, jwks: source?.keys,
        });
        setTokenResult(verification);
        if (!verification.ok) throw new Error("The provider returned an ID token that failed verification.");
      }
      setExchange({ endpoint: transaction.tokenEndpoint.href, status: result.status });
    } catch (failure) {
      setError(failure instanceof TypeError ? "The browser couldn’t exchange the code. The provider must allow the workbench origin at its token endpoint." :
        errorText(failure, "Code exchange failed."));
    } finally { setBusy(false); }
  }

  return <section className="issuer-panel pd-silk-panel" aria-labelledby="authorization-heading">
    <h2 id="authorization-heading">Test authorization code with PKCE</h2>
    <p className="issuer-trace"><code>{source.issuer}</code></p>
    <p className="issuer-muted">Use a registered public client and register the redirect URI below. The browser exchanges the code directly with the provider.</p>
    <form onSubmit={prepare} onChange={() => { setTransaction(undefined); setExchange(undefined); setTokenResult(undefined); }}>
      <fieldset disabled={busy}>
        <label>Client ID<input name="clientId" required maxLength={2048} /></label>
        <label>Redirect URI<input name="redirect" type="url" required value={redirect} onChange={(event) => setRedirect(event.target.value)} /></label>
        <label>Scopes<input name="scope" defaultValue={source.kind === "openid" ? "openid" : ""} maxLength={1024} /></label>
        <div className="issuer-actions"><button className="issuer-primary" type="submit" disabled={!redirect}>Prepare authorization</button></div>
      </fieldset>
    </form>
    {transaction && <>
      <p className="issuer-trace">GET <code>{transaction.url.origin}{transaction.url.pathname}</code> · PKCE S256</p>
      <div className="issuer-actions">
        <a className="issuer-link-button" href={transaction.url.href} target="_blank" rel="noopener noreferrer">Open authorization page</a>
      </div>
      <form onSubmit={redeem}>
        <label>Callback URL<textarea value={callback} onChange={(event) => setCallback(event.target.value)} rows={3}
          placeholder="Paste the URL from the provider’s redirect" maxLength={12_000} spellCheck={false} disabled={busy} required /></label>
        <div className="issuer-actions"><button className="issuer-primary" type="submit" disabled={busy}>Exchange code</button></div>
      </form>
    </>}
    {error && <p className="issuer-error" role="alert">{error}</p>}
    {exchange && <><p className="issuer-good" role="status">Code exchange succeeded.</p>
      <p className="issuer-trace">POST <code>{exchange.endpoint}</code> · HTTP {exchange.status}</p></>}
    {tokenResult && <TokenFindings result={tokenResult} />}
  </section>;
}

function CallbackPage() {
  const [callback] = useState(() => location.href);
  useEffect(() => {
    history.replaceState(null, "", location.pathname);
  }, []);
  return <main className="issuer-shell">
    <h1>Authorization callback</h1>
    <section className="issuer-panel">
      <p>Copy this response URL into the OAuth &amp; OpenID Connect tab that started authorization.</p>
      <label>Callback URL<textarea value={callback} rows={4} readOnly onFocus={(event) => event.currentTarget.select()} /></label>
    </section>
  </main>;
}

export function IssuerWorkbench() {
  const [screen, setScreen] = useState<Screen>("discovery");
  const [source, setSource] = useState<Source>();
  function open(target: Screen, next: Source) {
    setSource(next);
    setScreen(target);
  }
  return <>
    <ClientHeader />
    {location.pathname.startsWith("/oauth-callback") ? <CallbackPage /> : <main className="issuer-shell">
      <h1>OAuth and OpenID Connect tools</h1>
      <p className="issuer-intro">Inspect real OAuth and OpenID Connect issuers, verify ID tokens, and test authorization code with PKCE.</p>
      <nav className="pd-spec-links" aria-label="Specifications">
        <span className="pd-spec-links-label">Specs</span>
        <a href="https://www.rfc-editor.org/rfc/rfc6749" target="_blank" rel="noreferrer">RFC 6749 · OAuth 2.0 <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a>
        <a href="https://openid.net/specs/openid-connect-core-1_0.html" target="_blank" rel="noreferrer">OpenID Connect Core 1.0 <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a>
        <a href="https://www.rfc-editor.org/rfc/rfc7636" target="_blank" rel="noreferrer">RFC 7636 · PKCE <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a>
        <a href="https://www.rfc-editor.org/rfc/rfc9700" target="_blank" rel="noreferrer">RFC 9700 · Security BCP <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a>
      </nav>
      <h2 className="issuer-tools-title">OAuth and OpenID Connect tools</h2>
      <nav className="issuer-nav" aria-label="OAuth and OpenID Connect tools">
        {tabs.map(({ key, label }) => <button key={key} type="button" aria-pressed={screen === key} onClick={() => setScreen(key)}>{label}</button>)}
      </nav>
      <div hidden={screen !== "discovery"}><DiscoveryScreen open={open} /></div>
      {screen === "token" && <TokenScreen source={source} />}
      {screen === "authorization" && <AuthorizationScreen source={source} />}
    </main>}

      <footer className="site-footer">
        <div className="footer-inner">
          <a className="wordmark footer-wordmark" href="https://protocoldev.org/"><span>protocol</span><span className="wordmark-slash">/</span><span>dev</span></a>
          <p>Open workbenches and reference implementations for developers working on protocols.</p>
        </div>
      </footer>  </>;
}
