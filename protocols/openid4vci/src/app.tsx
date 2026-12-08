import { Fragment, useMemo, useState } from "react";
import {
  PRE_AUTHORIZED_GRANT,
  WorkbenchError,
  checkAuthorizationResponse,
  createPkcePair,
  describeMetadataProfile,
  discoverMetadata,
  generateAuthorizationRequest,
  inspectImportedMetadata,
  inspectCredentialResponseJson,
  inspectJwt,
  inspectOffer,
  parseCredentialOfferDeepLink,
  parseJsonObject,
  readBoundedResponseText,
  randomState,
  validateCredentialRequest,
} from "./protocol/inspector";
import type { JsonObject, JwtInspection, MetadataProfile, MetadataResult, OfferInspection } from "./protocol/types";

const pretty = (value: unknown) => JSON.stringify(value, null, 2);
const defaultRequest = { credential_configuration_id: "" };

function TextArea({ label, value, onChange, rows = 8, hint }: { label: string; value: string; onChange: (value: string) => void; rows?: number; hint?: string }) {
  return <label className="field"><span>{label}</span><textarea spellCheck={false} rows={rows} value={value} onChange={(event) => onChange(event.target.value)} />{hint && <small>{hint}</small>}</label>;
}

function JsonView({ title, value }: { title: string; value: unknown }) {
  return <details className="json-view"><summary>{title}</summary><pre>{pretty(value)}</pre></details>;
}

function CredentialDetail({ value, index }: { value: unknown; index: number }) {
  const compact = typeof value === "string" ? value : undefined;
  let decoded: JwtInspection | undefined;
  let error = "";
  const looksCompactJwt = compact?.trim().split(".").length === 3;
  if (compact && looksCompactJwt) try { decoded = inspectJwt(compact); } catch (cause) { error = cause instanceof Error ? cause.message : "Unable to decode compact credential."; }
  return <article className="credential-detail">
    <h4>Credential {index + 1}</h4>
    {compact ? <>
      {decoded ? <>
        <p className="notice notice-warn">JWT structure decoded only. Signature, issuer trust, dates, status, holder binding, and credential semantics were not verified.</p>
        <JsonView title="JWT header" value={decoded.header} /><JsonView title="JWT payload" value={decoded.payload} />
        <details className="json-view"><summary>Compact credential</summary><pre>{decoded.compact}</pre></details>
      </> : looksCompactJwt ? <p className="notice notice-error">{error}</p> : <><p className="muted">Opaque or non-JWT credential value. The workbench preserves it without format-specific decoding.</p><JsonView title="Credential value" value={compact} /></>}
    </> : <JsonView title="Credential value" value={value} />}
  </article>;
}

export function App() {
  const [issuer, setIssuer] = useState("");
  const [profile, setProfile] = useState<MetadataProfile>("openid4vci-1.0");
  const [metadataResult, setMetadataResult] = useState<MetadataResult | null>(null);
  const [metadataRaw, setMetadataRaw] = useState("");
  const [authorizationMetadataRaw, setAuthorizationMetadataRaw] = useState("");
  const [offerText, setOfferText] = useState("");
  const [offerResult, setOfferResult] = useState<OfferInspection | null>(null);
  const [offerUri, setOfferUri] = useState("");
  const [metadataLoading, setMetadataLoading] = useState(false);
  const [offerLoading, setOfferLoading] = useState(false);
  const [configurationId, setConfigurationId] = useState("");
  const [grantChoice, setGrantChoice] = useState("");
  const [requestIdentifierMode, setRequestIdentifierMode] = useState<"configuration" | "credential_identifier">("configuration");
  const [credentialIdentifier, setCredentialIdentifier] = useState("");
  const [proofType, setProofType] = useState("jwt");
  const [proofJson, setProofJson] = useState("");
  const [responseEncryptionJson, setResponseEncryptionJson] = useState("");
  const [authEndpoint, setAuthEndpoint] = useState("");
  const [clientId, setClientId] = useState("");
  const [redirectUri, setRedirectUri] = useState("");
  const [scope, setScope] = useState("");
  const [authUrl, setAuthUrl] = useState("");
  const [authorizationRequestJson, setAuthorizationRequestJson] = useState("");
  const [authState, setAuthState] = useState("");
  const [pkceVerifier, setPkceVerifier] = useState("");
  const [callbackCode, setCallbackCode] = useState("");
  const [callbackState, setCallbackState] = useState("");
  const [tokenRequest, setTokenRequest] = useState("");
  const [tokenResponseText, setTokenResponseText] = useState("");
  const [tokenResponseObject, setTokenResponseObject] = useState<JsonObject | null>(null);
  const [credentialRequest, setCredentialRequest] = useState(pretty(defaultRequest));
  const [requestFindings, setRequestFindings] = useState<string[]>([]);
  const [credentialResponse, setCredentialResponse] = useState("");
  const [responseStatus, setResponseStatus] = useState("200");
  const [responseObject, setResponseObject] = useState<JsonObject | null>(null);
  const [responseFindings, setResponseFindings] = useState<string[]>([]);
  const [notice, setNotice] = useState<{ kind: "info" | "success" | "error"; text: string } | null>(null);

  const metadata = metadataResult?.credentialIssuerMetadata ?? null;
  const metadataKey = profile === "openid4vci-1.0" ? "credential_configurations_supported" : "credentials_supported";
  const configurations = useMemo(() => {
    const value = metadata?.[metadataKey];
    if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>;
    if (profile === "openid4vci-draft-11" && Array.isArray(value)) return Object.fromEntries(value.map((entry, index) => {
      const id = entry && typeof entry === "object" && !Array.isArray(entry) && typeof (entry as JsonObject).id === "string" ? String((entry as JsonObject).id) : `credential-${index + 1}`;
      return [id, entry];
    }));
    return {};
  }, [metadata, metadataKey]);
  const configurationOptions = Object.keys(configurations);
  const selectedConfiguration = configurationId && configurations[configurationId] && typeof configurations[configurationId] === "object" && !Array.isArray(configurations[configurationId]) ? configurations[configurationId] as JsonObject : null;
  const proofCapabilities = selectedConfiguration?.proof_types_supported && typeof selectedConfiguration.proof_types_supported === "object" && !Array.isArray(selectedConfiguration.proof_types_supported) ? selectedConfiguration.proof_types_supported as JsonObject : {};
  const proofTypeOptions = Object.keys(proofCapabilities);

  function fail(cause: unknown) { setNotice({ kind: "error", text: cause instanceof Error ? cause.message : "The input could not be processed." }); }

  function setLoadedMetadata(result: MetadataResult) {
    setMetadataResult(result);
    setMetadataRaw(pretty(result.credentialIssuerMetadata));
    setAuthorizationMetadataRaw(result.authorizationServerMetadata ? pretty(result.authorizationServerMetadata) : "");
    setAuthEndpoint(typeof result.authorizationServerMetadata?.authorization_endpoint === "string" ? result.authorizationServerMetadata.authorization_endpoint : "");
    setScope("");
    setConfigurationId("");
    setOfferResult(null);
    setNotice({ kind: "success", text: "Metadata loaded. Review issuer identity and advertised endpoints/configurations before using them." });
  }

  async function fetchMetadata() {
    setMetadataLoading(true);
    try { setLoadedMetadata(await discoverMetadata(issuer, profile)); }
    catch (cause) { fail(cause); }
    finally { setMetadataLoading(false); }
  }

  function importMetadata() {
    try { setLoadedMetadata(inspectImportedMetadata(issuer, metadataRaw, authorizationMetadataRaw, profile)); }
    catch (cause) { fail(cause); }
  }

  async function importOfferUri() {
    setOfferLoading(true);
    try {
      const raw = offerUri.trim();
      if (raw.startsWith("openid-credential-offer:")) {
        const parsed = parseCredentialOfferDeepLink(raw);
        if (parsed.offer) {
          setOfferText(pretty(parsed.offer)); setOfferResult(null);
          setNotice({ kind: "success", text: "Embedded credential_offer parsed from the wallet deep link. Nothing was fetched." });
          return;
        }
        if (parsed.offerUri) {
          setOfferUri(parsed.offerUri);
          setNotice({ kind: "info", text: "The deep link contains credential_offer_uri. Review the HTTPS URL, then fetch it." });
          return;
        }
      }
      const url = new URL(raw);
      if (url.protocol !== "https:" || url.username || url.password) throw new WorkbenchError("Offer URL must use HTTPS and cannot contain credentials.");
      const response = await fetch(url, { headers: { Accept: "application/json" }, redirect: "error", credentials: "omit", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(10_000) });
      if (!response.ok) throw new WorkbenchError(`Offer URL returned HTTP ${response.status}.`);
      const contentType = response.headers.get("content-type") ?? "";
      if (!contentType.toLowerCase().includes("json")) throw new WorkbenchError(`Offer URL returned ${contentType || "no Content-Type"}, not JSON.`);
      const text = await readBoundedResponseText(response, "Credential Offer", 1_000_000);
      const value = JSON.parse(text) as unknown;
      if (!value || typeof value !== "object" || Array.isArray(value)) throw new WorkbenchError("Offer URL did not return a JSON object.");
      setOfferText(pretty(value));
      setOfferResult(null);
      setNotice({ kind: "success", text: "Offer fetched in your browser. If CORS blocks this request, paste the offer JSON below." });
    } catch (cause) { fail(cause); }
    finally { setOfferLoading(false); }
  }

  function inspectOfferNow() {
    try {
      const result = inspectOffer(offerText, metadata ?? undefined, profile);
      setOfferResult(result);
      const key = result.configurationIds[0];
      if (key) setConfigurationId(key);
      setGrantChoice(result.grants[0] ?? "");
      const grants = result.offer.grants && typeof result.offer.grants === "object" ? result.offer.grants as JsonObject : {};
      if (result.grants[0] === PRE_AUTHORIZED_GRANT) {
        const grant = grants[PRE_AUTHORIZED_GRANT] as JsonObject | undefined;
        const request: JsonObject = { grant_type: PRE_AUTHORIZED_GRANT, "pre-authorized_code": grant?.["pre-authorized_code"] ?? "" };
        if (grant && "tx_code" in grant) request.tx_code = "";
        if (profile === "openid4vci-draft-11" && grant?.user_pin_required === true) request.user_pin = "";
        setTokenRequest(pretty(request));
      }
      setNotice(result.fatal.length ? { kind: "error", text: "Offer has required-field errors. Review findings before using it." } : { kind: "success", text: "Offer parsed. Grant choice is yours; grants may be absent or contain multiple choices." });
    } catch (cause) { setOfferResult(null); fail(cause); }
  }

  async function buildAuthorization() {
    try {
      if (!clientId.trim()) throw new WorkbenchError("Enter the registered wallet client_id.");
      if (!redirectUri.trim()) throw new WorkbenchError("Enter the registered redirect_uri.");
      if (!configurationId) throw new WorkbenchError("Select a credential configuration before building the authorization request.");
      if (!authEndpoint) throw new WorkbenchError("Enter the authorization endpoint from trusted issuer metadata.");
      const pair = await createPkcePair();
      const state = randomState();
      const selected = configurations[configurationId];
      if (!selected || typeof selected !== "object" || Array.isArray(selected)) throw new WorkbenchError("The selected profile was not found in issuer metadata.");
      const selectedProfile = selected as JsonObject;
      const grants = offerResult?.offer.grants && typeof offerResult.offer.grants === "object" ? offerResult.offer.grants as JsonObject : {};
      const authGrant = grants.authorization_code && typeof grants.authorization_code === "object" ? grants.authorization_code as JsonObject : {};
      const authorizationDetails: JsonObject = profile === "openid4vci-1.0"
        ? { type: "openid_credential", credential_configuration_id: configurationId }
        : { type: "openid_credential", ...Object.fromEntries(Object.entries(selectedProfile).filter(([key]) => ["format", "types", "credential_definition", "doctype"].includes(key))) };
      const parameters: JsonObject = { response_type: "code", client_id: clientId, redirect_uri: redirectUri, state, code_challenge: pair.challenge, code_challenge_method: "S256", authorization_details: [authorizationDetails] };
      if (scope.trim()) parameters.scope = scope.trim();
      if (typeof authGrant.issuer_state === "string") parameters.issuer_state = authGrant.issuer_state;
      const url = generateAuthorizationRequest({ authorizationEndpoint: authEndpoint, parameters });
      setPkceVerifier(pair.verifier);
      setAuthState(state);
      setAuthUrl(url);
      setAuthorizationRequestJson(pretty(parameters));
      setTokenRequest(pretty({ grant_type: "authorization_code", code: "", client_id: clientId, redirect_uri: redirectUri, code_verifier: pair.verifier }));
      setCallbackCode(""); setCallbackState("");
      setNotice({ kind: "success", text: "Authorization URL generated with fresh state and PKCE values. No request was sent." });
    } catch (cause) { fail(cause); }
  }

  function rebuildAuthorizationUrl() {
    try {
      const parameters = parseJsonObject(authorizationRequestJson, "Authorization Request Parameters");
      const url = generateAuthorizationRequest({ authorizationEndpoint: authEndpoint, parameters });
      setAuthUrl(url);
      if (typeof parameters.state === "string") setAuthState(parameters.state);
      setNotice({ kind: "success", text: "Authorization URL rebuilt from the editable request parameters. Make sure the PKCE verifier still matches code_challenge." });
    } catch (cause) { fail(cause); }
  }

  function validateCallback() {
    try { checkAuthorizationResponse(authState, callbackState, callbackCode); setNotice({ kind: "success", text: "Callback state matches. Authorization code is ready for a real token request." }); }
    catch (cause) { fail(cause); }
  }

  function updateTokenFromCallback() {
    if (!callbackCode) return;
    setTokenRequest(pretty({ grant_type: "authorization_code", code: callbackCode, client_id: clientId, redirect_uri: redirectUri, code_verifier: pkceVerifier }));
  }

  function buildCredentialRequest() {
    try {
      const current = parseJsonObject(credentialRequest, "Credential Request");
      if (profile === "openid4vci-1.0" && !configurationId && requestIdentifierMode !== "credential_identifier") throw new WorkbenchError("Select a credential configuration, or choose credential_identifier mode.");
      if (profile === "openid4vci-draft-11" && !selectedConfiguration) throw new WorkbenchError("Select a credential profile before building this draft request.");
      const selectedProfile = selectedConfiguration ?? {};
      const format = typeof selectedProfile.format === "string" ? selectedProfile.format : typeof current.format === "string" ? current.format : "jwt_vc_json";
      let next: JsonObject = profile === "openid4vci-1.0"
        ? { ...current }
        : { ...current, ...Object.fromEntries(Object.entries(selectedProfile).filter(([key]) => ["format", "types", "credential_definition", "doctype"].includes(key))), format };
      if (profile === "openid4vci-1.0" && requestIdentifierMode === "credential_identifier") {
        delete next.credential_configuration_id;
        next.credential_identifier = credentialIdentifier;
      } else if (profile === "openid4vci-1.0") {
        delete next.credential_identifier;
        next.credential_configuration_id = configurationId;
      }
      if (proofJson.trim()) {
        let parsedProof: unknown;
        try { parsedProof = JSON.parse(proofJson); } catch { throw new WorkbenchError("Proof value must be valid JSON. For JWT proofs, enter a JSON string or an array of strings."); }
        if (profile === "openid4vci-1.0") next.proofs = { [proofType]: Array.isArray(parsedProof) ? parsedProof : [parsedProof] };
        else next.proof = { proof_type: proofType, jwt: Array.isArray(parsedProof) ? parsedProof[0] : parsedProof };
      } else { delete next.proofs; delete next.proof; }
      if (responseEncryptionJson.trim()) next.credential_response_encryption = parseJsonObject(responseEncryptionJson, "Credential response encryption parameters");
      setCredentialRequest(pretty(next));
      const findings = validateCredentialRequest(next, profile, selectedProfile, metadata ?? undefined);
      setRequestFindings(findings);
      if (findings.length) { setNotice({ kind: "error", text: "Request template has findings. Review them and the issuer metadata before use." }); return; }
      setNotice({ kind: "info", text: "Request template updated. Add a fresh proof bound to the issuer audience and c_nonce when required. No cryptographic proof was generated." });
    } catch (cause) { fail(cause); }
  }

  function inspectResponse() {
    try {
      const status = Number(responseStatus);
      const { response: parsed, findings } = inspectCredentialResponseJson(credentialResponse, status);
      setResponseFindings(findings);
      if (status === 202 && typeof parsed.transaction_id === "string") setNotice({ kind: "success", text: `Deferred issuance response. Wait at least ${typeof parsed.interval === "number" ? parsed.interval : "the issuer-specified interval"} seconds, then use transaction_id at the deferred credential endpoint.` });
      else if (parsed.error) setNotice({ kind: "error", text: `Issuer returned error: ${String(parsed.error)}${parsed.error_description ? ` — ${String(parsed.error_description)}` : ""}` });
      else setNotice({ kind: "success", text: "Response parsed. Decoded fields are inspection aids only; no cryptographic or trust checks were performed." });
      setResponseObject(parsed);
    } catch (cause) { setResponseObject(null); setResponseFindings([]); fail(cause); }
  }

  function inspectTokenResponse() {
    try {
      const parsed = parseJsonObject(tokenResponseText, "Token Response");
      setTokenResponseObject(parsed);
      setNotice(parsed.error ? { kind: "error", text: `Token endpoint returned ${String(parsed.error)}.` } : { kind: "success", text: "Token response parsed. Token values stay hidden in the field summary; expand raw JSON only when you need it." });
    } catch (cause) { setTokenResponseObject(null); fail(cause); }
  }

  function chooseConfiguration(id: string) {
    setConfigurationId(id);
    const config = configurations[id] as JsonObject | undefined;
    const scopeValue = config && typeof config.scope === "string" ? config.scope : "";
    setScope(scopeValue);
    const format = config && typeof config.format === "string" ? config.format : "jwt_vc_json";
    const proofTypes = config?.proof_types_supported && typeof config.proof_types_supported === "object" ? Object.keys(config.proof_types_supported as JsonObject) : [];
    setProofType(proofTypes[0] ?? "jwt");
    setProofJson("");
    setResponseEncryptionJson("");
    setCredentialRequest(pretty(profile === "openid4vci-1.0" ? { ...defaultRequest, credential_configuration_id: id } : { format, ...Object.fromEntries(Object.entries(config ?? {}).filter(([key]) => ["types", "credential_definition", "doctype"].includes(key))) }));
  }

  const credEntries = Array.isArray(responseObject?.credentials) ? responseObject.credentials : [];
  const deferred = typeof responseObject?.transaction_id === "string";
  const errors = offerResult?.fatal ?? [];

  return <main className="vci-page">
    <header className="pd-global-header"><div className="pd-global-header-inner">
      <div className="pd-workbench-identity"><a className="pd-platform-home" href="https://protocoldev.org/" aria-label="ProtocolDev home"><span className="pd-wordmark">protocol<span className="pd-wordmark-slash">/</span>dev</span></a></div>
      <nav className="pd-global-header-nav" aria-label="Platform navigation"><a className="pd-global-header-link" href="https://protocoldev.org/#protocols">Protocols</a><a className="pd-global-header-link" href="https://protocoldev.org/discussions/">Discussions</a></nav>
    </div></header>

    <div className="vci-content">
      <section className="page-intro"><p className="eyebrow">ISSUER · WALLET · CREDENTIAL INSPECTION</p><h1>OpenID4VCI workbench</h1><p>Inspect a real issuer, review a credential offer, build wallet requests, and inspect the complete response.</p><nav className="pd-spec-links" aria-label="Specifications"><span className="pd-spec-links-label">Specs</span><a href="https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html" target="_blank" rel="noreferrer">OpenID4VCI 1.0 <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a><a href="https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html#section-7" target="_blank" rel="noreferrer">Credential offer <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a><a href="https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html" target="_blank" rel="noreferrer">High Assurance profile <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a></nav>
        <div className="trust-note"><strong>Requests are not sent.</strong> Metadata and offer URL fetches run from this browser and can fail when the issuer does not allow CORS. Authorization, token, credential, deferred, and notification requests are generated for inspection only. Paste responses when a browser cannot read them.</div>
      </section>

      {notice && <div className={`notice notice-${notice.kind}`} role={notice.kind === "error" ? "alert" : "status"}>{notice.text}</div>}

      <section className="section pd-silk-panel" aria-labelledby="discover-title"><div className="section-head"><div><span className="section-number">01</span><h2 id="discover-title">Issuer metadata</h2></div><span className="source-label">Live fetch or paste</span></div>
        <div className="grid two-col"><div>
          <label className="field"><span>Credential Issuer Identifier</span><input type="url" value={issuer} onChange={(e) => setIssuer(e.target.value)} placeholder="https://issuer.example" autoComplete="url" /></label>
          <label className="field"><span>Metadata profile</span><select value={profile} onChange={(e) => setProfile(e.target.value as MetadataProfile)}><option value="openid4vci-1.0">OpenID4VCI 1.0 Final</option><option value="openid4vci-draft-11">Draft 11 legacy metadata</option></select><small>{describeMetadataProfile(profile)}. Select to match the issuer's deployed metadata shape.</small></label>
          <div className="actions"><button className="button primary" type="button" onClick={fetchMetadata} disabled={metadataLoading || !issuer.trim()}>{metadataLoading ? "Fetching…" : "Fetch issuer metadata"}</button><button className="button secondary" type="button" onClick={importMetadata}>Use pasted metadata</button><button className="button secondary" type="button" onClick={() => { setIssuer("https://issuer.eudiw.dev"); setProfile("openid4vci-1.0"); }}>Try EUDI test issuer</button></div>
      {metadataResult && <div className="url-list"><p><b>Credential issuer metadata · HTTP {metadataResult.metadataHttpStatus ?? "pasted"}</b><a href={metadataResult.metadataUrl} target="_blank" rel="noopener noreferrer">{metadataResult.metadataUrl}</a></p><p><b>Authorization server metadata · {metadataResult.authorizationServerHttpStatus ? `HTTP ${metadataResult.authorizationServerHttpStatus}` : metadataResult.authorizationServerError ? "not browser-readable" : "optional"}</b><a href={metadataResult.authorizationMetadataUrl} target="_blank" rel="noopener noreferrer">{metadataResult.authorizationMetadataUrl}</a></p>{metadataResult.authorizationServerError ? <p className="finding">Authorization metadata could not be loaded from this browser: {metadataResult.authorizationServerError}. Open the link above, copy its JSON, and paste it below if you need to inspect it.</p> : <p className="muted">Authorization Server Metadata is optional here; paste it below if your deployment uses a separate authorization server.</p>}</div>}
        </div><div className="raw-grid">
          <TextArea label="Credential Issuer Metadata JSON" value={metadataRaw} onChange={setMetadataRaw} rows={9} hint="Fetched content is editable. Import checks credential_issuer exact-match against the identifier above." />
          <TextArea label="OAuth Authorization Server Metadata JSON (optional)" value={authorizationMetadataRaw} onChange={setAuthorizationMetadataRaw} rows={7} />
        </div></div>
        {metadata && <div className="metadata-summary"><p><b>Issuer</b><code>{String(metadata.credential_issuer ?? "missing")}</code></p><p><b>Credential endpoint</b><code>{String(metadata.credential_endpoint ?? "missing")}</code></p><p><b>Authorization servers</b><code>{JSON.stringify(metadata.authorization_servers ?? metadata.authorization_server ?? [])}</code></p><div className="config-picker"><label className="field"><span>{profile === "openid4vci-1.0" ? "Credential configuration" : "Credential profile"}</span><select value={configurationId} onChange={(e) => chooseConfiguration(e.target.value)}><option value="">Select an advertised profile</option>{configurationOptions.map((id) => <option key={id} value={id}>{id}</option>)}</select></label></div><div className="actions"><JsonView title="Full Credential Issuer Metadata" value={metadata} />{metadataResult?.authorizationServerMetadata && <JsonView title="Full Authorization Server Metadata" value={metadataResult.authorizationServerMetadata} />}</div></div>}
      </section>

      <section className="section pd-silk-panel" aria-labelledby="offer-title"><div className="section-head"><div><span className="section-number">02</span><h2 id="offer-title">Credential offer</h2></div><span className="source-label">Paste JSON or fetch URI</span></div>
        <div className="offer-uri"><label className="field"><span>credential_offer_uri (optional)</span><input type="url" value={offerUri} onChange={(e) => setOfferUri(e.target.value)} placeholder="https://issuer.example/offer/…" /></label><button className="button secondary" type="button" onClick={importOfferUri} disabled={offerLoading || !offerUri.trim()}>{offerLoading ? "Fetching…" : "Fetch offer"}</button></div>
        <TextArea label="Credential Offer JSON" value={offerText} onChange={(value) => { setOfferText(value); setOfferResult(null); }} rows={11} hint="Offers with omitted grants are valid. Offers may contain multiple grants and configuration IDs; choose explicitly in your wallet." />
        <div className="actions"><button className="button primary" type="button" onClick={inspectOfferNow} disabled={!offerText.trim()}>Inspect offer</button></div>
        {offerResult && <div className="findings"><h3>Offer findings</h3>{errors.map((item) => <p className="finding error" key={item}>{item}</p>)}{offerResult.findings.map((item) => <p className="finding" key={item}>{item}</p>)}{!errors.length && !offerResult.findings.length && <p className="finding ok">Required fields for {describeMetadataProfile(profile)} are present. This is structural inspection, not issuer trust validation.</p>}<dl><dt>Issuer</dt><dd>{String(offerResult.offer.credential_issuer ?? "Not present")}</dd><dt>Credential selections</dt><dd>{offerResult.configurationIds.join(", ") || "No string IDs parsed; inspect the original offer entries"}</dd><dt>Grant choices</dt><dd>{offerResult.grants.join(", ") || "Not embedded"}</dd></dl></div>}
        {offerResult && offerResult.grants.length > 0 && <label className="field grant-choice"><span>Choose the grant your wallet supports</span><select value={grantChoice} onChange={(e) => { setGrantChoice(e.target.value); if (e.target.value === PRE_AUTHORIZED_GRANT) { const grants = offerResult.offer.grants as JsonObject; const grant = grants[PRE_AUTHORIZED_GRANT] as JsonObject; const request: JsonObject = { grant_type: PRE_AUTHORIZED_GRANT, "pre-authorized_code": grant?.["pre-authorized_code"] ?? "" }; if (grant && "tx_code" in grant) request.tx_code = ""; if (profile === "openid4vci-draft-11" && grant?.user_pin_required === true) request.user_pin = ""; setTokenRequest(pretty(request)); } else setTokenRequest(pretty({ grant_type: "authorization_code", code: "", client_id: clientId, redirect_uri: redirectUri, code_verifier: pkceVerifier })); }}><option value="">Select grant</option>{offerResult.grants.map((grant) => <option key={grant} value={grant}>{grant}</option>)}</select><small>Authorization Code uses the builder below. Pre-Authorized Code uses the token request template.</small></label>}
      </section>

      <section className="section pd-silk-panel" aria-labelledby="request-title"><div className="section-head"><div><span className="section-number">03</span><h2 id="request-title">Build wallet requests</h2></div><span className="source-label">Editable templates · no sending</span></div>
        <h3>Authorization Code + PKCE</h3><p className="section-copy">Generate an authorization URL from metadata and a selected credential. A fresh state and S256 PKCE pair are created for each build.</p>
        <div className="grid two-col"><div className="form-grid">
          <label className="field"><span>Authorization endpoint</span><input value={authEndpoint} onChange={(e) => setAuthEndpoint(e.target.value)} placeholder="From authorization server metadata" /></label>
          <label className="field"><span>Client ID</span><input value={clientId} onChange={(e) => setClientId(e.target.value)} placeholder="Registered wallet client ID" /></label>
          <label className="field"><span>Redirect URI</span><input value={redirectUri} onChange={(e) => setRedirectUri(e.target.value)} placeholder="Registered redirect URI" /></label>
          <label className="field"><span>Scope (if required by issuer config)</span><input value={scope} onChange={(e) => setScope(e.target.value)} placeholder="Optional issuer scope" /></label>
          <button className="button primary" type="button" onClick={buildAuthorization} disabled={Boolean(offerResult && grantChoice && grantChoice !== "authorization_code")}>Generate authorization URL</button>
        </div><div className="result-block"><TextArea label="Authorization Request Parameters JSON (editable)" value={authorizationRequestJson} onChange={(value) => setAuthorizationRequestJson(value)} rows={9} hint="Edit the raw OAuth parameters, then rebuild the URL. The generated verifier is paired with the original challenge; if you edit the challenge, create a matching verifier yourself." /><div className="actions"><button className="button secondary" type="button" onClick={rebuildAuthorizationUrl} disabled={!authorizationRequestJson.trim()}>Build URL from JSON</button></div><label className="field"><span>Authorization URL</span><textarea readOnly rows={5} value={authUrl} placeholder="Generated URL appears here" /></label>{authUrl && <div className="secret-row"><span>PKCE verifier (keep private for the token request)</span><code>{pkceVerifier}</code><span>state</span><code>{authState}</code></div>}</div></div>
        {authUrl && <div className="callback-box"><h4>Authorization response correlation</h4><p>Paste the callback values returned by the real authorization server. A mismatch must stop code exchange.</p><div className="form-grid"><label className="field"><span>code</span><input value={callbackCode} onChange={(e) => { setCallbackCode(e.target.value); }} /></label><label className="field"><span>state returned</span><input value={callbackState} onChange={(e) => setCallbackState(e.target.value)} /></label><div className="actions"><button className="button secondary" type="button" onClick={validateCallback}>Validate state</button><button className="button secondary" type="button" onClick={() => { try { checkAuthorizationResponse(authState, callbackState, callbackCode); updateTokenFromCallback(); } catch (cause) { fail(cause); } }}>Put code into token request</button></div></div></div>}
        <TextArea label="Token request JSON (form-encoded at a real token endpoint)" value={tokenRequest} onChange={setTokenRequest} rows={7} hint="Inspect/edit fields here. Sending secrets, codes, or client credentials is intentionally not implemented." />
        <TextArea label="Token Response JSON" value={tokenResponseText} onChange={(value) => { setTokenResponseText(value); setTokenResponseObject(null); }} rows={8} hint="Paste a token endpoint response. Token values are hidden in the summary; this page does not store them." />
        <div className="actions"><button className="button secondary" type="button" onClick={inspectTokenResponse} disabled={!tokenResponseText.trim()}>Inspect token response</button></div>
        {tokenResponseObject && <div className="findings"><h3>Token response fields</h3><dl>{Object.entries(tokenResponseObject).map(([key, value]) => <Fragment key={key}><dt>{key}</dt><dd>{["access_token", "refresh_token", "id_token"].includes(key) ? <code>[hidden secret, {typeof value === "string" ? value.length : "non-string"} characters]</code> : <code>{typeof value === "string" ? value : JSON.stringify(value)}</code>}</dd></Fragment>)}</dl><JsonView title="Raw token response (may expose credentials)" value={tokenResponseObject} /></div>}
        <div className="divider" /><h3>Credential Request</h3>
        {selectedConfiguration && <div className="profile-capabilities"><p><b>Selected profile</b> <code>{String(selectedConfiguration.format ?? "format not advertised")}</code></p><JsonView title="Proof types, algorithms, binding methods, and profile options from metadata" value={selectedConfiguration} /></div>}
        <div className="request-guidance">
          {profile === "openid4vci-1.0" && <label className="field"><span>Identify requested credential by</span><select value={requestIdentifierMode} onChange={(e) => setRequestIdentifierMode(e.target.value as "configuration" | "credential_identifier")}><option value="configuration">credential_configuration_id</option><option value="credential_identifier">credential_identifier from Token Response authorization_details</option></select></label>}
          {profile === "openid4vci-1.0" && requestIdentifierMode === "credential_identifier" && <label className="field"><span>credential_identifier</span><input value={credentialIdentifier} onChange={(e) => setCredentialIdentifier(e.target.value)} placeholder="Copy an identifier from the token response" /></label>}
          <label className="field"><span>Proof type</span><select value={proofType} onChange={(e) => setProofType(e.target.value)}>{(proofTypeOptions.length ? proofTypeOptions : ["jwt"]).map((type) => <option key={type} value={type}>{type}{proofTypeOptions.length ? " (issuer advertised)" : " (enter the issuer supported type)"}</option>)}</select><small>{proofTypeOptions.length ? "Options come from the selected configuration's proof_types_supported." : "No proof_types_supported values were found in this profile."}</small></label>
          <TextArea label="Signed proof JSON value(s) (optional until created by your wallet)" value={proofJson} onChange={setProofJson} rows={4} hint={profile === "openid4vci-1.0" ? "JWT proof: paste a JSON string or JSON array of compact proof JWTs. Do not use a placeholder; proofs must contain the issuer audience and current c_nonce when required." : "Paste the actual proof value for this draft profile; the workbench does not create signatures."} />
          {Boolean(metadata?.credential_response_encryption) && <TextArea label="credential_response_encryption (issuer metadata advertises response encryption)" value={responseEncryptionJson} onChange={setResponseEncryptionJson} rows={5} hint="Use the issuer's advertised algorithms and your wallet's public encryption JWK. If encryption_required is true, this request cannot be sent without valid values." />}
        </div>
        <div className="actions"><button className="button secondary" type="button" onClick={buildCredentialRequest}>Update template from selected profile</button></div>
        {requestFindings.map((finding) => <p className="finding error" key={finding}>{finding}</p>)}
        <TextArea label="Credential Request JSON" value={credentialRequest} onChange={setCredentialRequest} rows={12} hint="Add the proof JWT and supported request options from issuer metadata. The JSON editor preserves unknown extension fields." />
      </section>

      <section className="section pd-silk-panel" aria-labelledby="response-title"><div className="section-head"><div><span className="section-number">04</span><h2 id="response-title">Inspect issuer response</h2></div><span className="source-label">Paste the complete HTTP response body</span></div>
        <label className="field status-field"><span>HTTP status</span><input inputMode="numeric" value={responseStatus} onChange={(e) => { setResponseStatus(e.target.value); setResponseObject(null); setResponseFindings([]); }} /></label>
        <TextArea label="Credential, Deferred Credential, or Error Response JSON" value={credentialResponse} onChange={(value) => { setCredentialResponse(value); setResponseObject(null); setResponseFindings([]); }} rows={12} hint="Displays every response field, all credentials, deferred transaction details, notification IDs, and OAuth-style errors. JWT decoding is structural only." />
        <div className="actions"><button className="button primary" type="button" onClick={inspectResponse} disabled={!credentialResponse.trim()}>Inspect response</button></div>
        {responseObject && <div className="response-result"><div className="response-summary"><h3>Response details</h3><p><b>HTTP status</b><code>{responseStatus}</code></p>{responseFindings.map((finding) => <p className="finding error" key={finding}>{finding}</p>)}{Boolean(responseObject.error) && <p className="finding error"><b>{String(responseObject.error)}</b> {String(responseObject.error_description ?? "")}</p>}{deferred && <p className="finding">Deferred issuance: transaction_id <code>{String(responseObject.transaction_id)}</code>, interval <code>{String(responseObject.interval ?? "not supplied")}</code> seconds. Check the issuer's deferred_credential_endpoint before polling.</p>}{Boolean(responseObject.notification_id) && <p className="finding">Notification ID: <code>{String(responseObject.notification_id)}</code>. The issuer may advertise a notification_endpoint.</p>}</div>
          {credEntries.length > 0 ? credEntries.map((entry, index) => {
            const credential = entry && typeof entry === "object" && "credential" in entry ? (entry as JsonObject).credential : entry;
            return <CredentialDetail key={index} value={credential} index={index} />;
          }) : <JsonView title="Complete response fields" value={responseObject} />}
          {credEntries.length > 0 && <JsonView title="Complete response fields (including unknown extensions)" value={responseObject} />}
        </div>}
      </section>

      <footer className="vci-footer"><span>OpenID for Verifiable Credential Issuance 1.0</span><a href="https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html" target="_blank" rel="noreferrer">Open the final specification ↗</a></footer>

      <footer className="site-footer">
        <div className="footer-inner">
          <a className="wordmark footer-wordmark" href="https://protocoldev.org/"><span>protocol</span><span className="wordmark-slash">/</span><span>dev</span></a>
          <p>Open workbenches and reference implementations for developers working on protocols.</p>
        </div>
      </footer>
    </div>
  </main>;
}
