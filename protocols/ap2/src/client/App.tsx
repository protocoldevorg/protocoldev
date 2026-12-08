import { useState } from "react";
import { AP2_VERSION, buildMandateDraft, buildReceiptDraft, MAX_PUBLIC_KEY_SET_CHARS, parsePublicKeySet, verifyAp2Artifacts, type Ap2Artifacts, type VerificationReport } from "../shared/ap2";
import { MAX_CREDENTIAL_CHARS, inspectCredential, sha256Base64Url, type ParsedCompactJwt, type ParsedSdJwt } from "../shared/sd-jwt";

const fields: { key: keyof Ap2Artifacts; label: string; kind: string }[] = [
  { key: "checkoutJwt", label: "Merchant Checkout JWT", kind: "Compact JWS" },
  { key: "checkoutMandate", label: "Checkout Mandate", kind: "SD-JWT" },
  { key: "paymentMandate", label: "Payment Mandate", kind: "SD-JWT" },
  { key: "checkoutReceipt", label: "Checkout Receipt", kind: "Compact JWS" },
  { key: "paymentReceipt", label: "Payment Receipt", kind: "Compact JWS" },
];
const blank: Ap2Artifacts = { checkoutJwt: "", checkoutMandate: "", paymentMandate: "", checkoutReceipt: "", paymentReceipt: "" };

export function App() {
  const [artifacts, setArtifacts] = useState<Ap2Artifacts>(blank);
  const [keysText, setKeysText] = useState("");
  const [keysIssuer, setKeysIssuer] = useState("");
  const [report, setReport] = useState<VerificationReport | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [inspectId, setInspectId] = useState<keyof Ap2Artifacts | null>(null);
  const [inspection, setInspection] = useState<ParsedCompactJwt | ParsedSdJwt | null>(null);
  const [inspectionError, setInspectionError] = useState("");
  const [mode, setMode] = useState<"checkout" | "payment" | "checkoutReceipt" | "paymentReceipt">("checkout");
  const [draftFields, setDraftFields] = useState<Record<string, string>>({});
  const [draftJson, setDraftJson] = useState("");
  const [draftError, setDraftError] = useState("");

  const setArtifact = (key: keyof Ap2Artifacts, value: string) => {
    setArtifacts((old) => ({ ...old, [key]: value })); setReport(null); setError("");
  };
  async function verify() {
    setBusy(true); setError(""); setReport(null);
    try { setReport(await verifyAp2Artifacts(artifacts, parsePublicKeySet(keysText, keysIssuer))); }
    catch (e) { setError(e instanceof Error ? e.message : "Verification could not run."); }
    finally { setBusy(false); }
  }
  async function inspect(key: keyof Ap2Artifacts) {
    setInspectId(key); setInspection(null); setInspectionError("");
    try { setInspection(await inspectCredential(artifacts[key])); }
    catch (e) { setInspectionError(e instanceof Error ? e.message : "Could not inspect artifact."); }
  }
  function generateDraft() {
    setDraftError("");
    try {
      const draft = mode === "checkout" || mode === "payment"
        ? buildMandateDraft(mode, draftFields)
        : buildReceiptDraft(mode === "checkoutReceipt" ? "checkout" : "payment", draftFields);
      setDraftJson(JSON.stringify(draft, null, 2));
    }
    catch (e) { setDraftError(e instanceof Error ? e.message : "Some guided fields are invalid."); }
  }
  async function computeBindingHash(target: "checkout_hash" | "transaction_id" | "reference") {
    const token = target === "checkout_hash" || target === "transaction_id"
      ? draftFields.checkout_jwt || artifacts.checkoutJwt
      : artifacts[mode === "checkoutReceipt" ? "checkoutMandate" : "paymentMandate"];
    if (!token || token !== token.trim()) { setDraftError(target === "reference" ? "Paste the corresponding mandate without surrounding whitespace before computing its reference hash." : "Paste the exact Checkout JWT without surrounding whitespace before computing its hash."); return; }
    try { const hash = await sha256Base64Url(token); setDraftFields({ ...draftFields, [target]: hash }); setDraftError(""); }
    catch { setDraftError("The supplied artifact could not be hashed."); }
  }

  return <div className="app-shell">
    <header className="pd-global-header"><div className="pd-global-header-inner">
      <div className="pd-workbench-identity"><a className="pd-platform-home" href="https://protocoldev.org/" aria-label="ProtocolDev home"><span className="pd-wordmark">protocol<span className="pd-wordmark-slash">/</span>dev</span></a></div>
      <nav className="pd-global-header-nav" aria-label="Platform navigation"><a className="pd-global-header-link" href="https://protocoldev.org/#protocols">Protocols</a><a className="pd-global-header-link" href="https://protocoldev.org/discussions/">Discussions</a></nav>
    </div></header>
    <main className="workspace">
      <div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line" /> Agent Payments Protocol · {AP2_VERSION}</div><h1>Inspect AP2 artifacts</h1><p className="lede">Bring signed artifacts from your own merchant, trusted surface, or payment provider. Nothing is generated or sent for you.</p></div><a className="source-link" href="https://github.com/google-agentic-commerce/AP2/tree/v0.2.0/docs/ap2" target="_blank" rel="noreferrer">AP2 v0.2 docs ↗</a></div><nav className="pd-spec-links" aria-label="Specifications"><span className="pd-spec-links-label">Specs</span><a href="https://github.com/google-agentic-commerce/AP2/tree/v0.2.0/docs/ap2" target="_blank" rel="noreferrer">AP2 v0.2 specification <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a><a href="https://github.com/google-agentic-commerce/AP2/tree/v0.2.0/docs/ap2#sd-jwt" target="_blank" rel="noreferrer">SD-JWT <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a><a href="https://github.com/google-agentic-commerce/AP2/tree/v0.2.0/docs/ap2#mandates" target="_blank" rel="noreferrer">Mandates <span className="pd-spec-links-arrow" aria-hidden="true">↗</span></a></nav>

      <section className="notice"><div className="notice-icon" aria-hidden="true">i</div><div><strong>Local verification against keys you provide</strong><p>This checks signatures, AP2 v0.2 mandate fields, disclosure digests, and cryptographic references. A supplied public key is not a trust decision, and passing checks is not AP2 certification.</p></div><span className="notice-tag">Browser only</span></section>

      <section className="panel artifact-panel"><div className="panel-heading"><div><div className="section-kicker">INPUT ARTIFACTS</div><h2>Paste real protocol data</h2></div><span className="count-pill">5 artifact types</span></div>
        <div className="artifact-input-grid">{fields.map((field) => <div className="artifact-input" key={field.key}><div className="artifact-input-heading"><strong>{field.label}</strong><button className="inspect-button" type="button" onClick={() => void inspect(field.key)} disabled={!artifacts[field.key].trim()}>Inspect</button></div><small className="artifact-kind">{field.kind} · optional</small><textarea aria-label={field.label} value={artifacts[field.key]} onChange={(e) => setArtifact(field.key, e.target.value)} maxLength={MAX_CREDENTIAL_CHARS} spellCheck={false} autoCapitalize="off" autoCorrect="off" placeholder={`Paste ${field.label.toLowerCase()}…`} /></div>)}</div>
        <p className="field-help">Binding checks use exact token bytes. Surrounding whitespace is rejected so a copied artifact is never silently normalized.</p>
      </section>

      <div className="workbench-grid"><section className="panel" aria-labelledby="key-title"><div className="panel-heading"><div><div className="section-kicker">TRUST INPUT</div><h2 id="key-title">Issuer public keys</h2></div></div><p className="panel-intro">Paste a public ES256 key set from your issuer. A standard JWKS can be entered directly with its issuer URL below; a multi-issuer set can include `issuer`, `kid`, and `publicJwk` in each entry. Private keys are rejected.</p><label className="builder-input"><span><strong>JWKS issuer URL</strong><small>Used when pasted keys do not include an issuer</small></span><input value={keysIssuer} onChange={(e) => { setKeysIssuer(e.target.value); setReport(null); }} type="url" placeholder="https://issuer.example" /></label><textarea className="key-editor" value={keysText} onChange={(e) => { setKeysText(e.target.value); setReport(null); }} maxLength={MAX_PUBLIC_KEY_SET_CHARS} spellCheck={false} placeholder={'{\n  "keys": [\n    { "kty": "EC", "crv": "P-256", "kid": "key-1", "x": "…", "y": "…", "alg": "ES256", "use": "sig" }\n  ]\n}'} /><p className="field-help">Issuer and kid must match the JWT claims/header. Only ES256 P-256 public JWKs are supported. For multiple issuers, annotate each JWK in the array with `issuer`.</p>
        <button className="button button-primary verify-button" type="button" onClick={verify} disabled={busy}>{busy ? "Checking…" : "Verify supplied artifacts"}</button>{error && <div role="alert" className="inline-error">{error}</div>}</section>

        <section className="panel" aria-labelledby="builder-title"><div className="panel-heading"><div><div className="section-kicker">GUIDED CLAIM BUILDER</div><h2 id="builder-title">Build mandate content</h2></div></div><p className="panel-intro">Prepare unsigned claim JSON from the AP2 v0.2 fields. A real trusted surface must obtain user authorization and sign it; this tool never fabricates consent or keys.</p>
          <label className="field-label" htmlFor="mandate-kind">AP2 artifact schema</label><select id="mandate-kind" className="builder-select" value={mode} onChange={(e) => { setMode(e.target.value as typeof mode); setDraftJson(""); setDraftError(""); }}><option value="checkout">Checkout Mandate · mandate.checkout.1</option><option value="payment">Payment Mandate · mandate.payment.1</option><option value="checkoutReceipt">Checkout Receipt</option><option value="paymentReceipt">Payment Receipt</option></select>
          {(mode === "checkout" || mode === "payment") ? mode === "checkout" ? <><BuilderInput label="checkout_jwt" help="Exact compact, merchant-signed Checkout JWT" value={draftFields.checkout_jwt ?? ""} onChange={(v) => setDraftFields({ ...draftFields, checkout_jwt: v })} /><BuilderInput label="checkout_hash" help="Base64url SHA-256 of the exact checkout_jwt value" value={draftFields.checkout_hash ?? ""} onChange={(v) => setDraftFields({ ...draftFields, checkout_hash: v })} /><button className="text-button" type="button" onClick={() => void computeBindingHash("checkout_hash")}>Compute hash from supplied Checkout JWT</button></> : <><BuilderInput label="transaction_id" help="Checkout JWT hash using the SD-JWT digest algorithm (sha-256 here)" value={draftFields.transaction_id ?? ""} onChange={(v) => setDraftFields({ ...draftFields, transaction_id: v })} /><button className="text-button" type="button" onClick={() => void computeBindingHash("transaction_id")}>Compute from supplied Checkout JWT</button><BuilderInput label="payee" help='Merchant object JSON, for example {"id":"…","name":"…"}' value={draftFields.payee ?? ""} onChange={(v) => setDraftFields({ ...draftFields, payee: v })} /><BuilderInput label="pisp · optional" help="PISP object JSON from the AP2 schema" value={draftFields.pisp ?? ""} onChange={(v) => setDraftFields({ ...draftFields, pisp: v })} /><BuilderInput label="payment_amount" help='Amount JSON in ISO 4217 minor units, for example {"amount":27999,"currency":"USD"}' value={draftFields.payment_amount ?? ""} onChange={(v) => setDraftFields({ ...draftFields, payment_amount: v })} /><BuilderInput label="payment_instrument" help='Instrument object JSON, for example {"id":"…","type":"…"}' value={draftFields.payment_instrument ?? ""} onChange={(v) => setDraftFields({ ...draftFields, payment_instrument: v })} /><BuilderInput label="execution_date · optional" help="ISO 8601 execution date string" value={draftFields.execution_date ?? ""} onChange={(v) => setDraftFields({ ...draftFields, execution_date: v })} /><BuilderInput label="risk_data · optional" help="Object JSON containing Trusted Surface risk signals" value={draftFields.risk_data ?? ""} onChange={(v) => setDraftFields({ ...draftFields, risk_data: v })} /></> : <><BuilderInput label="iss" help="Receipt issuer identifier" value={draftFields.iss ?? ""} onChange={(v) => setDraftFields({ ...draftFields, iss: v })} /><BuilderInput label="iat" help="Receipt issue time as Unix epoch seconds" value={draftFields.iat ?? ""} onChange={(v) => setDraftFields({ ...draftFields, iat: v })} /><BuilderInput label="reference" help="SHA-256 hash of the closed mandate presentation" value={draftFields.reference ?? ""} onChange={(v) => setDraftFields({ ...draftFields, reference: v })} /><button className="text-button" type="button" onClick={() => void computeBindingHash("reference")}>Compute from supplied mandate</button><label className="field-label" htmlFor="receipt-status">status</label><select id="receipt-status" className="builder-select" value={draftFields.status ?? ""} onChange={(e) => setDraftFields({ ...draftFields, status: e.target.value })}><option value="">Select status</option><option value="Success">Success</option><option value="Error">Error</option></select>{mode === "checkoutReceipt" ? draftFields.status === "Success" ? <BuilderInput label="order_id" help="Required when checkout status is Success" value={draftFields.order_id ?? ""} onChange={(v) => setDraftFields({ ...draftFields, order_id: v })} /> : null : <BuilderInput label="payment_id" help="Required for payment receipts" value={draftFields.payment_id ?? ""} onChange={(v) => setDraftFields({ ...draftFields, payment_id: v })} />}{mode === "paymentReceipt" && draftFields.status === "Success" && <><BuilderInput label="psp_confirmation_id" help="Required for successful payment receipts" value={draftFields.psp_confirmation_id ?? ""} onChange={(v) => setDraftFields({ ...draftFields, psp_confirmation_id: v })} /><BuilderInput label="network_confirmation_id" help="Required for successful payment receipts" value={draftFields.network_confirmation_id ?? ""} onChange={(v) => setDraftFields({ ...draftFields, network_confirmation_id: v })} /></>}{draftFields.status === "Error" && <><BuilderInput label="error" help="Required for error receipts" value={draftFields.error ?? ""} onChange={(v) => setDraftFields({ ...draftFields, error: v })} /><BuilderInput label="error_description" help="Required for error receipts" value={draftFields.error_description ?? ""} onChange={(v) => setDraftFields({ ...draftFields, error_description: v })} /></>}</>}
          <BuilderInput label="iat · optional" help="Mandate issue time as Unix epoch seconds" value={draftFields.iat ?? ""} onChange={(v) => setDraftFields({ ...draftFields, iat: v })} /><BuilderInput label="exp · optional" help="Mandate expiry as Unix epoch seconds" value={draftFields.exp ?? ""} onChange={(v) => setDraftFields({ ...draftFields, exp: v })} />
          <button className="button button-secondary" type="button" onClick={generateDraft}>Generate unsigned JSON</button>{draftError && <div role="alert" className="inline-error">{draftError}</div>}<label className="field-label draft-label" htmlFor="draft-json">Raw JSON · editable</label><textarea id="draft-json" className="token-editor draft-editor" value={draftJson} onChange={(e) => setDraftJson(e.target.value)} spellCheck={false} placeholder="Generated claim JSON appears here. You can edit it directly." />
        </section></div>

      {inspectId && <section className="panel inspection-panel"><div className="panel-heading"><div><div className="section-kicker">UNVERIFIED DECODE</div><h2>{fields.find((f) => f.key === inspectId)?.label}</h2></div><button className="button button-secondary" type="button" onClick={() => { setInspectId(null); setInspection(null); }}>Close</button></div>{inspectionError && <div role="alert" className="inline-error">{inspectionError}</div>}{inspection && <Inspection inspection={inspection} />}</section>}
      {report && <section className="panel"><div className="panel-heading"><div><div className="section-kicker">CHECK-BY-CHECK RESULTS</div><h2>Verification report</h2></div><span className={`count-pill ${report.status}`}>{report.status.toUpperCase()}</span></div><VerificationView report={report} /></section>}

      <footer className="page-footer"><span>ProtocolDev · AP2 Artifact Inspector</span><span>AP2 v0.2.0 · Scoped verification</span></footer>

      <footer className="site-footer">
        <div className="footer-inner">
          <a className="wordmark footer-wordmark" href="https://protocoldev.org/"><span>protocol</span><span className="wordmark-slash">/</span><span>dev</span></a>
          <p>Open workbenches and reference implementations for developers working on protocols.</p>
        </div>
      </footer>
    </main>
  </div>;
}

function BuilderInput({ label, help, value, onChange }: { label: string; help: string; value: string; onChange(value: string): void }) { return <label className="builder-input"><span><strong>{label}</strong><small>{help}</small></span><textarea value={value} onChange={(e) => onChange(e.target.value)} spellCheck={false} /></label>; }
function VerificationView({ report }: { report: VerificationReport }) { return <div className="verification-report"><div className={`report-summary ${report.status}`}><strong>{report.status === "pass" ? "All implemented checks passed" : report.status === "fail" ? "One or more checks failed" : "Partial verification"}</strong><span>{report.checks.filter((c) => c.status === "pass").length} passed · {report.checks.filter((c) => c.status === "fail").length} failed · {report.checks.filter((c) => c.status === "unsupported").length} unsupported</span></div>{report.checks.map((check, i) => <div key={`${check.name}-${i}`} className={`check-row ${check.status}`}><span className="check-symbol">{check.status === "pass" ? "✓" : check.status === "fail" ? "×" : "?"}</span><div className="check-copy"><strong>{check.artifact} · {check.name}</strong><small>{check.detail}</small></div><span className={`result-badge ${check.status}`}>{check.status}</span></div>)}</div>; }
function Inspection({ inspection }: { inspection: ParsedCompactJwt | ParsedSdJwt }) { return <><p className="field-help">Decoded only. No signature, issuer trust, expiry, schema, or SD-JWT binding checks have run unless reported above.</p><Code title="Protected header" value={inspection.header} /><Code title="Signed payload" value={inspection.payload} />{inspection.format === "sd-jwt" && <><Code title="Claims after supported disclosure application" value={inspection.claims} /><Code title="Disclosure check results" value={inspection.disclosures.map(({ name, digest, state, detail, value }) => ({ name, digest, state, detail, value }))} />{inspection.keyBindingJwt && <><Code title="KB-JWT protected header" value={inspection.keyBindingJwt.header} /><Code title="KB-JWT payload (unverified)" value={inspection.keyBindingJwt.payload} /></>}</>}</>; }
function Code({ title, value }: { title: string; value: unknown }) { return <details className="code-block"><summary>{title}</summary><pre>{JSON.stringify(value, null, 2)}</pre></details>; }
