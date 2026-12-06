import { useState } from "react";
import { BadgeCheck, CheckCircle2, FileJson, Fingerprint, Globe, Key, Search, XCircle, AlertCircle } from "lucide-react";
import type { SessionVerificationCheck, ValidationIssue } from "@shared/types";
import { JsonBlock, JwtBreakdown } from "./JsonInspector";

export function ValidatorTab() {
  const selfHost =
    typeof window !== "undefined" ? window.location.host : "poppy.protocoldev.org";

  const [mode, setMode] = useState<"domain" | "jwt" | "oidc" | "json">("domain");

  // Domain Audit state
  const [domainInput, setDomainInput] = useState(selfHost);
  const [runProbe, setRunProbe] = useState(true);
  const [domainLoading, setDomainLoading] = useState(false);
  const [domainError, setDomainError] = useState<string | null>(null);
  const [domainResult, setDomainResult] = useState<{
    targetOrigin: string;
    checks: Array<{
      id: string;
      label: string;
      status: "pass" | "warn" | "fail" | "skip";
      detail: string;
    }>;
    issues: ValidationIssue[];
    documents: Record<string, unknown>;
  } | null>(null);

  // JWT Verifier state
  const [jwtInput, setJwtInput] = useState("");
  const [jwtHtm, setJwtHtm] = useState("");
  const [jwtHtu, setJwtHtu] = useState("");
  const [jwtAud, setJwtAud] = useState("");
  const [jwtResult, setJwtResult] = useState<Record<string, unknown> | null>(null);
  const [jwtError, setJwtError] = useState<string | null>(null);

  // OpenID Connect ID Token verification state
  const [oidcToken, setOidcToken] = useState("");
  const [oidcIssuer, setOidcIssuer] = useState(
    typeof window !== "undefined" ? window.location.origin : "https://poppy.protocoldev.org",
  );
  const [oidcClientId, setOidcClientId] = useState(
    typeof window !== "undefined" ? `${window.location.origin}/agent/client.json` : "https://poppy.protocoldev.org/agent/client.json",
  );
  const [oidcNonce, setOidcNonce] = useState("");
  const [oidcJwks, setOidcJwks] = useState('{\n  "keys": []\n}');
  const [oidcResult, setOidcResult] = useState<Record<string, unknown> | null>(null);
  const [oidcError, setOidcError] = useState<string | null>(null);

  // JSON Schema Validator state
  const [jsonKind, setJsonKind] = useState<
    "poppy" | "client-metadata" | "authorization-server" | "protected-resource" | "openid-provider"
  >("poppy");
  const [rawJson, setRawJson] = useState(`{
  "protocol_version": "1.0",
  "organization": {
    "name": "Example Store",
    "domain": "example.com"
  },
  "auth": {
    "issuer": "https://example.com",
    "scopes": {
      "orders:read": "Read your order history"
    },
    "scope_hints": {
      "orders:read": { "changes": "none", "personal_data": true }
    }
  },
  "apis": [
    {
      "type": "mcp",
      "url": "https://example.com/mcp",
      "description": "Product catalog and order tools"
    }
  ]
}`);
  const [jsonResult, setJsonResult] = useState<{
    valid: boolean;
    issues: ValidationIssue[];
  } | null>(null);

  const runDomainAudit = async (overrideDomain?: string) => {
    const target = overrideDomain ?? domainInput;
    if (overrideDomain) setDomainInput(overrideDomain);
    setDomainLoading(true);
    setDomainError(null);
    try {
      const res = await fetch("/api/playground/inspect-domain", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ domain: target, runProbe }),
      });
      const result = await res.json() as NonNullable<typeof domainResult> & { error?: string };
      if (!res.ok) throw new Error(result.error || `The audit failed (HTTP ${res.status}).`);
      setDomainResult(result);
    } catch (error) {
      setDomainError(error instanceof Error ? error.message : "The domain audit could not complete.");
    } finally {
      setDomainLoading(false);
    }
  };

  const verifyJwt = async () => {
    setJwtError(null);
    try {
      const res = await fetch("/api/playground/verify-jwt", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          token: jwtInput,
          htm: jwtHtm || undefined,
          htu: jwtHtu || undefined,
          aud: jwtAud || undefined,
        }),
      });
      setJwtResult(await res.json());
    } catch (error) {
      setJwtError(error instanceof Error ? error.message : "The JWT could not be checked.");
    }
  };

  const useDiscoveredOpenIdJwks = () => {
    const provider = domainResult?.documents.openIdProvider as { issuer?: string } | undefined;
    const jwks = domainResult?.documents.openIdJwks as { keys?: unknown[] } | undefined;
    if (provider?.issuer) setOidcIssuer(provider.issuer);
    if (jwks) setOidcJwks(JSON.stringify(jwks, null, 2));
  };

  const verifyOidcToken = async () => {
    setOidcError(null);
    setOidcResult(null);
    try {
      const parsedJwks = JSON.parse(oidcJwks);
      const res = await fetch("/api/playground/verify-oidc-token", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          token: oidcToken,
          issuer: oidcIssuer,
          clientId: oidcClientId,
          nonce: oidcNonce || undefined,
          jwks: parsedJwks,
        }),
      });
      const result = await res.json() as Record<string, unknown>;
      if (!res.ok) throw new Error(String(result.error ?? `Verification failed (HTTP ${res.status}).`));
      setOidcResult(result);
    } catch (error) {
      setOidcError(error instanceof Error ? error.message : "The ID Token could not be checked.");
    }
  };

  const validateJsonDoc = async () => {
    try {
      const parsed = JSON.parse(rawJson);
      const res = await fetch("/api/playground/validate-json", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ kind: jsonKind, json: parsed }),
      });
      setJsonResult(await res.json());
    } catch (err) {
      setJsonResult({
        valid: false,
        issues: [
          {
            level: "error",
            code: "json.parse",
            path: "$",
            message: err instanceof Error ? err.message : "Invalid JSON syntax",
          },
        ],
      });
    }
  };

  return (
    <div className="space-y-6">
      <section className="poppy-page-intro">
        <div>
          <h2 className="poppy-page-title">Validate metadata and tokens.</h2>
        </div>
        <p className="poppy-page-description">
          Inspect OAuth and OpenID Connect discovery, verify ID Tokens and signed sessions, or validate metadata.
        </p>
      </section>

      {/* Sub-mode switcher */}
      <div className="flex flex-wrap gap-2">
        {(
          [
            ["domain", "Live Domain Auditor", Globe],
            ["jwt", "Poppy-Session JWT Verifier", Key],
            ["oidc", "OpenID Connect ID Token", Fingerprint],
            ["json", "Protocol Metadata Validator", FileJson],
          ] as const
        ).map(([id, label, Icon]) => (
          <button
            key={id}
            type="button"
            onClick={() => setMode(id)}
            className={`inline-flex items-center gap-2 rounded-xl border px-4 py-2 text-xs font-semibold transition ${
              mode === id
                ? "border-indigo-500 bg-indigo-600/20 text-white"
                : "border-slate-800 bg-slate-900/60 text-slate-400 hover:text-slate-200"
            }`}
          >
            <Icon className="h-4 w-4" />
            {label}
          </button>
        ))}
      </div>

      {mode === "domain" && (
        <div className="space-y-4">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex flex-col gap-3 sm:flex-row">
              <input
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") runDomainAudit();
                }}
                placeholder="domain or issuer URL (https://example.com/issuer)"
                className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
              <label className="flex items-center gap-2 rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={runProbe}
                  onChange={(e) => setRunProbe(e.target.checked)}
                  className="h-4 w-4 accent-indigo-500"
                />
                Run live Poppy-Session probe
              </label>
              <button
                type="button"
                disabled={domainLoading}
                onClick={() => runDomainAudit()}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-indigo-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                <Search className="h-4 w-4" />
                {domainLoading ? "Auditing..." : "Audit Domain"}
              </button>
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span>Quick presets:</span>
              <button
                type="button"
                onClick={() => runDomainAudit(selfHost)}
                className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 text-slate-200 hover:bg-slate-700"
              >
                {selfHost}
              </button>
              <button
                type="button"
                onClick={() => runDomainAudit("personalagentprotocol.org")}
                className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 text-slate-200 hover:bg-slate-700"
              >
                personalagentprotocol.org
              </button>
            </div>
          </div>

          {domainError && <p className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200" role="alert">{domainError}</p>}

          {domainResult && (
            <div className="space-y-4">
              <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
                {domainResult.checks.map((chk) => (
                  <div
                    key={chk.id}
                    className={`rounded-xl border p-3.5 text-xs ${
                      chk.status === "pass"
                        ? "border-emerald-500/30 bg-emerald-500/5"
                        : chk.status === "fail"
                          ? "border-rose-500/30 bg-rose-500/10"
                          : "border-amber-500/30 bg-amber-500/5"
                    }`}
                  >
                    <div className="flex items-center gap-2 font-semibold text-white">
                      {chk.status === "pass" ? (
                        <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                      ) : chk.status === "fail" ? (
                        <XCircle className="h-4 w-4 text-rose-400" />
                      ) : (
                        <AlertCircle className="h-4 w-4 text-amber-400" />
                      )}
                      <span>{chk.label}</span>
                    </div>
                    <p className="mt-1.5 text-slate-300">{chk.detail}</p>
                  </div>
                ))}
              </div>

              {domainResult.issues.length > 0 && (
                <JsonBlock title="Diagnostics & Schema Issues" data={domainResult.issues} />
              )}

              {Boolean(domainResult.documents.openIdJwks) && (
                <button
                  type="button"
                  onClick={() => {
                    useDiscoveredOpenIdJwks();
                    setMode("oidc");
                  }}
                  className="rounded-xl border border-indigo-500/40 bg-indigo-500/10 px-4 py-2 text-xs font-semibold text-indigo-100 hover:bg-indigo-500/20"
                >
                  Use discovered OpenID keys to verify an ID Token
                </button>
              )}

              <div className="grid gap-4 lg:grid-cols-2">
                {Boolean(domainResult.documents.poppy) && (
                  <JsonBlock title="/.well-known/poppy.json" data={domainResult.documents.poppy} />
                )}
                {Boolean(domainResult.documents.authorizationServer) && (
                  <JsonBlock
                    title="/.well-known/oauth-authorization-server"
                    data={domainResult.documents.authorizationServer}
                  />
                )}
                {Boolean(domainResult.documents.protectedResource) && (
                  <JsonBlock
                    title="/.well-known/oauth-protected-resource"
                    data={domainResult.documents.protectedResource}
                  />
                )}
                {Boolean(domainResult.documents.jwks) && (
                  <JsonBlock title="JWKS" data={domainResult.documents.jwks} />
                )}
                {Boolean(domainResult.documents.openIdProvider) && (
                  <JsonBlock
                    title="/.well-known/openid-configuration"
                    data={domainResult.documents.openIdProvider}
                  />
                )}
                {Boolean(domainResult.documents.openIdJwks) && (
                  <JsonBlock title="OpenID Provider JWKS" data={domainResult.documents.openIdJwks} />
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {mode === "jwt" && (
        <div className="space-y-4">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
            <textarea
              rows={5}
              value={jwtInput}
              onChange={(e) => setJwtInput(e.target.value)}
              placeholder="Paste a Poppy-Session JWT (poppy-session+jwt) or Delegation JWT (poppy-delegation+jwt)..."
              className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
            />
            <div className="grid gap-2 sm:grid-cols-3">
              <input
                value={jwtHtm}
                onChange={(e) => setJwtHtm(e.target.value)}
                placeholder="Expected htm (optional, defaults to claim)"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
              <input
                value={jwtHtu}
                onChange={(e) => setJwtHtu(e.target.value)}
                placeholder="Expected htu (optional, defaults to claim)"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
              <input
                value={jwtAud}
                onChange={(e) => setJwtAud(e.target.value)}
                placeholder="Expected aud (optional, defaults to claim)"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
            </div>
            <button
              type="button"
              onClick={verifyJwt}
              className="rounded-xl bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
            >
              Decode & Cryptographically Verify
            </button>
            {jwtError && <p className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200" role="alert">{jwtError}</p>}
          </div>

          {jwtResult && (
            <div className="space-y-4">
              {Boolean(
                (jwtResult.verification as { checks?: SessionVerificationCheck[] } | undefined)
                  ?.checks,
              ) && (
                <JsonBlock
                  title="Verification Checks"
                  data={
                    (jwtResult.verification as { checks: SessionVerificationCheck[] }).checks
                  }
                />
              )}
              <JwtBreakdown
                title={String(jwtResult.kind ?? "Decoded JWT")}
                rawJwt={jwtInput}
                decoded={
                  jwtResult.decoded as {
                    header: Record<string, unknown>;
                    payload: Record<string, unknown>;
                  }
                }
              />
              {Boolean(jwtResult.decodedDelegation) && (
                <JwtBreakdown
                  title="Embedded Delegation (poppy_dlg)"
                  rawJwt={undefined}
                  decoded={
                    jwtResult.decodedDelegation as {
                      header: Record<string, unknown>;
                      payload: Record<string, unknown>;
                    }
                  }
                />
              )}
            </div>
          )}
        </div>
      )}

      {mode === "oidc" && (
        <div className="grid gap-4 lg:grid-cols-2">
          <div className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Verify a signed ID Token</h3>
              <p className="mt-1 text-xs text-slate-400">
                Signature verification uses only the public JWKS you provide or discover. The verifier ignores token header URLs such as jku and x5u.
              </p>
            </div>
            <textarea
              rows={5}
              value={oidcToken}
              onChange={(e) => setOidcToken(e.target.value)}
              placeholder="Paste a compact ID Token"
              aria-label="ID Token"
              className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
            />
            <div className="grid gap-2 sm:grid-cols-2">
              <input
                value={oidcIssuer}
                onChange={(e) => setOidcIssuer(e.target.value)}
                placeholder="Expected issuer URL"
                aria-label="Expected issuer"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
              <input
                value={oidcClientId}
                onChange={(e) => setOidcClientId(e.target.value)}
                placeholder="Client ID / expected audience"
                aria-label="Client ID"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
              <input
                value={oidcNonce}
                onChange={(e) => setOidcNonce(e.target.value)}
                placeholder="Expected nonce (optional)"
                aria-label="Expected nonce"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white sm:col-span-2"
              />
            </div>
            <textarea
              rows={9}
              value={oidcJwks}
              onChange={(e) => setOidcJwks(e.target.value)}
              aria-label="Public JWKS"
              className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-200 focus:border-indigo-500 focus:outline-none"
            />
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={verifyOidcToken}
                disabled={!oidcToken.trim() || !oidcIssuer.trim() || !oidcClientId.trim()}
                className="inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                <Fingerprint className="h-4 w-4" />
                Verify ID Token
              </button>
              {Boolean(domainResult?.documents.openIdJwks) && (
                <button
                  type="button"
                  onClick={useDiscoveredOpenIdJwks}
                  className="rounded-xl border border-slate-700 px-4 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-800"
                >
                  Use discovered JWKS
                </button>
              )}
            </div>
            {oidcError && <p className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200" role="alert">{oidcError}</p>}
          </div>

          <div className="space-y-3">
            {oidcResult ? (
              <>
                <div className={`rounded-2xl border p-4 ${oidcResult.verified === true ? "border-emerald-500/30 bg-emerald-500/10" : "border-rose-500/30 bg-rose-500/10"}`}>
                  <div className="flex items-center gap-2 text-sm font-semibold text-white">
                    {oidcResult.verified === true ? <BadgeCheck className="h-5 w-5 text-emerald-400" /> : <XCircle className="h-5 w-5 text-rose-400" />}
                    <span>{oidcResult.verified === true ? "ID Token verified" : "ID Token not verified"}</span>
                  </div>
                  <p className="mt-1 text-xs text-slate-300">
                    Claims are labeled verified only when the signature and every required claim check pass.
                  </p>
                </div>
                <JsonBlock title="Verification Checks" data={oidcResult.checks ?? []} />
                <JsonBlock title="Decoded Claims (Unverified)" data={oidcResult.decodedUnverified ?? null} />
                {Boolean(oidcResult.verifiedClaims) && (
                  <JsonBlock title="Verified Claims" data={oidcResult.verifiedClaims} />
                )}
              </>
            ) : (
              <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-8 text-center text-xs text-slate-400">
                Provide the expected issuer, client ID, and public JWKS to check the signature and ID Token claims.
              </div>
            )}
          </div>
        </div>
      )}

      {mode === "json" && (
        <div className="grid gap-4 lg:grid-cols-2">
          <div className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex items-center justify-between gap-2">
              <select
                value={jsonKind}
                onChange={(e) => setJsonKind(e.target.value as typeof jsonKind)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              >
                <option value="poppy">/.well-known/poppy.json</option>
                <option value="client-metadata">Personal Agent CIMD (client.json)</option>
                <option value="authorization-server">/.well-known/oauth-authorization-server</option>
                <option value="protected-resource">/.well-known/oauth-protected-resource</option>
                <option value="openid-provider">/.well-known/openid-configuration</option>
              </select>
              <button
                type="button"
                onClick={validateJsonDoc}
                className="rounded-xl bg-indigo-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500"
              >
                Validate Schema
              </button>
            </div>
            <textarea
              rows={18}
              value={rawJson}
              onChange={(e) => setRawJson(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-200 focus:border-indigo-500 focus:outline-none"
            />
          </div>

          <div className="space-y-3">
            {jsonResult ? (
              <div
                className={`rounded-2xl border p-4 ${
                  jsonResult.valid
                    ? "border-emerald-500/30 bg-emerald-500/10"
                    : "border-rose-500/30 bg-rose-500/10"
                }`}
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  {jsonResult.valid ? (
                    <CheckCircle2 className="h-5 w-5 text-emerald-400" />
                  ) : (
                    <XCircle className="h-5 w-5 text-rose-400" />
                  )}
                  <span>
                    {jsonResult.valid
                      ? "Valid! Matches the selected schema."
                      : `${jsonResult.issues.length} validation issue(s) found`}
                  </span>
                </div>
                {jsonResult.issues.length > 0 && (
                  <div className="mt-3">
                    <JsonBlock title="Issues" data={jsonResult.issues} />
                  </div>
                )}
              </div>
            ) : (
              <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-8 text-center text-xs text-slate-400">
                Edit JSON on the left and click <strong>Validate Schema</strong>.
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
