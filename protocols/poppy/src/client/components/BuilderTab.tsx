import { useMemo, useState } from "react";
import { CheckCircle2, Code2, XCircle } from "lucide-react";
import { validateClientMetadata, validatePoppyJson } from "@shared/schemas";
import { JsonBlock } from "./JsonInspector";

export function BuilderTab() {
  const [artifact, setArtifact] = useState<"company" | "agent">("company");

  // Company manifest inputs
  const [orgName, setOrgName] = useState("Acme Outdoor Gear");
  const [domain, setDomain] = useState("acme.example.com");
  const [protocolVersion, setProtocolVersion] = useState("1.0");
  const [enableAuth, setEnableAuth] = useState(true);
  const [enableAgent, setEnableAgent] = useState(true);
  const [enableMcp, setEnableMcp] = useState(true);
  const [enableOpenApi, setEnableOpenApi] = useState(true);
  const [enableBrowserJoin, setEnableBrowserJoin] = useState(true);

  // Agent CIMD inputs
  const [agentName, setAgentName] = useState("Atlas Personal Agent");
  const [agentOrigin, setAgentOrigin] = useState("https://agent.example.com");

  const companyManifest = useMemo(() => {
    const base = `https://${domain.trim() || "acme.example.com"}`;
    const doc: Record<string, unknown> = {
      protocol_version: protocolVersion,
      organization: {
        name: orgName,
        domain: domain.trim(),
        logo_uri: `${base}/logo.png`,
      },
    };
    if (enableAuth) {
      doc.auth = {
        issuer: base,
        scopes: {
          "orders:read": "View order status and tracking",
          "orders:write": "Place or modify orders",
          ...(enableBrowserJoin
            ? { "poppy:browser-sign-in": "Join signed-in session in browser" }
            : {}),
        },
        scope_hints: {
          "orders:read": { changes: "none", personal_data: true },
          "orders:write": { changes: "reversible", personal_data: true },
        },
      };
    }
    if (enableAgent) {
      doc.agent = {
        protocols: [
          {
            type: "poppy",
            endpoint: `${base}/poppy/conversations`,
            description: "Company support and order assistant",
            access: "session",
          },
        ],
      };
    }
    const apis: Array<Record<string, string>> = [];
    if (enableOpenApi) {
      apis.push({
        type: "openapi",
        url: `${base}/openapi.json`,
        description: "REST API for catalog and orders",
      });
    }
    if (enableMcp) {
      apis.push({
        type: "mcp",
        url: `${base}/mcp`,
        description: "Streamable HTTP MCP server",
      });
    }
    if (apis.length > 0) doc.apis = apis;
    if (enableBrowserJoin) {
      doc.web = { browser_session_endpoint: `${base}/poppy/browser-session` };
    }
    return doc;
  }, [
    orgName,
    domain,
    protocolVersion,
    enableAuth,
    enableAgent,
    enableMcp,
    enableOpenApi,
    enableBrowserJoin,
  ]);

  const agentManifest = useMemo(() => {
    const base = agentOrigin.trim().replace(/\/+$/, "") || "https://agent.example.com";
    return {
      client_id: `${base}/client.json`,
      client_name: agentName,
      logo_uri: `${base}/logo.png`,
      jwks_uri: `${base}/jwks.json`,
      redirect_uris: [`${base}/oauth/callback`, "http://127.0.0.1:8787/callback"],
      token_endpoint_auth_method: "private_key_jwt",
    };
  }, [agentName, agentOrigin]);

  const validation = useMemo(() => {
    return artifact === "company"
      ? validatePoppyJson(companyManifest)
      : validateClientMetadata(agentManifest);
  }, [artifact, companyManifest, agentManifest]);

  const tsSnippet = `import { signDelegation, signSessionJwt, generateKeyPairJwk } from "./poppy-crypto";

// 1. Mint ephemeral ES256 delegated key + poppy_dlg delegation
const delegated = await generateKeyPairJwk("ES256");
const delegationJwt = await signDelegation({
  rootPrivateJwk,
  rootAlg: "ES256",
  rootKid,
  delegatedPublicJwk: delegated.publicJwk,
  iss: "https://poppy.protocoldev.org/agent/client.json",
});

// 2. Sign per-request Poppy-Session JWT bound to method & URL
const sessionJwt = await signSessionJwt({
  delegatedPrivateJwk: delegated.privateJwk,
  delegatedPublicJwk: delegated.publicJwk,
  delegationJwt,
  iss: "https://poppy.protocoldev.org/agent/client.json",
  aud: "https://${domain}",
  sid: crypto.randomUUID(),
  sub: "pairwise_user_opaque_id",
  htm: "GET",
  htu: "https://${domain}/api/demo/catalog",
});

const res = await fetch("https://${domain}/api/demo/catalog", {
  headers: {
    "Poppy-Version": "${protocolVersion}",
    "Poppy-Session": sessionJwt,
  },
});`;

  return (
    <div className="space-y-6">
      <section className="poppy-page-intro">
        <div>
          <h2 className="poppy-page-title">Build a Poppy manifest.</h2>
        </div>
        <p className="poppy-page-description">
          Create company discovery or agent metadata with live schema checks and code you can adapt.
        </p>
      </section>

      <div className="grid gap-5 lg:grid-cols-12">
      <div className="space-y-4 lg:col-span-5">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 space-y-4">
          <div className="grid grid-cols-2 gap-1.5 rounded-xl bg-slate-950 p-1 text-xs">
            <button
              type="button"
              onClick={() => setArtifact("company")}
              className={`rounded-lg py-1.5 font-semibold ${
                artifact === "company" ? "bg-indigo-600 text-white" : "text-slate-400"
              }`}
            >
              Company poppy.json
            </button>
            <button
              type="button"
              onClick={() => setArtifact("agent")}
              className={`rounded-lg py-1.5 font-semibold ${
                artifact === "agent" ? "bg-indigo-600 text-white" : "text-slate-400"
              }`}
            >
              Agent CIMD (client.json)
            </button>
          </div>

          {artifact === "company" ? (
            <div className="space-y-3 text-xs">
              <label className="block">
                <span className="text-slate-400">Organization Name</span>
                <input
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                />
              </label>
              <div className="grid grid-cols-3 gap-2">
                <label className="col-span-2 block">
                  <span className="text-slate-400">Serving Domain</span>
                  <input
                    value={domain}
                    onChange={(e) => setDomain(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                  />
                </label>
                <label className="block">
                  <span className="text-slate-400">Version</span>
                  <select
                    value={protocolVersion}
                    onChange={(e) => setProtocolVersion(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                  >
                    <option value="1.0">1.0</option>
                    <option value="1.1">1.1</option>
                  </select>
                </label>
              </div>
              <div className="space-y-2 pt-1">
                {(
                  [
                    ["OAuth Auth & Scopes", enableAuth, setEnableAuth],
                    ["Company Agent (Conversations)", enableAgent, setEnableAgent],
                    ["OpenAPI REST Surface", enableOpenApi, setEnableOpenApi],
                    ["Streamable HTTP MCP Server", enableMcp, setEnableMcp],
                    ["Browser Session Join", enableBrowserJoin, setEnableBrowserJoin],
                  ] as const
                ).map(([label, val, setter]) => (
                  <label
                    key={label}
                    className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2"
                  >
                    <span className="text-slate-200">{label}</span>
                    <input
                      type="checkbox"
                      checked={val}
                      onChange={(e) => setter(e.target.checked)}
                      className="h-4 w-4 accent-indigo-500"
                    />
                  </label>
                ))}
              </div>
            </div>
          ) : (
            <div className="space-y-3 text-xs">
              <label className="block">
                <span className="text-slate-400">Agent Display Name</span>
                <input
                  value={agentName}
                  onChange={(e) => setAgentName(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                />
              </label>
              <label className="block">
                <span className="text-slate-400">Agent Origin URL (HTTPS)</span>
                <input
                  value={agentOrigin}
                  onChange={(e) => setAgentOrigin(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                />
              </label>
            </div>
          )}

          <div
            className={`flex items-center gap-2 rounded-xl border px-3 py-2 text-xs font-medium ${
              validation.valid
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                : "border-rose-500/30 bg-rose-500/10 text-rose-300"
            }`}
          >
            {validation.valid ? (
              <>
                <CheckCircle2 className="h-4 w-4" />
                <span>Valid against official PAP JSON Schema</span>
              </>
            ) : (
              <>
                <XCircle className="h-4 w-4" />
                <span>{validation.issues[0]?.message}</span>
              </>
            )}
          </div>
        </div>
      </div>

      <div className="space-y-4 lg:col-span-7">
        <JsonBlock
          title={
            artifact === "company"
              ? `https://${domain}/.well-known/poppy.json`
              : `${agentOrigin}/client.json`
          }
          data={artifact === "company" ? companyManifest : agentManifest}
          maxHeight="max-h-96"
        />
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-indigo-300 uppercase">
            <Code2 className="h-4 w-4" />
            <span>TypeScript Personal Agent Snippet</span>
          </div>
          <JsonBlock data={tsSnippet} maxHeight="max-h-80" />
        </div>
      </div>
    </div>
    </div>
  );
}
