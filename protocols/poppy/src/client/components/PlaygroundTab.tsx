import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Compass,
  ExternalLink,
  KeyRound,
  Lock,
  MessageSquare,
  Play,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  ShieldOff,
  Sliders,
  Terminal,
  XCircle,
} from "lucide-react";
import type {
  OAuthAuthorizationServerMetadata,
  PoppyDiscovery,
  SessionVerificationCheck,
} from "@shared/types";
import { JsonBlock, JwtBreakdown } from "./JsonInspector";

type TraceOutcome = "success" | "warning" | "error" | "blocked";

interface TraceEntry {
  id: string;
  label: string;
  timestamp: string;
  request: {
    method: string;
    url: string;
    headers: Record<string, string>;
    body?: unknown;
  };
  response: {
    status: number;
    statusText?: string;
    headers?: Record<string, string>;
    body: unknown;
  };
  tokens?: {
    sessionJwt?: string | null;
    decodedSession?: { header: Record<string, unknown>; payload: Record<string, unknown> } | null;
    delegationJwt?: string | null;
    decodedDelegation?: { header: Record<string, unknown>; payload: Record<string, unknown> } | null;
    dpopProof?: string | null;
    decodedDpop?: { header: Record<string, unknown>; payload: Record<string, unknown> } | null;
    accessToken?: string | null;
    decodedAccessToken?: { header: Record<string, unknown>; payload: Record<string, unknown> } | null;
    decodedIdToken?: { header: Record<string, unknown>; payload: Record<string, unknown> } | null;
  };
  verificationChecks?: SessionVerificationCheck[];
  outcome?: TraceOutcome;
  summary?: string;
}

interface DiscoveredSite {
  poppy: PoppyDiscovery | null;
  authorizationServer: OAuthAuthorizationServerMetadata | null;
  checks: Array<{ id: string; label: string; status: string; detail: string }>;
}

interface McpTool {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

interface OpenApiOperation {
  method: string;
  path: string;
  summary: string;
  operationId?: string;
  hasPathParameters: boolean;
  baseUrl?: string;
}

function readOpenApiOperations(document: unknown): OpenApiOperation[] {
  if (!document || typeof document !== "object") return [];
  const paths = (document as { paths?: Record<string, Record<string, unknown>> }).paths;
  if (!paths || typeof paths !== "object") return [];
  const defaultServer = (document as { servers?: Array<{ url?: string }> }).servers?.[0]?.url;

  const methods = ["get", "head", "post", "put", "patch", "delete"];
  return Object.entries(paths).flatMap(([path, pathItem]) =>
    methods.flatMap((method) => {
      const operation = pathItem?.[method] as
        | { summary?: string; description?: string; operationId?: string; servers?: Array<{ url?: string }> }
        | undefined;
      if (!operation) return [];
      return [{
        method: method.toUpperCase(),
        path,
        summary: operation.summary || operation.description || operation.operationId || `${method.toUpperCase()} ${path}`,
        operationId: operation.operationId,
        hasPathParameters: /\{[^}]+\}/.test(path),
        baseUrl: operation.servers?.[0]?.url ?? defaultServer,
      }];
    }),
  );
}

function validateMcpCallArguments(tool: McpTool | undefined, value: unknown): string | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return "Arguments must be a JSON object.";
  }
  if (!tool?.inputSchema) return null;
  const args = value as Record<string, unknown>;
  const schema = tool.inputSchema;
  const required = Array.isArray(schema.required)
    ? schema.required.filter((key): key is string => typeof key === "string")
    : [];
  const missing = required.filter((key) => !(key in args));
  if (missing.length) return `Add required argument${missing.length > 1 ? "s" : ""}: ${missing.join(", ")}.`;

  const properties = schema.properties && typeof schema.properties === "object"
    ? schema.properties as Record<string, { type?: string | string[] }>
    : {};
  for (const [key, property] of Object.entries(properties)) {
    if (!(key in args) || !property?.type) continue;
    const types = Array.isArray(property.type) ? property.type : [property.type];
    const valueType = Array.isArray(args[key]) ? "array" : args[key] === null ? "null" : typeof args[key];
    const matches = types.some((type) => type === valueType || (type === "integer" && typeof args[key] === "number" && Number.isInteger(args[key])));
    if (!matches) return `“${key}” must be ${types.join(" or ")}.`;
  }
  return null;
}

function isLoopback(hostname: string) {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

function safeNavigationUrl(value: string | undefined | null): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    if (url.username || url.password) return null;
    if (url.protocol === "https:") {
      const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
      const reservedSuffixes = [".localhost", ".local", ".internal", ".lan", ".home.arpa", ".test", ".invalid", ".example", ".onion"];
      const ipv4Literal = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
      if (
        url.port || host.includes(":") || ipv4Literal || !host.includes(".") ||
        host === "localhost" || reservedSuffixes.some((suffix) => host.endsWith(suffix))
      ) return null;
      return url.toString();
    }
    return url.protocol === "http:" && isLoopback(url.hostname) ? url.toString() : null;
  } catch {
    return null;
  }
}

export function redactSecrets(value: unknown, additionalSecretNames: Set<string> = new Set()): unknown {
  const explicitSecretNames = new Set<string>();
  const scan = (entry: unknown, depth: number) => {
    if (depth > 40 || !entry || typeof entry !== "object") return;
    if (Array.isArray(entry)) {
      for (const item of entry) scan(item, depth + 1);
      return;
    }
    const record = entry as Record<string, unknown>;
    if (record.secret === true && typeof record.name === "string") {
      explicitSecretNames.add(record.name.toLowerCase().replace(/[^a-z0-9]/g, ""));
    }
    for (const item of Object.values(record)) scan(item, depth + 1);
  };
  scan(value, 0);

  const redact = (entry: unknown, depth: number): unknown => {
    if (depth > 40) return "[truncated: maximum JSON depth]";
    if (Array.isArray(entry)) return entry.map((item) => redact(item, depth + 1));
    if (typeof entry === "string") {
      const safeText = entry.replace(
        /\b(authorization|proxy-authorization)\s*([=:])\s*(?:(?:bearer|dpop)\s+)?[^\s&,]+/gi,
        "$1$2[hidden]",
      ).replace(
        /\b(bearer|dpop)\s+[A-Za-z0-9._~+/-]+=*/gi,
        "$1 [hidden]",
      ).replace(
        /\b(access_token|refresh_token|id_token|client_secret|client_assertion|code_verifier|device_code|user_code|nonce|passcode|password|authorization|cookie)\s*([=:])\s*([^\s&,]+)/gi,
        "$1$2[hidden]",
      ).replace(
        /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g,
        "[hidden JWT]",
      );
      return /^https?:\/\//i.test(safeText) ? redactUrl(safeText) : safeText;
    }
    if (!entry || typeof entry !== "object") return entry;

    return Object.fromEntries(Object.entries(entry).map(([key, child]) => {
      const normalizedKey = key.toLowerCase().replace(/[^a-z0-9]/g, "");
      const secretKey = /^(poppysession|authorization|proxyauthorization|dpop|dpopproof|accesstoken|refreshtoken|idtoken|devicetoken|usercode|devicecode|clientassertion|clientsecret|code|state|nonce|codeverifier|passcode|password|secret|verificationuricomplete|decodedaccesstoken|sessionjwt|delegationjwt|poppydlg|privatejwk|privatekey|cookie|setcookie)$/i.test(normalizedKey);
      return [
        key,
        secretKey || explicitSecretNames.has(normalizedKey) || additionalSecretNames.has(normalizedKey)
          ? "[hidden]"
          : redact(child, depth + 1),
      ];
    }));
  };

  return redact(value, 0);
}

function summarizeResponse(body: unknown): string {
  if (typeof body === "string") return body.slice(0, 180) || "Empty response body";
  if (!body || typeof body !== "object") return "No response details";

  const value = body as Record<string, unknown>;
  if (typeof value.error === "string") {
    return String(value.error_description || value.error);
  }
  if (value.error && typeof value.error === "object") {
    const error = value.error as Record<string, unknown>;
    return String(error.message || error.error_description || error.code || "The company returned a protocol error.");
  }
  if (Array.isArray(value.checks)) {
    const checks = value.checks as Array<{ status?: string; detail?: string }>;
    const passed = checks.filter((check) => check.status === "pass").length;
    const failed = checks.find((check) => check.status === "fail");
    return failed
      ? `${passed}/${checks.length} checks passed · ${failed.detail || "Review the failed check."}`
      : `${passed}/${checks.length} protocol checks passed`;
  }
  if (Array.isArray(value.verification)) {
    const checks = value.verification as Array<{ passed?: boolean }>;
    const passed = checks.filter((check) => check.passed).length;
    return `${passed}/${checks.length} request verification checks passed`;
  }
  if (Array.isArray(value.items)) return `${value.items.length} items returned`;
  if (Array.isArray(value.orders)) return `${value.orders.length} orders returned`;
  const result = value.result as Record<string, unknown> | undefined;
  if (Array.isArray(result?.tools)) return `${result.tools.length} MCP tools available`;
  if (Array.isArray(value.tools)) return `${value.tools.length} MCP tools available`;
  if (typeof value.conversation_id === "string") return "Company conversation started";
  if (value.valid === true) return "Valid against the selected schema";
  if (value.valid === false) return "The document needs changes before it is valid";

  const keys = Object.keys(value).filter((key) => !/token|secret|assertion/i.test(key));
  return keys.length ? `Response includes ${keys.slice(0, 4).join(", ")}` : "Response received";
}

function redactUrl(value: string) {
  try {
    const url = new URL(value);
    for (const key of [...url.searchParams.keys()]) {
      if (/^(code|state|nonce|access_token|refresh_token|id_token|token|device_code|user_code|client_secret|client_assertion|code_verifier|password|passcode)$/i.test(key)) {
        url.searchParams.set(key, "[hidden]");
      }
    }
    return url.toString();
  } catch {
    return value;
  }
}

function makeId(prefix: string) {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${prefix}_${hex}`;
}

const ALL_SCOPES = [
  "openid",
  "orders:read",
  "orders:write",
  "profile:read",
  "poppy:browser-sign-in",
];

const BUILTIN_SCOPE_DESCRIPTIONS: Record<string, string> = {
  openid: "Receive and validate an OpenID Connect ID Token.",
  "orders:read": "View demo orders and their delivery status.",
  "orders:write": "Create a demo order on your behalf.",
  "profile:read": "View the demo account profile.",
  "poppy:browser-sign-in": "Join the signed-in account in the agent browser.",
};

interface PlaygroundTabProps {
  onNavigate: (tab: "validator" | "builder") => void;
}

export function PlaygroundTab({ onNavigate }: PlaygroundTabProps) {
  const selfOrigin =
    typeof window !== "undefined"
      ? import.meta.env.DEV && isLoopback(window.location.hostname)
        ? import.meta.env.VITE_PAP_API_ORIGIN || "http://localhost:8787"
        : window.location.origin
      : "https://poppy.protocoldev.org";

  // Target & Settings (webauthn.io style)
  const [targetDomain, setTargetDomain] = useState("custom");
  const [customDomain, setCustomDomain] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [discoveredSite, setDiscoveredSite] = useState<DiscoveredSite | null>(null);
  const [discoveryError, setDiscoveryError] = useState<string | null>(null);
  const [mcpTools, setMcpTools] = useState<McpTool[]>([]);
  const [selectedMcpTool, setSelectedMcpTool] = useState("");
  const [mcpArguments, setMcpArguments] = useState("{}");
  const [openApiOperations, setOpenApiOperations] = useState<OpenApiOperation[]>([]);
  const [openApiPathValues, setOpenApiPathValues] = useState<Record<string, string>>({});
  const [openApiSummary, setOpenApiSummary] = useState<{
    title: string;
    version: string;
    status: number;
  } | null>(null);

  const [protocolVersion, setProtocolVersion] = useState<"1.0" | "1.1">("1.0");
  const [delegationAlg, setDelegationAlg] = useState<"ES256" | "PS384">("ES256");
  const [delegationTtl, setDelegationTtl] = useState(3600);
  const [signInMode, setSignInMode] = useState<"direct" | "device" | "mediated">("direct");
  const [useDpop, setUseDpop] = useState(true);
  const [selectedScopes, setSelectedScopes] = useState<string[]>([
    "openid",
    "orders:read",
    "profile:read",
    "poppy:browser-sign-in",
  ]);
  const [sid, setSid] = useState(() => makeId("sid_poppydemo_session"));
  const [sub, setSub] = useState(() => makeId("sub_pairwise"));
  const [agentId, setAgentId] = useState("shopping-copilot");
  const [faultInjection, setFaultInjection] = useState<
    | "none"
    | "missing_session"
    | "bad_typ"
    | "bad_thumbprint"
    | "expired_delegation"
    | "missing_version"
    | "bad_ath"
  >("none");

  // Auth & Conversation State
  const [accessToken, setAccessToken] = useState<string | null>(null);
  const [refreshToken, setRefreshToken] = useState<string | null>(null);
  const [tokenType, setTokenType] = useState<"Bearer" | "DPoP">("Bearer");
  const [dpopKeys, setDpopKeys] = useState<{
    privateJwk: Record<string, unknown>;
    publicJwk: Record<string, unknown>;
  } | null>(null);
  const [grantedScopes, setGrantedScopes] = useState<string[]>([]);
  const [decodedAccessToken, setDecodedAccessToken] = useState<{
    header: Record<string, unknown>;
    payload: Record<string, unknown>;
  } | null>(null);

  const [pendingDevice, setPendingDevice] = useState<{
    device_code: string;
    user_code: string;
    verification_uri_complete: string;
    issuer: string;
    tokenEndpoint: string;
    dpopKeys: { privateJwk: Record<string, unknown>; publicJwk: Record<string, unknown> } | null;
  } | null>(null);
  const [pendingAuthorizationUrl, setPendingAuthorizationUrl] = useState<string | null>(null);

  const [mediatedEmail, setMediatedEmail] = useState("alex@happierlabs.org");
  const [mediatedPasscode, setMediatedPasscode] = useState("poppy-demo-2026");

  // Company Agent Conversation state
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [chatInput, setChatInput] = useState("What jackets are in your catalog?");
  const [chatMessages, setChatMessages] = useState<
    Array<{ role: string; author?: string; text: string }>
  >([]);

  // Browser join test code
  const [browserCode, setBrowserCode] = useState("");

  // Trace log
  const [traces, setTraces] = useState<TraceEntry[]>([]);
  const [selectedTraceId, setSelectedTraceId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const activeOrigin = (() => {
    if (targetDomain === "self") return selfOrigin;
    try {
      const value = customDomain.trim();
      return new URL(/^https?:\/\//i.test(value) ? value : `https://${value}`).origin;
    } catch {
      return "https://invalid.local";
    }
  })();

  const publicAgentOrigin = (() => {
    try {
      const url = new URL(selfOrigin);
      return url.protocol === "https:" && !isLoopback(url.hostname);
    } catch {
      return false;
    }
  })();
  const targetRequestsDisabled = targetDomain === "custom" && !publicAgentOrigin;
  const targetPoppy = targetDomain === "custom" ? discoveredSite?.poppy ?? null : null;
  const discoveredPoppy = discoveredSite?.poppy ?? null;
  const hasDiscoveredPoppy = Boolean(discoveredPoppy);
  const targetAuthorizationServer = targetDomain === "custom" ? discoveredSite?.authorizationServer ?? null : null;
  const targetMcpEndpoint = targetDomain === "self"
    ? `${activeOrigin}/mcp`
    : targetPoppy?.apis?.find((api) => api.type.toLowerCase() === "mcp")?.url;
  const targetOpenApiUrl = targetDomain === "self"
    ? `${activeOrigin}/openapi.json`
    : targetPoppy?.apis?.find((api) => api.type.toLowerCase() === "openapi")?.url;
  const targetConversationEndpoint = targetPoppy?.agent?.protocols?.find(
    (protocol) => protocol.type.toLowerCase() === "poppy",
  )?.endpoint ?? (targetDomain === "self" ? `${activeOrigin}/api/poppy/conversations` : undefined);
  const targetBrowserSessionEndpoint = targetPoppy?.web?.browser_session_endpoint ??
    (targetDomain === "self" ? `${activeOrigin}/poppy/browser-session` : undefined);
  const isProtocolVersionSupported = !targetPoppy ||
    targetPoppy.protocol_version === protocolVersion ||
    Boolean(targetPoppy.supported_versions?.[protocolVersion]);
  const availableGrantTypes = targetAuthorizationServer?.grant_types_supported ?? [];
  const availableSignInModes = targetDomain === "self" && !targetAuthorizationServer
    ? ["direct", "device", "mediated"]
    : targetDomain === "custom"
      ? []
      : [
        ...(availableGrantTypes.includes("authorization_code") && targetAuthorizationServer?.authorization_endpoint ? ["direct"] : []),
        ...(availableGrantTypes.includes("urn:ietf:params:oauth:grant-type:device_code") && targetAuthorizationServer?.device_authorization_endpoint ? ["device"] : []),
        ...(availableGrantTypes.includes("https://personalagentprotocol.org/grant/mediated-sign-in") && targetAuthorizationServer?.token_endpoint ? ["mediated"] : []),
      ];
  const availableTargetScopes = targetPoppy?.auth?.scopes
    ? Object.entries(targetPoppy.auth.scopes)
    : targetDomain === "self"
      ? ALL_SCOPES.map((scope) => [scope, BUILTIN_SCOPE_DESCRIPTIONS[scope]] as [string, string])
      : [];
  const clearExternalState = () => {
    setDiscoveryError(null);
    setDiscoveredSite(null);
    setMcpTools([]);
    setSelectedMcpTool("");
    setOpenApiOperations([]);
    setOpenApiPathValues({});
    setOpenApiSummary(null);
    setConversationId(null);
    setChatMessages([]);
    setSelectedScopes([]);
    setAccessToken(null);
    setRefreshToken(null);
    setDecodedAccessToken(null);
    setGrantedScopes([]);
    setDpopKeys(null);
    setPendingDevice(null);
    setPendingPkce(null);
    setPendingAuthorizationUrl(null);
    setMediatedEmail("");
    setMediatedPasscode("");
    setTraces([]);
    setSelectedTraceId(null);
  };

  const runOpenApiOperation = (operation: OpenApiOperation) => {
    let path = operation.path;
    const pathKeys = [...path.matchAll(/\{([^}]+)\}/g)].map((match) => match[1]);
    for (const key of pathKeys) {
      const value = openApiPathValues[key]?.trim();
      if (!value) return;
      path = path.replace(`{${key}}`, encodeURIComponent(value));
    }
    let endpoint: string;
    try {
      const base = operation.baseUrl ? new URL(operation.baseUrl, activeOrigin) : new URL(`${activeOrigin}/`);
      endpoint = new URL(path.replace(/^\//, ""), base.href.endsWith("/") ? base : `${base.href}/`).toString();
    } catch {
      endpoint = new URL(path, activeOrigin).toString();
    }
    void runAgentRequest({
      label: `${operation.method} ${operation.path}`,
      pathOrUrl: endpoint,
      method: operation.method,
    });
  };

  useEffect(() => {
    setMcpArguments("{}");
  }, [selectedMcpTool]);

  const pushTrace = (entry: Omit<TraceEntry, "id" | "timestamp">) => {
    const secretFields = new Set(
      Object.values(targetPoppy?.extensions ?? {})
        .flatMap((extensions) => extensions.flatMap((extension) =>
          extension.fields?.filter((field) => field.secret).map((field) => field.name.toLowerCase().replace(/[^a-z0-9]/g, "")) ?? [],
        )),
    );
    const safeEntry = redactSecrets(entry, secretFields) as typeof entry;
    safeEntry.request.url = redactUrl(safeEntry.request.url);
    safeEntry.summary = typeof safeEntry.summary === "string"
      ? safeEntry.summary.replace(
          /\b(access_token|refresh_token|id_token|client_secret|client_assertion|code_verifier|device_code|user_code|nonce|passcode|password|authorization|cookie)\s*([=:])\s*([^\s&,]+)/gi,
          "$1$2[hidden]",
        )
      : undefined;
    const item: TraceEntry = {
      ...safeEntry,
      outcome:
        safeEntry.outcome ??
        (safeEntry.response.status >= 200 && safeEntry.response.status < 300 ? "success" : "error"),
      summary: safeEntry.summary ?? summarizeResponse(safeEntry.response.body),
      id: makeId("tr"),
      timestamp: new Date().toLocaleTimeString(),
    };
    setTraces((prev) => [item, ...prev]);
    setSelectedTraceId(item.id);
  };

  // Listen for OAuth popup callback
  const [pendingPkce, setPendingPkce] = useState<{
    redirectUri: string;
    state: string;
    issuer: string;
    tokenEndpoint: string;
    dpopKeys: { privateJwk: Record<string, unknown>; publicJwk: Record<string, unknown> } | null;
  } | null>(null);
  const pendingPopupRef = useRef<WindowProxy | null>(null);

  useEffect(() => {
    const handler = async (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      const data = event.data as {
        type?: string;
        code?: string;
        state?: string;
        iss?: string;
        error?: string;
        error_description?: string;
      };
      if (
        data?.type !== "poppy-oauth-callback" ||
        !pendingPkce ||
        !pendingPopupRef.current ||
        event.source !== pendingPopupRef.current
      ) return;

      if (data.state !== pendingPkce.state || (data.iss && data.iss !== pendingPkce.issuer)) {
        const issuerMismatch = Boolean(data.iss && data.iss !== pendingPkce.issuer);
        pushTrace({
          label: issuerMismatch ? "Direct Sign-In Issuer Check" : "Direct Sign-In State Check",
          request: { method: "GET", url: "/agent/callback", headers: {} },
          response: {
            status: 400,
            body: issuerMismatch
              ? { error: "issuer_mismatch", detail: "The callback issuer did not match the authorization server selected for this sign-in." }
              : { error: "state_mismatch", detail: "The callback state did not match this sign-in attempt." },
          },
          outcome: "error",
          summary: issuerMismatch
            ? "Sign-in stopped because the OAuth issuer did not match."
            : "Sign-in stopped because the OAuth state did not match.",
        });
        setPendingPkce(null);
        pendingPopupRef.current = null;
        return;
      }

      if (data.error || !data.code) {
        pushTrace({
          label: "Direct Sign-In Declined / Error",
          request: { method: "GET", url: "/agent/callback", headers: {} },
          response: { status: 400, body: data },
        });
        setPendingPkce(null);
        pendingPopupRef.current = null;
        return;
      }

      setBusy(true);
      try {
        const res = await fetch("/api/playground/agent/oauth-exchange", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            grantType: "authorization_code",
            issuer: pendingPkce.issuer,
            state: pendingPkce.state,
            code: data.code,
            alg: delegationAlg,
            dpopKeys: pendingPkce.dpopKeys,
          }),
        });
        const ex = (await res.json()) as {
          status: number;
          tokenResponse?: Record<string, unknown>;
          decodedAccessToken?: {
            header: Record<string, unknown>;
            payload: Record<string, unknown>;
          } | null;
          oidcVerification?: {
            ok: boolean;
            decodedUnverified: { header: Record<string, unknown>; payload: Record<string, unknown> } | null;
            checks: SessionVerificationCheck[];
          } | null;
          error?: string;
          detail?: string;
          clientAssertion?: string;
          dpopProof?: string;
        };

        if (typeof ex.tokenResponse?.access_token === "string") {
          setAccessToken(ex.tokenResponse.access_token);
          setRefreshToken(
            typeof ex.tokenResponse.refresh_token === "string"
              ? ex.tokenResponse.refresh_token
              : null,
          );
          setTokenType(
            String(ex.tokenResponse.token_type).toLowerCase() === "dpop" ? "DPoP" : "Bearer",
          );
          setDpopKeys(pendingPkce.dpopKeys);
          setDecodedAccessToken(ex.decodedAccessToken ?? null);
          setGrantedScopes(
            String(ex.tokenResponse.scope || "")
              .split(/\s+/)
              .filter(Boolean),
          );
        }

        pushTrace({
          label: selectedScopes.includes("openid")
            ? "OpenID Connect Authorization Code Exchange"
            : "OAuth Token Exchange (PKCE + private_key_jwt)",
          request: {
            method: "POST",
            url: pendingPkce.tokenEndpoint,
            headers: {
              "content-type": "application/x-www-form-urlencoded",
              ...(ex.dpopProof ? { DPoP: ex.dpopProof } : {}),
            },
            body: {
              grant_type: "authorization_code",
              code: data.code,
              client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
              client_assertion: ex.clientAssertion,
            },
          },
          response: { status: ex.status || res.status, body: ex.tokenResponse ?? { error: ex.error, detail: ex.detail, verification: ex.oidcVerification } },
          tokens: {
            accessToken:
              typeof ex.tokenResponse?.access_token === "string"
                ? ex.tokenResponse.access_token
                : null,
            decodedAccessToken: ex.decodedAccessToken ?? null,
            decodedIdToken: ex.oidcVerification?.ok ? ex.oidcVerification.decodedUnverified : null,
          },
          verificationChecks: ex.oidcVerification?.checks,
          outcome: res.ok && ex.oidcVerification?.ok !== false ? "success" : "error",
          summary: ex.error
            ? ex.detail || ex.error
            : ex.oidcVerification?.ok
              ? "Authorization code exchanged and ID Token signature, issuer, audience, expiry, subject, and nonce verified."
              : "Authorization code exchanged.",
        });
      } finally {
        setPendingPkce(null);
        pendingPopupRef.current = null;
        setBusy(false);
      }
    };
    window.addEventListener("message", handler);
    return () => window.removeEventListener("message", handler);
  }, [pendingPkce, delegationAlg, activeOrigin]);

  const runDiscover = async () => {
    setTraces([]);
    setSelectedTraceId(null);
    setDiscoveryError(null);
    setBusy(true);
    try {
      const res = await fetch("/api/playground/inspect-domain", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ domain: activeOrigin, runProbe: false }),
      });
      if (!res.ok) {
        const error = (await res.json().catch(() => null)) as { error?: string } | null;
        throw new Error(error?.error || `Discovery request failed (HTTP ${res.status}).`);
      }
      const data = (await res.json()) as {
        checks?: DiscoveredSite["checks"];
        documents?: {
          poppy?: PoppyDiscovery | null;
          authorizationServer?: OAuthAuthorizationServerMetadata | null;
        };
      };
      const discoveredPoppy = data.documents?.poppy ?? null;
      const authorizationServer = data.documents?.authorizationServer ?? null;
      const checks = data.checks ?? [];
      const poppyIsValid = checks.find((check) => check.id === "discovery.poppy")?.status === "pass";
      const poppy = poppyIsValid ? discoveredPoppy : null;
      const trustedAuthorizationServer =
        poppyIsValid && checks.find((check) => check.id === "discovery.as")?.status === "pass"
          ? authorizationServer
          : null;
      setDiscoveredSite({ poppy, authorizationServer: trustedAuthorizationServer, checks });
      setMcpTools([]);
      setSelectedMcpTool("");
      setOpenApiOperations([]);
      setOpenApiSummary(null);

      if (targetDomain === "custom") {
        const scopes = Object.keys(poppy?.auth?.scopes ?? {});
        const safeScopes = scopes.filter(
          (scope) => poppy?.auth?.scope_hints?.[scope]?.changes === "none",
        );
        const readOnlyScopes = scopes.filter((scope) => /(^|:)read($|:)/i.test(scope));
        setSelectedScopes(safeScopes.length > 0 ? safeScopes : readOnlyScopes);
      }

      const grantTypes = trustedAuthorizationServer?.grant_types_supported ?? [];
      const discoveredModes = [
        ...(grantTypes.includes("authorization_code") ? ["direct"] : []),
        ...(grantTypes.includes("urn:ietf:params:oauth:grant-type:device_code") ? ["device"] : []),
        ...(grantTypes.includes("https://personalagentprotocol.org/grant/mediated-sign-in")
          ? ["mediated"]
          : []),
      ];
      if (discoveredModes.length > 0 && !discoveredModes.includes(signInMode)) {
        setSignInMode(discoveredModes[0] as "direct" | "device" | "mediated");
      }

      const discoveryCheck = checks.find((check) => check.id === "discovery.poppy");
      const failedCheck = checks.find((check) => check.status === "fail");
      const passedCount = checks.filter((check) => check.status === "pass").length;
      const warningCount = checks.filter((check) => check.status === "warn").length;
      const targetStatus = discoveryCheck?.detail.match(/HTTP (\d{3})/)?.[1];
      const declaredVersion = poppy?.protocol_version;
      const compatible = !declaredVersion || declaredVersion === "1.0" || declaredVersion === "1.1";
      const outcome: TraceOutcome = !poppy || failedCheck ? "error" : !compatible || warningCount > 0 ? "warning" : "success";
      const summary = !poppy
        ? discoveryCheck?.detail || "No Poppy discovery document was returned."
        : !compatible
          ? `Poppy ${declaredVersion} was discovered. This lab currently sends 1.0 and 1.1 requests.`
          : failedCheck
            ? `${poppy.organization.name} · ${passedCount} checks passed · ${failedCheck.detail}`
            : `Poppy ${declaredVersion} · ${poppy.organization.name} · ${passedCount} checks passed${warningCount ? ` · ${warningCount} notes` : ""}`;
      pushTrace({
        label: `Discover ${new URL(activeOrigin).host}`,
        request: {
          method: "GET",
          url: `${activeOrigin}/.well-known/poppy.json`,
          headers: { accept: "application/json" },
        },
        response: {
          status: targetStatus ? Number(targetStatus) : poppy ? res.status : 0,
          statusText: !poppy && !targetStatus ? "No manifest" : undefined,
          body: data,
        },
        outcome,
        summary,
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : "The discovery request failed.";
      setDiscoveryError(`Couldn’t inspect ${new URL(activeOrigin).host}. ${message} Check the URL and try again.`);
      pushTrace({
        label: `Discover ${new URL(activeOrigin).host}`,
        request: {
          method: "POST",
          url: "/api/playground/inspect-domain",
          headers: { "content-type": "application/json" },
          body: { domain: activeOrigin, runProbe: false },
        },
        response: { status: 0, statusText: "Request failed", body: { error: message } },
        outcome: "error",
        summary: message,
      });
    } finally {
      setBusy(false);
    }
  };

  const fetchOpenApiDocument = async () => {
    if (!targetOpenApiUrl) return;
    setBusy(true);
    try {
      const response = await fetch("/api/playground/fetch-openapi", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ url: targetOpenApiUrl, targetOrigin: activeOrigin }),
      });
      const result = (await response.json()) as {
        url?: string;
        status?: number;
        statusText?: string;
        body?: unknown;
        error?: string;
        detail?: string;
      };
      const document = result.body as Record<string, unknown> | undefined;
      const operations = result.status === 200 ? readOpenApiOperations(document) : [];
      if (result.status === 200 && document && typeof document === "object") {
        setOpenApiOperations(operations);
        setOpenApiSummary({
          title: String(document.info && typeof document.info === "object" ? (document.info as Record<string, unknown>).title ?? "OpenAPI document" : "OpenAPI document"),
          version: String(document.openapi ?? document.swagger ?? "unknown version"),
          status: result.status,
        });
      } else {
        setOpenApiOperations([]);
        setOpenApiSummary(null);
      }

      const safeReads = operations.filter((operation) => ["GET", "HEAD"].includes(operation.method));
      pushTrace({
        label: "Read published OpenAPI document",
        request: { method: "GET", url: targetOpenApiUrl, headers: { accept: "application/json" } },
        response: {
          status: result.status ?? response.status,
          statusText: result.statusText,
          body: result.error
            ? { error: result.error, detail: result.detail }
            : {
                title: document?.info && typeof document.info === "object"
                  ? (document.info as Record<string, unknown>).title
                  : "OpenAPI document",
                version: document?.openapi ?? document?.swagger ?? "unknown",
                operationCount: operations.length,
                readOnlyOperationCount: safeReads.length,
                sampleOperations: safeReads.slice(0, 4).map(({ method, path, summary }) => ({ method, path, summary })),
              },
        },
        outcome: result.status === 200 ? "success" : "error",
        summary:
          result.status === 200
            ? `${String(document?.info && typeof document.info === "object" ? (document.info as Record<string, unknown>).title ?? "OpenAPI" : "OpenAPI")} · ${safeReads.length} read-only operations found`
            : result.detail || result.error || `The OpenAPI document returned HTTP ${result.status ?? response.status}.`,
      });
    } finally {
      setBusy(false);
    }
  };

  const runAgentRequest = async (params: {
    label: string;
    pathOrUrl: string;
    method?: string;
    body?: unknown;
    includeAuth?: boolean;
  }) => {
    const targetUrl = params.pathOrUrl.startsWith("http")
      ? params.pathOrUrl
      : `${activeOrigin}${params.pathOrUrl}`;

    const blockedReason =
      targetDomain === "custom" && !targetPoppy
        ? "Run discovery first so the request can use an endpoint the company actually published."
        : targetDomain === "custom" && !isProtocolVersionSupported
          ? `The company publishes Poppy ${targetPoppy?.protocol_version}. This lab cannot safely send Poppy ${protocolVersion} requests to it.`
          : targetDomain === "custom" && !publicAgentOrigin
            ? `This preview identifies the agent as ${selfOrigin}. A remote company cannot retrieve client metadata from localhost; deploy the lab at a public HTTPS address before sending signed requests.`
            : null;

    if (blockedReason) {
      const body = { error: "request_not_sent", detail: blockedReason };
      pushTrace({
        label: params.label,
        request: {
          method: params.method ?? "GET",
          url: targetUrl,
          headers: { "Poppy-Version": protocolVersion },
          ...(params.body === undefined ? {} : { body: params.body }),
        },
        response: { status: 0, statusText: "Not sent", body },
        outcome: "blocked",
        summary: blockedReason,
      });
      return {
        request: { method: params.method ?? "GET", url: targetUrl, headers: {} },
        response: { status: 0, statusText: "Not sent", body },
        tokens: {},
      };
    }

    setBusy(true);
    try {
      const res = await fetch("/api/playground/agent/sign-and-send", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          targetUrl,
          method: params.method ?? "GET",
          requestBody: params.body,
          aud: activeOrigin,
          sid,
          sub,
          agentId,
          delegationAlg,
          delegationTtl,
          protocolVersion,
          accessToken: params.includeAuth === false ? undefined : accessToken,
          tokenType,
          dpopPrivateJwk: dpopKeys?.privateJwk,
          dpopPublicJwk: dpopKeys?.publicJwk,
          faultInjection,
        }),
      });
      const payload = await res.json().catch(() => ({})) as {
        request?: TraceEntry["request"];
        response?: TraceEntry["response"];
        tokens?: TraceEntry["tokens"];
        error?: string;
        detail?: string;
      };
      if (!res.ok || !payload.request || !payload.response) {
        const detail = payload.detail || payload.error || `The request was rejected (HTTP ${res.status}).`;
        const data = {
          request: {
            method: params.method ?? "GET",
            url: targetUrl,
            headers: { "Poppy-Version": protocolVersion },
            ...(params.body === undefined ? {} : { body: params.body }),
          },
          response: {
            status: res.status,
            statusText: res.statusText || "Request rejected",
            headers: {},
            body: { error: payload.error || "request_rejected", detail },
          },
          tokens: {},
        };
        pushTrace({
          label: params.label,
          ...data,
          outcome: res.status === 403 ? "blocked" : "error",
          summary: detail,
        });
        return data;
      }
      const data = payload as {
        request: TraceEntry["request"];
        response: TraceEntry["response"];
        tokens: TraceEntry["tokens"];
      };

      const bodyObj = data.response?.body as { verification?: SessionVerificationCheck[]; checks?: SessionVerificationCheck[] } | null;
      const checks = bodyObj?.verification ?? bodyObj?.checks;
      if (params.label.toLowerCase().includes("tools/list")) {
        const resultBody = (data.response?.body as { result?: { tools?: McpTool[] } } | null)?.result;
        const tools = Array.isArray(resultBody?.tools) ? resultBody.tools : [];
        setMcpTools(tools);
        setSelectedMcpTool(tools[0]?.name ?? "");
        setMcpArguments("{}");
      }
      const protocolError = bodyObj && typeof bodyObj === "object"
        ? (bodyObj as Record<string, unknown>).error
        : undefined;
      const errorCode = typeof protocolError === "string"
        ? protocolError
        : protocolError && typeof protocolError === "object"
          ? String((protocolError as Record<string, unknown>).code ?? "protocol_error")
          : "";
      const errorMessage = typeof protocolError === "string"
        ? String((bodyObj as Record<string, unknown>).error_description ?? protocolError)
        : protocolError && typeof protocolError === "object"
          ? String((protocolError as Record<string, unknown>).message ?? "The company returned a protocol error.")
          : "";
      const summary =
        errorCode === "invalid_session"
          ? "The company rejected the Poppy-Session. Check the public agent identity, client metadata, protocol version, and request audience."
          : errorMessage || summarizeResponse(data.response?.body);

      pushTrace({
        label: params.label,
        request: data.request,
        response: data.response,
        tokens: {
          ...data.tokens,
          accessToken: params.includeAuth === false ? null : accessToken,
          decodedAccessToken: params.includeAuth === false ? null : decodedAccessToken,
        },
        verificationChecks: Array.isArray(checks) ? checks : undefined,
        ...(errorCode ? { outcome: "error" as const } : {}),
        summary,
      });
      return data;
    } catch (error) {
      const detail = error instanceof Error ? error.message : "The request could not be completed.";
      const data = {
        request: {
          method: params.method ?? "GET",
          url: targetUrl,
          headers: { "Poppy-Version": protocolVersion },
          ...(params.body === undefined ? {} : { body: params.body }),
        },
        response: { status: 0, statusText: "Request failed", headers: {}, body: { error: "request_failed", detail } },
        tokens: {},
      };
      pushTrace({ label: params.label, ...data, outcome: "error", summary: detail });
      return data;
    } finally {
      setBusy(false);
    }
  };

  const startSignIn = async () => {
    const consentWindowName = makeId("poppy_oauth_consent");
    const consentPopup = signInMode === "direct"
      ? window.open("about:blank", consentWindowName, "width=520,height=680")
      : null;
    pendingPopupRef.current = consentPopup;
    let consentPopupNavigated = false;
    setPendingAuthorizationUrl(null);
    setBusy(true);
    try {
      const res = await fetch("/api/playground/agent/oauth-start", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          mode: signInMode,
          issuer: targetAuthorizationServer?.issuer ?? targetPoppy?.auth?.issuer ?? activeOrigin,
          resource: activeOrigin,
          authorizationEndpoint: targetAuthorizationServer?.authorization_endpoint,
          deviceAuthorizationEndpoint: targetAuthorizationServer?.device_authorization_endpoint,
          tokenEndpoint: targetAuthorizationServer?.token_endpoint,
          scopes: selectedScopes,
          callbackOrigin:
            import.meta.env.DEV && isLoopback(window.location.hostname)
              ? window.location.origin
              : undefined,
          useDpop,
          alg: delegationAlg,
          email: mediatedEmail,
          passcode: mediatedPasscode,
        }),
      });
      const data = (await res.json()) as {
        mode: string;
        authorizeUrl?: string;
        redirectUri?: string;
        state?: string;
        dpopKeys?: { privateJwk: Record<string, unknown>; publicJwk: Record<string, unknown> } | null;
        deviceResponse?: {
          device_code: string;
          user_code: string;
          verification_uri_complete: string;
        };
        tokenResponse?: Record<string, unknown>;
        decodedAccessToken?: {
          header: Record<string, unknown>;
          payload: Record<string, unknown>;
        } | null;
        status?: number;
      };

      if (data.mode === "direct" && data.authorizeUrl && data.state && data.redirectUri) {
        setPendingPkce({
          redirectUri: data.redirectUri,
          state: data.state ?? "",
          issuer: targetAuthorizationServer?.issuer ?? targetPoppy?.auth?.issuer ?? activeOrigin,
          tokenEndpoint: targetAuthorizationServer?.token_endpoint ?? `${activeOrigin}/oauth/token`,
          dpopKeys: data.dpopKeys ?? null,
        });
        if (consentPopup && !consentPopup.closed) {
          consentPopup.location.href = data.authorizeUrl;
          consentPopupNavigated = true;
        } else {
          setPendingAuthorizationUrl(data.authorizeUrl);
        }
        pushTrace({
          label: "Direct Sign-In consent is ready",
          request: { method: "GET", url: data.authorizeUrl, headers: {} },
          response: {
            status: 200,
            body: {
              note: consentPopupNavigated
                ? "Consent window opened. Approve to exchange code via private_key_jwt."
                : "Consent is ready. Open it from the link in the sign-in panel.",
              code_challenge_method: "S256",
            },
          },
          summary: consentPopupNavigated
            ? "Consent opened in a new window. Approve it to finish sign-in."
            : "Consent is ready. Open the link above to continue.",
        });
      } else if (data.mode === "device" && data.deviceResponse) {
        setPendingDevice({
          device_code: data.deviceResponse.device_code,
          user_code: data.deviceResponse.user_code,
          verification_uri_complete: data.deviceResponse.verification_uri_complete,
          issuer: targetAuthorizationServer?.issuer ?? targetPoppy?.auth?.issuer ?? activeOrigin,
          tokenEndpoint: targetAuthorizationServer?.token_endpoint ?? `${activeOrigin}/oauth/token`,
          dpopKeys: data.dpopKeys ?? null,
        });
        pushTrace({
          label: "Device Sign-In Started",
          request: {
            method: "POST",
            url: targetAuthorizationServer?.device_authorization_endpoint ?? `${activeOrigin}/oauth/device_authorization`,
            headers: {},
          },
          response: { status: data.status ?? 200, body: data.deviceResponse },
        });
      } else if (data.mode === "mediated") {
        if (typeof data.tokenResponse?.access_token === "string") {
          setAccessToken(data.tokenResponse.access_token);
          setRefreshToken(
            typeof data.tokenResponse.refresh_token === "string"
              ? data.tokenResponse.refresh_token
              : null,
          );
          setTokenType(
            String(data.tokenResponse.token_type).toLowerCase() === "dpop" ? "DPoP" : "Bearer",
          );
          setDpopKeys(data.dpopKeys ?? null);
          setDecodedAccessToken(data.decodedAccessToken ?? null);
          setGrantedScopes(
            String(data.tokenResponse.scope || "")
              .split(/\s+/)
              .filter(Boolean),
          );
        }
        pushTrace({
          label: "Mediated Sign-In Grant",
          request: {
            method: "POST",
            url: targetAuthorizationServer?.token_endpoint ?? `${activeOrigin}/oauth/token`,
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: {
              grant_type: "https://personalagentprotocol.org/grant/mediated-sign-in",
              email: mediatedEmail,
            },
          },
          response: { status: data.status ?? 200, body: data.tokenResponse },
          tokens: {
            accessToken:
              typeof data.tokenResponse?.access_token === "string"
                ? data.tokenResponse.access_token
                : null,
            decodedAccessToken: data.decodedAccessToken ?? null,
          },
        });
      }
    } finally {
      if (consentPopup && !consentPopupNavigated) {
        consentPopup.close();
        if (pendingPopupRef.current === consentPopup) pendingPopupRef.current = null;
      }
      setBusy(false);
    }
  };

  const pollDeviceToken = async () => {
    if (!pendingDevice) return;
    setBusy(true);
    try {
      const res = await fetch("/api/playground/agent/oauth-exchange", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          grantType: "urn:ietf:params:oauth:grant-type:device_code",
          issuer: pendingDevice.issuer,
          tokenEndpoint: pendingDevice.tokenEndpoint,
          deviceCode: pendingDevice.device_code,
          alg: delegationAlg,
          dpopKeys: pendingDevice.dpopKeys,
        }),
      });
      const ex = (await res.json()) as {
        status: number;
        tokenResponse: Record<string, unknown>;
        decodedAccessToken?: {
          header: Record<string, unknown>;
          payload: Record<string, unknown>;
        } | null;
      };
      if (typeof ex.tokenResponse?.access_token === "string") {
        setAccessToken(ex.tokenResponse.access_token);
        setRefreshToken(
          typeof ex.tokenResponse.refresh_token === "string"
            ? ex.tokenResponse.refresh_token
            : null,
        );
        setTokenType(
          String(ex.tokenResponse.token_type).toLowerCase() === "dpop" ? "DPoP" : "Bearer",
        );
        setDpopKeys(pendingDevice.dpopKeys);
        setDecodedAccessToken(ex.decodedAccessToken ?? null);
        setGrantedScopes(
          String(ex.tokenResponse.scope || "")
            .split(/\s+/)
            .filter(Boolean),
        );
        setPendingDevice(null);
      }
      pushTrace({
        label: "Device Token Poll",
        request: {
          method: "POST",
          url: pendingDevice.tokenEndpoint,
          headers: {},
          body: { device_code: pendingDevice.device_code },
        },
        response: { status: ex.status, body: ex.tokenResponse },
        tokens: {
          accessToken:
            typeof ex.tokenResponse?.access_token === "string"
              ? ex.tokenResponse.access_token
              : null,
          decodedAccessToken: ex.decodedAccessToken ?? null,
        },
      });
    } finally {
      setBusy(false);
    }
  };

  const sendConversationMessage = async () => {
    const text = chatInput.trim();
    if (!text) return;
    setChatInput("");
    const msgId = makeId("msg");
    const conversationEndpoint =
      targetConversationEndpoint?.replace(/\/+$/, "") ??
      `${activeOrigin}/api/poppy/conversations`;

    if (!conversationId) {
      const res = await runAgentRequest({
        label: "Company Agent: Start Conversation",
        pathOrUrl: `${conversationEndpoint}?wait=5`,
        method: "POST",
        body: {
          id: msgId,
          message: {
            author: { type: "agent", name: "Poppy Playground Agent" },
            text,
          },
        },
      });
      const body = res?.response?.body as {
        conversation_id?: string;
        events?: Array<{
          type: string;
          message?: { role: string; text?: string; author?: { name?: string } };
        }>;
      };
      if (body?.conversation_id) {
        setConversationId(body.conversation_id);
        const msgs = (body.events ?? [])
          .filter((e) => e.type === "message" && e.message)
          .map((e) => ({
            role: e.message!.role,
            author: e.message!.author?.name,
            text: e.message!.text ?? "",
          }));
        setChatMessages(msgs);
      }
    } else {
      const res = await runAgentRequest({
        label: "Company Agent: Send Message",
        pathOrUrl: `${conversationEndpoint}/${conversationId}/messages?wait=5`,
        method: "POST",
        body: {
          id: msgId,
          message: {
            author: { type: "agent", name: "Poppy Playground Agent" },
            text,
          },
        },
      });
      const body = res?.response?.body as {
        events?: Array<{
          type: string;
          message?: { role: string; text?: string; author?: { name?: string } };
        }>;
      };
      if (body?.events) {
        setChatMessages(
          body.events
            .filter((e) => e.type === "message" && e.message)
            .map((e) => ({
              role: e.message!.role,
              author: e.message!.author?.name,
              text: e.message!.text ?? "",
            })),
        );
      }
    }
  };

  const signOutLocal = () => {
    setAccessToken(null);
    setRefreshToken(null);
    setDecodedAccessToken(null);
    setGrantedScopes([]);
    setDpopKeys(null);
  };

  const selectedTrace =
    traces.find((t) => t.id === selectedTraceId) ?? traces[0] ?? null;
  const selectedMcpToolDetails = mcpTools.find((tool) => tool.name === selectedMcpTool);
  const deviceVerificationUrl = safeNavigationUrl(pendingDevice?.verification_uri_complete);
  const browserSessionUrl = safeNavigationUrl(targetBrowserSessionEndpoint);
  const requiredMcpArguments = Array.isArray(selectedMcpToolDetails?.inputSchema?.required)
    ? (selectedMcpToolDetails.inputSchema.required as unknown[]).filter((key): key is string => typeof key === "string")
    : [];
  const openApiMapPanel = openApiSummary && (
    <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-3">
      <div className="flex items-baseline justify-between gap-3">
        <span className="truncate text-xs font-semibold text-slate-200">{openApiSummary.title}</span>
        <span className="shrink-0 font-mono text-[10px] text-slate-500">OpenAPI {openApiSummary.version}</span>
      </div>
      {openApiOperations.filter((operation) => ["GET", "HEAD"].includes(operation.method)).length > 0 ? (
        <details className="mt-2" open={targetDomain === "self"}>
          <summary className="cursor-pointer text-xs font-medium text-indigo-400">Show read operations ({openApiOperations.filter((operation) => ["GET", "HEAD"].includes(operation.method)).length})</summary>
          <div className="mt-2 space-y-2">
            {openApiOperations.filter((operation) => ["GET", "HEAD"].includes(operation.method)).map((operation) => {
              const pathKeys = [...operation.path.matchAll(/\{([^}]+)\}/g)].map((match) => match[1]);
              const hasValues = pathKeys.every((key) => openApiPathValues[key]?.trim());
              return (
                <div key={`${operation.method}:${operation.path}`} className="rounded-lg border border-slate-800 bg-white/70 p-2.5">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <code className="font-mono text-[11px] font-semibold text-slate-200">{operation.method} {operation.path}</code>
                      <p className="mt-1 text-[11px] leading-relaxed text-slate-500">{operation.summary}</p>
                    </div>
                    <button type="button" disabled={busy || !hasValues || targetRequestsDisabled} title={targetRequestsDisabled ? "Serve this lab from a public HTTPS origin to send Poppy requests." : undefined} onClick={() => runOpenApiOperation(operation)} className="shrink-0 rounded-lg bg-indigo-600 px-2.5 py-1.5 text-[11px] font-semibold text-white disabled:opacity-40">Run read</button>
                  </div>
                  {pathKeys.map((key) => <label key={key} className="mt-2 block text-[10px] text-slate-500">{key}<input value={openApiPathValues[key] ?? ""} onChange={(event) => setOpenApiPathValues((previous) => ({ ...previous, [key]: event.target.value }))} className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs" placeholder={`Enter ${key}`} /></label>)}
                </div>
              );
            })}
          </div>
        </details>
      ) : <p className="mt-2 text-xs text-slate-500">No read-only GET or HEAD operations were published.</p>}
    </div>
  );

  return (
    <div className="space-y-6">
      <section className="poppy-page-intro poppy-playground-hero">
        <div>
          <h1 className="poppy-page-title">Discover what a site exposes to agents.</h1>
        </div>
      </section>

      <div className="poppy-url-start">
        <form
          onSubmit={(event) => {
            event.preventDefault();
            void runDiscover();
          }}
          className="poppy-url-search"
        >
          <Search aria-hidden="true" className="poppy-url-search-icon" />
          <label className="sr-only" htmlFor="poppy-site-url">Website URL</label>
          <input
            id="poppy-site-url"
            name="url"
            inputMode="url"
            autoComplete="url"
            autoCapitalize="none"
            spellCheck={false}
            value={targetDomain === "self" ? selfOrigin : customDomain}
            onChange={(event) => {
              setCustomDomain(event.target.value);
              setTargetDomain("custom");
              clearExternalState();
            }}
            placeholder="Enter a URL to inspect its sign-in options, APIs, and agent tools"
            className="poppy-url-input"
          />
          <button
            type="submit"
            disabled={busy || !(targetDomain === "self" ? selfOrigin : customDomain).trim()}
            className="poppy-url-submit"
          >
            {busy ? "Working…" : "Discover site"}
          </button>
        </form>
        <div className="poppy-url-support">
          <button
            type="button"
            onClick={() => {
              clearExternalState();
              if (targetDomain === "self") {
                setTargetDomain("custom");
              } else {
                setTargetDomain("self");
                setSelectedScopes(["openid", "orders:read", "profile:read", "poppy:browser-sign-in"]);
                setMediatedEmail("alex@happierlabs.org");
                setMediatedPasscode("poppy-demo-2026");
              }
            }}
          >
            {targetDomain === "self" ? "Use the sample site" : "Use the built-in sandbox"}
          </button>
        </div>

        {discoveryError && (
          <div className="poppy-callout poppy-callout-error" role="alert">
            <strong>Discovery could not complete.</strong>
            <span>{discoveryError}</span>
          </div>
        )}

        {!discoveredSite && (
          <ol className="poppy-protocol-route" aria-label="What the inspection checks">
            <li>
              <span className="poppy-route-node" aria-hidden="true" />
              <span className="poppy-route-copy">
                <strong>Discovery</strong>
                <code>/.well-known/poppy.json</code>
              </span>
            </li>
            <li>
              <span className="poppy-route-node" aria-hidden="true" />
              <span className="poppy-route-copy">
                <strong>Sign-in</strong>
                <code>OAuth metadata · JWKS</code>
              </span>
            </li>
            <li>
              <span className="poppy-route-node" aria-hidden="true" />
              <span className="poppy-route-copy">
                <strong>Capabilities</strong>
                <code>OpenAPI · MCP · agent</code>
              </span>
            </li>
          </ol>
        )}

        {discoveredSite && discoveredPoppy && (
          <div className="poppy-discovery-summary" role="status">
            <CheckCircle2 aria-hidden="true" />
            <strong>{discoveredPoppy.organization.name}</strong>
            <span>Poppy {discoveredPoppy.protocol_version}</span>
            <span className="poppy-discovery-channels">
              {[
                ...(targetConversationEndpoint ? ["Agent"] : []),
                ...(targetOpenApiUrl ? ["API"] : []),
                ...(targetMcpEndpoint ? ["MCP"] : []),
              ].join(" · ") || "Discovery only"}
            </span>
          </div>
        )}
        {discoveredSite && !discoveredPoppy && (
          <div className="poppy-callout poppy-callout-error" role="status">
            <strong>No usable Poppy document was found.</strong>
            <span>Review the discovery trace. The site may block automated requests or not publish Poppy metadata.</span>
          </div>
        )}
        {discoveredSite && targetPoppy && !isProtocolVersionSupported && (
          <div className="poppy-callout poppy-callout-warning" role="status">
            <strong>This lab cannot send this version yet.</strong>
            <span>The site publishes Poppy {targetPoppy.protocol_version}; this lab currently sends versions 1.0 and 1.1.</span>
          </div>
        )}

        {!discoveredSite && (
          <section className="poppy-start-paths" aria-label="Developer tools">
            <div className="poppy-start-paths-grid">
              <button type="button" className="poppy-start-path" onClick={() => onNavigate("validator")}>
                <span className="poppy-start-path-copy">
                  <strong>Validate a protocol</strong>
                  <small>Check a site, token, or discovery document.</small>
                </span>
                <ChevronRight className="poppy-start-path-arrow" aria-hidden="true" />
              </button>
              <button type="button" className="poppy-start-path" onClick={() => onNavigate("builder")}>
                <span className="poppy-start-path-copy">
                  <strong>Build a manifest</strong>
                  <small>Create a Poppy or agent client document.</small>
                </span>
                <ChevronRight className="poppy-start-path-arrow" aria-hidden="true" />
              </button>
            </div>
          </section>
        )}
      </div>

      {discoveredSite && (
      <div className="grid gap-5 lg:grid-cols-12">
      {/* Left Column: Controls & Ceremony Runner */}
      {hasDiscoveredPoppy && <div className="space-y-4 lg:col-span-5">
        {/* Session Status Card */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span
                className={`inline-flex h-2.5 w-2.5 rounded-full ${
                  accessToken ? "bg-emerald-400" : "bg-slate-400"
                }`}
              />
              <span className="text-sm font-semibold text-white">
                {accessToken ? `Signed in · ${tokenType}` : "Ready to explore"}
              </span>
            </div>
            <div className="flex items-center gap-2">
              {accessToken && (
                <button
                  type="button"
                  onClick={signOutLocal}
                  className="rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
                >
                  Clear Token
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setSid(makeId("sid_poppydemo_session"));
                  setConversationId(null);
                  setChatMessages([]);
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700"
              >
                <RefreshCw className="h-3 w-3" />
                New session ID
              </button>
            </div>
          </div>

          <details className="mt-3 border-t border-slate-800 pt-2">
            <summary className="cursor-pointer text-xs text-slate-500">Session identifiers</summary>
            <div className="mt-2 grid gap-2 text-xs sm:grid-cols-2">
              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2">
                <div className="text-[10px] tracking-wider text-slate-500 uppercase">Session ID · sid</div>
                <div className="truncate font-mono text-slate-200">{sid}</div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2">
                <div className="text-[10px] tracking-wider text-slate-500 uppercase">Pairwise subject</div>
                <div className="truncate font-mono text-slate-200">{sub}</div>
              </div>
            </div>
          </details>

          {grantedScopes.length > 0 && (
            <div className="mt-2.5 flex flex-wrap gap-1.5">
              {grantedScopes.map((s) => (
                <span
                  key={s}
                  className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300"
                >
                  {s}
                </span>
              ))}
            </div>
          )}
        </div>

        {/* Advanced protocol settings */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Protocol settings</h3>
            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="inline-flex items-center gap-1 text-xs font-medium text-indigo-400 hover:text-indigo-300"
            >
              <Sliders className="h-3.5 w-3.5" />
              Advanced
              {showAdvanced ? (
                <ChevronUp className="h-3.5 w-3.5" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5" />
              )}
            </button>
          </div>

          {showAdvanced && (
            <div className="mt-4 space-y-3 border-t border-slate-800 pt-3 text-xs">
              <div className="grid grid-cols-3 gap-2">
                <label className="block">
                  <span className="text-[11px] text-slate-400">Poppy-Version</span>
                  <select
                    value={protocolVersion}
                    onChange={(e) => setProtocolVersion(e.target.value as "1.0" | "1.1")}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-200"
                  >
                    <option value="1.0">1.0</option>
                    <option value="1.1">1.1</option>
                  </select>
                </label>
                <label className="block">
                  <span className="text-[11px] text-slate-400">Delegation Alg</span>
                  <select
                    value={delegationAlg}
                    onChange={(e) => setDelegationAlg(e.target.value as "ES256" | "PS384")}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-200"
                  >
                    <option value="ES256">ES256</option>
                    <option value="PS384">PS384</option>
                  </select>
                </label>
                <label className="block">
                  <span className="text-[11px] text-slate-400">Delegation TTL</span>
                  <input
                    type="number"
                    min={60}
                    max={86400}
                    value={delegationTtl}
                    onChange={(e) => setDelegationTtl(Number(e.target.value) || 3600)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-200"
                  />
                </label>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <label className="block">
                  <span className="text-[11px] text-slate-400">agent_id claim</span>
                  <input
                    value={agentId}
                    onChange={(e) => setAgentId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-200"
                  />
                </label>
                <label className="block">
                  <span className="text-[11px] text-slate-400">Fault Injection (Neg. Test)</span>
                  <select
                    value={faultInjection}
                    onChange={(e) =>
                      setFaultInjection(e.target.value as typeof faultInjection)
                    }
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-amber-300"
                  >
                    <option value="none">None (Valid)</option>
                    <option value="missing_session">Missing Poppy-Session</option>
                    <option value="bad_typ">Wrong typ header</option>
                    <option value="bad_thumbprint">Wrong kid thumbprint</option>
                    <option value="expired_delegation">Expired poppy_dlg</option>
                    <option value="missing_version">Missing Poppy-Version</option>
                    <option value="bad_ath">Tampered ath hash</option>
                  </select>
                </label>
              </div>

              <label className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2">
                <span className="text-slate-300">Bind OAuth Tokens with DPoP (RFC 9449)</span>
                <input
                  type="checkbox"
                  checked={useDpop}
                  onChange={(e) => setUseDpop(e.target.checked)}
                  className="h-4 w-4 accent-indigo-500"
                />
              </label>
            </div>
          )}
        </div>

        {/* First developer action after discovery: inspect published channels */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Compass className="h-4 w-4 text-indigo-400" />
            <span>1. Inspect APIs and tools</span>
          </div>
          {targetRequestsDisabled && (
            <div className="poppy-callout poppy-callout-warning" role="status">
              <strong>Live calls need a public agent URL.</strong>
              <span>Manifest and API map inspection work here. API, MCP, sign-in, and browser-session calls are available when this lab is served over public HTTPS.</span>
            </div>
          )}
          <div className="grid grid-cols-2 gap-2">
            {targetDomain === "self" && (
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  runAgentRequest({
                    label: "OpenAPI: Public Catalog (signed out)",
                    pathOrUrl: "/api/demo/catalog",
                    includeAuth: false,
                  })
                }
                className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold text-slate-100 hover:bg-slate-700 disabled:opacity-50"
              >
                <Terminal className="h-3.5 w-3.5 text-indigo-400" />
                Preview public catalog
              </button>
            )}
            {targetMcpEndpoint && (
              <button
                type="button"
                disabled={busy || (targetDomain === "custom" && (!targetPoppy || targetRequestsDisabled))}
                title={targetRequestsDisabled ? "Serve this lab from a public HTTPS origin to send Poppy requests." : undefined}
                onClick={() =>
                  runAgentRequest({
                    label: "MCP: tools/list",
                    pathOrUrl: targetMcpEndpoint,
                    method: "POST",
                    body: { jsonrpc: "2.0", id: 1, method: "tools/list" },
                  })
                }
                className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold text-slate-100 hover:bg-slate-700 disabled:opacity-50"
              >
                <Bot className="h-3.5 w-3.5 text-indigo-400" />
                Discover MCP tools
              </button>
            )}
            {targetOpenApiUrl && (
              <button
                type="button"
                disabled={busy || (targetDomain === "custom" && !targetPoppy)}
                onClick={fetchOpenApiDocument}
                className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold text-slate-100 hover:bg-slate-700 disabled:opacity-50"
              >
                <Terminal className="h-3.5 w-3.5 text-indigo-400" />
                Read API map
              </button>
            )}
            {targetDomain === "self" && (
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  runAgentRequest({
                    label: "End current sandbox session",
                    pathOrUrl: "/api/poppy/session/end",
                    method: "POST",
                  })
                }
              className="poppy-destructive-button inline-flex items-center justify-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-semibold"
              >
                <ShieldOff className="h-3.5 w-3.5" />
                End sandbox session
              </button>
            )}
          </div>
        </div>

        {/* Step 3: Sign-In & Consent */}
        <details className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
          <summary className="flex cursor-pointer list-none items-center gap-2 text-sm font-semibold text-white">
            <KeyRound className="h-4 w-4 text-emerald-400" />
            <span>2. Sign in and choose access</span>
          </summary>
          <div className="mt-3 space-y-3">

          {availableSignInModes.length > 0 && targetPoppy?.auth?.disabled !== true ? (
            <div className="grid gap-1.5 rounded-xl bg-slate-950 p-1 text-xs" style={{ gridTemplateColumns: `repeat(${availableSignInModes.length}, minmax(0, 1fr))` }}>
              {availableSignInModes.map((mode) => {
                const labels: Record<string, string> = {
                  direct: "Direct · PKCE",
                  device: "Device code",
                  mediated: "Mediated",
                };
                return (
                  <button
                    key={mode}
                    type="button"
                    aria-pressed={signInMode === mode}
                  disabled={selectedScopes.includes("openid") && mode !== "direct"}
                    onClick={() => setSignInMode(mode as "direct" | "device" | "mediated")}
                    className={`rounded-lg py-1.5 font-medium transition ${
                      signInMode === mode
                        ? "bg-indigo-600 text-white"
                        : "text-slate-400 hover:text-slate-200"
                  } disabled:cursor-not-allowed disabled:opacity-50`}
                  >
                    {labels[mode] ?? mode}
                  </button>
                );
              })}
            </div>
          ) : (
            <div className="poppy-callout poppy-callout-neutral" role="status">
              <strong>{targetDomain === "self" ? "Built-in sign-in" : "Sign-in is not published"}</strong>
              <span>{targetDomain === "self" ? "The sandbox supports direct, device, and mediated sign-in." : "Discover a company that publishes an authorization server and supported grant types."}</span>
            </div>
          )}

          {selectedScopes.includes("openid") && (
            <div className="poppy-callout poppy-callout-neutral" role="status">
              <strong>OpenID Connect uses Direct · PKCE</strong>
              <span>Unselect the openid scope to use device-code or mediated sign-in.</span>
            </div>
          )}

          {availableTargetScopes.length > 0 ? (
          <div className="grid gap-2 sm:grid-cols-2">
            {availableTargetScopes.map(([sc, description]) => {
              const checked = selectedScopes.includes(sc);
              const changes = targetPoppy?.auth?.scope_hints?.[sc]?.changes ??
                (/:(read)$/.test(sc) ? "none" : /:(write)$/.test(sc) ? "reversible" : undefined);
              const changeLabel = changes === "none" ? "Read only" : changes === "irreversible" ? "May be permanent" : changes === "reversible" ? "Can make changes" : "Permission details not provided";
              return (
                <button
                  key={sc}
                  type="button"
                  aria-pressed={checked}
                  disabled={sc === "openid" && !checked && (signInMode !== "direct" || !availableSignInModes.includes("direct"))}
                  title={description || sc}
                  onClick={() =>
                    setSelectedScopes((prev) =>
                      prev.includes(sc) ? prev.filter((x) => x !== sc) : [...prev, sc],
                    )
                  }
                  className={`flex items-start justify-between gap-2 rounded-lg border px-2.5 py-2 text-left transition ${
                    checked
                      ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-800"
                      : "border-slate-800 bg-slate-950 text-slate-500"
                  } disabled:cursor-not-allowed disabled:opacity-50`}
                >
                  <span className="min-w-0">
                    <span className="block font-mono text-[11px] font-semibold">{sc}</span>
                    <span className="mt-0.5 block text-[10px] leading-relaxed text-slate-500">{description || "No scope description provided."}</span>
                    <span className="mt-1 block text-[10px] font-medium text-slate-500">{changeLabel}{targetPoppy?.auth?.scope_hints?.[sc]?.personal_data ? " · Personal data" : ""}</span>
                  </span>
                  <span className={`mt-0.5 h-3.5 w-3.5 shrink-0 rounded-full border ${checked ? "border-emerald-600 bg-emerald-600" : "border-slate-400"}`} aria-hidden="true" />
                </button>
              );
            })}
          </div>
          ) : null}

          {targetDomain === "custom" && targetAuthorizationServer && (
            <div className="poppy-callout poppy-callout-warning" role="status">
              <strong>External sign-in is disabled in this lab.</strong>
              <span>Target-domain control is not verified yet, so this preview will not contact the discovered authorization server.</span>
            </div>
          )}

          {signInMode === "mediated" && (
            <div className="space-y-2">
              <div className="grid grid-cols-2 gap-2 text-xs">
                <label className="block text-[11px] font-medium text-slate-500">Email or username
                  <input
                    type="email"
                    autoComplete="username"
                    value={mediatedEmail}
                    onChange={(e) => setMediatedEmail(e.target.value)}
                    placeholder="you@example.com"
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-slate-200"
                  />
                </label>
                <label className="block text-[11px] font-medium text-slate-500">Passcode
                  <input
                    type="password"
                    autoComplete="current-password"
                    value={mediatedPasscode}
                    onChange={(e) => setMediatedPasscode(e.target.value)}
                    placeholder="Enter your passcode"
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-slate-200"
                  />
                </label>
              </div>
              {targetDomain === "self" && <p className="text-[10px] text-slate-500">Sandbox account: alex@happierlabs.org · passcode: poppy-demo-2026</p>}
            </div>
          )}

          <button
            type="button"
            disabled={busy || availableSignInModes.length === 0 || targetPoppy?.auth?.disabled === true || (targetDomain === "custom" && (!targetAuthorizationServer || !publicAgentOrigin)) || selectedScopes.length === 0 || (signInMode === "mediated" && (!mediatedEmail.trim() || !mediatedPasscode))}
            onClick={startSignIn}
            className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-indigo-600 px-3 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            <Lock className="h-3.5 w-3.5" />
            {signInMode === "direct"
              ? "Launch Direct Sign-In Consent"
              : signInMode === "device"
                ? "Start Device Sign-In"
                : "Execute Mediated Sign-In Grant"}
          </button>

          {pendingAuthorizationUrl && (
            <div className="poppy-callout poppy-callout-neutral" role="status">
              <strong>Consent is ready.</strong>
              <span>Your browser blocked the automatic window. Open the consent page to continue.</span>
              <button
                type="button"
                onClick={() => {
                  const popup = window.open(pendingAuthorizationUrl, makeId("poppy_oauth_consent"), "width=520,height=680");
                  if (popup) {
                    pendingPopupRef.current = popup;
                    setPendingAuthorizationUrl(null);
                  }
                }}
                className="mt-2 inline-flex min-h-10 items-center justify-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
              >
                Open consent page <ExternalLink className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {pendingDevice && (
            <div className="space-y-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-amber-200">User Code:</span>
                <span className="font-mono text-sm font-bold text-white">
                  {pendingDevice.user_code}
                </span>
              </div>
              <div className="flex gap-2">
                {deviceVerificationUrl ? (
                  <a
                    href={deviceVerificationUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex flex-1 items-center justify-center gap-1 rounded-lg bg-amber-500 px-2.5 py-1.5 font-semibold text-slate-950 hover:bg-amber-400"
                  >
                    Open Verification Page
                    <ExternalLink className="h-3 w-3" />
                  </a>
                ) : (
                  <span className="flex-1 text-amber-200">The authorization server returned an invalid verification URL.</span>
                )}
                <button
                  type="button"
                  onClick={pollDeviceToken}
                  className="rounded-lg border border-amber-400/50 px-3 py-1.5 font-semibold text-amber-100 hover:bg-amber-500/20"
                >
                  Poll Token
                </button>
              </div>
            </div>
          )}
          </div>
        </details>

        {/* Step 4: Signed-In APIs, MCP & Browser Join */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <ShieldCheck className="h-4 w-4 text-sky-400" />
            <span>3. Run API or MCP calls</span>
          </div>
          {targetDomain === "self" && (
            <div className="grid grid-cols-2 gap-2">
              <button type="button" disabled={busy} onClick={() => runAgentRequest({ label: "OpenAPI: List Orders", pathOrUrl: "/api/demo/orders" })} className="rounded-xl border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold text-slate-100 hover:bg-slate-700 disabled:opacity-50">View demo orders</button>
              <button type="button" disabled={busy} onClick={() => runAgentRequest({ label: "OpenAPI: Create Order", pathOrUrl: "/api/demo/orders", method: "POST", body: { sku: "SKU-PACK-03" } })} className="rounded-xl border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold text-slate-100 hover:bg-slate-700 disabled:opacity-50">Create demo order</button>
              <button type="button" disabled={busy} onClick={() => runAgentRequest({ label: "OpenAPI: Profile", pathOrUrl: "/api/demo/profile" })} className="rounded-xl border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold text-slate-100 hover:bg-slate-700 disabled:opacity-50">View demo profile</button>
            </div>
          )}
          {openApiMapPanel}
          {targetDomain !== "self" && !openApiSummary && targetOpenApiUrl ? (
            <p className="text-xs text-slate-500">Read the company’s API map to see its available operations.</p>
          ) : targetDomain !== "self" && !openApiSummary ? (
            <p className="text-xs text-slate-500">This company has not published an OpenAPI endpoint.</p>
          ) : null}

          {mcpTools.length > 0 && targetMcpEndpoint && (
            <div className="space-y-2 rounded-xl border border-slate-800 bg-slate-950/50 p-3">
              <label className="block text-xs font-medium text-slate-400">Call a discovered tool
                <select value={selectedMcpTool} onChange={(event) => setSelectedMcpTool(event.target.value)} className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-slate-200">
                  {mcpTools.map((tool) => <option key={tool.name} value={tool.name}>{tool.name}</option>)}
                </select>
              </label>
              {selectedMcpToolDetails?.description && <p className="text-[11px] leading-relaxed text-slate-500">{selectedMcpToolDetails.description}</p>}
              {requiredMcpArguments.length > 0 && <p className="text-[11px] text-slate-500">Required: <code>{requiredMcpArguments.join(", ")}</code></p>}
              {selectedMcpToolDetails?.inputSchema && <details>
                <summary className="cursor-pointer text-[11px] text-indigo-400">View input schema</summary>
                <div className="mt-2"><JsonBlock title="Tool input schema" data={selectedMcpToolDetails.inputSchema} maxHeight="max-h-48" /></div>
              </details>}
              <label className="block text-xs font-medium text-slate-400">Arguments <span className="font-normal text-slate-500">· JSON</span>
                <textarea value={mcpArguments} onChange={(event) => setMcpArguments(event.target.value)} rows={3} spellCheck={false} className="mt-1.5 w-full resize-y rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 font-mono text-xs text-slate-200" />
              </label>
                <button type="button" disabled={busy || !selectedMcpTool || targetRequestsDisabled || targetDomain === "custom"} title={targetDomain === "custom" ? "External MCP tool execution is disabled in this lab." : targetRequestsDisabled ? "Serve this lab from a public HTTPS origin to send Poppy requests." : undefined} onClick={() => {
                try {
                  const args = JSON.parse(mcpArguments || "{}");
                  const problem = validateMcpCallArguments(selectedMcpToolDetails, args);
                  if (problem) throw new Error(problem);
                  void runAgentRequest({ label: `MCP: ${selectedMcpTool}`, pathOrUrl: targetMcpEndpoint, method: "POST", body: { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: selectedMcpTool, arguments: args } } });
                } catch (error) {
                  pushTrace({ label: `MCP: ${selectedMcpTool} arguments`, request: { method: "POST", url: targetMcpEndpoint, headers: {}, body: mcpArguments }, response: { status: 0, statusText: "Not sent", body: { error: "invalid_arguments", detail: error instanceof Error ? error.message : "Arguments must be a JSON object." } }, outcome: "error", summary: error instanceof Error ? error.message : "Arguments must be a JSON object." });
                }
              }} className="w-full rounded-xl bg-indigo-600 px-3 py-2 text-xs font-semibold text-white disabled:opacity-50">Call selected tool</button>
              {targetDomain === "custom" && <p className="text-[11px] leading-relaxed text-slate-500">External tool calls can change account data. This lab lets you inspect the published tools and inputs, while external API reads and tool listing remain available.</p>}
            </div>
          )}

          {targetMcpEndpoint && mcpTools.length === 0 && <p className="text-xs text-slate-500">Discover MCP tools above to inspect their inputs and run a call.</p>}

          {/* Browser Session 3-step helper */}
          {browserSessionUrl ? <div className="border-t border-slate-800 pt-3">
            <div className="mb-1.5 flex items-center justify-between text-xs">
              <span className="font-medium text-slate-300">Join a signed-in browser session</span>
              <a
                href={browserSessionUrl}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-indigo-400 hover:text-indigo-300"
              >
                1. Open Join Page <ExternalLink className="h-3 w-3" />
              </a>
            </div>
            <div className="flex gap-2">
              <input
                value={browserCode}
                onChange={(e) => setBrowserCode(e.target.value)}
                placeholder="2. Paste one-time code from join page"
                className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200"
              />
              <button
                type="button"
                disabled={busy || !browserCode.trim() || targetRequestsDisabled}
                title={targetRequestsDisabled ? "Serve this lab from a public HTTPS origin to authorize a browser session." : undefined}
                onClick={() =>
                  runAgentRequest({
                    label: "Browser Session: Authorize Code",
                    pathOrUrl: `${browserSessionUrl.replace(/\/+$/, "")}/authorize`,
                    method: "POST",
                    body: { code: browserCode.trim() },
                  })
                }
                className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-40"
              >
                Authorize
              </button>
            </div>
          </div> : targetDomain === "custom" && <p className="border-t border-slate-800 pt-3 text-xs text-slate-500">Browser session join is not published for this company.</p>}
        </div>

        {/* Step 5: Company Agent Conversation */}
        {(targetConversationEndpoint || targetDomain === "self") && <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <MessageSquare className="h-4 w-4 text-violet-400" />
              <span>4. Test the company agent</span>
            </div>
            {conversationId && (
              <button
                type="button"
                onClick={() =>
                  runAgentRequest({
                    label: "Company Agent: Request Human Handoff",
                    pathOrUrl: `${targetConversationEndpoint?.replace(/\/+$/, "")}/${conversationId}/handoff?wait=5`,
                    method: "POST",
                  }).then((res) => {
                    const b = res?.response?.body as {
                      events?: Array<{
                        type: string;
                        message?: { role: string; text?: string; author?: { name?: string } };
                      }>;
                    };
                    if (b?.events) {
                      setChatMessages(
                        b.events
                          .filter((e) => e.type === "message" && e.message)
                          .map((e) => ({
                            role: e.message!.role,
                            author: e.message!.author?.name,
                            text: e.message!.text ?? "",
                          })),
                      );
                    }
                  })
                }
                className="rounded-lg border border-violet-500/40 bg-violet-500/10 px-2 py-1 text-[11px] font-medium text-violet-200 hover:bg-violet-500/20"
              >
                Human Handoff
              </button>
            )}
          </div>

          {chatMessages.length > 0 && (
            <div className="max-h-48 space-y-2 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-2.5 text-xs">
              {chatMessages.map((m, idx) => (
                <div
                  key={idx}
                  className={`rounded-lg p-2 ${
                    m.role === "personal_agent"
                      ? "ml-6 bg-indigo-600/20 text-indigo-100"
                      : "mr-6 bg-slate-800 text-slate-200"
                  }`}
                >
                  <div className="mb-0.5 text-[10px] font-semibold text-slate-400 uppercase">
                    {m.author || m.role}
                  </div>
                  <div>{m.text}</div>
                </div>
              ))}
            </div>
          )}

          <div className="flex gap-2">
            <input
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") sendConversationMessage();
              }}
              placeholder="Ask Company Agent (e.g. 'Check my orders')"
              className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            />
            <button
              type="button"
              disabled={busy || targetRequestsDisabled}
              title={targetRequestsDisabled ? "Serve this lab from a public HTTPS origin to send messages to the company agent." : undefined}
              onClick={sendConversationMessage}
              className="inline-flex items-center gap-1 rounded-xl bg-indigo-600 px-3 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              <Send className="h-3.5 w-3.5" />
              Send
            </button>
          </div>
        </div>}
      </div>}

      {/* Right Column: Live Wire Trace & Cryptographic Inspector */}
      <div className={`space-y-4 ${hasDiscoveredPoppy ? "poppy-trace-column lg:col-span-7" : "lg:col-span-12"}`}>
        {/* Trace History Bar */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="mb-2.5 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Trace</h3>
            {traces.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setTraces([]);
                  setSelectedTraceId(null);
                }}
                className="text-xs text-slate-400 hover:text-slate-200"
              >
                Clear history
              </button>
            )}
          </div>

          {traces.length === 0 ? (
            <div className="py-8 text-center">
              <Compass className="mx-auto mb-2 h-7 w-7 text-indigo-400/70" />
              <p className="text-sm font-medium text-slate-200">
                Start by discovering a company
              </p>
            </div>
          ) : (
            <div className="flex gap-2 overflow-x-auto pb-1">
              {traces.map((t) => {
                const outcome = t.outcome ?? (t.response.status >= 200 && t.response.status < 300 ? "success" : "error");
                const active = t.id === selectedTrace?.id;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setSelectedTraceId(t.id)}
                    className={`shrink-0 rounded-xl border px-3 py-2 text-left text-xs transition ${
                      active
                        ? "border-indigo-500 bg-indigo-500/15 text-white"
                        : "border-slate-800 bg-slate-950/70 text-slate-400 hover:border-slate-700"
                    }`}
                  >
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                          outcome === "success"
                            ? "bg-emerald-500/15 text-emerald-700"
                            : outcome === "warning"
                              ? "bg-amber-500/20 text-amber-800"
                              : outcome === "blocked"
                                ? "bg-slate-200 text-slate-600"
                                : "bg-rose-500/15 text-rose-700"
                        }`}
                      >
                        {t.response.status === 0 ? t.response.statusText ?? "No response" : `HTTP ${t.response.status}`}
                      </span>
                      <span className="max-w-56 truncate font-medium text-slate-200">{t.label}</span>
                    </div>
                    <div className="mt-1 max-w-64 truncate text-[10px] text-slate-500">{t.summary} · {t.timestamp}</div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {selectedTrace && (
          <div className="space-y-4">
            <section className={`rounded-2xl border p-4 ${selectedTrace.outcome === "success" ? "border-emerald-600/25 bg-emerald-500/5" : selectedTrace.outcome === "warning" ? "border-amber-500/30 bg-amber-500/5" : selectedTrace.outcome === "blocked" ? "border-slate-700 bg-white/70" : "border-rose-500/30 bg-rose-500/5"}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="text-sm font-semibold text-slate-100">{selectedTrace.label}</h4>
                <span className="font-mono text-[11px] text-slate-500">{selectedTrace.response.status === 0 ? selectedTrace.response.statusText ?? "No response" : `HTTP ${selectedTrace.response.status}`}</span>
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-500">{selectedTrace.summary}</p>
            </section>
            {/* Verification Checks */}
            {selectedTrace.verificationChecks && (
              <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
                <h4 className="mb-3 text-xs font-semibold tracking-wider text-slate-300 uppercase">
                  Server-Side Spec §5.3 Verification Steps
                </h4>
                <div className="grid gap-2 sm:grid-cols-2">
                  {selectedTrace.verificationChecks.map((chk) => (
                    <div
                      key={chk.id}
                      className={`flex items-start gap-2 rounded-xl border p-2.5 text-xs ${
                        chk.passed
                          ? "border-emerald-500/25 bg-emerald-500/5"
                          : "border-rose-500/30 bg-rose-500/10"
                      }`}
                    >
                      {chk.passed ? (
                        <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                      ) : (
                        <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                      )}
                      <div className="min-w-0">
                        <div className="font-semibold text-slate-100">{chk.label}</div>
                        <div className="break-words text-[11px] text-slate-400">
                          {chk.detail}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <details className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
              <summary className="cursor-pointer text-xs font-semibold text-slate-400">Inspect request and response</summary>
              <div className="mt-3 grid gap-4 xl:grid-cols-2">
                <JsonBlock
                  title={`Request · ${selectedTrace.request.method} ${new URL(selectedTrace.request.url, selfOrigin).pathname}`}
                  data={redactSecrets({
                    url: redactUrl(selectedTrace.request.url),
                    headers: selectedTrace.request.headers,
                    ...(selectedTrace.request.body !== undefined && selectedTrace.request.body !== null ? { body: selectedTrace.request.body } : {}),
                  })}
                  maxHeight="max-h-96"
                />
                <JsonBlock
                  title={`Response · ${selectedTrace.response.status === 0 ? selectedTrace.response.statusText ?? "No response" : `HTTP ${selectedTrace.response.status}`}`}
                  data={redactSecrets(selectedTrace.response.body)}
                  maxHeight="max-h-96"
                />
              </div>
            </details>

            {/* Decoded JWTs */}
            {selectedTrace.tokens?.decodedSession && (
              <JwtBreakdown
                title="Poppy-Session JWT Claims (poppy-session+jwt)"
                rawJwt={null}
                decoded={selectedTrace.tokens.decodedSession}
              />
            )}

            {selectedTrace.tokens?.decodedDelegation && (
              <JwtBreakdown
                title="Delegation JWT Claims (poppy-delegation+jwt)"
                rawJwt={null}
                decoded={selectedTrace.tokens.decodedDelegation}
              />
            )}

            {selectedTrace.tokens?.decodedDpop && (
              <JwtBreakdown
                title="DPoP Proof Claims (dpop+jwt)"
                rawJwt={null}
                decoded={selectedTrace.tokens.decodedDpop}
              />
            )}

            {selectedTrace.tokens?.decodedAccessToken && (
              <JwtBreakdown
                title="OAuth Access Token Claims (with act actor claim)"
                rawJwt={null}
                decoded={selectedTrace.tokens.decodedAccessToken}
              />
            )}
            {selectedTrace.tokens?.decodedIdToken && (
              <JwtBreakdown
                title="OpenID Connect ID Token Claims (verified by Worker)"
                rawJwt={null}
                decoded={selectedTrace.tokens.decodedIdToken}
              />
            )}
          </div>
        )}

        {refreshToken && (
          <div className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-900/50 px-4 py-2.5 text-xs">
            <span className="flex items-center gap-2 text-slate-300">
              <AlertTriangle className="h-3.5 w-3.5 text-indigo-400" />
              Refresh token held by agent (client_id-bound, not tied to sid)
            </span>
            <button
              type="button"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  const res = await fetch("/api/playground/agent/oauth-exchange", {
                    method: "POST",
                    headers: { "content-type": "application/json" },
                    body: JSON.stringify({
                      grantType: "refresh_token",
                      issuer: targetAuthorizationServer?.issuer ?? targetPoppy?.auth?.issuer ?? activeOrigin,
                      tokenEndpoint: targetAuthorizationServer?.token_endpoint ?? `${activeOrigin}/oauth/token`,
                      refreshToken,
                      alg: delegationAlg,
                      dpopKeys,
                    }),
                  });
                  const ex = (await res.json()) as {
                    status: number;
                    tokenResponse: Record<string, unknown>;
                    decodedAccessToken?: {
                      header: Record<string, unknown>;
                      payload: Record<string, unknown>;
                    } | null;
                  };
                  if (typeof ex.tokenResponse?.access_token === "string") {
                    setAccessToken(ex.tokenResponse.access_token);
                    setDecodedAccessToken(ex.decodedAccessToken ?? null);
                  }
                  pushTrace({
                    label: "Refresh Access Token",
                    request: { method: "POST", url: targetAuthorizationServer?.token_endpoint ?? `${activeOrigin}/oauth/token`, headers: {} },
                    response: { status: ex.status, body: ex.tokenResponse },
                    tokens: {
                      accessToken:
                        typeof ex.tokenResponse?.access_token === "string"
                          ? ex.tokenResponse.access_token
                          : null,
                      decodedAccessToken: ex.decodedAccessToken ?? null,
                    },
                  });
                } finally {
                  setBusy(false);
                }
              }}
              className="rounded-lg border border-indigo-500/40 bg-indigo-500/15 px-3 py-1 font-semibold text-indigo-200 hover:bg-indigo-500/25"
            >
              Test Refresh
            </button>
          </div>
        )}
      </div>
      </div>
      )}
      </div>
  );
}
