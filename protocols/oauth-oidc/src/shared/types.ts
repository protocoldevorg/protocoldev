export type ProtocolVersion = "1.0" | "1.1";

export type ScopeChangeLevel = "none" | "reversible" | "irreversible";

export interface ScopeHint {
  changes: ScopeChangeLevel;
  personal_data: boolean;
}

export interface PoppyDiscovery {
  protocol_version: string;
  supported_versions?: Record<string, string>;
  organization: {
    name: string;
    domain: string;
    logo_uri?: string;
  };
  auth?: {
    issuer?: string;
    disabled?: boolean;
    scopes?: Record<string, string>;
    scope_hints?: Record<string, ScopeHint>;
  };
  agent?: {
    protocols: Array<{
      type: string;
      endpoint: string;
      description: string;
      access?: string;
    }>;
  };
  tasks?: {
    endpoint: string;
  };
  web?: {
    browser_session_endpoint?: string;
    disabled?: boolean;
    unscoped?: boolean;
  };
  apis?: Array<{
    type: string;
    url: string;
    description: string;
  }>;
  extensions?: Record<
    string,
    Array<{
      version: string;
      endpoint?: string;
      fields?: Array<{
        name: string;
        label: string;
        secret: boolean;
      }>;
      scopes?: string[];
    }>
  >;
  [key: string]: unknown;
}

export interface ClientMetadata {
  client_id: string;
  client_name: string;
  logo_uri?: string;
  jwks_uri: string;
  redirect_uris: string[];
  token_endpoint_auth_method: "private_key_jwt" | string;
  [key: string]: unknown;
}

export interface OAuthAuthorizationServerMetadata {
  issuer: string;
  token_endpoint: string;
  revocation_endpoint: string;
  authorization_endpoint?: string;
  device_authorization_endpoint?: string;
  token_endpoint_auth_signing_alg_values_supported?: string[];
  grant_types_supported: string[];
  scopes_supported?: string[];
  protected_resources: string[];
  [key: string]: unknown;
}

export interface OAuthProtectedResourceMetadata {
  resource: string;
  authorization_servers?: string[];
  bearer_methods_supported?: string[];
  scopes_supported?: string[];
  [key: string]: unknown;
}

export interface OpenIDProviderMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  response_types_supported: string[];
  subject_types_supported: string[];
  id_token_signing_alg_values_supported: string[];
  scopes_supported?: string[];
  claims_supported?: string[];
  [key: string]: unknown;
}

export interface OidcTokenVerificationCheck {
  id: string;
  label: string;
  passed: boolean;
  detail: string;
}

export interface DelegationHeader {
  alg: "ES256" | "PS384" | string;
  typ: "poppy-delegation+jwt" | string;
  kid: string;
  [key: string]: unknown;
}

export interface DelegationPayload {
  iss: string;
  cnf: {
    jwk: Record<string, unknown>;
  };
  iat: number;
  exp: number;
  jti: string;
  sub?: unknown;
  aud?: unknown;
  agent_id?: unknown;
  [key: string]: unknown;
}

export interface SessionJwtHeader {
  typ: "poppy-session+jwt" | string;
  alg: "ES256" | string;
  kid: string;
  poppy_dlg: string;
  [key: string]: unknown;
}

export interface SessionJwtPayload {
  iss: string;
  aud: string;
  sid: string;
  sub: string;
  agent_id?: string;
  htm: string;
  htu: string;
  iat: number;
  jti: string;
  ath?: string;
  [key: string]: unknown;
}

export interface SessionVerificationCheck {
  id: string;
  label: string;
  passed: boolean;
  detail: string;
}

export interface VerifiedSessionContext {
  clientId: string;
  sid: string;
  sub: string;
  agentId?: string;
  aud: string;
  protocolVersion: string;
  extensions: Record<string, string>;
  delegation: {
    header: DelegationHeader;
    payload: DelegationPayload;
  };
  sessionJwt: {
    header: SessionJwtHeader;
    payload: SessionJwtPayload;
  };
  checks: SessionVerificationCheck[];
}

export interface ValidationIssue {
  level: "error" | "warning" | "info";
  code: string;
  path: string;
  message: string;
}

export interface SchemaValidationResult {
  valid: boolean;
  issues: ValidationIssue[];
}

export interface ConversationMessage {
  id: string;
  role: "personal_agent" | "company";
  author?: {
    type: "agent" | "human";
    id?: string;
    name?: string;
    image?: string;
  };
  text?: string;
  data?: Record<string, unknown>;
  context?: Record<string, unknown>;
  as_of_request?: string;
  as_of_cursor?: string;
  extensions?: Record<string, unknown>;
}

export interface ConversationEvent {
  id: string;
  type: "message" | "state" | "authorization" | "user_requested" | "direct_opened" | "direct_closed" | string;
  created_at: string;
  message?: ConversationMessage;
  handoff?: "none" | "pending";
  responder?: "agent" | "human";
  closed?: boolean;
  error?: string;
  scope?: string;
}

export interface ConversationRecord {
  conversation_id: string;
  client_id: string;
  sub: string;
  account_id?: string;
  protocol_version: string;
  working: boolean;
  handoff: "none" | "pending";
  responder: "agent" | "human";
  closed: boolean;
  events: ConversationEvent[];
  handledRequestIds: string[];
}
