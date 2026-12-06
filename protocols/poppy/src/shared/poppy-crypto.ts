import {
  SignJWT,
  calculateJwkThumbprint,
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  type JWK,
} from "jose";
import {
  validateClientMetadata,
  validateDelegationJwtStructure,
  validateSessionJwtStructure,
} from "./schemas";
import type {
  ClientMetadata,
  DelegationHeader,
  DelegationPayload,
  SessionJwtHeader,
  SessionJwtPayload,
  SessionVerificationCheck,
  VerifiedSessionContext,
} from "./types";

export const MAX_DELEGATION_TTL_SECONDS = 86400;
export const SESSION_IAT_WINDOW_SECONDS = 90;

export interface KeyPairJwk {
  alg: "ES256" | "PS384";
  kid: string;
  publicJwk: JWK;
  privateJwk: JWK;
}

export function randomUrlSafeId(byteLength = 24): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function sha256Base64Url(input: string): Promise<string> {
  const encoded = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return bytesToBase64Url(new Uint8Array(digest));
}

export async function generateKeyPairJwk(
  alg: "ES256" | "PS384" = "ES256",
): Promise<KeyPairJwk> {
  const { publicKey, privateKey } = await generateKeyPair(alg, {
    extractable: true,
  });
  const publicJwk = await exportJWK(publicKey);
  const privateJwk = await exportJWK(privateKey);
  const kid = await calculateJwkThumbprint(publicJwk, "sha256");
  publicJwk.alg = alg;
  publicJwk.use = "sig";
  publicJwk.kid = kid;
  privateJwk.alg = alg;
  privateJwk.use = "sig";
  privateJwk.kid = kid;
  return { alg, kid, publicJwk, privateJwk };
}

export async function computeJwkThumbprint(jwk: JWK): Promise<string> {
  return calculateJwkThumbprint(jwk, "sha256");
}

export function normalizeHtu(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  return `${parsed.origin}${parsed.pathname}`;
}

export function decodeJwtUnverified(token: string): {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
} | null {
  try {
    const header = decodeProtectedHeader(token) as Record<string, unknown>;
    const payload = decodeJwt(token) as Record<string, unknown>;
    return { header, payload };
  } catch {
    return null;
  }
}

export async function signDelegation(params: {
  rootPrivateJwk: JWK;
  rootAlg: "ES256" | "PS384";
  rootKid: string;
  delegatedPublicJwk: JWK;
  iss: string;
  ttlSeconds?: number;
  now?: number;
}): Promise<string> {
  const iat = params.now ?? Math.floor(Date.now() / 1000);
  const ttl = Math.min(
    Math.max(params.ttlSeconds ?? 3600, 60),
    MAX_DELEGATION_TTL_SECONDS,
  );
  const exp = iat + ttl;
  const { d, p, q, dp, dq, qi, k, ...cleanPublicJwk } = params.delegatedPublicJwk as Record<
    string,
    unknown
  >;
  void d;
  void p;
  void q;
  void dp;
  void dq;
  void qi;
  void k;

  const key = await importJWK(params.rootPrivateJwk, params.rootAlg);
  return new SignJWT({
    iss: params.iss,
    cnf: { jwk: cleanPublicJwk },
    iat,
    exp,
    jti: randomUrlSafeId(20),
  })
    .setProtectedHeader({
      alg: params.rootAlg,
      typ: "poppy-delegation+jwt",
      kid: params.rootKid,
    })
    .sign(key);
}

export async function signSessionJwt(params: {
  delegatedPrivateJwk: JWK;
  delegatedPublicJwk: JWK;
  delegationJwt: string;
  iss: string;
  aud: string;
  sid: string;
  sub: string;
  agentId?: string;
  htm: string;
  htu: string;
  accessToken?: string;
  now?: number;
}): Promise<string> {
  const iat = params.now ?? Math.floor(Date.now() / 1000);
  const kid = await computeJwkThumbprint(params.delegatedPublicJwk);
  const key = await importJWK(params.delegatedPrivateJwk, "ES256");

  const payload: Record<string, unknown> = {
    iss: params.iss,
    aud: params.aud,
    sid: params.sid,
    sub: params.sub,
    htm: params.htm.toUpperCase(),
    htu: normalizeHtu(params.htu),
    iat,
    jti: randomUrlSafeId(20),
  };
  if (params.agentId) {
    payload.agent_id = params.agentId;
  }
  if (params.accessToken) {
    payload.ath = await sha256Base64Url(params.accessToken);
  }

  return new SignJWT(payload)
    .setProtectedHeader({
      typ: "poppy-session+jwt",
      alg: "ES256",
      kid,
      poppy_dlg: params.delegationJwt,
    })
    .sign(key);
}

export async function signClientAssertion(params: {
  rootPrivateJwk: JWK;
  rootAlg: "ES256" | "PS384";
  rootKid: string;
  clientId: string;
  aud: string;
  ttlSeconds?: number;
}): Promise<string> {
  const iat = Math.floor(Date.now() / 1000);
  const key = await importJWK(params.rootPrivateJwk, params.rootAlg);
  return new SignJWT({
    iss: params.clientId,
    sub: params.clientId,
    aud: params.aud,
    iat,
    exp: iat + (params.ttlSeconds ?? 120),
    jti: randomUrlSafeId(20),
  })
    .setProtectedHeader({
      alg: params.rootAlg,
      typ: "JWT",
      kid: params.rootKid,
    })
    .sign(key);
}

export async function signDpopProof(params: {
  dpopPrivateJwk: JWK;
  dpopPublicJwk: JWK;
  htm: string;
  htu: string;
  accessToken?: string;
  nonce?: string;
}): Promise<string> {
  const iat = Math.floor(Date.now() / 1000);
  const { d, p, q, dp, dq, qi, k, ...cleanPublicJwk } = params.dpopPublicJwk as Record<
    string,
    unknown
  >;
  void d;
  void p;
  void q;
  void dp;
  void dq;
  void qi;
  void k;
  const key = await importJWK(params.dpopPrivateJwk, "ES256");
  const payload: Record<string, unknown> = {
    htm: params.htm.toUpperCase(),
    htu: normalizeHtu(params.htu),
    iat,
    jti: randomUrlSafeId(20),
  };
  if (params.accessToken) {
    payload.ath = await sha256Base64Url(params.accessToken);
  }
  if (params.nonce) {
    payload.nonce = params.nonce;
  }
  return new SignJWT(payload)
    .setProtectedHeader({
      typ: "dpop+jwt",
      alg: "ES256",
      jwk: cleanPublicJwk,
    })
    .sign(key);
}

export async function createPkcePair(): Promise<{
  codeVerifier: string;
  codeChallenge: string;
}> {
  const codeVerifier = randomUrlSafeId(32);
  const codeChallenge = await sha256Base64Url(codeVerifier);
  return { codeVerifier, codeChallenge };
}

export interface ClientResolverResult {
  metadata: ClientMetadata;
  jwks: { keys: JWK[] };
}

export type ClientResolver = (clientIdUrl: string) => Promise<ClientResolverResult>;

export async function verifySessionJwt(params: {
  sessionJwt: string;
  expectedHtm: string;
  expectedHtu: string;
  expectedAud: string;
  accessToken?: string;
  protocolVersion?: string;
  allowHttpLoopback?: boolean;
  extensionsHeader?: string;
  resolveClient: ClientResolver;
  now?: number;
}): Promise<
  | { ok: true; context: VerifiedSessionContext }
  | {
      ok: false;
      error: "invalid_session" | "version_unsupported";
      detail: string;
      checks: SessionVerificationCheck[];
    }
> {
  const checks: SessionVerificationCheck[] = [];
  const now = params.now ?? Math.floor(Date.now() / 1000);

  // Check Poppy-Version header if supplied
  const protocolVersion = params.protocolVersion ?? "1.0";
  if (protocolVersion !== "1.0" && protocolVersion !== "1.1") {
    checks.push({
      id: "version",
      label: "Poppy-Version supported",
      passed: false,
      detail: `Unsupported Poppy-Version "${protocolVersion}" (expected 1.0 or 1.1).`,
    });
    return {
      ok: false,
      error: "version_unsupported",
      detail: `Unsupported Poppy-Version "${protocolVersion}".`,
      checks,
    };
  }
  checks.push({
    id: "version",
    label: "Poppy-Version supported",
    passed: true,
    detail: `Poppy-Version: ${protocolVersion}`,
  });

  const decodedSession = decodeJwtUnverified(params.sessionJwt);
  if (!decodedSession) {
    checks.push({
      id: "session.parse",
      label: "Session JWT structure",
      passed: false,
      detail: "Unable to parse Poppy-Session JWT.",
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: "Malformed Poppy-Session JWT.",
      checks,
    };
  }

  const sessionStruct = validateSessionJwtStructure(
    decodedSession.header,
    decodedSession.payload,
    { allowHttpLoopback: params.allowHttpLoopback },
  );
  if (!sessionStruct.valid) {
    checks.push({
      id: "session.schema",
      label: "Session JWT schema",
      passed: false,
      detail: sessionStruct.issues.map((i) => `${i.path}: ${i.message}`).join("; "),
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: sessionStruct.issues[0]?.message ?? "Invalid Session JWT claims.",
      checks,
    };
  }
  checks.push({
    id: "session.schema",
    label: "Session JWT schema",
    passed: true,
    detail: "Header & payload match session-jwt.schema.json.",
  });

  const sessionHeader = decodedSession.header as SessionJwtHeader;
  const sessionPayload = decodedSession.payload as SessionJwtPayload;

  // Step 1: Fetch Personal Agent client metadata (CIMD) & JWKS
  let resolvedClient: ClientResolverResult;
  try {
    resolvedClient = await params.resolveClient(sessionPayload.iss);
    const cimdResult = validateClientMetadata(resolvedClient.metadata, sessionPayload.iss, {
      allowHttpLoopback: params.allowHttpLoopback,
    });
    if (!cimdResult.valid) {
      throw new Error(cimdResult.issues.map((i) => i.message).join("; "));
    }
    checks.push({
      id: "cimd.fetch",
      label: "Agent CIMD & JWKS fetched",
      passed: true,
      detail: `Resolved ${resolvedClient.metadata.client_name} (${sessionPayload.iss}) with ${resolvedClient.jwks.keys.length} key(s).`,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to fetch client metadata";
    checks.push({
      id: "cimd.fetch",
      label: "Agent CIMD & JWKS fetched",
      passed: false,
      detail: msg,
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: msg,
      checks,
    };
  }

  // Step 2: Verify delegation JWT in poppy_dlg
  const decodedDlg = decodeJwtUnverified(sessionHeader.poppy_dlg);
  if (!decodedDlg) {
    checks.push({
      id: "delegation.parse",
      label: "Delegation JWT structure",
      passed: false,
      detail: "Unable to parse poppy_dlg JWT.",
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: "Malformed poppy_dlg delegation JWT.",
      checks,
    };
  }

  const dlgStruct = validateDelegationJwtStructure(decodedDlg.header, decodedDlg.payload, {
    allowHttpLoopback: params.allowHttpLoopback,
  });
  if (!dlgStruct.valid) {
    const msg = dlgStruct.issues.map((i) => `${i.path}: ${i.message}`).join("; ");
    checks.push({
      id: "delegation.schema",
      label: "Delegation JWT schema",
      passed: false,
      detail: msg,
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: msg,
      checks,
    };
  }

  const dlgHeader = decodedDlg.header as DelegationHeader;
  const dlgPayload = decodedDlg.payload as DelegationPayload;

  if (dlgPayload.iss !== sessionPayload.iss) {
    checks.push({
      id: "delegation.iss",
      label: "Delegation issuer matches Session iss",
      passed: false,
      detail: `Delegation iss (${dlgPayload.iss}) !== Session iss (${sessionPayload.iss}).`,
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: "Delegation iss does not match Session JWT iss.",
      checks,
    };
  }

  const rootJwk = resolvedClient.jwks.keys.find((k) => k.kid === dlgHeader.kid);
  if (!rootJwk) {
    checks.push({
      id: "delegation.kid",
      label: "Delegation signing key in JWKS",
      passed: false,
      detail: `Key kid="${dlgHeader.kid}" not found at ${resolvedClient.metadata.jwks_uri}.`,
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: `Unknown delegation key kid "${dlgHeader.kid}".`,
      checks,
    };
  }

  try {
    const rootKey = await importJWK(rootJwk, dlgHeader.alg);
    await jwtVerify(sessionHeader.poppy_dlg, rootKey, {
      algorithms: ["ES256", "PS384"],
      typ: "poppy-delegation+jwt",
      currentDate: new Date(now * 1000),
      clockTolerance: 15,
    });
    checks.push({
      id: "delegation.signature",
      label: "Delegation signature & lifetime",
      passed: true,
      detail: `Verified ${dlgHeader.alg} signature from kid=${dlgHeader.kid} (TTL=${dlgPayload.exp - dlgPayload.iat}s <= 86400s).`,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Delegation verification failed";
    checks.push({
      id: "delegation.signature",
      label: "Delegation signature & lifetime",
      passed: false,
      detail: msg,
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: msg,
      checks,
    };
  }

  // Step 3: Verify Session JWT signature using cnf.jwk & verify kid === JWK thumbprint
  try {
    const delegatedJwk = dlgPayload.cnf.jwk as JWK;
    const expectedThumbprint = await calculateJwkThumbprint(delegatedJwk, "sha256");
    if (sessionHeader.kid !== expectedThumbprint) {
      throw new Error(
        `Session header kid (${sessionHeader.kid}) !== delegated key thumbprint (${expectedThumbprint}).`,
      );
    }
    const delegatedKey = await importJWK(delegatedJwk, "ES256");
    await jwtVerify(params.sessionJwt, delegatedKey, {
      algorithms: ["ES256"],
      typ: "poppy-session+jwt",
      currentDate: new Date(now * 1000),
      clockTolerance: 15,
    });
    checks.push({
      id: "session.signature",
      label: "Session JWT signature & thumbprint kid",
      passed: true,
      detail: `Verified ES256 signature against cnf.jwk; kid thumbprint matches (${expectedThumbprint}).`,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Session signature check failed";
    checks.push({
      id: "session.signature",
      label: "Session JWT signature & thumbprint kid",
      passed: false,
      detail: msg,
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: msg,
      checks,
    };
  }

  // Step 4: Verify aud, htm, htu, iat window
  if (sessionPayload.aud !== params.expectedAud) {
    checks.push({
      id: "session.aud",
      label: "Audience matches Company identifier",
      passed: false,
      detail: `Expected aud="${params.expectedAud}", got "${sessionPayload.aud}".`,
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: "Session JWT aud mismatch.",
      checks,
    };
  }
  if (sessionPayload.htm !== params.expectedHtm.toUpperCase()) {
    checks.push({
      id: "session.htm",
      label: "HTTP method (htm) matches request",
      passed: false,
      detail: `Expected htm="${params.expectedHtm.toUpperCase()}", got "${sessionPayload.htm}".`,
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: "Session JWT htm mismatch.",
      checks,
    };
  }
  const normalizedExpectedHtu = normalizeHtu(params.expectedHtu);
  if (sessionPayload.htu !== normalizedExpectedHtu) {
    checks.push({
      id: "session.htu",
      label: "HTTP target URI (htu) matches request",
      passed: false,
      detail: `Expected htu="${normalizedExpectedHtu}", got "${sessionPayload.htu}".`,
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: "Session JWT htu mismatch.",
      checks,
    };
  }
  if (Math.abs(now - sessionPayload.iat) > SESSION_IAT_WINDOW_SECONDS) {
    checks.push({
      id: "session.iat",
      label: "Session iat within acceptance window",
      passed: false,
      detail: `iat=${sessionPayload.iat} is outside ±${SESSION_IAT_WINDOW_SECONDS}s window around ${now}.`,
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: "Session JWT iat outside acceptance window.",
      checks,
    };
  }
  checks.push({
    id: "session.binding",
    label: "Request binding (aud, htm, htu, iat)",
    passed: true,
    detail: `${sessionPayload.htm} ${sessionPayload.htu} (aud=${sessionPayload.aud}, age=${now - sessionPayload.iat}s)`,
  });

  // Step 5: Verify ath vs accessToken presence
  if (params.accessToken) {
    const expectedAth = await sha256Base64Url(params.accessToken);
    if (sessionPayload.ath !== expectedAth) {
      checks.push({
        id: "session.ath",
        label: "Access token hash (ath)",
        passed: false,
        detail: `Expected ath="${expectedAth}", got "${sessionPayload.ath ?? "<missing>"}".`,
      });
      return {
        ok: false,
        error: "invalid_session",
        detail: "Session JWT ath does not match access token.",
        checks,
      };
    }
    checks.push({
      id: "session.ath",
      label: "Access token hash (ath)",
      passed: true,
      detail: `ath matches SHA-256 of access token (${expectedAth}).`,
    });
  } else if (sessionPayload.ath !== undefined) {
    checks.push({
      id: "session.ath",
      label: "No ath without access token",
      passed: false,
      detail: "ath must be absent when no access token is carried.",
    });
    return {
      ok: false,
      error: "invalid_session",
      detail: "ath must be omitted when no access token is sent.",
      checks,
    };
  } else {
    checks.push({
      id: "session.ath",
      label: "Signed-out request (no ath)",
      passed: true,
      detail: "No access token sent; ath omitted per spec 5.3.",
    });
  }

  const extensions: Record<string, string> = {};
  if (params.extensionsHeader) {
    for (const part of params.extensionsHeader.split(",")) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const [name, ver] = trimmed.split(";").map((s) => s.trim());
      if (name) extensions[name] = ver?.replace(/^v=/, "") || "1";
    }
  }

  return {
    ok: true,
    context: {
      clientId: sessionPayload.iss,
      sid: sessionPayload.sid,
      sub: sessionPayload.sub,
      agentId: sessionPayload.agent_id,
      aud: sessionPayload.aud,
      protocolVersion,
      extensions,
      delegation: {
        header: dlgHeader,
        payload: dlgPayload,
      },
      sessionJwt: {
        header: sessionHeader,
        payload: sessionPayload,
      },
      checks,
    },
  };
}

export async function verifyClientAssertionJwt(params: {
  assertion: string;
  expectedIssuer: string;
  resolveClient: ClientResolver;
  allowHttpLoopback?: boolean;
}): Promise<{ ok: true; clientId: string; jti: string } | { ok: false; error: string }> {
  const decoded = decodeJwtUnverified(params.assertion);
  if (!decoded) {
    return { ok: false, error: "Malformed client_assertion JWT" };
  }
  const clientId = decoded.payload.iss;
  if (typeof clientId !== "string" || decoded.payload.sub !== clientId) {
    return { ok: false, error: "client_assertion iss and sub must both equal client_id" };
  }
  const aud = decoded.payload.aud;
  if (aud !== params.expectedIssuer) {
    return {
      ok: false,
      error: `client_assertion aud must equal "${params.expectedIssuer}" (got "${String(aud)}")`,
    };
  }
  const alg = decoded.header.alg;
  if (alg !== "ES256" && alg !== "PS384") {
    return { ok: false, error: "client_assertion alg must be ES256 or PS384" };
  }

  const resolved = await params.resolveClient(clientId);
  const cimdValid = validateClientMetadata(resolved.metadata, clientId, {
    allowHttpLoopback: params.allowHttpLoopback,
  });
  if (!cimdValid.valid) {
    return { ok: false, error: "Invalid client metadata document" };
  }
  const kid = decoded.header.kid;
  const jwk =
    typeof kid === "string"
      ? resolved.jwks.keys.find((k) => k.kid === kid)
      : resolved.jwks.keys[0];
  if (!jwk) {
    return { ok: false, error: `Signing key kid="${String(kid)}" not found in jwks_uri` };
  }
  const key = await importJWK(jwk, alg);
  await jwtVerify(params.assertion, key, {
    algorithms: ["ES256", "PS384"],
    issuer: clientId,
    subject: clientId,
    audience: params.expectedIssuer,
    clockTolerance: 15,
  });
  const jti = typeof decoded.payload.jti === "string" ? decoded.payload.jti : randomUrlSafeId(12);
  return { ok: true, clientId, jti };
}

export async function verifyDpopProofJwt(params: {
  dpopHeader: string;
  expectedHtm: string;
  expectedHtu: string;
  expectedJkt?: string;
  accessToken?: string;
}): Promise<{ ok: true; jkt: string } | { ok: false; error: string }> {
  const decoded = decodeJwtUnverified(params.dpopHeader);
  if (!decoded) {
    return { ok: false, error: "Malformed DPoP proof JWT" };
  }
  if (decoded.header.typ !== "dpop+jwt") {
    return { ok: false, error: 'DPoP header typ must be "dpop+jwt"' };
  }
  const jwk = decoded.header.jwk as JWK | undefined;
  if (!jwk || typeof jwk !== "object" || "d" in jwk) {
    return { ok: false, error: "DPoP header must include a public jwk" };
  }
  const key = await importJWK(jwk, "ES256");
  const { payload } = await jwtVerify(params.dpopHeader, key, {
    algorithms: ["ES256"],
    typ: "dpop+jwt",
    clockTolerance: 15,
  });
  if (payload.htm !== params.expectedHtm.toUpperCase()) {
    return { ok: false, error: "DPoP htm mismatch" };
  }
  if (payload.htu !== normalizeHtu(params.expectedHtu)) {
    return { ok: false, error: "DPoP htu mismatch" };
  }
  const jkt = await calculateJwkThumbprint(jwk, "sha256");
  if (params.expectedJkt && jkt !== params.expectedJkt) {
    return { ok: false, error: "DPoP key thumbprint does not match bound token cnf.jkt" };
  }
  if (params.accessToken) {
    const ath = await sha256Base64Url(params.accessToken);
    if (payload.ath !== ath) {
      return { ok: false, error: "DPoP ath does not match access token" };
    }
  }
  return { ok: true, jkt };
}
