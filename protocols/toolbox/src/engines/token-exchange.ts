import {
  SignJWT,
  compactVerify,
  decodeJwt,
  decodeProtectedHeader,
  importJWK,
  type JWTPayload,
  type JWK
} from "jose";
import { InspectionError, base64UrlEncode, bytesToHex, errorMessage, finding, type Finding, type InspectionResult } from "./common";

function actorChain(payload: JWTPayload): Array<Record<string, unknown>> {
  const chain: Array<Record<string, unknown>> = [];
  let current: unknown = payload;
  const seen = new Set<unknown>();
  while (current && typeof current === "object" && !Array.isArray(current) && !seen.has(current)) {
    seen.add(current);
    const record = current as Record<string, unknown>;
    chain.push({ sub: record.sub, client_id: record.client_id, azp: record.azp, scope: record.scope, iss: record.iss });
    const actor = record.act;
    current = Array.isArray(actor) ? actor.at(-1) : actor;
  }
  return chain;
}

export function inspectAccessToken(token: string): InspectionResult {
  const compact = token.trim();
  if (!compact) throw new InspectionError("Paste an access token.");
  if (compact.split(".").length !== 3) throw new InspectionError("The input is not a compact JWS JWT.");
  try {
    const header = decodeProtectedHeader(compact);
    const payload = decodeJwt(compact);
    const findings: Finding[] = [];
    if (!header.alg) findings.push(finding("error", "JWT has no algorithm", "The protected header does not declare alg."));
    if (!header.typ) findings.push(finding("info", "JWT has no typ header", "The typ header is optional but helps token gateways classify the token."));
    if (typeof payload.exp === "number") {
      const remaining = payload.exp * 1_000 - Date.now();
      if (remaining < 0) findings.push(finding("error", "Token is expired", `exp is ${new Date(payload.exp * 1_000).toISOString()}.`));
      else if (remaining < 5 * 60 * 1_000) findings.push(finding("warning", "Token expires soon", `exp is ${new Date(payload.exp * 1_000).toISOString()}.`));
    } else findings.push(finding("warning", "Token has no exp claim", "The token does not declare an expiration time."));
    if (typeof payload.iss !== "string") findings.push(finding("warning", "Token has no issuer", "The iss claim is needed to bind the token to an issuer."));
    if (typeof payload.aud !== "string" && !Array.isArray(payload.aud)) findings.push(finding("warning", "Token has no audience", "The aud claim is needed to bind the token to a resource server."));
    if (header.alg === "none") findings.push(finding("error", "Unsigned JWT", "The none algorithm does not provide integrity protection."));
    const chain = actorChain(payload);
    if (chain.length > 1) findings.push(finding("info", "Delegation chain detected", `The token contains ${chain.length - 1} nested act level(s).`));
    return {
      summary: {
        algorithm: header.alg,
        type: header.typ,
        issuer: payload.iss,
        subject: payload.sub,
        audience: payload.aud,
        scopes: typeof payload.scope === "string" ? payload.scope.split(/\s+/).filter(Boolean) : undefined,
        expiresAt: typeof payload.exp === "number" ? new Date(payload.exp * 1_000).toISOString() : undefined,
        delegationDepth: Math.max(0, chain.length - 1)
      },
      findings,
      data: { header, payload, actorChain: chain }
    };
  } catch (cause) {
    throw new InspectionError(`The JWT could not be decoded: ${errorMessage(cause)}`);
  }
}

export interface TokenExchangeInput {
  subjectToken: string;
  subjectTokenType: string;
  actorToken: string;
  actorTokenType: string;
  requestedTokenType: string;
  audience: string;
  scopes: string;
  resource: string;
}

export function buildTokenExchangeRequest(input: TokenExchangeInput): InspectionResult {
  const findings: Finding[] = [];
  if (!input.subjectToken.trim()) findings.push(finding("error", "subject_token is missing", "RFC 8693 requires the token representing the subject."));
  if (!input.subjectTokenType.trim()) findings.push(finding("error", "subject_token_type is missing", "Use a registered token type URI."));
  if (input.actorToken.trim() && !input.actorTokenType.trim()) findings.push(finding("error", "actor_token_type is missing", "actor_token_type is required when actor_token is present."));
  if (!input.requestedTokenType.trim()) findings.push(finding("error", "requested_token_type is missing", "Use a registered token type URI."));
  if (input.scopes.trim() && !input.audience.trim() && !input.resource.trim()) findings.push(finding("warning", "No audience or resource", "A scope-only exchange can be valid, but audience or resource usually provides a tighter authorization boundary."));

  const parameters = new URLSearchParams();
  parameters.set("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange");
  parameters.set("subject_token", input.subjectToken.trim());
  parameters.set("subject_token_type", input.subjectTokenType.trim());
  if (input.actorToken.trim()) parameters.set("actor_token", input.actorToken.trim());
  if (input.actorTokenType.trim()) parameters.set("actor_token_type", input.actorTokenType.trim());
  if (input.requestedTokenType.trim()) parameters.set("requested_token_type", input.requestedTokenType.trim());
  if (input.audience.trim()) parameters.set("audience", input.audience.trim());
  if (input.scopes.trim()) parameters.set("scope", input.scopes.trim());
  if (input.resource.trim()) parameters.set("resource", input.resource.trim());

  return {
    summary: {
      grantType: "urn:ietf:params:oauth:grant-type:token-exchange",
      parameterCount: Array.from(parameters.keys()).length,
      includesActorToken: Boolean(input.actorToken.trim())
    },
    findings,
    data: {
      contentType: "application/x-www-form-urlencoded",
      body: parameters.toString(),
      parameters: Object.fromEntries(parameters.entries())
    }
  };
}

async function accessTokenHash(accessToken: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(accessToken));
  return base64UrlEncode(new Uint8Array(digest));
}

export async function generateDpopProof(method: string, url: string, accessToken = ""): Promise<InspectionResult> {
  let target: URL;
  try { target = new URL(url); } catch { throw new InspectionError("Enter a valid request URL."); }
  const normalizedMethod = method.trim().toUpperCase();
  if (!/^[A-Z]+$/.test(normalizedMethod)) throw new InspectionError("Enter an HTTP method such as GET or POST.");
  const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const cleanJwk: JWK = { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y };
  const payload: JWTPayload = {
    htm: normalizedMethod,
    htu: target.origin + target.pathname,
    iat: Math.floor(Date.now() / 1_000),
    jti: crypto.randomUUID()
  };
  if (accessToken.trim()) payload.ath = await accessTokenHash(accessToken.trim());
  const proof = await new SignJWT(payload)
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: cleanJwk })
    .sign(keyPair.privateKey);
  return {
    summary: { method: normalizedMethod, htu: payload.htu, accessTokenBound: Boolean(payload.ath), jwk: cleanJwk },
    findings: [finding("info", "Ephemeral DPoP key", "The proof was signed with a new P-256 key. The private key remains in this browser session and is not exported.")],
    data: { proof, payload }
  };
}

export async function verifyDpopProof(proof: string, expectedMethod: string, expectedUrl: string, accessToken = ""): Promise<InspectionResult> {
  const findings: Finding[] = [];
  try {
    const header = decodeProtectedHeader(proof);
    const payload = decodeJwt(proof);
    if (header.typ !== "dpop+jwt") findings.push(finding("error", "Wrong DPoP proof type", "The protected header typ must be dpop+jwt."));
    if (header.alg !== "ES256") findings.push(finding("warning", "Unexpected DPoP algorithm", "This inspector accepts ES256 proof keys."));
    if (!header.jwk) findings.push(finding("error", "Proof has no public JWK", "A DPoP proof must bind its public key in the protected header."));
    else {
      try {
        const key = await importJWK(header.jwk as JWK, "ES256");
        await compactVerify(proof, key);
      } catch (cause) {
        findings.push(finding("error", "DPoP proof signature is invalid", errorMessage(cause)));
      }
    }
    const expectedHtu = new URL(expectedUrl).origin + new URL(expectedUrl).pathname;
    if (payload.htm !== expectedMethod.trim().toUpperCase()) findings.push(finding("error", "HTTP method does not match", `Proof htm is ${String(payload.htm)}.`));
    if (payload.htu !== expectedHtu) findings.push(finding("error", "HTTP target does not match", `Proof htu is ${String(payload.htu)}; expected ${expectedHtu}.`));
    if (typeof payload.iat !== "number" || Math.abs(Date.now() / 1_000 - payload.iat) > 300) findings.push(finding("error", "Proof timestamp is stale", "The iat claim must be recent (within five minutes)."));
    if (!payload.jti) findings.push(finding("warning", "Proof has no jti", "A unique jti helps servers detect proof replay."));
    if (accessToken.trim()) {
      const expectedAth = await accessTokenHash(accessToken.trim());
      if (payload.ath !== expectedAth) findings.push(finding("error", "Access-token hash does not match", "The ath claim is not the SHA-256 hash of the supplied access token."));
    }
    return {
      summary: { typ: header.typ, algorithm: header.alg, htm: payload.htm, htu: payload.htu, issuedAt: payload.iat, accessTokenBound: Boolean(payload.ath), jti: payload.jti },
      findings,
      data: { header, payload, publicJwk: header.jwk }
    };
  } catch (cause) {
    throw new InspectionError(`The DPoP proof could not be inspected: ${errorMessage(cause)}`);
  }
}
