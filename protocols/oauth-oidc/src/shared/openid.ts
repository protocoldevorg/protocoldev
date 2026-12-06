import { compactVerify, importJWK, type JWK } from "jose";
import { decodeJwtUnverified } from "./poppy-crypto";
import type { OidcTokenVerificationCheck } from "./types";

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function openIdConfigurationUrl(issuer: string): URL {
  const issuerUrl = new URL(issuer);
  if (issuerUrl.search || issuerUrl.hash) {
    throw new Error("The OpenID Provider issuer URL cannot contain a query or fragment.");
  }
  const issuerPath = issuerUrl.pathname.replace(/\/+$/, "");
  return new URL(`${issuerPath}/.well-known/openid-configuration`, issuerUrl.origin);
}

export function selectPublicJwks(value: unknown): { keys: JWK[]; containsPrivateMaterial: boolean } {
  if (!Array.isArray(value)) return { keys: [], containsPrivateMaterial: false };
  const privateFields = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
  let containsPrivateMaterial = false;
  const keys = value.filter((key): key is JWK => {
    if (typeof key !== "object" || key === null || Array.isArray(key)) return false;
    const record = key as Record<string, unknown>;
    if (record.kty === "oct" || privateFields.some((field) => record[field] !== undefined)) {
      containsPrivateMaterial = true;
      return false;
    }
    return true;
  });
  return { keys, containsPrivateMaterial };
}

export function findDuplicateJwkKids(keys: JWK[]): string[] {
  const seen = new Set<string>();
  const duplicates = new Set<string>();
  for (const key of keys) {
    if (typeof key.kid !== "string") continue;
    if (seen.has(key.kid)) duplicates.add(key.kid);
    seen.add(key.kid);
  }
  return [...duplicates];
}

function isPublicSigningJwk(jwk: JWK, alg: string): boolean {
  const record = jwk as Record<string, unknown>;
  if (record.alg !== undefined && record.alg !== alg) return false;
  if (record.use !== undefined && record.use !== "sig") return false;
  if (record.key_ops !== undefined && (!Array.isArray(record.key_ops) || !record.key_ops.includes("verify"))) {
    return false;
  }
  if (alg === "ES256") {
    return record.kty === "EC" && record.crv === "P-256" && typeof record.x === "string" && typeof record.y === "string";
  }
  return alg === "RS256" && record.kty === "RSA" && typeof record.n === "string" && typeof record.e === "string";
}

export async function verifyOpenIDIdToken(params: {
  token: string;
  issuer: string;
  clientId: string;
  nonce?: string;
  jwks: unknown;
}): Promise<{
  ok: boolean;
  decoded: ReturnType<typeof decodeJwtUnverified>;
  verifiedClaims: Record<string, unknown> | null;
  checks: OidcTokenVerificationCheck[];
}> {
  const checks: OidcTokenVerificationCheck[] = [];
  const check = (id: string, label: string, passed: boolean, detail: string) => {
    checks.push({ id, label, passed, detail });
  };
  const decoded = decodeJwtUnverified(params.token);
  if (!decoded || !isObject(decoded.header) || !isObject(decoded.payload)) {
    check("token.format", "Compact JWT format", false, "Expected a compact signed JWT with three segments.");
    return { ok: false, decoded: null, verifiedClaims: null, checks };
  }
  check("token.format", "Compact JWT format", true, "The token has three compact JWT segments.");

  const alg = decoded.header.alg;
  if (alg !== "ES256" && alg !== "RS256") {
    check("token.algorithm", "Signing algorithm", false, "Only ES256 and RS256 are enabled for ID Token verification.");
    return { ok: false, decoded, verifiedClaims: null, checks };
  }
  check("token.algorithm", "Signing algorithm", true, `${alg} is allowed by this verifier.`);

  const jwksRecord = typeof params.jwks === "object" && params.jwks !== null
    ? params.jwks as { keys?: unknown }
    : null;
  const keys = jwksRecord && Array.isArray(jwksRecord.keys)
    ? jwksRecord.keys.filter((key): key is JWK => isObject(key))
    : [];
  if (keys.length === 0 || keys.length > 50) {
    check("jwks.keys", "Public JWKS", false, "Supply a JWKS containing between 1 and 50 public keys.");
    return { ok: false, decoded, verifiedClaims: null, checks };
  }
  if (selectPublicJwks(keys).containsPrivateMaterial) {
    check("jwks.public", "Public signing keys", false, "The JWKS contains private key material; verification stopped without returning it.");
    return { ok: false, decoded, verifiedClaims: null, checks };
  }
  const keyIds = keys.map((key) => key.kid).filter((keyId): keyId is string => typeof keyId === "string");
  if (new Set(keyIds).size !== keyIds.length) {
    check("jwks.unique_kid", "Unique key IDs", false, "The JWKS contains duplicate kid values and is ambiguous.");
    return { ok: false, decoded, verifiedClaims: null, checks };
  }
  check("jwks.unique_kid", "Unique key IDs", true, "Published kid values are unique.");
  const kid = typeof decoded.header.kid === "string" ? decoded.header.kid : undefined;
  const candidates = keys.filter((key) => isPublicSigningJwk(key, alg) && (kid ? key.kid === kid : true));
  const signingJwk = candidates[0];
  if (candidates.length !== 1 || !signingJwk) {
    check("jwks.kid", "Signing key selection", false, candidates.length === 0
      ? `No public ${alg} key matches kid ${kid ?? "(not supplied)"}.`
      : "The token key is ambiguous; publish a unique matching kid.");
    return { ok: false, decoded, verifiedClaims: null, checks };
  }
  check("jwks.kid", "Signing key selection", true, `Selected the matching ${alg} public key${kid ? ` (${kid})` : ""}.`);

  try {
    const key = await importJWK(signingJwk, alg);
    await compactVerify(params.token, key, { algorithms: [alg] });
    check("token.signature", "Signature", true, "The compact JWS signature is valid for the selected public key.");
  } catch {
    check("token.signature", "Signature", false, "The signature could not be verified with the selected public key.");
    return { ok: false, decoded, verifiedClaims: null, checks };
  }

  const claims = decoded.payload;
  const now = Math.floor(Date.now() / 1000);
  const issuerOk = claims.iss === params.issuer;
  check("claims.issuer", "Issuer", issuerOk, issuerOk
    ? "The iss claim exactly matches the expected issuer."
    : "The iss claim must exactly match the expected issuer.");

  const audiences = typeof claims.aud === "string"
    ? [claims.aud]
    : Array.isArray(claims.aud) && claims.aud.every((entry) => typeof entry === "string")
      ? claims.aud as string[]
      : [];
  const audienceOk = audiences.includes(params.clientId) &&
    (audiences.length <= 1 || claims.azp === params.clientId) &&
    (claims.azp === undefined || claims.azp === params.clientId);
  check("claims.audience", "Audience and authorized party", audienceOk, audienceOk
    ? "The client is an audience, and azp is valid when present or required."
    : "The client must be in aud; multiple audiences require azp to equal the client ID.");

  const expOk = typeof claims.exp === "number" && Number.isFinite(claims.exp) && claims.exp > now;
  check("claims.expiration", "Expiration", expOk, expOk
    ? "The exp claim is in the future."
    : "The ID Token must contain a numeric exp claim later than the current time.");

  const iatOk = typeof claims.iat === "number" && Number.isFinite(claims.iat) && claims.iat <= now + 60 &&
    (typeof claims.exp !== "number" || claims.exp > claims.iat);
  check("claims.issued_at", "Issued at", iatOk, iatOk
    ? "The iat claim is numeric and not in the future."
    : "The ID Token must contain a valid numeric iat claim no more than 60 seconds in the future.");

  const subOk = typeof claims.sub === "string" && claims.sub.length > 0 && claims.sub.length <= 255;
  check("claims.subject", "Subject", subOk, subOk
    ? "The ID Token contains a non-empty subject."
    : "The ID Token must contain a non-empty sub claim of at most 255 characters.");

  if (params.nonce !== undefined && params.nonce !== "") {
    const nonceOk = claims.nonce === params.nonce;
    check("claims.nonce", "Nonce", nonceOk, nonceOk
      ? "The nonce matches the expected authorization transaction."
      : "The ID Token nonce does not match the expected authorization transaction.");
  } else {
    check("claims.nonce", "Nonce", true, "No expected nonce was supplied; nonce matching was not requested.");
  }

  if (claims.nbf !== undefined) {
    const notBeforeOk = typeof claims.nbf === "number" && Number.isFinite(claims.nbf) && claims.nbf <= now;
    check("claims.not_before", "Not before", notBeforeOk, notBeforeOk
      ? "The nbf claim is active."
      : "The nbf claim is invalid or in the future.");
  }

  const ok = checks.every((entry) => entry.passed);
  return { ok, decoded, verifiedClaims: ok ? claims : null, checks };
}
