import {
  importJWK,
  jwtVerify,
  type JWK,
} from "jose";

export type JsonRecord = Record<string, unknown>;

export const MAX_CREDENTIAL_CHARS = 256 * 1024;
export const MAX_TOKEN_SEGMENT_CHARS = 128 * 1024;
export const MAX_SD_JWT_DISCLOSURES = 128;
export const MAX_JSON_DEPTH = 32;
export const MAX_JSON_NODES = 10_000;

export interface PublicVerifier {
  issuer: string;
  kid: string;
  publicJwk: JWK;
}

export interface ParsedDisclosure {
  encoded: string;
  digest: string;
  name: string;
  value: unknown;
  state: "matched" | "nested-unsupported" | "unsupported" | "invalid";
  detail: string;
}

export interface ParsedCompactJwt {
  format: "jwt";
  raw: string;
  header: JsonRecord;
  payload: JsonRecord;
}

export interface ParsedSdJwt {
  format: "sd-jwt";
  raw: string;
  issuerJwt: string;
  header: JsonRecord;
  payload: JsonRecord;
  claims: JsonRecord;
  disclosures: ParsedDisclosure[];
  keyBindingJwt?: ParsedCompactJwt;
  disclosureFindings: string[];
}

export class CredentialFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CredentialFormatError";
  }
}

export class UnsupportedCredentialFeatureError extends CredentialFormatError {
  constructor(message: string) {
    super(message);
    this.name = "UnsupportedCredentialFeatureError";
  }
}

export function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function decodeBase64Url(value: string): Uint8Array {
  if (value.length > MAX_TOKEN_SEGMENT_CHARS) {
    throw new CredentialFormatError(`A token segment exceeds the ${MAX_TOKEN_SEGMENT_CHARS.toLocaleString()}-character limit.`);
  }
  if (!/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) {
    throw new CredentialFormatError("A token segment is not valid unpadded base64url.");
  }
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new CredentialFormatError("A token segment is not valid base64url.");
  }
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

export function decodeBase64UrlJson(value: string, label: string): JsonRecord {
  const parsed = decodeBase64UrlValue(value, label);
  if (!isRecord(parsed)) {
    throw new CredentialFormatError(`${label} must decode to a JSON object.`);
  }
  return parsed;
}

function decodeBase64UrlValue(value: string, label: string): unknown {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(decodeBase64Url(value)));
  } catch (error) {
    if (error instanceof CredentialFormatError) throw error;
    throw new CredentialFormatError(`${label} is not valid base64url-encoded JSON.`);
  }
  assertJsonBudget(parsed, label);
  return parsed;
}

export async function sha256Base64Url(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return encodeBase64Url(new Uint8Array(digest));
}

export function parseCompactJwt(rawInput: string): ParsedCompactJwt {
  assertCredentialSize(rawInput);
  const raw = rawInput.trim();
  const segments = raw.split(".");
  if (segments.length !== 3 || segments.some((segment) => !segment)) {
    throw new CredentialFormatError("Expected a compact JWS with three non-empty segments.");
  }
  assertSegmentSizes(segments);
  return {
    format: "jwt",
    raw,
    header: decodeBase64UrlJson(segments[0], "JWS protected header"),
    payload: decodeBase64UrlJson(segments[1], "JWS payload"),
  };
}

export async function parseSdJwt(rawInput: string): Promise<ParsedSdJwt> {
  assertCredentialSize(rawInput);
  const raw = rawInput.trim();
  if (!raw.includes("~")) {
    throw new CredentialFormatError("This artifact is a compact JWT, not an SD-JWT presentation.");
  }

  const segments = raw.split("~");
  if (segments.at(-1) === "") segments.pop();
  if (segments.some((segment) => !segment)) {
    throw new CredentialFormatError("The SD-JWT contains an empty segment between separators.");
  }
  const issuerJwt = segments.shift();
  if (!issuerJwt) throw new CredentialFormatError("The SD-JWT is missing its issuer-signed JWT.");
  const compact = parseCompactJwt(issuerJwt);

  let keyBindingJwt: ParsedCompactJwt | undefined;
  const lastSegment = segments.at(-1);
  if (lastSegment && lastSegment.split(".").length === 3) {
    keyBindingJwt = parseCompactJwt(segments.pop()!);
  }
  if (segments.length > MAX_SD_JWT_DISCLOSURES) {
    throw new CredentialFormatError(`The SD-JWT exceeds the ${MAX_SD_JWT_DISCLOSURES}-disclosure limit.`);
  }

  const payload = compact.payload;
  const algorithm = payload._sd_alg ?? "sha-256";
  if (typeof algorithm !== "string") {
    throw new CredentialFormatError("The SD-JWT _sd_alg claim must be a string.");
  }
  if (algorithm !== "sha-256") {
    throw new UnsupportedCredentialFeatureError(`Unsupported SD-JWT digest algorithm “${algorithm}”; this workbench supports sha-256 only.`);
  }
  if (payload._sd !== undefined && (!Array.isArray(payload._sd) || payload._sd.some((digest) => typeof digest !== "string"))) {
    throw new CredentialFormatError("The SD-JWT _sd claim must be an array of digest strings.");
  }

  const topLevelDigests = Array.isArray(payload._sd)
    ? payload._sd.filter((digest): digest is string => typeof digest === "string")
    : [];
  const digestReferences = collectDigestReferences(payload);
  const claims: JsonRecord = { ...payload };
  delete claims._sd;
  delete claims._sd_alg;
  const disclosures: ParsedDisclosure[] = [];
  const disclosureFindings: string[] = [];
  const seenDigests = new Set<string>();

  for (const encoded of segments) {
    const digest = await sha256Base64Url(encoded);
    if (seenDigests.has(digest)) {
      disclosures.push({ encoded, digest, name: "(duplicate)", value: null, state: "invalid", detail: "The same disclosure was included more than once." });
      disclosureFindings.push("A disclosure segment is repeated.");
      continue;
    }
    seenDigests.add(digest);

    let disclosure: unknown;
    try {
      disclosure = decodeBase64UrlValue(encoded, "SD-JWT disclosure");
    } catch (error) {
      if (error instanceof CredentialFormatError) throw error;
      disclosures.push({ encoded, digest, name: "(unreadable)", value: null, state: "invalid", detail: "The disclosure is not valid JSON." });
      disclosureFindings.push("A disclosure segment is not valid base64url JSON.");
      continue;
    }

    if (!Array.isArray(disclosure) || (disclosure.length !== 2 && disclosure.length !== 3) || typeof disclosure[0] !== "string" || (disclosure.length === 3 && typeof disclosure[1] !== "string")) {
      disclosures.push({ encoded, digest, name: "(malformed)", value: disclosure, state: "invalid", detail: "A disclosure must be [salt, value] for an array element or [salt, name, value] for a property." });
      disclosureFindings.push("A disclosure does not use a recognized SD-JWT disclosure shape.");
      continue;
    }

    if (disclosure.length === 2) {
      if (digestReferences.arrayDigests.has(digest)) {
        disclosures.push({ encoded, digest, name: "(array element)", value: disclosure[1], state: "unsupported", detail: "This is a structurally valid array-element disclosure, but array disclosure application is not supported." });
        disclosureFindings.push("A valid array-element disclosure is present; this workbench does not apply array disclosures.");
      } else {
        disclosures.push({ encoded, digest, name: "(array element)", value: disclosure[1], state: "invalid", detail: "The array-element disclosure digest is absent from the signed claims." });
        disclosureFindings.push("An array-element disclosure does not match any signed digest reference.");
      }
      continue;
    }

    const [, name, value] = disclosure;
    if (topLevelDigests.includes(digest)) {
      if (Object.hasOwn(claims, name)) {
        disclosures.push({ encoded, digest, name, value, state: "invalid", detail: "The disclosure name collides with a clear-text claim." });
        disclosureFindings.push(`Disclosure “${name}” collides with a clear-text claim.`);
        continue;
      }
      Object.defineProperty(claims, name, {
        value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
      disclosures.push({ encoded, digest, name, value, state: "matched", detail: "Disclosure digest matches the signed top-level _sd list." });
      continue;
    }

    if (digestReferences.propertyDigests.has(digest)) {
      disclosures.push({ encoded, digest, name, value, state: "nested-unsupported", detail: "Digest is referenced inside a nested claim; nested disclosure application is not supported." });
      disclosureFindings.push(`Disclosure “${name}” is nested; this workbench does not apply nested disclosures.`);
      continue;
    }

    disclosures.push({ encoded, digest, name, value, state: "invalid", detail: "Disclosure digest is absent from the signed _sd claims." });
    disclosureFindings.push(`Disclosure “${name}” does not match any signed digest.`);
  }

  return {
    format: "sd-jwt",
    raw,
    issuerJwt,
    header: compact.header,
    payload,
    claims,
    disclosures,
    keyBindingJwt,
    disclosureFindings,
  };
}

export async function inspectCredential(rawInput: string): Promise<ParsedCompactJwt | ParsedSdJwt> {
  assertCredentialSize(rawInput);
  const raw = rawInput.trim();
  if (!raw) throw new CredentialFormatError("Paste or generate an artifact to inspect.");
  if (raw.includes("~")) return parseSdJwt(raw);
  if (raw.split(".").length === 3) return parseCompactJwt(raw);
  throw new UnsupportedCredentialFeatureError(
    "Unsupported credential encoding. This inspector accepts compact JWS/JWT and SD-JWT presentations; ISO mDoc and CWT/COSE need format-specific decoders.",
  );
}

export async function verifyCompactJwt(
  token: string,
  verifier: PublicVerifier,
): Promise<{ header: JsonRecord; payload: JsonRecord }> {
  assertCredentialSize(token);
  const segments = token.trim().split(".");
  if (segments.length === 3) assertSegmentSizes(segments);
  let key: CryptoKey;
  try {
    key = (await importJWK(verifier.publicJwk, "ES256")) as CryptoKey;
  } catch {
    throw new Error("The supplied public JWK is not a usable ES256 verification key.");
  }
  try {
    const verified = await jwtVerify(token, key, {
      algorithms: ["ES256"],
      issuer: verifier.issuer,
    });
    return {
      header: verified.protectedHeader as JsonRecord,
      payload: verified.payload as JsonRecord,
    };
  } catch (error) {
    const name = error instanceof Error ? error.name : "VerificationError";
    if (name === "JWTExpired") throw new Error("The signed artifact is expired; obtain a current artifact from its issuer or check the issuer's clock.");
    if (name === "JWSSignatureVerificationFailed") throw new Error("The signature does not match the supplied public key. Check the artifact and key set.");
    if (name === "JWTClaimValidationFailed") throw new Error("The issuer claim does not match the issuer assigned to this public key.");
    throw new Error(`The compact JWS could not be verified (${name}). Check the token format, algorithm, and key.`);
  }
}

export function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function collectDigestReferences(value: unknown): { propertyDigests: Set<string>; arrayDigests: Set<string> } {
  const propertyDigests = new Set<string>();
  const arrayDigests = new Set<string>();
  const pending: unknown[] = [value];
  while (pending.length > 0) {
    const current = pending.pop();
    if (Array.isArray(current)) {
      pending.push(...current);
      continue;
    }
    if (!isRecord(current)) continue;
    for (const [key, child] of Object.entries(current)) {
      if (key === "_sd" && Array.isArray(child)) {
        for (const digest of child) if (typeof digest === "string") propertyDigests.add(digest);
      }
      if (key === "..." && typeof child === "string") arrayDigests.add(child);
      pending.push(child);
    }
  }
  return { propertyDigests, arrayDigests };
}

function assertCredentialSize(raw: string): void {
  if (raw.length > MAX_CREDENTIAL_CHARS) {
    throw new CredentialFormatError(`The artifact exceeds the ${MAX_CREDENTIAL_CHARS.toLocaleString()}-character limit.`);
  }
}

function assertSegmentSizes(segments: string[]): void {
  if (segments.some((segment) => segment.length > MAX_TOKEN_SEGMENT_CHARS)) {
    throw new CredentialFormatError(`A token segment exceeds the ${MAX_TOKEN_SEGMENT_CHARS.toLocaleString()}-character limit.`);
  }
}

function assertJsonBudget(root: unknown, label: string): void {
  const pending: Array<{ value: unknown; depth: number }> = [{ value: root, depth: 0 }];
  let nodes = 0;
  while (pending.length > 0) {
    const current = pending.pop()!;
    nodes += 1;
    if (nodes > MAX_JSON_NODES) {
      throw new CredentialFormatError(`${label} exceeds the ${MAX_JSON_NODES.toLocaleString()}-node JSON limit.`);
    }
    if (current.depth > MAX_JSON_DEPTH) {
      throw new CredentialFormatError(`${label} exceeds the ${MAX_JSON_DEPTH}-level JSON depth limit.`);
    }
    if (Array.isArray(current.value)) {
      for (const child of current.value) pending.push({ value: child, depth: current.depth + 1 });
    } else if (isRecord(current.value)) {
      for (const child of Object.values(current.value)) pending.push({ value: child, depth: current.depth + 1 });
    }
  }
}
