/**
 * Passkey-to-session ceremony workbench for WebAuthn and OIDC.
 *
 * The engine runs real `navigator.credentials` ceremonies in the browser,
 * verifies the authenticator data and the assertion signature with WebCrypto,
 * and shows the binding chain from the passkey to the session token. It also
 * inspects a captured ceremony and an OIDC ID token offline, so a developer
 * can check a trace that was recorded elsewhere.
 *
 * References:
 * - W3C Web Authentication Level 3 (the CTAP2 and the RP data models)
 * - RFC 7638 (the JWK thumbprint of the DPoP key)
 * - RFC 9449 (DPoP proof and the `cnf` confirmation claim)
 * - OpenID Connect Core 1.0 (the ID token claims)
 */

import { decode as decodeCbor } from "cbor-x";
import * as jose from "jose";
import { base64url } from "@scure/base";
import {
  InspectionError,
  asRecord,
  base64UrlEncode,
  bytesToHex,
  finding,
  type Finding,
  type InspectionResult
} from "./common";

const MAX_INPUT = 512 * 1024;
const MAX_CEREMONY_JSON = 256 * 1024;

/** The COSE algorithm identifiers that a passkey may use. */
const COSE_ALGORITHMS: Record<number, { name: string; hash: string }> = {
  [-7]: { name: "ES256", hash: "SHA-256" },
  [-35]: { name: "ES384", hash: "SHA-384" },
  [-36]: { name: "ES512", hash: "SHA-512" },
  [-37]: { name: "PS256", hash: "SHA-256" },
  [-38]: { name: "PS384", hash: "SHA-384" },
  [-39]: { name: "PS512", hash: "SHA-512" },
  [-257]: { name: "RS256", hash: "SHA-256" },
  [-258]: { name: "RS384", hash: "SHA-384" },
  [-259]: { name: "RS512", hash: "SHA-512" },
  [-8]: { name: "EdDSA", hash: "SHA-512" }
};

/** The COSE key types of the specification. */
const COSE_KEY_TYPES: Record<number, string> = {
  1: "OKP",
  2: "EC2",
  3: "RSA"
};

/** The COSE curves of the specification. */
const COSE_CURVES: Record<number, string> = {
  1: "P-256",
  2: "P-384",
  3: "P-521",
  6: "Ed25519"
};

/** The flags of the authenticator data of the specification. */
const AUTHENTICATOR_FLAGS: Array<{ bit: number; name: string; description: string }> = [
  { bit: 0, name: "UP", description: "The user presence was verified" },
  { bit: 2, name: "UV", description: "The user was verified locally" },
  { bit: 3, name: "BE", description: "The backup of the credential is eligible" },
  { bit: 4, name: "BS", description: "The credential is currently backed up" },
  { bit: 6, name: "AT", description: "The authenticator data holds attested credential data" },
  { bit: 7, name: "ED", description: "The authenticator data holds extension data" }
];

/** The authentication methods that a passkey ceremony may report. */
const PASSKEY_METHODS = new Set(["webauthn", "fido", "hwk", "passkey", "mfa"]);

export interface WebAuthnInput {
  /** The mode of the workbench. */
  mode: "register" | "authenticate" | "inspect";
  /** The user name of the credential. */
  username: string;
  /** The relying party identifier of the ceremony. */
  rpId: string;
  /** The captured ceremony as JSON. */
  ceremony: string;
  /** The OIDC ID token as a JWT. */
  idToken: string;
  /** The JWKS of the issuer as JSON. */
  jwks: string;
  /** The expected values of the checks as JSON. */
  expected: string;
}

/** A credential that the browser registered during this session. */
interface StoredCredential {
  credentialId: string;
  userId: string;
  userName: string;
  rpId: string;
  cose: Record<string, unknown>;
  algorithm: number;
  signCount: number;
  transports: string[];
  createdAt: string;
}

/** A session that the workbench opened during this session. */
interface SessionRecord {
  sid: string;
  subject: string;
  credentialId: string;
  rpId: string;
  amr: string[];
  acr: string;
  authTime: number;
  jkt: string;
  issuedAt: number;
  expiresAt: number;
  accessToken: string;
  dpopProof: string;
}

/**
 * The credentials of the tab. They stay in the memory of the page and are
 * lost when the tab is closed or reloaded.
 */
const credentials = new Map<string, StoredCredential>();

/** The sessions of the tab. */
const sessions = new Map<string, SessionRecord>();

function base64UrlDecode(value: string, label: string): Uint8Array<ArrayBuffer> {
  const compact = value.trim().replace(/\s+/g, "").replace(/=+$/g, "");
  if (!compact) throw new InspectionError(`The ${label} is empty.`);
  try {
    // The copy places the bytes in a plain ArrayBuffer, which the Web
    // Cryptography API accepts as a buffer source.
    return new Uint8Array(base64url.decode(compact + "=".repeat((4 - (compact.length % 4)) % 4)));
  } catch {
    throw new InspectionError(`The ${label} is not valid Base64url.`);
  }
}

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function hex(bytes: Uint8Array): string {
  return bytesToHex(bytes);
}

function toBase64Url(bytes: Uint8Array): string {
  return base64UrlEncode(bytes);
}

/** Reads a COSE map into a plain object with the stringified labels. */
function coseEntries(value: unknown): Record<string, unknown> {
  if (value instanceof Map) {
    return Object.fromEntries(Array.from(value.entries()).map(([key, item]) => [String(key), item]));
  }
  const record = asRecord(value);
  return record ?? {};
}

/** The value of a COSE map entry as a byte array. */
function coseBytes(value: unknown): Uint8Array | undefined {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (Array.isArray(value)) return Uint8Array.from(value as number[]);
  return undefined;
}

/** The description of a COSE public key. */
function describeCoseKey(cose: Record<string, unknown>): Record<string, unknown> {
  const keyType = typeof cose["1"] === "number" ? (cose["1"] as number) : undefined;
  const algorithm = typeof cose["3"] === "number" ? (cose["3"] as number) : undefined;
  const curve = typeof cose["-1"] === "number" ? (cose["-1"] as number) : undefined;
  return {
    keyType: keyType !== undefined ? COSE_KEY_TYPES[keyType] ?? `unknown (${keyType})` : undefined,
    keyTypeId: keyType,
    algorithm: algorithm !== undefined ? COSE_ALGORITHMS[algorithm]?.name ?? `unknown (${algorithm})` : undefined,
    algorithmId: algorithm,
    curve: curve !== undefined ? COSE_CURVES[curve] ?? `unknown (${curve})` : undefined,
    curveId: curve,
    x: cose["-2"] instanceof Uint8Array ? toBase64Url(cose["-2"] as Uint8Array) : undefined,
    y: cose["-3"] instanceof Uint8Array ? toBase64Url(cose["-3"] as Uint8Array) : undefined,
    modulusLength: cose["-1"] instanceof Uint8Array ? (cose["-1"] as Uint8Array).byteLength : undefined
  };
}

/** Converts a COSE public key into a JWK that WebCrypto understands. */
function coseToJwk(cose: Record<string, unknown>): jose.JWK {
  const keyType = cose["1"];
  const algorithm = cose["3"];
  if (keyType === 2) {
    const curve = cose["-1"];
    const name = curve === 1 ? "P-256" : curve === 2 ? "P-384" : curve === 3 ? "P-521" : undefined;
    if (!name) throw new InspectionError("The EC2 key of the credential uses an unsupported curve.");
    return {
      kty: "EC",
      crv: name,
      x: toBase64Url(coseBytes(cose["-2"]) ?? new Uint8Array()),
      y: toBase64Url(coseBytes(cose["-3"]) ?? new Uint8Array())
    };
  }
  if (keyType === 3) {
    return {
      kty: "RSA",
      n: toBase64Url(coseBytes(cose["-1"]) ?? new Uint8Array()),
      e: toBase64Url(coseBytes(cose["-2"]) ?? new Uint8Array())
    };
  }
  if (keyType === 1) {
    const curve = cose["-1"];
    if (curve !== 6) throw new InspectionError("The OKP key of the credential uses an unsupported curve.");
    return {
      kty: "OKP",
      crv: "Ed25519",
      x: toBase64Url(coseBytes(cose["-2"]) ?? new Uint8Array())
    };
  }
  throw new InspectionError(`The credential uses an unsupported COSE key type ${String(keyType)}.`);
}

/** The WebCrypto parameters of a COSE algorithm. */
function algorithmParameters(cose: Record<string, unknown>): { name: string; hash: string } {
  const algorithm = typeof cose["3"] === "number" ? (cose["3"] as number) : undefined;
  const known = algorithm !== undefined ? COSE_ALGORITHMS[algorithm] : undefined;
  if (!known) throw new InspectionError(`The credential uses the unsupported COSE algorithm ${String(algorithm)}.`);
  if (known.name === "EdDSA") return { name: "Ed25519", hash: "SHA-512" };
  if (known.name.startsWith("PS")) return { name: "RSA-PSS", hash: known.hash };
  if (known.name.startsWith("RS")) return { name: "RSASSA-PKCS1-v1_5", hash: known.hash };
  return { name: "ECDSA", hash: known.hash };
}

/** Converts a DER encoded ECDSA signature into the raw form that WebCrypto expects. */
function derToRaw(signature: Uint8Array, length: number): Uint8Array {
  if (signature.length === length * 2) return signature;
  if (signature[0] !== 0x30) throw new InspectionError("The ECDSA signature is not a DER sequence.");
  let sequenceLength = signature[1];
  let offset = 2;
  if (sequenceLength & 0x80) {
    // The long form of the length holds the number of the length bytes.
    const count = sequenceLength & 0x7f;
    offset = 2 + count;
    sequenceLength = 0;
    for (let index = 0; index < count; index += 1) sequenceLength = sequenceLength * 256 + signature[2 + index];
  }
  if (signature[offset] !== 0x02) throw new InspectionError("The ECDSA signature does not hold an integer.");
  const rLength = signature[offset + 1];
  const r = signature.subarray(offset + 2, offset + 2 + rLength);
  const sOffset = offset + 2 + rLength;
  if (signature[sOffset] !== 0x02) throw new InspectionError("The ECDSA signature does not hold a second integer.");
  const sLength = signature[sOffset + 1];
  const s = signature.subarray(sOffset + 2, sOffset + 2 + sLength);
  const raw = new Uint8Array(length * 2);
  raw.set(r.subarray(Math.max(0, r.length - length)), Math.max(0, length - r.length));
  raw.set(s.subarray(Math.max(0, s.length - length)), length + Math.max(0, length - s.length));
  return raw;
}

/** The parsed authenticator data of the specification. */
interface ParsedAuthenticatorData {
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
  attestedCredentialData?: {
    aaguid: string;
    credentialId: string;
    credentialIdLength: number;
    cose: Record<string, unknown>;
  };
  extensions?: Record<string, unknown>;
  raw: Uint8Array;
}

/** Parses the authenticator data of the specification. */
export function parseAuthenticatorData(bytes: Uint8Array): ParsedAuthenticatorData {
  if (bytes.length < 37) throw new InspectionError("The authenticator data is shorter than 37 bytes.");
  const rpIdHash = bytes.subarray(0, 32);
  const flags = bytes[32];
  const signCount = (bytes[33] << 24) | (bytes[34] << 16) | (bytes[35] << 8) | bytes[36];
  let offset = 37;
  let attestedCredentialData: ParsedAuthenticatorData["attestedCredentialData"];
  if (flags & 0x40) {
    if (bytes.length < offset + 18) throw new InspectionError("The attested credential data is truncated.");
    const aaguid = hex(bytes.subarray(offset, offset + 16));
    const credentialIdLength = (bytes[offset + 16] << 8) | bytes[offset + 17];
    offset += 18;
    if (bytes.length < offset + credentialIdLength) throw new InspectionError("The credential identifier is truncated.");
    const credentialId = bytes.subarray(offset, offset + credentialIdLength);
    offset += credentialIdLength;
    const rest = bytes.subarray(offset);
    const decoded = decodeCbor(rest);
    const entries = coseEntries(decoded);
    if (!("1" in entries)) throw new InspectionError("The credential public key could not be read.");
    attestedCredentialData = { aaguid, credentialId: toBase64Url(credentialId), credentialIdLength, cose: entries };
    // The decoded length is not exposed by the decoder, so the remainder is
    // located by the length of the decoded CBOR item.
    offset += cborLength(rest);
  }
  let extensions: Record<string, unknown> | undefined;
  if (flags & 0x80) {
    const rest = bytes.subarray(offset);
    try {
      const decoded = decodeCbor(rest);
      const entries = coseEntries(decoded);
      extensions = Object.fromEntries(
        Object.entries(entries).map(([key, value]) => [key, value instanceof Uint8Array ? toBase64Url(value) : value])
      );
    } catch {
      extensions = undefined;
    }
  }
  return { rpIdHash, flags, signCount, attestedCredentialData, extensions, raw: bytes };
}

/** The length in bytes of the first CBOR item of the buffer. */
function cborLength(bytes: Uint8Array): number {
  const first = bytes[0];
  const major = first >> 5;
  const additional = first & 0x1f;
  let offset = 1;
  let length = 0;
  if (additional < 24) {
    length = additional;
  } else if (additional === 24) {
    length = bytes[1];
    offset = 2;
  } else if (additional === 25) {
    length = (bytes[1] << 8) | bytes[2];
    offset = 3;
  } else if (additional === 26) {
    length = (bytes[1] << 24) | (bytes[2] << 16) | (bytes[3] << 8) | bytes[4];
    offset = 5;
  } else if (additional === 27) {
    length = 0;
    for (let index = 0; index < 8; index += 1) length = length * 256 + bytes[1 + index];
    offset = 9;
  }
  if (major === 0 || major === 1) return offset;
  if (major === 2 || major === 3) return offset + length;
  if (major === 4) {
    // An array of `length` items: the items are walked to find the end.
    let cursor = offset;
    for (let index = 0; index < length; index += 1) cursor += cborLength(bytes.subarray(cursor));
    return cursor;
  }
  if (major === 5) {
    // A map of `length` pairs: every key and every value is walked.
    let cursor = offset;
    for (let index = 0; index < length; index += 1) {
      cursor += cborLength(bytes.subarray(cursor));
      cursor += cborLength(bytes.subarray(cursor));
    }
    return cursor;
  }
  if (major === 6) {
    // A tagged item: the tag header plus the item.
    return offset + cborLength(bytes.subarray(offset));
  }
  // The simple values and the floats of the major type 7.
  return offset;
}

/** The flags of the authenticator data with their meaning. */
export function describeFlags(flags: number): Array<{ name: string; set: boolean; description: string }> {
  return AUTHENTICATOR_FLAGS.map((entry) => ({
    name: entry.name,
    set: Boolean(flags & (1 << entry.bit)),
    description: entry.description
  }));
}

/** The parsed client data of the specification. */
interface ParsedClientData {
  type: string;
  challenge: string;
  origin: string;
  crossOrigin: boolean;
  topOrigin?: string;
  raw: Uint8Array;
}

/** Parses the client data JSON of the specification. */
export function parseClientData(bytes: Uint8Array): ParsedClientData {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch (cause) {
    throw new InspectionError(`The client data is not valid JSON: ${cause instanceof Error ? cause.message : "parse error"}`);
  }
  const record = asRecord(parsed);
  if (!record) throw new InspectionError("The client data must be a JSON object.");
  const type = typeof record.type === "string" ? record.type : "";
  const challenge = typeof record.challenge === "string" ? record.challenge : "";
  const origin = typeof record.origin === "string" ? record.origin : "";
  return {
    type,
    challenge,
    origin,
    crossOrigin: record.crossOrigin === true,
    topOrigin: typeof record.topOrigin === "string" ? record.topOrigin : undefined,
    raw: bytes
  };
}

/** The result of the verification of a client data against the expectations. */
function checkClientData(
  clientData: ParsedClientData,
  expectedType: string,
  expected: Record<string, unknown>,
  findings: Finding[]
): void {
  if (clientData.type !== expectedType) {
    findings.push(
      finding(
        "error",
        `The client data declares the type ${clientData.type}`,
        `The ceremony must deliver the client data of the type ${expectedType}.`,
        "webauthn.clientDataJSON.type"
      )
    );
  } else {
    findings.push(
      finding("ok", "The type of the client data matches the ceremony", `The client data declares the type ${clientData.type}.`, "webauthn.clientDataJSON.type")
    );
  }
  const expectedChallenge = typeof expected.challenge === "string" ? expected.challenge : "";
  if (expectedChallenge) {
    const same = expectedChallenge === clientData.challenge;
    findings.push(
      finding(
        same ? "ok" : "error",
        same ? "The challenge of the ceremony matches" : "The challenge of the ceremony does not match",
        same
          ? "The challenge of the client data is the challenge that the server issued."
          : "The challenge of the client data differs from the challenge that the server issued. The ceremony is not bound to this session.",
        "webauthn.clientDataJSON.challenge"
      )
    );
  }
  const expectedOrigin = typeof expected.origin === "string" ? expected.origin : "";
  if (expectedOrigin) {
    const same = expectedOrigin === clientData.origin;
    findings.push(
      finding(
        same ? "ok" : "error",
        same ? "The origin of the ceremony matches" : "The origin of the ceremony does not match",
        same
          ? `The ceremony ran in the origin ${clientData.origin}.`
          : `The ceremony ran in the origin ${clientData.origin} and not in ${expectedOrigin}.`,
        "webauthn.clientDataJSON.origin"
      )
    );
  }
  if (clientData.crossOrigin) {
    findings.push(
      finding(
        "warning",
        "The ceremony ran in a cross origin context",
        "A cross origin ceremony means that the page was embedded in another origin. The origin of the client data is still the origin of the embedding page.",
        "webauthn.clientDataJSON.crossOrigin"
      )
    );
  }
}

/** Checks the relying party identifier hash of the authenticator data. */
async function checkRpIdHash(
  authenticatorData: ParsedAuthenticatorData,
  rpId: string,
  findings: Finding[]
): Promise<void> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId)));
  const same = hex(digest) === hex(authenticatorData.rpIdHash);
  findings.push(
    finding(
      same ? "ok" : "error",
      same ? "The relying party identifier hash matches" : "The relying party identifier hash does not match",
      same
        ? `The authenticator data holds the SHA-256 hash of ${rpId}.`
        : `The authenticator data holds the SHA-256 hash of another relying party than ${rpId}.`,
      "webauthn.authenticatorData.rpIdHash"
    )
  );
}

/** Verifies an assertion signature with the public key of the credential. */
async function verifyAssertionSignature(
  cose: Record<string, unknown>,
  authenticatorData: Uint8Array,
  clientDataHash: Uint8Array,
  signature: Uint8Array,
  findings: Finding[]
): Promise<boolean> {
  const parameters = algorithmParameters(cose);
  let key: CryptoKey;
  try {
    const jwk = coseToJwk(cose);
    // The import of a key of the elliptic curve needs the name of the curve.
    const importParams: EcKeyImportParams | RsaHashedImportParams | Algorithm =
      jwk.kty === "EC"
        ? { name: "ECDSA", namedCurve: jwk.crv as string, hash: parameters.hash }
        : jwk.kty === "OKP"
          ? { name: "Ed25519" }
          : parameters.name === "RSA-PSS"
            ? { name: "RSA-PSS", hash: parameters.hash }
            : { name: parameters.name, hash: parameters.hash };
    key = await crypto.subtle.importKey("jwk", jwk as JsonWebKey, importParams, false, ["verify"]);
  } catch (cause) {
    findings.push(
      finding(
        "error",
        "The public key of the credential could not be imported",
        `The key could not be imported into WebCrypto: ${cause instanceof Error ? cause.message : "unknown error"}`,
        "webauthn.credentialPublicKey"
      )
    );
    return false;
  }
  const signed = new Uint8Array(authenticatorData.length + clientDataHash.length);
  signed.set(authenticatorData, 0);
  signed.set(clientDataHash, authenticatorData.length);
  const signedSource: BufferSource = signed as unknown as BufferSource;
  let raw = signature;
  if (parameters.name === "ECDSA") {
    const length = parameters.hash === "SHA-384" ? 48 : parameters.hash === "SHA-512" ? 66 : 32;
    try {
      raw = derToRaw(signature, length);
    } catch (cause) {
      findings.push(
        finding(
          "error",
          "The ECDSA signature could not be converted",
          cause instanceof Error ? cause.message : "The signature is not a DER sequence.",
          "webauthn.signature"
        )
      );
      return false;
    }
  }
  try {
    const valid = await crypto.subtle.verify(
      parameters.name === "Ed25519"
        ? { name: "Ed25519" }
        : parameters.name === "RSA-PSS"
          ? { name: "RSA-PSS", saltLength: Number.parseInt(parameters.hash.slice(4), 10) }
          : { name: parameters.name, hash: parameters.hash },
      key,
      raw as unknown as BufferSource,
      signedSource
    );
    findings.push(
      finding(
        valid ? "ok" : "error",
        valid ? "The signature of the assertion is valid" : "The signature of the assertion is not valid",
        valid
          ? "The signature covers the authenticator data and the hash of the client data."
          : "The signature does not cover the authenticator data and the hash of the client data with the public key of the credential.",
        "webauthn.signature"
      )
    );
    return valid;
  } catch (cause) {
    findings.push(
      finding(
        "error",
        "The signature could not be verified",
        cause instanceof Error ? cause.message : "The verification failed.",
        "webauthn.signature"
      )
    );
    return false;
  }
}

/** The expectations of the checks as a plain object. */
function readExpected(raw: string): Record<string, unknown> {
  const value = raw.trim();
  if (!value) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch (cause) {
    throw new InspectionError(
      `The expected values are not valid JSON: ${cause instanceof Error ? cause.message : "parse error"}`
    );
  }
  const record = asRecord(parsed);
  if (!record) throw new InspectionError("The expected values must be a JSON object.");
  return record;
}

/** The default relying party identifier of the page. */
function defaultRpId(): string {
  return typeof window === "undefined" ? "localhost" : window.location.hostname;
}

/** The origin of the page. */
function currentOrigin(): string {
  return typeof window === "undefined" ? "https://localhost" : window.location.origin;
}

function requireWebAuthn(): void {
  if (typeof navigator === "undefined" || !navigator.credentials || typeof PublicKeyCredential === "undefined") {
    throw new InspectionError("This browser does not expose the Web Authentication API. Open the toolbox in a browser that supports passkeys.");
  }
  if (typeof window !== "undefined" && !window.isSecureContext) {
    throw new InspectionError("The Web Authentication API needs a secure context. Open the toolbox over HTTPS or at http://localhost.");
  }
}

/** Reads the transports of a credential of the browser. */
function readTransports(credential: PublicKeyCredential): string[] {
  const response = credential.response as AuthenticatorAttestationResponse & { getTransports?: () => string[] };
  if (typeof response.getTransports === "function") {
    try {
      return response.getTransports();
    } catch {
      return [];
    }
  }
  return [];
}

/** Runs a registration ceremony in the browser. */
async function runRegistration(input: WebAuthnInput, findings: Finding[]): Promise<InspectionResult> {
  requireWebAuthn();
  const rpId = input.rpId.trim() || defaultRpId();
  const userName = input.username.trim() || "developer";
  const userId = randomBytes(16);
  const challenge = randomBytes(32);
  const expectedOrigin = currentOrigin();

  let credential: PublicKeyCredential;
  try {
    credential = (await navigator.credentials.create({
      publicKey: {
        rp: { id: rpId, name: "ProtocolDev Protocol Toolbox" },
        user: { id: userId, name: userName, displayName: userName },
        challenge,
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
          { type: "public-key", alg: -8 }
        ],
        timeout: 60_000,
        attestation: "none",
        authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
        excludeCredentials: []
      }
    })) as PublicKeyCredential;
  } catch (cause) {
    throw new InspectionError(
      `The registration ceremony failed: ${cause instanceof Error ? cause.message : "the authenticator refused the request"}`
    );
  }
  if (!credential) throw new InspectionError("The browser returned no credential from the registration ceremony.");

  const attestation = credential.response as AuthenticatorAttestationResponse;
  const clientData = parseClientData(new Uint8Array(attestation.clientDataJSON));
  checkClientData(clientData, "webauthn.create", { challenge: toBase64Url(challenge), origin: expectedOrigin }, findings);

  let attestationObject: Record<string, unknown> = {};
  let authenticatorData: ParsedAuthenticatorData | undefined;
  try {
    const decoded = decodeCbor(new Uint8Array(attestation.attestationObject));
    const entries = coseEntries(decoded);
    attestationObject = {
      fmt: entries.fmt,
      attStmt: entries.attStmt instanceof Map ? Object.fromEntries(entries.attStmt as Map<unknown, unknown>) : entries.attStmt,
      authDataLength: coseBytes(entries.authData)?.byteLength
    };
    const authDataBytes = coseBytes(entries.authData);
    if (authDataBytes) {
      authenticatorData = parseAuthenticatorData(authDataBytes);
      await checkRpIdHash(authenticatorData, rpId, findings);
    }
  } catch (cause) {
    findings.push(
      finding(
        "error",
        "The attestation object could not be decoded",
        cause instanceof Error ? cause.message : "The CBOR payload could not be read.",
        "webauthn.attestationObject"
      )
    );
  }

  const flags = authenticatorData?.flags ?? 0;
  const flagDescriptions = describeFlags(flags);
  if (!flagDescriptions.find((entry) => entry.name === "UP")?.set) {
    findings.push(finding("error", "The authenticator did not report the user presence", "The UP flag of the authenticator data is not set.", "webauthn.authenticatorData.flags"));
  }
  if (!flagDescriptions.find((entry) => entry.name === "UV")?.set) {
    findings.push(
      finding(
        "warning",
        "The authenticator did not report a local user verification",
        "The UV flag of the authenticator data is not set. The ceremony asked for a user verification, so the authenticator did not honour the request.",
        "webauthn.authenticatorData.flags"
      )
    );
  } else {
    findings.push(finding("ok", "The authenticator verified the user locally", "The UV flag of the authenticator data is set.", "webauthn.authenticatorData.flags"));
  }

  if (authenticatorData?.attestedCredentialData) {
    const stored: StoredCredential = {
      credentialId: authenticatorData.attestedCredentialData.credentialId,
      userId: toBase64Url(userId),
      userName,
      rpId,
      cose: authenticatorData.attestedCredentialData.cose,
      algorithm: Number(authenticatorData.attestedCredentialData.cose["3"] ?? -7),
      signCount: authenticatorData.signCount,
      transports: readTransports(credential),
      createdAt: new Date().toISOString()
    };
    credentials.set(`${rpId}|${userName}`, stored);
    findings.push(
      finding(
        "ok",
        "The credential was registered in this tab",
        "The credential stays in the memory of the page. The authentication mode can use it, and the tab forgets it when it is closed.",
        "webauthn.credential"
      )
    );
    return {
      summary: {
        mode: "register",
        rpId,
        origin: expectedOrigin,
        userName,
        credentialId: stored.credentialId,
        credentialIdLength: authenticatorData.attestedCredentialData.credentialIdLength,
        aaguid: authenticatorData.attestedCredentialData.aaguid,
        publicKey: describeCoseKey(stored.cose),
        attestationFormat: attestationObject.fmt,
        signCount: authenticatorData.signCount,
        flags: flagDescriptions.filter((entry) => entry.set).map((entry) => entry.name),
        transports: stored.transports,
        errors: findings.filter((item) => item.severity === "error").length
      },
      findings,
      data: {
        credential: stored,
        attestationObject,
        clientData: { type: clientData.type, challenge: clientData.challenge, origin: clientData.origin }
      }
    };
  }

  throw new InspectionError("The authenticator data of the registration holds no attested credential data.");
}

/** Opens a session after a successful assertion. */
async function openSession(
  stored: StoredCredential,
  authenticatorData: ParsedAuthenticatorData,
  findings: Finding[]
): Promise<SessionRecord> {
  const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const jkt = await jose.calculateJwkThumbprint(jwk as jose.JWK, "sha256");
  const accessToken = toBase64Url(randomBytes(32));
  const accessTokenHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(accessToken)));
  const issuedAt = Math.floor(Date.now() / 1000);
  const expiresAt = issuedAt + 30 * 60;
  const sid = toBase64Url(randomBytes(16));
  const dpopProof = await new jose.SignJWT({ htm: "GET", htu: `${currentOrigin()}/api/session`, iat: issuedAt, jti: toBase64Url(randomBytes(16)), ath: toBase64Url(accessTokenHash) })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt" })
    .setIssuedAt(issuedAt)
    .sign(keyPair.privateKey);

  const session: SessionRecord = {
    sid,
    subject: stored.userName,
    credentialId: stored.credentialId,
    rpId: stored.rpId,
    amr: ["webauthn"],
    acr: "urn:mace:incommon:iap:silver",
    authTime: issuedAt,
    jkt,
    issuedAt,
    expiresAt,
    accessToken,
    dpopProof
  };
  sessions.set(sid, session);
  findings.push(
    finding(
      "ok",
      "The session is bound to the passkey and to the device key",
      `The session ${sid} records the authentication method webauthn and the confirmation claim cnf.jkt=${jkt}.`,
      "session"
    )
  );
  findings.push(
    finding(
      "ok",
      "The proof of possession of the device key was created",
      "The DPoP proof binds the access token to the device key through the ath claim of RFC 9449.",
      "session.dpopProof"
    )
  );
  void authenticatorData;
  return session;
}

/** Runs an authentication ceremony in the browser and opens a session. */
async function runAuthentication(input: WebAuthnInput, findings: Finding[]): Promise<InspectionResult> {
  requireWebAuthn();
  const rpId = input.rpId.trim() || defaultRpId();
  const userName = input.username.trim();
  const candidates = [...credentials.values()].filter(
    (entry) => entry.rpId === rpId && (!userName || entry.userName === userName)
  );
  if (!candidates.length) {
    throw new InspectionError(
      "This tab holds no credential for the relying party. Run the registration mode first, or paste a captured ceremony into the inspection mode."
    );
  }
  const challenge = randomBytes(32);
  const expectedOrigin = currentOrigin();

  let credential: PublicKeyCredential;
  try {
    credential = (await navigator.credentials.get({
      publicKey: {
        challenge,
        timeout: 60_000,
        rpId,
        userVerification: "required",
        allowCredentials: candidates.map((entry) => ({
          type: "public-key",
          id: base64UrlDecode(entry.credentialId, "the credential identifier"),
          ...(entry.transports.length ? { transports: entry.transports as AuthenticatorTransport[] } : {})
        }))
      }
    })) as PublicKeyCredential;
  } catch (cause) {
    throw new InspectionError(
      `The authentication ceremony failed: ${cause instanceof Error ? cause.message : "the authenticator refused the request"}`
    );
  }
  if (!credential) throw new InspectionError("The browser returned no assertion from the authentication ceremony.");

  const assertion = credential.response as AuthenticatorAssertionResponse;
  const clientData = parseClientData(new Uint8Array(assertion.clientDataJSON));
  checkClientData(clientData, "webauthn.get", { challenge: toBase64Url(challenge), origin: expectedOrigin }, findings);

  const authenticatorData = parseAuthenticatorData(new Uint8Array(assertion.authenticatorData));
  await checkRpIdHash(authenticatorData, rpId, findings);
  const flagDescriptions = describeFlags(authenticatorData.flags);
  if (!flagDescriptions.find((entry) => entry.name === "UP")?.set) {
    findings.push(finding("error", "The authenticator did not report the user presence", "The UP flag of the authenticator data is not set.", "webauthn.authenticatorData.flags"));
  }
  if (!flagDescriptions.find((entry) => entry.name === "UV")?.set) {
    findings.push(
      finding(
        "warning",
        "The authenticator did not report a local user verification",
        "The UV flag of the authenticator data is not set, although the ceremony asked for a user verification.",
        "webauthn.authenticatorData.flags"
      )
    );
  }

  const assertionId = toBase64Url(new Uint8Array(credential.rawId));
  const stored = candidates.find((entry) => entry.credentialId === assertionId);
  if (!stored) {
    throw new InspectionError("The assertion uses a credential that this tab does not know.");
  }
  if (authenticatorData.signCount > 0 && stored.signCount > 0 && authenticatorData.signCount <= stored.signCount) {
    findings.push(
      finding(
        "warning",
        "The signature counter did not grow",
        `The counter of the assertion is ${authenticatorData.signCount} and the counter of the registration was ${stored.signCount}. A repeated value can point to a cloned authenticator.`,
        "webauthn.authenticatorData.signCount"
      )
    );
  } else {
    findings.push(
      finding(
        "ok",
        "The signature counter grew",
        `The counter of the assertion is ${authenticatorData.signCount} and the counter of the registration was ${stored.signCount}.`,
        "webauthn.authenticatorData.signCount"
      )
    );
  }

  const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientData.raw as unknown as BufferSource));
  const valid = await verifyAssertionSignature(
    stored.cose,
    authenticatorData.raw,
    clientDataHash,
    new Uint8Array(assertion.signature),
    findings
  );

  let session: SessionRecord | undefined;
  if (valid) {
    session = await openSession(stored, authenticatorData, findings);
    stored.signCount = authenticatorData.signCount;
  }

  return {
    summary: {
      mode: "authenticate",
      rpId,
      origin: expectedOrigin,
      userName: stored.userName,
      credentialId: stored.credentialId,
      signatureValid: valid,
      flags: flagDescriptions.filter((entry) => entry.set).map((entry) => entry.name),
      signCount: authenticatorData.signCount,
      session: session
        ? {
            sid: session.sid,
            amr: session.amr,
            acr: session.acr,
            cnfJkt: session.jkt,
            expiresIn: session.expiresAt - session.issuedAt
          }
        : undefined,
      errors: findings.filter((item) => item.severity === "error").length
    },
    findings,
    data: {
      clientData: { type: clientData.type, challenge: clientData.challenge, origin: clientData.origin },
      authenticatorData: {
        rpIdHash: hex(authenticatorData.rpIdHash),
        flags: flagDescriptions,
        signCount: authenticatorData.signCount,
        extensions: authenticatorData.extensions
      },
      session
    }
  };
}

/** Checks an OIDC ID token against the expectations. */
async function checkIdToken(
  token: string,
  jwksText: string,
  expected: Record<string, unknown>,
  findings: Finding[]
): Promise<Record<string, unknown> | undefined> {
  const parts = token.trim().split(".");
  if (parts.length !== 3) {
    findings.push(
      finding(
        "error",
        "The ID token is not a JWT",
        "An ID token of OpenID Connect has three parts that are separated by a dot.",
        "oidc.idToken"
      )
    );
    return undefined;
  }
  let claims: Record<string, unknown>;
  try {
    claims = jose.decodeJwt(token) as Record<string, unknown>;
  } catch (cause) {
    findings.push(
      finding(
        "error",
        "The claims of the ID token could not be read",
        cause instanceof Error ? cause.message : "The payload is not a JWT payload.",
        "oidc.idToken"
      )
    );
    return undefined;
  }

  const jwksTextValue = jwksText.trim();
  if (jwksTextValue) {
    try {
      const keySet = jose.createLocalJWKSet(JSON.parse(jwksTextValue));
      const verified = await jose.jwtVerify(token, keySet, { clockTolerance: 5 });
      findings.push(
        finding(
          "ok",
          "The signature of the ID token is valid",
          `The token was signed with the key ${verified.protectedHeader.kid ?? "without a key identifier"} and the algorithm ${verified.protectedHeader.alg}.`,
          "oidc.idToken"
        )
      );
    } catch (cause) {
      findings.push(
        finding(
          "error",
          "The signature of the ID token is not valid",
          cause instanceof Error ? cause.message : "The verification failed.",
          "oidc.idToken"
        )
      );
    }
  } else {
    findings.push(
      finding(
        "info",
        "The signature of the ID token was not checked",
        "Paste the JWKS of the issuer to verify the signature of the token.",
        "oidc.idToken"
      )
    );
  }

  const issuer = typeof expected.issuer === "string" ? expected.issuer : "";
  if (issuer) {
    const same = claims.iss === issuer;
    findings.push(
      finding(
        same ? "ok" : "error",
        same ? "The issuer of the ID token matches" : "The issuer of the ID token does not match",
        same ? `The token was issued by ${String(claims.iss)}.` : `The token claims the issuer ${String(claims.iss)} and not ${issuer}.`,
        "oidc.idToken.iss"
      )
    );
  }
  const audience = typeof expected.audience === "string" ? expected.audience : "";
  if (audience) {
    const aud = Array.isArray(claims.aud) ? claims.aud.map(String) : [String(claims.aud ?? "")];
    const same = aud.includes(audience);
    findings.push(
      finding(
        same ? "ok" : "error",
        same ? "The audience of the ID token matches" : "The audience of the ID token does not match",
        same ? `The token was issued for ${audience}.` : `The token was issued for ${aud.join(", ")} and not for ${audience}.`,
        "oidc.idToken.aud"
      )
    );
  }
  const nonce = typeof expected.nonce === "string" ? expected.nonce : "";
  if (nonce) {
    const same = claims.nonce === nonce;
    findings.push(
      finding(
        same ? "ok" : "error",
        same ? "The nonce of the ID token matches" : "The nonce of the ID token does not match",
        same
          ? "The nonce of the token is the nonce that the client sent with the authorization request."
          : "A token with another nonce can be replayed against this client.",
        "oidc.idToken.nonce"
      )
    );
  }
  const acr = typeof expected.acr === "string" ? expected.acr : "";
  const tokenAcr = typeof claims.acr === "string" ? claims.acr : "";
  if (acr) {
    const same = tokenAcr === acr;
    findings.push(
      finding(
        same ? "ok" : "warning",
        same ? "The authentication context class matches" : "The authentication context class differs",
        same
          ? `The token reports the context ${tokenAcr}.`
          : `The token reports the context ${tokenAcr || "none"} and not ${acr}.`,
        "oidc.idToken.acr"
      )
    );
  }

  const now = Math.floor(Date.now() / 1000);
  if (typeof claims.exp === "number") {
    const valid = claims.exp > now;
    findings.push(
      finding(
        valid ? "ok" : "error",
        valid ? "The ID token is valid at this moment" : "The ID token has expired",
        valid
          ? `The token expires in ${claims.exp - now} seconds.`
          : `The token expired ${now - claims.exp} seconds ago.`,
        "oidc.idToken.exp"
      )
    );
  }
  if (typeof claims.iat === "number") {
    const future = claims.iat > now + 60;
    findings.push(
      finding(
        future ? "error" : "ok",
        future ? "The ID token was issued in the future" : "The issue time of the ID token is plausible",
        future ? `The token claims the issue time ${claims.iat}.` : `The token was issued ${now - claims.iat} seconds ago.`,
        "oidc.idToken.iat"
      )
    );
  }

  const amr = Array.isArray(claims.amr) ? claims.amr.map(String) : typeof claims.amr === "string" ? [claims.amr] : [];
  if (!amr.length) {
    findings.push(
      finding(
        "warning",
        "The ID token holds no authentication methods",
        "Without the amr claim a client cannot tell whether the session used a passkey.",
        "oidc.idToken.amr"
      )
    );
  } else {
    const bound = amr.some((method) => PASSKEY_METHODS.has(method.toLowerCase()));
    findings.push(
      finding(
        bound ? "ok" : "warning",
        bound ? "The ID token names a passkey method" : "The ID token names no passkey method",
        bound
          ? `The token reports the authentication methods ${amr.join(", ")}.`
          : `The token reports the authentication methods ${amr.join(", ")}. A passkey ceremony would report webauthn or fido.`,
        "oidc.idToken.amr"
      )
    );
  }
  if (typeof claims.auth_time === "number") {
    findings.push(
      finding(
        "ok",
        "The ID token reports the authentication time",
        `The user authenticated ${now - claims.auth_time} seconds ago.`,
        "oidc.idToken.auth_time"
      )
    );
  }

  const confirmation = asRecord(claims.cnf);
  const jkt = typeof confirmation?.jkt === "string" ? confirmation.jkt : "";
  const expectedJkt = typeof expected.dpopJkt === "string" ? expected.dpopJkt : "";
  if (jkt) {
    if (expectedJkt) {
      const same = jkt === expectedJkt;
      findings.push(
        finding(
          same ? "ok" : "error",
          same ? "The confirmation claim matches the device key" : "The confirmation claim does not match the device key",
          same
            ? `The token is bound to the device key ${jkt}.`
            : `The token is bound to the device key ${jkt} and not to ${expectedJkt}.`,
          "oidc.idToken.cnf.jkt"
        )
      );
    } else {
      findings.push(
        finding(
          "info",
          "The ID token is bound to a device key",
          `The confirmation claim holds the thumbprint ${jkt} of the key of the device.`,
          "oidc.idToken.cnf.jkt"
        )
      );
    }
  }

  return claims;
}

/** The analysis of one captured ceremony. */
interface CeremonyAnalysis {
  kind: string;
  rpId?: string;
  clientData: ParsedClientData;
  authenticatorData: ParsedAuthenticatorData;
  signatureValid?: boolean;
  credentialId?: string;
  cose?: Record<string, unknown>;
}

/**
 * Analyses one captured ceremony. The public key of the credential is taken
 * from the attested credential data of a registration, or from the key that a
 * previous ceremony of the trace delivered.
 */
async function analyzeCeremony(
  ceremony: unknown,
  expected: Record<string, unknown>,
  findings: Finding[],
  knownCose?: Record<string, unknown>
): Promise<CeremonyAnalysis> {
  const record = asRecord(ceremony);
  if (!record) throw new InspectionError("Every ceremony of the trace must be a JSON object.");
  const response = asRecord(record.response) ?? record;
  const clientDataText = typeof response.clientDataJSON === "string" ? response.clientDataJSON : "";
  if (!clientDataText) throw new InspectionError("A ceremony of the trace holds no clientDataJSON.");
  const clientData = parseClientData(base64UrlDecode(clientDataText, "the client data"));
  const kind = typeof record.type === "string" ? record.type : clientData.type;
  // The trace may record the relying party of the ceremony. The expected
  // value of the check wins, so a trace of another relying party is reported.
  const recordedRpId = typeof record.rpId === "string" ? record.rpId : "";
  const expectedRpId = typeof expected.rpId === "string" ? expected.rpId : "";
  if (recordedRpId && expectedRpId && recordedRpId !== expectedRpId) {
    findings.push(
      finding(
        "error",
        "The trace belongs to another relying party",
        `The trace records the relying party ${recordedRpId} and the check expects ${expectedRpId}.`,
        "webauthn.rpId"
      )
    );
  }
  const rpId = expectedRpId || recordedRpId;

  const expectations: Record<string, unknown> = { ...expected };
  checkClientData(
    clientData,
    kind === "webauthn.create" ? "webauthn.create" : "webauthn.get",
    expectations,
    findings
  );

  let authenticatorData: ParsedAuthenticatorData | undefined;
  const attestationText = typeof response.attestationObject === "string" ? response.attestationObject : "";
  if (attestationText) {
    try {
      const decoded = decodeCbor(base64UrlDecode(attestationText, "the attestation object"));
      const entries = coseEntries(decoded);
      const authData = coseBytes(entries.authData);
      if (authData) authenticatorData = parseAuthenticatorData(authData);
      findings.push(
        finding(
          "ok",
          "The attestation object was decoded",
          `The attestation format is ${String(entries.fmt)} and the authenticator data holds ${authData?.byteLength ?? 0} bytes.`,
          "webauthn.attestationObject"
        )
      );
    } catch (cause) {
      findings.push(
        finding(
          "error",
          "The attestation object could not be decoded",
          cause instanceof Error ? cause.message : "The CBOR payload could not be read.",
          "webauthn.attestationObject"
        )
      );
    }
  }
  const authenticatorDataText = typeof response.authenticatorData === "string" ? response.authenticatorData : "";
  if (authenticatorDataText) {
    authenticatorData = parseAuthenticatorData(base64UrlDecode(authenticatorDataText, "the authenticator data"));
  }
  if (!authenticatorData) throw new InspectionError("A ceremony of the trace holds neither an attestation object nor authenticator data.");

  if (rpId) await checkRpIdHash(authenticatorData, rpId, findings);
  const flagDescriptions = describeFlags(authenticatorData.flags);
  if (!flagDescriptions.find((entry) => entry.name === "UP")?.set) {
    findings.push(
      finding(
        "error",
        "The authenticator did not report the user presence",
        "The UP flag of the authenticator data is not set.",
        "webauthn.authenticatorData.flags"
      )
    );
  } else {
    findings.push(
      finding(
        "ok",
        "The authenticator reported the user presence",
        "The UP flag of the authenticator data is set.",
        "webauthn.authenticatorData.flags"
      )
    );
  }
  if (kind === "webauthn.get" && !flagDescriptions.find((entry) => entry.name === "UV")?.set) {
    findings.push(
      finding(
        "warning",
        "The authenticator did not report a local user verification",
        "The UV flag of the authenticator data is not set. A ceremony that requires a user verification should report it.",
        "webauthn.authenticatorData.flags"
      )
    );
  }

  const cose = authenticatorData.attestedCredentialData?.cose ?? knownCose;
  let signatureValid: boolean | undefined;
  const signatureText = typeof response.signature === "string" ? response.signature : "";
  if (signatureText && cose) {
    const clientDataHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", clientData.raw as unknown as BufferSource)
    );
    signatureValid = await verifyAssertionSignature(
      cose,
      authenticatorData.raw,
      clientDataHash,
      base64UrlDecode(signatureText, "the signature"),
      findings
    );
  } else if (signatureText) {
    findings.push(
      finding(
        "info",
        "The signature could not be checked",
        "The trace holds no public key of the credential. The verification of the signature needs the key of the registration.",
        "webauthn.signature"
      )
    );
  }

  return {
    kind,
    rpId: rpId || undefined,
    clientData,
    authenticatorData,
    signatureValid,
    credentialId:
      typeof response.id === "string"
        ? response.id
        : typeof record.id === "string"
          ? record.id
          : authenticatorData.attestedCredentialData?.credentialId,
    cose
  };
}

/** Inspects a captured ceremony and an optional ID token. */
async function inspectCaptured(input: WebAuthnInput, findings: Finding[]): Promise<InspectionResult> {
  const expected = readExpected(input.expected);
  const ceremonyText = input.ceremony.trim();
  if (!ceremonyText) throw new InspectionError("Paste the captured ceremony as JSON.");
  if (ceremonyText.length > MAX_CEREMONY_JSON) throw new InspectionError("The ceremony is larger than the 256 KiB safety limit.");
  let parsed: unknown;
  try {
    parsed = JSON.parse(ceremonyText);
  } catch (cause) {
    throw new InspectionError(
      `The ceremony is not valid JSON: ${cause instanceof Error ? cause.message : "parse error"}`
    );
  }

  // A trace holds the registration and the assertion of one passkey. The
  // public key of the registration verifies the assertion.
  const ceremonies = Array.isArray(parsed) ? parsed : [parsed];
  const analyses: CeremonyAnalysis[] = [];
  let knownCose: Record<string, unknown> | undefined;
  for (const ceremony of ceremonies) {
    const analysis = await analyzeCeremony(ceremony, expected, findings, knownCose);
    if (analysis.cose && !knownCose) knownCose = analysis.cose;
    analyses.push(analysis);
  }

  const last = analyses[analyses.length - 1];
  const idTokenText = input.idToken.trim();
  const claims = idTokenText ? await checkIdToken(idTokenText, input.jwks, expected, findings) : undefined;

  const userHandle = (() => {
    for (const ceremony of ceremonies) {
      const response = asRecord(asRecord(ceremony)?.response);
      if (typeof response?.userHandle === "string" && response.userHandle) return response.userHandle;
    }
    return "";
  })();
  if (idTokenText && claims && userHandle) {
    findings.push(
      finding(
        "info",
        "The user handle of the ceremony is available",
        `The ceremony identifies the user with the handle ${userHandle}. The subject of the ID token is ${String(claims.sub)}. The mapping of the subject to the user handle belongs to the relying party.`,
        "webauthn.userHandle"
      )
    );
  }

  const flagDescriptions = describeFlags(last.authenticatorData.flags);
  return {
    summary: {
      mode: "inspect",
      ceremonies: analyses.length,
      ceremonyType: last.kind,
      rpId: last.rpId,
      origin: last.clientData.origin,
      credentialId: last.credentialId,
      signatureValid: last.signatureValid,
      flags: flagDescriptions.filter((entry) => entry.set).map((entry) => entry.name),
      signCount: last.authenticatorData.signCount,
      idToken: claims
        ? {
            issuer: claims.iss,
            audience: claims.aud,
            subject: claims.sub,
            amr: claims.amr,
            acr: claims.acr,
            authTime: claims.auth_time,
            cnf: claims.cnf
          }
        : undefined,
      errors: findings.filter((item) => item.severity === "error").length
    },
    findings,
    data: {
      ceremonies: analyses.map((analysis) => ({
        type: analysis.kind,
        clientData: {
          type: analysis.clientData.type,
          challenge: analysis.clientData.challenge,
          origin: analysis.clientData.origin,
          crossOrigin: analysis.clientData.crossOrigin
        },
        authenticatorData: {
          rpIdHash: hex(analysis.authenticatorData.rpIdHash),
          flags: describeFlags(analysis.authenticatorData.flags),
          signCount: analysis.authenticatorData.signCount,
          credential: analysis.authenticatorData.attestedCredentialData
            ? {
                aaguid: analysis.authenticatorData.attestedCredentialData.aaguid,
                credentialId: analysis.authenticatorData.attestedCredentialData.credentialId,
                publicKey: describeCoseKey(analysis.authenticatorData.attestedCredentialData.cose)
              }
            : undefined,
          extensions: analysis.authenticatorData.extensions
        },
        signatureValid: analysis.signatureValid
      })),
      idToken: claims
    }
  };
}

/** Runs the workbench. */
export async function inspectWebAuthn(input: WebAuthnInput): Promise<InspectionResult> {
  const findings: Finding[] = [];
  if (input.mode === "register") return runRegistration(input, findings);
  if (input.mode === "authenticate") return runAuthentication(input, findings);
  return inspectCaptured(input, findings);
}

/** The sessions that the tab holds. */
export function listSessions(): SessionRecord[] {
  return [...sessions.values()];
}

/** The credentials that the tab holds. */
export function listCredentials(): StoredCredential[] {
  return [...credentials.values()];
}
