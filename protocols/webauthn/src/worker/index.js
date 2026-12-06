import { decodeCbor } from "./cbor.js";

const MAX_REQUEST_BYTES = 64 * 1024;
const CHALLENGE_TTL_MS = 2 * 60 * 1000;
const SESSION_TTL_MS = 30 * 60 * 1000;
const MAX_CHALLENGES = 12;
const MAX_SPENT_CHALLENGES = 24;
const MAX_CREDENTIALS = 16;

class WorkbenchError extends Error {
  constructor(code, message, action, status = 400) {
    super(message);
    this.name = "WorkbenchError";
    this.code = code;
    this.action = action;
    this.status = status;
  }
}

function problem(code, message, action, status) {
  throw new WorkbenchError(code, message, action, status);
}

function responseJson(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store, max-age=0",
      "x-content-type-options": "nosniff",
    },
  });
}

function secureOrigin(origin) {
  try {
    const parsed = new URL(origin);
    return parsed.protocol === "https:" || (parsed.protocol === "http:" && parsed.hostname === "localhost");
  } catch {
    return false;
  }
}

function assertSecureOrigin(origin) {
  if (!secureOrigin(origin)) {
    problem(
      "insecure_origin",
      "WebAuthn ceremonies require HTTPS. Plain HTTP is accepted only for localhost development.",
      "Open this workbench over HTTPS or at http://localhost:<port>, then prepare a fresh ceremony.",
      400,
    );
  }
}

function assertTrustedOrigin(url, env) {
  const configuredOrigin = env?.PUBLIC_ORIGIN;
  if (typeof configuredOrigin !== "string" || configuredOrigin.length === 0) {
    problem("origin_not_configured", "This Worker has no trusted public origin configured.", "Set PUBLIC_ORIGIN to this workbench's exact HTTPS origin before enabling ceremonies.", 503);
  }

  let trusted;
  try {
    trusted = new URL(configuredOrigin);
  } catch {
    problem("origin_configuration_invalid", "The configured public origin is not a valid URL.", "Set PUBLIC_ORIGIN to a bare origin such as https://webauthn.protocoldev.org.", 500);
  }
  if (trusted.origin !== configuredOrigin || trusted.pathname !== "/" || trusted.search || trusted.hash || trusted.username || trusted.password) {
    problem("origin_configuration_invalid", "PUBLIC_ORIGIN must be a bare origin without a path, query, fragment, or credentials.", "Set PUBLIC_ORIGIN to a bare origin such as https://webauthn.protocoldev.org.", 500);
  }
  assertSecureOrigin(trusted.origin);
  if (url.origin !== trusted.origin) {
    problem("origin_not_allowed", "This Worker is configured for a different exact public origin.", "Open the workbench using its configured HTTPS hostname and start a new ceremony.", 403);
  }
  return trusted.origin;
}

function assertSameOriginPost(request, url, expectedOrigin) {
  if (request.method !== "POST") {
    problem("method_not_allowed", "This endpoint accepts POST requests only.", "Use the workbench controls to start the operation.", 405);
  }
  if (!/^application\/json(?:\s*;|$)/iu.test(request.headers.get("content-type") || "")) {
    problem("invalid_content_type", "The Worker accepts JSON requests only.", "Reload this page from the same Worker origin and retry.", 415);
  }
  const requestOrigin = request.headers.get("origin");
  if (!requestOrigin || requestOrigin !== expectedOrigin || url.origin !== expectedOrigin) {
    problem("origin_mismatch", "The request Origin does not match this Worker origin.", "Open the workbench from this same host and use its built-in controls.", 403);
  }
}

async function readJson(request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (Number.isFinite(length) && length > MAX_REQUEST_BYTES) {
    problem("body_too_large", "The ceremony response exceeds the 64 KiB request limit.", "Use the supported none-attestation path and prepare a fresh challenge.", 413);
  }
  const reader = request.body?.getReader();
  if (!reader) return {};
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_REQUEST_BYTES) {
      await reader.cancel();
      problem("body_too_large", "The ceremony response exceeds the 64 KiB request limit.", "Use the supported none-attestation path and prepare a fresh challenge.", 413);
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    problem("invalid_request", "The request body is not valid JSON.", "Prepare a new ceremony and submit the browser response as JSON.");
  }
}

function utf8(value) {
  return new TextEncoder().encode(value);
}

function concatBytes(...parts) {
  const size = parts.reduce((total, part) => total + part.byteLength, 0);
  const result = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.byteLength;
  }
  return result;
}

function base64Url(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (let start = 0; start < view.length; start += 0x8000) {
    binary += String.fromCharCode(...view.subarray(start, start + 0x8000));
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function fromBase64Url(value, label, maximum = MAX_REQUEST_BYTES) {
  if (typeof value !== "string" || value.length === 0 || value.length > Math.ceil(maximum * 4 / 3) + 8 || !/^[A-Za-z0-9_-]+$/u.test(value)) {
    problem("invalid_request", `${label} is not a valid base64url value.`, "Start a new ceremony in this page and submit its browser response.");
  }
  const normalized = value.replaceAll("-", "+").replaceAll("_", "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const result = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) result[index] = binary.charCodeAt(index);
    return result;
  } catch {
    problem("invalid_request", `${label} is not valid base64url data.`, "Start a new ceremony in this page and submit its browser response.");
  }
}

function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

function pruneSession({ challenges, spentChallenges }) {
  const now = Date.now();
  for (const [id, item] of challenges) {
    if (item.expiresAt <= now) challenges.delete(id);
  }
  for (const [id, item] of spentChallenges) {
    if (item.expiresAt <= now) spentChallenges.delete(id);
  }
}

function validatedRpId(rpId, origin) {
  assertSecureOrigin(origin);
  if (typeof rpId !== "string" || rpId.length === 0 || rpId.length > 253 || !/^[a-z0-9.-]+$/iu.test(rpId) || rpId.includes("..") || rpId.endsWith(".")) {
    problem("invalid_rp_id", "The RP ID must be a domain name without a scheme, port, path, or trailing dot.", "Enter this page's exact hostname. Parent-domain RP IDs are outside this workbench's policy.");
  }
  const labels = rpId.toLowerCase().split(".");
  if (labels.some((label) => !label || label.length > 63 || label.startsWith("-") || label.endsWith("-"))) {
    problem("invalid_rp_id", "The RP ID contains an invalid domain label.", "Use valid DNS labels with no leading or trailing hyphen.");
  }
  let parsed;
  let originUrl;
  try {
    parsed = new URL(`https://${rpId}`);
    originUrl = new URL(origin);
  } catch {
    problem("invalid_rp_id", "The RP ID is not a valid domain name.", "Enter a domain only, with no URL scheme or port.");
  }
  if (parsed.hostname !== rpId.toLowerCase() || parsed.port || parsed.pathname !== "/" || parsed.username || parsed.password) {
    problem("invalid_rp_id", "The RP ID must be a plain domain name.", "Remove any scheme, port, path, credentials, or trailing dot.");
  }
  const hostname = originUrl.hostname.toLowerCase();
  const normalized = rpId.toLowerCase();
  if (hostname !== normalized) {
    problem("rp_id_out_of_scope", `RP ID “${normalized}” must exactly match this origin host “${hostname}” in this workbench.`, "Use the page's exact hostname as the RP ID; parent-domain scope is disabled here.");
  }
  return normalized;
}

function cleanText(value, label, maximum = 80) {
  if (typeof value !== "string") problem("invalid_request", `${label} is required.`, "Enter a short label and retry.");
  const result = value.trim();
  if (!result || result.length > maximum || /[\u0000-\u001f\u007f]/u.test(result)) {
    problem("invalid_request", `${label} must contain 1 to ${maximum} visible characters.`, "Edit the field and retry.");
  }
  return result;
}

function makeChallenge({ challenges }, record) {
  if (challenges.size >= MAX_CHALLENGES) {
    problem("session_capacity", "This browser session has reached its active challenge limit.", "Wait for older challenges to expire or reset the session.", 429);
  }
  const id = base64Url(randomBytes(18));
  const challenge = base64Url(randomBytes(32));
  challenges.set(id, { ...record, challenge, expiresAt: Date.now() + CHALLENGE_TTL_MS });
  return { id, challenge };
}

function rememberSpentChallenge(spentChallenges, id) {
  if (spentChallenges.size >= MAX_SPENT_CHALLENGES) {
    const oldest = spentChallenges.keys().next().value;
    if (oldest) spentChallenges.delete(oldest);
  }
  spentChallenges.set(id, { expiresAt: Date.now() + CHALLENGE_TTL_MS });
}

function consumeChallenge({ challenges, spentChallenges }, id, type, origin) {
  if (typeof id !== "string" || id.length > 128) {
    problem("invalid_request", "The challenge identifier is missing or invalid.", "Prepare a new ceremony and submit its response once.");
  }
  const record = challenges.get(id);
  if (!record) {
    if (spentChallenges.has(id)) {
      problem("challenge_reused", "This one-time challenge was already submitted.", "Prepare a fresh challenge and complete a new browser ceremony.");
    }
    problem("challenge_expired", "This challenge is missing or expired.", "Prepare a fresh challenge and complete a new browser ceremony.");
  }
  challenges.delete(id);
  rememberSpentChallenge(spentChallenges, id);
  if (record.expiresAt <= Date.now()) {
    problem("challenge_expired", "The challenge expired before verification.", "Prepare a fresh challenge and complete the browser ceremony within two minutes.");
  }
  if (record.type !== type) {
    problem("ceremony_type_mismatch", "This challenge was issued for a different ceremony type.", "Use the matching registration or authentication button and start again.");
  }
  if (record.origin !== origin) {
    problem("origin_mismatch", "The response reached the Worker from a different origin than the one bound to its challenge.", "Return to the page where the ceremony started and prepare a new challenge.");
  }
  return record;
}

function ensureCredentialObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) || value.type !== "public-key") {
    problem("invalid_request", "The browser response is missing a public-key credential.", "Start a new browser ceremony and submit its response once.");
  }
  if (typeof value.id !== "string" || typeof value.rawId !== "string" || value.id !== value.rawId) {
    problem("credential_id_mismatch", "The credential ID and raw credential ID do not match.", "Use the credential returned by the browser for this ceremony.");
  }
  const rawId = fromBase64Url(value.rawId, "Credential ID", 1024);
  if (rawId.byteLength < 1 || rawId.byteLength > 1023) {
    problem("invalid_credential_id", "The credential ID has an unsupported length.", "Register a credential from a browser authenticator that follows WebAuthn credential ID limits.");
  }
  return { rawId, credentialId: value.rawId, response: value.response };
}

function parseClientData(encoded, expectedType, expectedChallenge, expectedOrigin) {
  const clientDataBytes = fromBase64Url(encoded, "clientDataJSON");
  let data;
  try {
    data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(clientDataBytes));
  } catch {
    problem("invalid_client_data", "clientDataJSON is not valid UTF-8 JSON.", "Prepare a fresh challenge and return the response directly from the browser.");
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    problem("invalid_client_data", "clientDataJSON must be a JSON object.", "Prepare a fresh challenge and return the response directly from the browser.");
  }
  if (data.type !== expectedType) {
    problem("ceremony_type_mismatch", `clientDataJSON.type must be “${expectedType}”.`, "Use the matching browser ceremony and prepare a new challenge.");
  }
  if (data.challenge !== expectedChallenge) {
    problem("challenge_mismatch", "The signed challenge does not match this ceremony.", "Start a new ceremony and submit its browser response once.");
  }
  if (data.origin !== expectedOrigin) {
    problem("origin_mismatch", `The signed origin does not match the expected page origin “${expectedOrigin}”.`, "Open the original workbench origin and complete a fresh ceremony.");
  }
  if (data.crossOrigin === true || Object.hasOwn(data, "topOrigin")) {
    problem("cross_origin_unsupported", "Cross-origin or iframe ceremonies are outside this workbench's supported flow.", "Run the ceremony in a top-level page on the same origin as the Worker.");
  }
  return clientDataBytes;
}

function constantTimeEqual(left, right) {
  let difference = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let index = 0; index < length; index += 1) {
    difference |= (left[index % Math.max(left.length, 1)] || 0) ^ (right[index % Math.max(right.length, 1)] || 0);
  }
  return difference === 0;
}

async function checkRpIdHash(authenticatorData, rpId) {
  if (!(authenticatorData instanceof Uint8Array) || authenticatorData.byteLength < 37) {
    problem("invalid_authenticator_data", "authenticatorData is shorter than its required 37-byte header.", "Prepare a fresh browser response and try again.");
  }
  const expectedHash = new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(rpId)));
  const actualHash = authenticatorData.subarray(0, 32);
  if (!constantTimeEqual(actualHash, expectedHash)) {
    problem("rp_id_hash_mismatch", "The authenticatorData RP ID hash does not match the selected RP ID.", "Use the RP ID the browser credential was created for, then register or authenticate again.");
  }
}

function readAuthenticatorFlags(authenticatorData, requireAttestedCredential, requireUserVerification) {
  if (authenticatorData.byteLength < 37) {
    problem("invalid_authenticator_data", "authenticatorData is shorter than its required 37-byte header.", "Prepare a fresh browser response and try again.");
  }
  const flags = authenticatorData[32];
  const userPresent = (flags & 0x01) !== 0;
  const userVerified = (flags & 0x04) !== 0;
  const backupEligible = (flags & 0x08) !== 0;
  const backupState = (flags & 0x10) !== 0;
  const attestedCredentialData = (flags & 0x40) !== 0;
  const extensions = (flags & 0x80) !== 0;
  if (flags & 0x22) {
    problem("invalid_authenticator_flags", "authenticatorData sets reserved flag bits.", "Use a browser and authenticator that return supported WebAuthn authenticator data.");
  }
  if (!userPresent) {
    problem("user_presence_missing", "The authenticator did not set its user-presence flag.", "Use an authenticator that confirms a user touch or gesture, then retry.");
  }
  if (requireUserVerification && !userVerified) {
    problem("user_verification_missing", "The authenticator did not verify the user with a PIN, biometric, or equivalent action.", "Choose an authenticator that supports user verification and try a fresh challenge.");
  }
  if (backupState && !backupEligible) {
    problem("invalid_backup_flags", "The authenticator set backup state without marking the credential backup eligible.", "Use a browser and authenticator that return consistent WebAuthn backup flags.");
  }
  if (requireAttestedCredential && !attestedCredentialData) {
    problem("attested_credential_missing", "Registration authenticatorData does not contain attested credential data.", "Register with a WebAuthn authenticator that returns a credential public key.");
  }
  if (!requireAttestedCredential && attestedCredentialData) {
    problem("unexpected_attested_credential_data", "Authentication authenticatorData unexpectedly contains registration credential data.", "Start a new authentication ceremony with the matching passkey.");
  }
  const view = new DataView(authenticatorData.buffer, authenticatorData.byteOffset, authenticatorData.byteLength);
  return {
    flags,
    userPresent,
    userVerified,
    backupEligible,
    backupState,
    attestedCredentialData,
    extensions,
    signCount: view.getUint32(33, false),
  };
}

function validateAssertionExtensions(authenticatorData, flags) {
  if (flags.extensions) {
    let decoded;
    try {
      decoded = decodeCbor(authenticatorData, 37);
    } catch (error) {
      problem("invalid_authenticator_extensions", `Authentication extensions are malformed: ${error.message}`, "Start a new authentication ceremony with supported authenticator extensions.");
    }
    if (!(decoded.value instanceof Map) || decoded.offset !== authenticatorData.byteLength) {
      problem("invalid_authenticator_extensions", "Authentication extension data must be one complete CBOR map.", "Start a new authentication ceremony with supported authenticator extensions.");
    }
  } else if (authenticatorData.byteLength !== 37) {
    problem("invalid_authenticator_data", "Unexpected data follows authenticatorData without the extensions flag.", "Use a fresh assertion returned by the browser.");
  }
}

function parseNoneAttestation(bytes) {
  let decoded;
  try {
    decoded = decodeCbor(bytes);
  } catch (error) {
    problem("invalid_attestation", `The attestation object is not supported CBOR: ${error.message}`, "Use an authenticator that can provide the requested none-attestation response.");
  }
  const attestation = decoded.value;
  if (!(attestation instanceof Map) || decoded.offset !== bytes.byteLength) {
    problem("invalid_attestation", "The attestation object must be one complete CBOR map.", "Start a new registration with a supported authenticator.");
  }
  if (attestation.get("fmt") !== "none") {
    problem("unsupported_attestation", `Attestation format “${String(attestation.get("fmt"))}” is outside this workbench's supported none-only scope.`, "Choose an authenticator/browser that honors attestation: none, then register again.");
  }
  const statement = attestation.get("attStmt");
  const authenticatorData = attestation.get("authData");
  if (!(authenticatorData instanceof Uint8Array) || !(statement instanceof Map) || statement.size !== 0) {
    problem("invalid_attestation", "A none attestation must contain authenticatorData and an empty attestation statement.", "Start a new registration with attestation set to none.");
  }
  return authenticatorData;
}

async function extractCredentialPublicKey(authenticatorData, flags) {
  if (authenticatorData.byteLength < 55) {
    problem("attested_credential_missing", "Registration authenticatorData does not contain a complete attested credential header.", "Register with an authenticator that returns attested credential data.");
  }
  const credentialLength = (authenticatorData[53] << 8) | authenticatorData[54];
  const credentialStart = 55;
  const keyStart = credentialStart + credentialLength;
  if (credentialLength < 1 || keyStart >= authenticatorData.byteLength) {
    problem("invalid_attested_credential", "The attested credential ID length is invalid.", "Start a new registration with a supported authenticator.");
  }
  const credentialId = authenticatorData.slice(credentialStart, keyStart);
  let decodedKey;
  try {
    decodedKey = decodeCbor(authenticatorData, keyStart);
  } catch (error) {
    problem("invalid_credential_key", `The credential COSE key could not be decoded: ${error.message}`, "Use a P-256 ES256 authenticator and register again.");
  }
  const coseKey = decodedKey.value;
  if (!(coseKey instanceof Map)) {
    problem("invalid_credential_key", "The credential public key is not a COSE map.", "Use an authenticator that returns a COSE public key.");
  }
  const type = coseKey.get(1);
  const algorithm = coseKey.get(3);
  const curve = coseKey.get(-1);
  const x = coseKey.get(-2);
  const y = coseKey.get(-3);
  if (type !== 2 || algorithm !== -7 || curve !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.byteLength !== 32 || y.byteLength !== 32) {
    problem("unsupported_credential_key", "Only COSE EC2 P-256 keys using ES256 (-7) are supported.", "Use a passkey authenticator that offers an ES256 P-256 credential.");
  }
  const extensionOffset = decodedKey.offset;
  if (flags.extensions) {
    let extensionResult;
    try {
      extensionResult = decodeCbor(authenticatorData, extensionOffset);
    } catch (error) {
      problem("invalid_authenticator_extensions", `Authenticator extensions are malformed: ${error.message}`, "Start a new registration without unsupported authenticator extensions.");
    }
    if (!(extensionResult.value instanceof Map) || extensionResult.offset !== authenticatorData.byteLength) {
      problem("invalid_authenticator_extensions", "Registration extension data must be one complete CBOR map.", "Start a new registration with a browser-supported none-attestation response.");
    }
  } else if (extensionOffset !== authenticatorData.byteLength) {
    problem("invalid_attested_credential", "Unexpected data follows the credential public key without the extensions flag.", "Start a new registration with a supported authenticator.");
  }
  const jwk = { kty: "EC", crv: "P-256", x: base64Url(x), y: base64Url(y), ext: true };
  try {
    await importCredentialKey(jwk);
    return { credentialId: base64Url(credentialId), jwk };
  } catch {
    problem("invalid_credential_key", "Web Crypto could not import the P-256 credential key.", "Register a new passkey with a browser-supported authenticator.");
  }
}

function importCredentialKey(jwk) {
  return crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
}

function requireResponseBytes(response, property) {
  if (!response || typeof response !== "object") {
    problem("invalid_request", "The browser response object is missing.", "Prepare a fresh challenge and submit the direct browser response.");
  }
  return fromBase64Url(response[property], property, MAX_REQUEST_BYTES);
}

async function verifyRegistration(body, challenge, credentials) {
  const parsedCredential = ensureCredentialObject(body.credential);
  if (challenge.rpId !== validatedRpId(challenge.rpId, challenge.origin)) {
    problem("invalid_rp_id", "The registration challenge contains an invalid RP ID.", "Prepare a new registration using a domain-only RP ID.");
  }
  if (!parsedCredential.response || typeof parsedCredential.response !== "object") {
    problem("invalid_request", "The registration response is missing its attestation data.", "Prepare a new registration and submit the browser response once.");
  }
  const clientData = parseClientData(
    parsedCredential.response.clientDataJSON,
    "webauthn.create",
    challenge.challenge,
    challenge.origin,
  );
  const attestationBytes = requireResponseBytes(parsedCredential.response, "attestationObject");
  const authenticatorData = parseNoneAttestation(attestationBytes);
  await checkRpIdHash(authenticatorData, challenge.rpId);
  const flags = readAuthenticatorFlags(authenticatorData, true, challenge.requireUserVerification);
  const parsedKey = await extractCredentialPublicKey(authenticatorData, flags);
  if (!constantTimeEqual(parsedCredential.rawId, fromBase64Url(parsedKey.credentialId, "Attested credential ID", 1024))) {
    problem("credential_id_mismatch", "The credential ID in the response does not match attested credential data.", "Start a new registration and submit the response returned by that browser ceremony.");
  }
  if (credentials.has(parsedKey.credentialId)) {
    problem("credential_exists", "This credential ID is already registered in the current Worker session.", "Authenticate with the existing record or register a different authenticator.");
  }
  if (credentials.size >= MAX_CREDENTIALS) {
    problem("session_capacity", "This browser session has reached its credential limit.", "Reset the session before registering another credential.", 429);
  }
  const createdAt = new Date().toISOString();
  credentials.set(parsedKey.credentialId, {
    credentialId: parsedKey.credentialId,
    username: challenge.username,
    displayName: challenge.displayName,
    userHandle: challenge.userHandle,
    rpId: challenge.rpId,
    origin: challenge.origin,
    jwk: parsedKey.jwk,
    backupEligible: flags.backupEligible,
    signCount: flags.signCount,
    createdAt,
  });
  return {
    verified: true,
    ceremony: "registration",
    username: challenge.username,
    displayName: challenge.displayName,
    origin: challenge.origin,
    rpId: challenge.rpId,
    userPresent: flags.userPresent,
    userVerified: flags.userVerified,
    signCount: flags.signCount,
    createdAt,
  };
}

function derToP1363(signature) {
  if (signature.byteLength < 8 || signature[0] !== 0x30) {
    problem("invalid_signature_format", "The ES256 signature is not an ASN.1 DER sequence.", "Use the direct signature bytes returned by a WebAuthn assertion.");
  }
  let offset = 1;
  const sequenceLength = readDerLength(signature, () => offset, (next) => { offset = next; });
  if (sequenceLength !== signature.byteLength - offset) {
    problem("invalid_signature_format", "The DER signature sequence length is inconsistent.", "Use the direct signature bytes returned by a WebAuthn assertion.");
  }
  const r = readDerInteger(signature, () => offset, (next) => { offset = next; });
  const s = readDerInteger(signature, () => offset, (next) => { offset = next; });
  if (offset !== signature.byteLength || r.byteLength > 32 || s.byteLength > 32) {
    problem("invalid_signature_format", "The DER signature has invalid integer lengths or trailing bytes.", "Use an ES256/P-256 credential and prepare a new assertion.");
  }
  const result = new Uint8Array(64);
  result.set(r, 32 - r.byteLength);
  result.set(s, 64 - s.byteLength);
  return result;
}

function readDerLength(bytes, getOffset, setOffset) {
  let offset = getOffset();
  if (offset >= bytes.byteLength) problem("invalid_signature_format", "The DER signature is incomplete.", "Prepare a fresh assertion from the browser.");
  const first = bytes[offset++];
  let length = first;
  if (first & 0x80) {
    const count = first & 0x7f;
    if (count < 1 || count > 2 || offset + count > bytes.byteLength) {
      problem("invalid_signature_format", "The DER signature uses an unsupported length encoding.", "Prepare a fresh assertion from an ES256 authenticator.");
    }
    length = 0;
    for (let index = 0; index < count; index += 1) length = (length << 8) | bytes[offset++];
  }
  setOffset(offset);
  return length;
}

function readDerInteger(bytes, getOffset, setOffset) {
  let offset = getOffset();
  if (offset >= bytes.byteLength || bytes[offset++] !== 0x02) {
    problem("invalid_signature_format", "The DER signature is missing an integer component.", "Prepare a fresh assertion from an ES256 authenticator.");
  }
  setOffset(offset);
  const length = readDerLength(bytes, getOffset, setOffset);
  offset = getOffset();
  const end = offset + length;
  if (!length || end > bytes.byteLength || (bytes[offset] & 0x80) !== 0) {
    problem("invalid_signature_format", "A DER signature integer is malformed or negative.", "Prepare a fresh assertion from an ES256 authenticator.");
  }
  let value = bytes.slice(offset, end);
  setOffset(end);
  while (value.byteLength > 1 && value[0] === 0) value = value.slice(1);
  return value;
}

async function verifyAssertionResponse(credentialInput, challenge, credentialRecord) {
  const parsedCredential = ensureCredentialObject(credentialInput);
  if (!constantTimeEqual(parsedCredential.rawId, fromBase64Url(credentialRecord.credentialId, "Stored credential ID", 1024))) {
    problem("credential_id_mismatch", "The assertion credential ID does not match the stored public-key record.", "Choose the credential registered for this username and RP ID.");
  }
  const response = parsedCredential.response;
  if (!response || typeof response !== "object") {
    problem("invalid_request", "The authentication response object is missing.", "Prepare a new authentication challenge and return the browser assertion.");
  }
  const clientData = parseClientData(response.clientDataJSON, "webauthn.get", challenge.challenge, challenge.origin);
  const authenticatorData = requireResponseBytes(response, "authenticatorData");
  await checkRpIdHash(authenticatorData, challenge.rpId);
  const flags = readAuthenticatorFlags(authenticatorData, false, challenge.requireUserVerification);
  validateAssertionExtensions(authenticatorData, flags);
  if (!challenge.username && !response.userHandle) {
    problem("user_handle_missing", "A discoverable assertion must include its user handle.", "Provide a username to sign in with a non-discoverable passkey.");
  }
  if (response.userHandle) {
    const userHandle = fromBase64Url(response.userHandle, "User handle", 128);
    if (!constantTimeEqual(userHandle, fromBase64Url(credentialRecord.userHandle, "Stored user handle", 128))) {
      problem("user_handle_mismatch", "The response user handle does not match this credential's registered account.", "Authenticate with the username associated with the selected passkey.");
    }
  }
  const derSignature = requireResponseBytes(response, "signature");
  const signature = derToP1363(derSignature);
  const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientData));
  const signedData = concatBytes(authenticatorData, clientDataHash);
  let verified = false;
  try {
    const publicKey = await importCredentialKey(credentialRecord.jwk);
    verified = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, signature, signedData);
  } catch {
    problem("invalid_signature", "Web Crypto could not verify this ES256 assertion signature.", "Use the matching credential and complete a fresh authentication ceremony.");
  }
  if (!verified) {
    problem("invalid_signature", "The ES256 signature does not match the stored credential public key and signed data.", "Use the matching credential and complete a fresh authentication ceremony.");
  }
  if (credentialRecord.backupEligible !== flags.backupEligible) {
    problem("backup_eligibility_changed", "The signed backup eligibility flag differs from registration.", "Register again with the authenticator you are testing.");
  }
  if ((credentialRecord.signCount > 0 || flags.signCount > 0) && flags.signCount <= credentialRecord.signCount) {
    problem("signature_counter_regressed", `The signature counter did not advance (${flags.signCount} after ${credentialRecord.signCount}).`, "The authenticator may not be the expected credential. Re-register if this is a counterless or restored authenticator.");
  }
  const previousSignCount = credentialRecord.signCount;
  credentialRecord.signCount = flags.signCount;
  const counterNote = flags.signCount === 0 && previousSignCount === 0
    ? "This authenticator reports a zero signature counter."
    : "Signature counter accepted.";
  return {
    verified: true,
    ceremony: "authentication",
    username: credentialRecord.username,
    origin: challenge.origin,
    rpId: challenge.rpId,
    userPresent: flags.userPresent,
    userVerified: flags.userVerified,
    signCount: flags.signCount,
    counterNote,
    authenticatedAt: new Date().toISOString(),
  };
}

function userVerificationPreference(value = "required") {
  if (!["required", "preferred", "discouraged"].includes(value)) {
    problem("invalid_user_verification", "User verification must be required, preferred, or discouraged.", "Review the WebAuthn options and try again.");
  }
  return value;
}

function beginRegistration(url, body, state) {
  const origin = url.origin;
  assertSecureOrigin(origin);
  const rpId = validatedRpId(body.rpId, origin);
  const username = cleanText(body.username, "Username");
  const displayName = typeof body.displayName === "string" && body.displayName.trim()
    ? cleanText(body.displayName, "Display name")
    : username;
  const rpName = typeof body.rpName === "string" && body.rpName.trim()
    ? cleanText(body.rpName, "Relying party name", 64)
    : "ProtocolDev";
  const userVerification = userVerificationPreference(body.userVerification);
  const existing = [...state.credentials.values()].filter((entry) => entry.rpId === rpId && entry.username.toLowerCase() === username.toLowerCase());
  const pending = [...state.challenges.values()].find((entry) => entry.rpId === rpId && entry.username?.toLowerCase() === username.toLowerCase());
  const issued = makeChallenge(state, {
    type: "registration",
    origin,
    rpId,
    username,
    displayName,
    userHandle: existing[0]?.userHandle ?? pending?.userHandle ?? base64Url(randomBytes(32)),
    requireUserVerification: userVerification === "required",
  });
  return responseJson({
    challengeId: issued.id,
    publicKey: {
      challenge: issued.challenge,
      rp: { id: rpId, name: rpName },
      user: { id: state.challenges.get(issued.id).userHandle, name: username, displayName },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      timeout: CHALLENGE_TTL_MS,
      attestation: "none",
      authenticatorSelection: { residentKey: "preferred", userVerification },
      excludeCredentials: existing.map((entry) => ({ type: "public-key", id: entry.credentialId })),
    },
  });
}

function beginAuthentication(url, body, state) {
  const origin = url.origin;
  assertSecureOrigin(origin);
  const rpId = validatedRpId(body.rpId, origin);
  const username = body.username === undefined || body.username === "" ? null : cleanText(body.username, "Username");
  const userVerification = userVerificationPreference(body.userVerification);
  const userCredentials = [...state.credentials.values()].filter((entry) =>
    entry.rpId === rpId && (!username || entry.username.toLowerCase() === username.toLowerCase()));
  if (!userCredentials.length) {
    problem("credential_unknown", "No matching verified passkey exists in this session.", "Create a passkey in this browser session or check the username.", 404);
  }
  const issued = makeChallenge(state, {
    type: "authentication",
    origin,
    rpId,
    username,
    requireUserVerification: userVerification === "required",
  });
  return responseJson({
    challengeId: issued.id,
    publicKey: {
      challenge: issued.challenge,
      rpId,
      allowCredentials: username ? userCredentials.map((entry) => ({ type: "public-key", id: entry.credentialId })) : [],
      timeout: CHALLENGE_TTL_MS,
      userVerification,
    },
  });
}

async function verifyRegistrationRoute(url, body, state) {
  assertSecureOrigin(url.origin);
  const challenge = consumeChallenge(state, body.challengeId, "registration", url.origin);
  const result = await verifyRegistration(body, challenge, state.credentials);
  return responseJson(result);
}

async function verifyAuthenticationRoute(url, body, state) {
  assertSecureOrigin(url.origin);
  const challenge = consumeChallenge(state, body.challengeId, "authentication", url.origin);
  const credentialId = body.credential?.rawId;
  if (typeof credentialId !== "string") {
    problem("invalid_request", "The assertion credential ID is missing.", "Prepare a new authentication challenge and submit the browser response.");
  }
  const credential = state.credentials.get(credentialId);
  if (!credential || credential.rpId !== challenge.rpId || (challenge.username && credential.username.toLowerCase() !== challenge.username.toLowerCase())) {
    problem("credential_unknown", "This credential is not registered for the challenge username and RP ID in the current Worker session.", "Register or select the matching passkey in this same Worker session.", 404);
  }
  const result = await verifyAssertionResponse(body.credential, challenge, credential);
  return responseJson(result);
}

function sessionSummary(url, state) {
  const rows = [...(state?.credentials.values() ?? [])]
    .sort((left, right) => left.createdAt.localeCompare(right.createdAt))
    .map((entry) => ({ username: entry.username, displayName: entry.displayName, rpId: entry.rpId, createdAt: entry.createdAt }));
  return responseJson({ origin: url.origin, secureContext: secureOrigin(url.origin), credentials: rows });
}

const REGISTER = "/api/registration/options";
const SESSION = "/api/session";
const RESET = "/api/reset";
const ceremonyRoutes = new Map([
  [REGISTER, beginRegistration],
  ["/api/registration/verify", verifyRegistrationRoute],
  ["/api/authentication/options", beginAuthentication],
  ["/api/authentication/verify", verifyAuthenticationRoute],
]);

function errorResponse(error) {
  if (error instanceof WorkbenchError) {
    return responseJson({ error: { code: error.code, message: error.message, action: error.action } }, error.status);
  }
  return responseJson({ error: { code: "worker_error", message: "The Worker could not complete verification.", action: "Prepare a fresh challenge and retry. If this repeats, inspect the scoped Worker configuration." } }, 500);
}

function newSession() {
  return {
    expiresAt: Date.now() + SESSION_TTL_MS,
    challenges: new Map(),
    spentChallenges: new Map(),
    credentials: new Map(),
  };
}

export class CeremonySession {
  constructor(ctx) {
    this.ctx = ctx;
  }

  async fetch(request) {
    const url = new URL(request.url);
    const { create, body } = await request.json();
    const { storage } = this.ctx;

    // Keep challenge consumption, verification and updated counters in the same session operation.
    return this.ctx.blockConcurrencyWhile(async () => {
      let state = await storage.get("session");
      if (url.pathname === RESET) {
        await storage.deleteAll();
        await storage.deleteAlarm();
        return responseJson({ cleared: true });
      }
      if (!state || state.expiresAt <= Date.now()) {
        if (!create) return new Response(null, { status: 410 });
        state = newSession();
      }
      if (url.pathname === SESSION) return sessionSummary(url, state);

      pruneSession(state);
      let response;
      try {
        response = await ceremonyRoutes.get(url.pathname)(url, body, state);
      } catch (error) {
        response = errorResponse(error);
      }
      // A failed verification can still have consumed the challenge.
      if (!create || response.ok) {
        if (create) await storage.setAlarm(state.expiresAt);
        await storage.put("session", state);
      }
      return response;
    });
  }

  async alarm() {
    await this.ctx.storage.deleteAll();
  }
}

function sessionCookieName(url) {
  return url.protocol === "https:" ? "__Host-protocoldev-passkey" : "protocoldev-passkey-local";
}

function readSessionCookie(request, url) {
  const prefix = `${sessionCookieName(url)}=`;
  const cookie = (request.headers.get("cookie") ?? "").split(";").map((entry) => entry.trim())
    .find((entry) => entry.startsWith(prefix));
  const id = cookie?.slice(prefix.length);
  return id && /^[0-9a-f]{64}$/u.test(id) ? id : null;
}

function setSessionCookie(response, url, id) {
  const maxAge = id ? SESSION_TTL_MS / 1000 : 0;
  const secure = url.protocol === "https:" ? "; Secure" : "";
  const updated = new Response(response.body, response);
  updated.headers.set("set-cookie", `${sessionCookieName(url)}=${id ?? ""}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Strict${secure}`);
  return updated;
}

async function forwardToSession(env, url, id, body, create = false) {
  const session = env.CEREMONY_SESSIONS.get(id);
  return session.fetch(url.href, { method: "POST", body: JSON.stringify({ create, body }) });
}

function lookupSessionId(request, url, namespace) {
  const token = readSessionCookie(request, url);
  if (!token) return null;
  try {
    return namespace.idFromString(token);
  } catch {
    return null;
  }
}

async function limitApiRequests(request, env) {
  const address = request.headers.get("cf-connecting-ip");
  const { success } = await env.CEREMONY_LIMIT.limit({ key: address || "unknown-client" });
  if (!success) problem("rate_limit", "Too many workbench requests.", "Wait a minute before starting another ceremony.", 429);
}

async function api(request, env, url) {
  const origin = assertTrustedOrigin(url, env);
  const path = url.pathname;
  if (!env.CEREMONY_SESSIONS || !env.CEREMONY_LIMIT) {
    problem("session_unavailable", "Session services are not configured.", "Try again when the workbench is available.", 503);
  }
  const id = lookupSessionId(request, url, env.CEREMONY_SESSIONS);
  if (path === SESSION) {
    if (request.method !== "GET") problem("method_not_allowed", "The session endpoint accepts GET requests only.", "Reload the session panel.", 405);
    if (!id) return sessionSummary(url);
    await limitApiRequests(request, env);
    const response = await forwardToSession(env, url, id, {});
    return response.status === 410 ? sessionSummary(url) : response;
  }
  if (!ceremonyRoutes.has(path) && path !== RESET) {
    problem("not_found", "This Worker API route does not exist.", "Reload the workbench and use one of its listed actions.", 404);
  }
  assertSameOriginPost(request, url, origin);
  await limitApiRequests(request, env);

  const body = await readJson(request);
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    problem("invalid_request", "The request body must be a JSON object.", "Use the workbench controls to prepare a new ceremony.");
  }
  if (path === RESET) {
    const response = id ? await forwardToSession(env, url, id, body) : responseJson({ cleared: true });
    return response.ok ? setSessionCookie(response, url, null) : response;
  }
  if (id) {
    const response = await forwardToSession(env, url, id, body);
    if (response.status !== 410) return response;
  }
  if (path !== REGISTER) {
    problem("session_expired", "This browser has no active passkey workbench session.", "Prepare a new registration in this browser.", 409);
  }
  const newId = env.CEREMONY_SESSIONS.newUniqueId();
  const response = await forwardToSession(env, url, newId, body, true);
  return response.ok ? setSessionCookie(response, url, newId.toString()) : response;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith("/api/")) {
        return await api(request, env, url);
      }
      if (env.ASSETS) return env.ASSETS.fetch(request);
      return new Response("Static assets are not bound. Start the workbench using its Wrangler configuration.", { status: 503 });
    } catch (error) {
      return errorResponse(error);
    }
  },
};
