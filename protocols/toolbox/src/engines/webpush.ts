/**
 * Inspector of the push messages of the web and of their credentials.
 *
 * A push message travels through three hops: the application server signs a
 * token with VAPID, the push service stores the message, and the browser
 * decrypts it. The failures of that chain are hard to read, because the
 * message that arrives is an opaque blob of bytes and the token that was
 * refused is an opaque string.
 *
 * The engine reads the credentials of VAPID (RFC 8292), the headers of the
 * request of a push (RFC 8030), and the body of the message encrypted with
 * aes128gcm (RFC 8188 and RFC 8291). It checks the claims of the token, the
 * signature, the expiration, and the audience. It reads the structure of the
 * encrypted body, and it decrypts it with the private key of the receiver, or
 * it encrypts a message the way an application server would.
 */

import { extract as hkdfExtract, expand as hkdfExpand } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { base64urlnopad } from "@scure/base";
import * as jose from "jose";
import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

export type PushMode = "vapid" | "payload" | "encrypt";

export interface PushInput {
  mode: PushMode;
  /** The token of VAPID: the value of the parameter "t", or the whole header. */
  token?: string;
  /** The public key of VAPID: the value of the parameter "k", in Base64url. */
  vapidKey?: string;
  /** The headers of the request of the push, one per line. */
  headers?: string;
  /** The body of the push message, in Base64url or in hexadecimal. */
  body?: string;
  /** The private key of the receiver, in Base64url. */
  receiverKey?: string;
  /** The public key of the receiver, in Base64url. */
  receiverPublic?: string;
  /** The authentication secret of the subscription, in Base64url. */
  auth?: string;
  /** The private key of the sender, in Base64url. */
  senderKey?: string;
  /** The public key of the sender, in Base64url. */
  senderPublic?: string;
  /** The text to encrypt. */
  plaintext?: string;
  /** The salt of the encryption, in Base64url. */
  salt?: string;
  /** The moment of the simulation, in seconds. */
  now?: number;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toBase64Url(bytes: Uint8Array): string {
  return base64urlnopad.encode(bytes);
}

function fromBase64Url(value: string): Uint8Array {
  const compact = value.replace(/\s+/g, "");
  if (!/^[A-Za-z0-9_-]*={0,2}$/.test(compact)) {
    throw new InspectionError("The value is not a Base64url string.");
  }
  return base64urlnopad.decode(compact.replace(/=+$/u, ""));
}

function fromHex(value: string): Uint8Array {
  const compact = value.replace(/[\s:_-]/g, "");
  if (!compact.length || compact.length % 2 || !/^[0-9a-f]+$/i.test(compact)) {
    throw new InspectionError("The value is not a hexadecimal string.");
  }
  const bytes = new Uint8Array(compact.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(compact.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

/** Reads a body that may be written in Base64url or in hexadecimal. */
export function parsePushBody(value: string): { bytes: Uint8Array; encoding: "base64url" | "hex" } {
  const compact = value.replace(/\s+/g, "");
  if (!compact) throw new InspectionError("The body of the push message is empty.");
  if (/^(?:[0-9a-f]{2})+$/i.test(compact) && compact.length % 2 === 0) {
    // A hexadecimal string never holds the characters of the Base64url.
    if (!/[-_]/u.test(compact) && compact.length >= 32) {
      return { bytes: fromHex(compact), encoding: "hex" };
    }
  }
  return { bytes: fromBase64Url(compact), encoding: "base64url" };
}

/** The point of an elliptic curve, in the uncompressed form of X9.62. */
export interface PublicPoint {
  x: Uint8Array;
  y: Uint8Array;
}

/** Reads the uncompressed form of a public key of the curve P-256. */
export function readPublicPoint(value: string): PublicPoint {
  const bytes = fromBase64Url(value);
  if (bytes.length === 65 && bytes[0] === 0x04) {
    return { x: bytes.slice(1, 33), y: bytes.slice(33, 65) };
  }
  if (bytes.length === 33 && bytes[0] === 0x04) {
    throw new InspectionError("The public key holds only the point of the compression: the curve P-256 needs both coordinates.");
  }
  throw new InspectionError(`The public key holds ${bytes.length} bytes: the uncompressed form of P-256 needs 65.`);
}

/** The JSON web key of a public key of the curve P-256. */
export function publicPointToJwk(point: PublicPoint): jose.JWK {
  return {
    kty: "EC",
    crv: "P-256",
    x: toBase64Url(point.x),
    y: toBase64Url(point.y)
  };
}

/** The JSON web key of the private key of the receiver. */
function privateKeyToJwk(privateKey: Uint8Array, point: PublicPoint): jose.JWK {
  if (privateKey.length !== 32) {
    throw new InspectionError(`The private key holds ${privateKey.length} bytes: the private key of P-256 needs 32.`);
  }
  return { ...publicPointToJwk(point), d: toBase64Url(privateKey) };
}

/** The shared secret of the ECDH, with the private key of the receiver. */
export async function deriveSharedSecret(privateKey: Uint8Array, point: PublicPoint, peer: PublicPoint): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "jwk",
    privateKeyToJwk(privateKey, point) as JsonWebKey,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"]
  );
  const publicKey = await crypto.subtle.importKey(
    "jwk",
    publicPointToJwk(peer) as JsonWebKey,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: publicKey }, key, 256);
  return new Uint8Array(bits);
}

/** The keys of the content encryption of RFC 8291. */
export interface PushKeys {
  inputKeyingMaterial: Uint8Array;
  contentEncryptionKey: Uint8Array;
  nonce: Uint8Array;
}

/** Derives the keys of the content encryption from the shared secret. */
export function derivePushKeys(
  sharedSecret: Uint8Array,
  authSecret: Uint8Array,
  salt: Uint8Array,
  receiver: PublicPoint,
  sender: PublicPoint
): PushKeys {
  const prkKey = hkdfExtract(sha256, sharedSecret, authSecret);
  // The keys of the info are in the uncompressed point form of X9.62.
  const keyInfo = concat([
    encoder.encode("WebPush: info\0"),
    new Uint8Array([0x04]),
    receiver.x,
    receiver.y,
    new Uint8Array([0x04]),
    sender.x,
    sender.y
  ]);
  const inputKeyingMaterial = hkdfExpand(sha256, prkKey, keyInfo, 32);
  const prk = hkdfExtract(sha256, inputKeyingMaterial, salt);
  const contentEncryptionKey = hkdfExpand(sha256, prk, encoder.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = hkdfExpand(sha256, prk, encoder.encode("Content-Encoding: nonce\0"), 12);
  return { inputKeyingMaterial, contentEncryptionKey, nonce };
}

/** Copies the bytes into a buffer that the cryptography of the browser accepts. */
function bufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

/** The structure of the body of a push message. */
export interface PushBody {
  salt: Uint8Array;
  recordSize: number;
  senderPublicKey: PublicPoint;
  ciphertext: Uint8Array;
}

/** Reads the structure of the body of a push message. */
export function readPushBody(bytes: Uint8Array): PushBody {
  if (bytes.length < 22) {
    throw new InspectionError(`The body holds ${bytes.length} bytes: the header of aes128gcm needs at least 22.`);
  }
  const salt = bytes.slice(0, 16);
  const recordSize = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(16);
  const idLength = bytes[20];
  if (idLength !== 65) {
    throw new InspectionError(`The public key of the sender holds ${idLength} bytes: the uncompressed form of P-256 needs 65.`);
  }
  if (bytes.length < 21 + idLength) {
    throw new InspectionError("The body ends before the public key of the sender.");
  }
  const point = bytes.slice(21, 21 + 65);
  return {
    salt,
    recordSize,
    senderPublicKey: { x: point.slice(1, 33), y: point.slice(33, 65) },
    ciphertext: bytes.slice(21 + 65)
  };
}

/** Decrypts the body of a push message with the private key of the receiver. */
export async function decryptPushBody(
  body: PushBody,
  receiverPrivate: Uint8Array,
  receiverPublic: PublicPoint,
  authSecret: Uint8Array
): Promise<{ plaintext: Uint8Array; padding: number }> {
  const sharedSecret = await deriveSharedSecret(receiverPrivate, receiverPublic, body.senderPublicKey);
  const keys = derivePushKeys(sharedSecret, authSecret, body.salt, receiverPublic, body.senderPublicKey);
  if (body.ciphertext.length < 17) {
    throw new InspectionError("The body holds no tag of authentication.");
  }
  const tag = body.ciphertext.slice(body.ciphertext.length - 16);
  const ciphertext = body.ciphertext.slice(0, body.ciphertext.length - 16);
  const key = await crypto.subtle.importKey(
    "raw",
    bufferSource(keys.contentEncryptionKey),
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bufferSource(keys.nonce), tagLength: 128 },
    key,
    bufferSource(concat([ciphertext, tag]))
  );
  const bytes = new Uint8Array(plain);
  // RFC 8188, section 2: the padding delimiter is the last non-zero octet
  // of the record, and it holds the value 2 on the last record.
  let delimiter = bytes.length - 1;
  while (delimiter >= 0 && bytes[delimiter] === 0) delimiter -= 1;
  if (delimiter < 0) {
    throw new InspectionError("The record holds no padding delimiter.");
  }
  if (bytes[delimiter] !== 2 && bytes[delimiter] !== 1) {
    throw new InspectionError(`The padding delimiter holds the value ${bytes[delimiter]}: it must hold 2.`);
  }
  return { plaintext: bytes.slice(0, delimiter), padding: bytes.length - delimiter };
}

/** Encrypts a message the way an application server does. */
export async function encryptPushBody(
  plaintext: Uint8Array,
  senderPrivate: Uint8Array,
  senderPublic: PublicPoint,
  receiverPublic: PublicPoint,
  authSecret: Uint8Array,
  salt: Uint8Array,
  recordSize = 4096
): Promise<Uint8Array> {
  const sharedSecret = await deriveSharedSecret(senderPrivate, senderPublic, receiverPublic);
  const keys = derivePushKeys(sharedSecret, authSecret, salt, receiverPublic, senderPublic);
  const padded = concat([plaintext, new Uint8Array([2])]);
  const key = await crypto.subtle.importKey(
    "raw",
    bufferSource(keys.contentEncryptionKey),
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: bufferSource(keys.nonce), tagLength: 128 },
      key,
      bufferSource(padded)
    )
  );
  const header = concat([
    salt,
    new Uint8Array([(recordSize >>> 24) & 0xff, (recordSize >>> 16) & 0xff, (recordSize >>> 8) & 0xff, recordSize & 0xff]),
    new Uint8Array([65]),
    new Uint8Array([0x04]),
    senderPublic.x,
    senderPublic.y
  ]);
  return concat([header, sealed]);
}

// ---------------------------------------------------------------------------
// The credentials of VAPID
// ---------------------------------------------------------------------------

export interface VapidToken {
  header: Record<string, unknown>;
  claims: Record<string, unknown>;
  signature: string;
  raw: string;
}

/** Reads the token of VAPID, with or without the header that carries it. */
export function readVapidToken(value: string): VapidToken {
  let text = value.trim();
  if (/^vapid\s/iu.test(text)) text = text.slice(6).trim();
  const match = /(?:^|[,\s])t=([^,\s]+)/u.exec(text);
  if (match) text = match[1];
  const parts = text.split(".");
  if (parts.length !== 3) {
    throw new InspectionError("The token of VAPID is not a JWT with three parts.");
  }
  const header = JSON.parse(decoder.decode(fromBase64Url(parts[0]))) as Record<string, unknown>;
  const claims = JSON.parse(decoder.decode(fromBase64Url(parts[1]))) as Record<string, unknown>;
  return { header, claims, signature: parts[2], raw: text };
}

/** The public key of VAPID, with the value of the parameter "k". */
export function readVapidKey(value: string): PublicPoint {
  const match = /(?:^|[,\s])k=([^,\s]+)/u.exec(value.trim());
  return readPublicPoint(match ? match[1] : value.trim());
}

// ---------------------------------------------------------------------------
// The headers of the push
// ---------------------------------------------------------------------------

export interface PushHeaders {
  ttl?: number;
  urgency?: string;
  topic?: string;
  contentEncoding?: string;
  contentLength?: number;
  authorization?: string;
  raw: Record<string, string>;
}

/** Reads the headers of the request of a push. */
export function readPushHeaders(value: string): PushHeaders {
  const raw: Record<string, string> = {};
  for (const line of value.split(/\r?\n/u)) {
    const text = line.trim();
    if (!text) continue;
    const separator = text.indexOf(":");
    if (separator < 0) continue;
    raw[text.slice(0, separator).trim().toLowerCase()] = text.slice(separator + 1).trim();
  }
  const headers: PushHeaders = { raw };
  if (raw.ttl !== undefined) {
    const ttl = Number(raw.ttl);
    headers.ttl = Number.isFinite(ttl) ? ttl : undefined;
  }
  if (raw["content-length"] !== undefined) {
    const length = Number(raw["content-length"]);
    headers.contentLength = Number.isFinite(length) ? length : undefined;
  }
  headers.urgency = raw.urgency;
  headers.topic = raw.topic;
  headers.contentEncoding = raw["content-encoding"];
  headers.authorization = raw.authorization;
  return headers;
}

// ---------------------------------------------------------------------------
// The inspector
// ---------------------------------------------------------------------------

const URGENCIES = ["very-low", "low", "normal", "high"];

function checkVapid(input: PushInput, findings: Finding[]): Promise<VapidToken | undefined> {
  const tokenText = (input.token ?? "").trim();
  if (!tokenText) {
    findings.push(finding("warning", "The token of VAPID is empty", "Paste the token to read its claims."));
    return Promise.resolve(undefined);
  }
  let token: VapidToken;
  try {
    token = readVapidToken(tokenText);
  } catch (error) {
    findings.push(
      finding("error", "The token of VAPID cannot be read", error instanceof Error ? error.message : String(error))
    );
    return Promise.resolve(undefined);
  }
  findings.push(
    finding(
      "info",
      "The token of VAPID carries the claims of RFC 8292",
      `The algorithm is ${String(token.header.alg ?? "unknown")}, the audience is ${String(token.claims.aud ?? "missing")}, and the subject is ${
        token.claims.sub ? String(token.claims.sub) : "missing"
      }.`
    )
  );
  if (token.header.alg !== "ES256") {
    findings.push(
      finding(
        "warning",
        "The token is not signed with ES256",
        "RFC 8292 asks for the algorithm ES256, with the curve P-256."
      )
    );
  }
  if (token.header.typ && String(token.header.typ).toUpperCase() !== "JWT") {
    findings.push(
      finding("warning", "The type of the token is not JWT", `The header carries the type "${String(token.header.typ)}".`)
    );
  }
  if (!token.claims.aud) {
    findings.push(finding("error", "The token has no audience", "RFC 8292 asks for the claim \"aud\"."));
  } else if (typeof token.claims.aud === "string" && token.claims.aud.includes("/")) {
    findings.push(
      finding(
        "warning",
        "The audience of the token holds a path",
        "RFC 8292 asks for the origin of the push service, without a path."
      )
    );
  }
  if (!token.claims.sub) {
    findings.push(
      finding(
        "warning",
        "The token has no subject",
        "RFC 8292 asks for the claim \"sub\": the address of the contact of the application server."
      )
    );
  } else if (typeof token.claims.sub === "string" && !/^(mailto:|https:)/u.test(token.claims.sub)) {
    findings.push(
      finding(
        "warning",
        "The subject of the token is not a contact",
        "RFC 8292 asks for a \"mailto:\" address or an \"https:\" URL."
      )
    );
  }
  const expiration = token.claims.exp;
  if (typeof expiration !== "number") {
    findings.push(finding("error", "The token has no expiration", "RFC 8292 asks for the claim \"exp\"."));
  } else {
    const now = Math.floor(Number(input.now ?? Date.now() / 1000));
    const moment = new Date(expiration * 1000);
    findings.push(
      finding(
        "info",
        "The token expires at",
        `${moment.toISOString()} (in ${expiration - now} seconds from the moment of the simulation).`
      )
    );
    if (expiration <= now) {
      findings.push(
        finding("error", "The token has expired", `The token expired at ${moment.toISOString()}.`)
      );
    }
    if (expiration - now > 24 * 3600) {
      findings.push(
        finding(
          "warning",
          "The token lives for more than a day",
          "RFC 8292 asks for an expiration of at most 24 hours."
        )
      );
    }
  }
  return Promise.resolve(token);
}

async function checkSignature(input: PushInput, token: VapidToken | undefined, findings: Finding[]): Promise<void> {
  if (!token) return;
  const keyText = (input.vapidKey ?? "").trim();
  if (!keyText) {
    findings.push(
      finding(
        "info",
        "The public key of VAPID is missing",
        "Paste the value of the parameter \"k\" to check the signature of the token."
      )
    );
    return;
  }
  try {
    const point = readVapidKey(keyText);
    const key = await jose.importJWK(publicPointToJwk(point) as jose.JWK, "ES256");
    await jose.compactVerify(token.raw, key);
    findings.push(finding("info", "The signature of the token is correct", "The token was signed by the key of the parameter \"k\"."));
  } catch (error) {
    findings.push(
      finding(
        "error",
        "The signature of the token is not correct",
        error instanceof Error ? error.message : String(error)
      )
    );
  }
}

async function inspectPayload(input: PushInput, findings: Finding[]): Promise<Record<string, unknown> | undefined> {
  const bodyText = (input.body ?? "").trim();
  if (!bodyText) {
    findings.push(finding("warning", "The body of the push message is empty", "Paste the body of the message."));
    return undefined;
  }
  let body: PushBody;
  let encoding: "base64url" | "hex";
  try {
    const parsed = parsePushBody(bodyText);
    encoding = parsed.encoding;
    body = readPushBody(parsed.bytes);
  } catch (error) {
    findings.push(
      finding("error", "The body of the push message cannot be read", error instanceof Error ? error.message : String(error))
    );
    return undefined;
  }
  findings.push(
    finding(
      "info",
      "The body carries the header of aes128gcm",
      `The salt holds 16 bytes, the size of the records is ${body.recordSize}, and the public key of the sender holds 65 bytes.`
    )
  );
  if (body.recordSize < 18) {
    findings.push(
      finding(
        "warning",
        "The size of the records is too small",
        "RFC 8188 asks for a record of at least 18 bytes: the salt and the separator of the padding."
      )
    );
  }
  if (body.ciphertext.length % 16 !== 0) {
    findings.push(
      finding(
        "info",
        "The length of the text is not a multiple of the block",
        "The last record of aes128gcm is shorter: the length of the message is hidden by the padding."
      )
    );
  }

  const receiverPrivateText = (input.receiverKey ?? "").trim();
  const receiverPublicText = (input.receiverPublic ?? "").trim();
  const authText = (input.auth ?? "").trim();
  if (!receiverPrivateText || !receiverPublicText || !authText) {
    findings.push(
      finding(
        "info",
        "The message stays encrypted",
        "The private key of the receiver, its public key, and the authentication secret of the subscription are needed to read the message."
      )
    );
    return {
      encoding,
      salt: toBase64Url(body.salt),
      recordSize: body.recordSize,
      senderPublicKey: toBase64Url(concat([new Uint8Array([0x04]), body.senderPublicKey.x, body.senderPublicKey.y])),
      ciphertextBytes: body.ciphertext.length,
      ciphertext: toBase64Url(body.ciphertext)
    };
  }
  try {
    const receiverPrivate = fromBase64Url(receiverPrivateText);
    const receiverPublic = readPublicPoint(receiverPublicText);
    const authSecret = fromBase64Url(authText);
    const decrypted = await decryptPushBody(body, receiverPrivate, receiverPublic, authSecret);
    const text = decoder.decode(decrypted.plaintext);
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch {
      json = undefined;
    }
    findings.push(
      finding(
        "info",
        "The message was decrypted",
        `The padding holds ${decrypted.padding} bytes, and the message holds ${decrypted.plaintext.length} bytes.`
      )
    );
    return {
      encoding,
      salt: toBase64Url(body.salt),
      recordSize: body.recordSize,
      senderPublicKey: toBase64Url(concat([new Uint8Array([0x04]), body.senderPublicKey.x, body.senderPublicKey.y])),
      ciphertextBytes: body.ciphertext.length,
      ciphertext: toBase64Url(body.ciphertext),
      plaintext: text,
      padding: decrypted.padding,
      json
    };
  } catch (error) {
    findings.push(
      finding(
        "error",
        "The message cannot be decrypted",
        error instanceof Error ? error.message : String(error)
      )
    );
    return {
      encoding,
      salt: toBase64Url(body.salt),
      recordSize: body.recordSize,
      senderPublicKey: toBase64Url(concat([new Uint8Array([0x04]), body.senderPublicKey.x, body.senderPublicKey.y])),
      ciphertextBytes: body.ciphertext.length,
      ciphertext: toBase64Url(body.ciphertext)
    };
  }
}

async function buildEncryptedBody(input: PushInput, findings: Finding[]): Promise<Record<string, unknown> | undefined> {
  const senderPrivateText = (input.senderKey ?? "").trim();
  const senderPublicText = (input.senderPublic ?? "").trim();
  const receiverPublicText = (input.receiverPublic ?? "").trim();
  const authText = (input.auth ?? "").trim();
  if (!senderPrivateText || !senderPublicText || !receiverPublicText || !authText) {
    findings.push(
      finding(
        "warning",
        "The keys of the encryption are missing",
        "The private and the public key of the sender, the public key of the receiver, and the authentication secret are needed."
      )
    );
    return undefined;
  }
  try {
    const senderPrivate = fromBase64Url(senderPrivateText);
    const senderPublic = readPublicPoint(senderPublicText);
    const receiverPublic = readPublicPoint(receiverPublicText);
    const authSecret = fromBase64Url(authText);
    const salt = input.salt ? fromBase64Url(input.salt) : crypto.getRandomValues(new Uint8Array(16));
    const plaintext = encoder.encode(input.plaintext ?? "");
    const body = await encryptPushBody(plaintext, senderPrivate, senderPublic, receiverPublic, authSecret, salt);
    findings.push(
      finding(
        "info",
        "The message was encrypted",
        `The body holds ${body.length} bytes, with a salt of ${toBase64Url(salt)}.`
      )
    );
    return {
      body: toBase64Url(body),
      bytes: body.length,
      salt: toBase64Url(salt),
      plaintext: new TextDecoder().decode(plaintext)
    };
  } catch (error) {
    findings.push(
      finding("error", "The message cannot be encrypted", error instanceof Error ? error.message : String(error))
    );
    return undefined;
  }
}

export async function inspectPush(input: PushInput): Promise<InspectionResult> {
  const mode: PushMode = input.mode ?? "vapid";
  const findings: Finding[] = [];
  let token: VapidToken | undefined;
  let headers: PushHeaders | undefined;
  let payload: Record<string, unknown> | undefined;

  if (mode === "vapid") {
    token = await checkVapid(input, findings);
    await checkSignature(input, token, findings);
    if (input.headers?.trim()) {
      headers = readPushHeaders(input.headers);
      checkHeaders(headers, findings);
    }
  } else if (mode === "payload") {
    payload = await inspectPayload(input, findings);
    if (input.headers?.trim()) {
      headers = readPushHeaders(input.headers);
      checkHeaders(headers, findings);
    }
  } else {
    payload = await buildEncryptedBody(input, findings);
  }

  return {
    summary: {
      mode,
      claims: token ? Object.keys(token.claims).length : 0,
      ttl: headers?.ttl,
      urgency: headers?.urgency,
      decrypted: Boolean(payload && typeof payload.plaintext === "string")
    },
    findings,
    data: {
      token: token
        ? {
            header: token.header,
            claims: token.claims,
            expiration: typeof token.claims.exp === "number" ? new Date(token.claims.exp * 1000).toISOString() : undefined,
            subject: token.claims.sub,
            audience: token.claims.aud
          }
        : undefined,
      headers,
      payload
    }
  };
}

function checkHeaders(headers: PushHeaders, findings: Finding[]): void {
  if (headers.ttl === undefined && headers.raw.ttl !== undefined) {
    findings.push(finding("warning", "The TTL of the push is not a number", `The header carries the value "${headers.raw.ttl}".`));
  } else if (headers.ttl !== undefined) {
    findings.push(
      finding(
        "info",
        "The push service keeps the message",
        `The TTL holds ${headers.ttl} seconds: the service drops the message when it is not delivered in time.`
      )
    );
  }
  if (headers.urgency) {
    if (!URGENCIES.includes(headers.urgency.toLowerCase())) {
      findings.push(
        finding(
          "warning",
          "The urgency of the push is unknown",
          `RFC 8030 knows the values ${URGENCIES.join(", ")}.`
        )
      );
    } else {
      findings.push(finding("info", "The urgency of the push", headers.urgency));
    }
  }
  if (headers.topic) {
    findings.push(
      finding(
        "info",
        "The push carries a topic",
        `The topic "${headers.topic}" replaces the message that the user agent already shows.`
      )
    );
  }
  if (headers.contentEncoding && headers.contentEncoding !== "aes128gcm") {
    findings.push(
      finding(
        "warning",
        "The content encoding of the push is not aes128gcm",
        `The header carries "${headers.contentEncoding}": the body cannot be read with the keys of RFC 8291.`
      )
    );
  }
}
