/**
 * Email authentication chain inspector (SPF, DKIM, DMARC and ARC).
 *
 * The engine parses a raw message (`.eml` or a header block), rebuilds the
 * authentication chain and verifies what can be checked offline: the DKIM and
 * ARC message signature body hashes, the DKIM header hash, the signatures
 * themselves when a public key is supplied, the ARC set hash and the DMARC
 * alignment rules of RFC 7489.
 */

import { base64 } from "@scure/base";
import { sha256 } from "@noble/hashes/sha2.js";
import { sha1 } from "@noble/hashes/sha1.js";
import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

const MAX_INPUT = 5 * 1024 * 1024;

export interface EmailAuthInput {
  /** Raw message, including the headers and the body. */
  message: string;
  /** Optional SPF record, for example `v=spf1 ip4:203.0.113.0/24 -all`. */
  spfRecord?: string;
  /** Optional DMARC record, for example `v=DMARC1; p=reject; rua=mailto:dmarc@example.com`. */
  dmarcRecord?: string;
  /**
   * Optional DKIM public key record, for example
   * `v=DKIM1; k=rsa; p=MIGfMA0GCSq…`. The key is used to verify the DKIM and
   * ARC signatures without a DNS lookup.
   */
  publicKeyRecord?: string;
}

interface HeaderField {
  name: string;
  /** Raw field value, including the whitespace that follows the colon. */
  value: string;
  /** True when the field was folded over several lines. */
  folded: boolean;
}

interface TagMap {
  [tag: string]: string;
}

const HASH_FUNCTIONS: Record<string, (data: Uint8Array) => Uint8Array> = {
  sha1: (data) => sha1(data),
  sha256: (data) => sha256(data)
};

function decodeBase64(value: string): Uint8Array | undefined {
  try {
    return base64.decode(value.replace(/\s+/gu, ""));
  } catch {
    return undefined;
  }
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function encodeUtf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

/** Splits a message into its header block and its raw body. */
function splitMessage(message: string): { headerText: string; body: string } {
  const crlf = message.indexOf("\r\n\r\n");
  const lf = message.indexOf("\n\n");
  if (crlf >= 0 && (lf < 0 || crlf <= lf)) {
    return { headerText: message.slice(0, crlf), body: message.slice(crlf + 4) };
  }
  if (lf >= 0) return { headerText: message.slice(0, lf), body: message.slice(lf + 2) };
  return { headerText: message, body: "" };
}

/** Parses the header block into unfolded header fields. */
function parseHeaders(headerText: string): HeaderField[] {
  const lines = headerText.split(/\r\n|\n/u);
  const headers: HeaderField[] = [];
  let current: HeaderField | undefined;
  for (const line of lines) {
    if (/^[ \t]/u.test(line) && current) {
      current.value += ` ${line.trim()}`;
      current.folded = true;
      continue;
    }
    const separator = line.indexOf(":");
    if (separator <= 0) continue;
    current = {
      name: line.slice(0, separator).trim(),
      value: line.slice(separator + 1),
      folded: false
    };
    headers.push(current);
  }
  return headers;
}

/** Parses a DKIM/ARC tag list such as `v=1; a=rsa-sha256; d=example.com`. */
function parseTagList(value: string): TagMap {
  const tags: TagMap = {};
  let index = 0;
  while (index < value.length) {
    const equals = value.indexOf("=", index);
    if (equals < 0) break;
    const name = value.slice(index, equals).trim().toLowerCase();
    index = equals + 1;
    let tagValue = "";
    if (value[index] === '"') {
      index += 1;
      while (index < value.length) {
        const character = value[index];
        if (character === "\\" && index + 1 < value.length) {
          tagValue += value[index + 1];
          index += 2;
          continue;
        }
        if (character === '"') {
          index += 1;
          break;
        }
        tagValue += character;
        index += 1;
      }
    } else {
      const semicolon = value.indexOf(";", index);
      const end = semicolon < 0 ? value.length : semicolon;
      // Folding whitespace is not part of an unquoted tag value (RFC 6376
      // section 3.2), which matters for the folded base64 values.
      tagValue = value.slice(index, end).replace(/\s+/gu, "");
      index = end;
    }
    if (name) tags[name] = tagValue;
    while (index < value.length && (value[index] === ";" || value[index] === " ")) index += 1;
  }
  return tags;
}

/** RFC 6376 section 3.4.2 relaxed header canonicalization. */
function relaxedHeader(name: string, value: string): string {
  const unfolded = value.replace(/\r?\n[ \t]+/gu, " ").replace(/[ \t]+/gu, " ").trim();
  return `${name.toLowerCase()}:${unfolded}`;
}

/** RFC 6376 section 3.4.1 simple header canonicalization. */
function simpleHeader(name: string, value: string): string {
  return `${name}:${value.trim()}`;
}

/** RFC 6376 section 3.4.3/3.4.4 body canonicalization. */
function canonicalizeBody(body: string, mode: "simple" | "relaxed", length?: number): string {
  let text = body;
  if (length !== undefined && length >= 0 && length < text.length) text = text.slice(0, length);
  // DKIM operates on CRLF formatted messages.
  text = text.replace(/\r\n/gu, "\n").replace(/\r/gu, "\n").replace(/\n/gu, "\r\n");
  let lines = text.split("\r\n");
  if (mode === "relaxed") {
    lines = lines.map((line) => line.replace(/[ \t]+/gu, " ").replace(/[ \t]+$/u, ""));
  }
  // Ignore empty lines at the end of the body.
  while (lines.length > 0 && lines[lines.length - 1].trim() === "") lines.pop();
  return lines.length > 0 ? `${lines.join("\r\n")}\r\n` : "";
}

function hashBody(body: string, algorithm: string, mode: "simple" | "relaxed", length?: number): string | undefined {
  const hash = HASH_FUNCTIONS[algorithm];
  if (!hash) return undefined;
  const canonical = canonicalizeBody(body, mode, length);
  return toBase64(hash(encodeUtf8(canonical)));
}

interface HeaderHashResult {
  hash: string;
  input: string;
  missing: string[];
  foldedHeaders: string[];
}

/**
 * RFC 6376 section 3.7: the signature covers the header fields listed in the
 * "h=" tag, each terminated with a single CRLF, followed by the signature
 * header itself with the value of its "b=" tag removed and without a trailing
 * CRLF. The body hash travels inside the "bh=" tag of that header.
 */
function computeHeaderHash(
  headers: HeaderField[],
  includeList: string[],
  canonicalization: "simple" | "relaxed",
  algorithm: string,
  signatureHeader: HeaderField
): HeaderHashResult | undefined {
  const hashFunction = HASH_FUNCTIONS[algorithm];
  if (!hashFunction) return undefined;
  const chunks: string[] = [];
  const missing: string[] = [];
  const found = new Set<string>();
  const foldedHeaders: string[] = [];
  // Repeated names are taken from the bottom up, so a second occurrence uses
  // the next matching header field above the previous one.
  const lastIndex = new Map<string, number>();
  for (const rawName of includeList) {
    const name = rawName.trim().toLowerCase();
    if (!name) continue;
    let index: number = lastIndex.get(name) ?? headers.length;
    let match = -1;
    while (index > 0) {
      index -= 1;
      if (headers[index].name.toLowerCase() === name) {
        match = index;
        break;
      }
    }
    lastIndex.set(name, Math.max(index, 0));
    if (match < 0) {
      if (!found.has(name)) missing.push(name);
      continue;
    }
    found.add(name);
    const header = headers[match];
    if (header.folded) foldedHeaders.push(name);
    const canonical =
      canonicalization === "relaxed" ? relaxedHeader(header.name, header.value) : simpleHeader(header.name, header.value);
    chunks.push(`${canonical}\r\n`);
  }
  const signatureValue = canonicalization === "relaxed"
    ? relaxedHeader(signatureHeader.name, stripSignatureValue(signatureHeader.value))
    : simpleHeader(signatureHeader.name, stripSignatureValue(signatureHeader.value));
  const input = `${chunks.join("")}${signatureValue}`;
  return {
    hash: toBase64(hashFunction(encodeUtf8(input))),
    input,
    missing,
    foldedHeaders
  };
}

/** RFC 6376 section 3.7: the "b=" value is treated as the empty string. */
function stripSignatureValue(value: string): string {
  return value.replace(/(\bb\s*=\s*)(?:[A-Za-z0-9+/=]|[ \t\r\n])+/u, "$1");
}

interface ReceivedInfo {
  from?: string;
  by?: string;
  with?: string;
  protocol?: string;
  ip?: string;
  timestamp?: string;
  raw: string;
}

function parseReceived(value: string): ReceivedInfo {
  const info: ReceivedInfo = { raw: value };
  const from = /\bfrom\s+([^\s;(]+)/iu.exec(value);
  if (from) info.from = from[1];
  const by = /\bby\s+([^\s;(]+)/iu.exec(value);
  if (by) info.by = by[1];
  const withMatch = /\bwith\s+([^\s;(]+)/iu.exec(value);
  if (withMatch) info.with = withMatch[1];
  const protocol = /\bwith\s+[^\s;]*\s+([A-Za-z0-9_-]+)/iu.exec(value);
  if (protocol) info.protocol = protocol[1];
  const ip = /\[?((?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f:]{3,})\]?/u.exec(value);
  if (ip) info.ip = ip[1];
  const timestamp = /;\s*(.+)$/u.exec(value);
  if (timestamp) info.timestamp = timestamp[1].trim();
  return info;
}

interface AuthenticationMethodResult {
  method: string;
  result: string;
  comment?: string;
  properties: Record<string, string>;
}

interface AuthenticationResultsInfo {
  authservId: string;
  methods: AuthenticationMethodResult[];
}

function parseAuthenticationResults(value: string): AuthenticationResultsInfo {
  const parts = value.split(";");
  const authservId = (parts.shift() ?? "").trim();
  const methods: AuthenticationMethodResult[] = [];
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const equals = trimmed.indexOf("=");
    if (equals < 0) continue;
    const method = trimmed.slice(0, equals).trim().toLowerCase();
    const remainder = trimmed.slice(equals + 1).trim();
    const [result, ...rest] = remainder.split(/\s+/u);
    const properties: Record<string, string> = {};
    let comment: string | undefined;
    for (const token of rest) {
      const tokenEquals = token.indexOf("=");
      if (tokenEquals < 0) {
        comment = comment ? `${comment} ${token}` : token;
        continue;
      }
      properties[token.slice(0, tokenEquals).toLowerCase()] = token.slice(tokenEquals + 1);
    }
    methods.push({ method, result: (result ?? "").toLowerCase(), ...(comment ? { comment } : {}), properties });
  }
  return { authservId, methods };
}

interface DkimSignatureInfo {
  version?: string;
  algorithm?: string;
  headerCanonicalization: "simple" | "relaxed";
  bodyCanonicalization: "simple" | "relaxed";
  domain?: string;
  selector?: string;
  signedHeaders: string[];
  bodyHash?: string;
  signature?: string;
  timestamp?: string;
  expiration?: string;
  identity?: string;
  /** Length of the signed body, from the "l=" tag. */
  bodyLength?: number;
  bodyHashMatches?: boolean;
  computedHeaderHash?: string;
  missingSignedHeaders: string[];
  foldedSignedHeaders: string[];
  coversFrom: boolean;
  /** Effective verdict: the signature is only accepted when the body matches. */
  signatureValid?: boolean;
  /** Result of the cryptographic check on its own. */
  signatureCryptographic?: boolean;
  signatureError?: string;
}

function decodeDkimSignature(header: HeaderField): DkimSignatureInfo {
  const tags = parseTagList(header.value);
  const canonicalization = (tags.c ?? "simple/simple").split("/");
  const headerCanonicalization = canonicalization[0] === "relaxed" ? "relaxed" : "simple";
  const bodyCanonicalization = canonicalization[1] === "relaxed" ? "relaxed" : "simple";
  const signedHeaders = (tags.h ?? "")
    .split(":")
    .map((name) => name.trim().toLowerCase())
    .filter((name) => name.length > 0);
  return {
    ...(tags.v ? { version: tags.v } : {}),
    ...(tags.a ? { algorithm: tags.a } : {}),
    headerCanonicalization,
    bodyCanonicalization,
    ...(tags.d ? { domain: tags.d } : {}),
    ...(tags.s ? { selector: tags.s } : {}),
    signedHeaders,
    ...(tags.bh ? { bodyHash: tags.bh } : {}),
    ...(tags.b ? { signature: tags.b } : {}),
    ...(tags.t ? { timestamp: tags.t } : {}),
    ...(tags.x ? { expiration: tags.x } : {}),
    ...(tags.i ? { identity: tags.i } : {}),
    ...(tags.l && /^\d+$/u.test(tags.l) ? { bodyLength: Number(tags.l) } : {}),
    missingSignedHeaders: [],
    foldedSignedHeaders: [],
    coversFrom: signedHeaders.includes("from")
  };
}

interface ArcSetInfo {
  instance: number;
  seal?: TagMap;
  messageSignature?: TagMap;
  authenticationResults?: TagMap;
  authenticationResultsValue?: string;
  /** Hash of the ARC set, which is the input of the ARC seal signature. */
  setHeaderHash?: string;
  /** Hash of the headers covered by the ARC message signature. */
  messageSignatureHash?: string;
  /** Whether the body hash of the ARC message signature matches the body. */
  bodyHashMatches?: boolean;
  signatureValid?: boolean;
  signatureError?: string;
  messageSignatureValid?: boolean;
  messageSignatureError?: string;
}

function parseInstance(value: string | undefined): number | undefined {
  if (!value) return undefined;
  const match = /(?:^|[\s;])i\s*=\s*(\d+)/u.exec(value);
  if (!match) return undefined;
  return Number(match[1]);
}

/**
 * RFC 8617 section 5.1.1: the ARC seal signs a canonicalized form of the ARC
 * set, which contains the ARC authentication results, the ARC message
 * signatures and the ARC seals in increasing instance order. The hash below is
 * the input of that signature, so it can be checked against the public key of
 * the sealing MTA.
 */
function computeArcSet(headers: HeaderField[], instance: number): { input: string; hash: string } | undefined {
  const order: Record<string, number> = {
    "arc-authentication-results": 0,
    "arc-message-signature": 1,
    "arc-seal": 2
  };
  const selected: Array<{ header: HeaderField; order: number }> = [];
  for (const header of headers) {
    const name = header.name.toLowerCase();
    const rank = order[name];
    if (rank === undefined) continue;
    const current = parseInstance(header.value);
    if (current === undefined || current > instance) continue;
    selected.push({ header, order: rank });
  }
  selected.sort((left, right) => {
    const leftInstance = parseInstance(left.header.value) ?? 0;
    const rightInstance = parseInstance(right.header.value) ?? 0;
    if (leftInstance !== rightInstance) return leftInstance - rightInstance;
    return left.order - right.order;
  });
  const chunks: string[] = [];
  selected.forEach((entry, index) => {
    const isLast = index === selected.length - 1;
    let value = entry.header.value.trim();
    if (isLast && entry.header.name.toLowerCase() === "arc-seal") {
      // Only the signature that is being verified loses its own b= value.
      value = stripSignatureValue(value);
    }
    const canonical = relaxedHeader(entry.header.name, value);
    chunks.push(isLast ? canonical : `${canonical}\r\n`);
  });
  const input = chunks.join("");
  return { input, hash: toBase64(sha256(encodeUtf8(input))) };
}

interface SpfMechanism {
  qualifier: string;
  mechanism: string;
  value?: string;
}

interface SpfInfo {
  version?: string;
  mechanisms: SpfMechanism[];
  all?: string;
  redirect?: string;
  explanation?: string;
}

function parseSpf(record: string): SpfInfo {
  const terms = record.trim().split(/\s+/u).filter((term) => term.length > 0);
  const info: SpfInfo = { mechanisms: [] };
  for (const term of terms) {
    if (term.toLowerCase().startsWith("v=spf1")) {
      info.version = "spf1";
      continue;
    }
    const qualifierMatch = /^([+\-~?])(.*)$/u.exec(term);
    const qualifier = qualifierMatch ? qualifierMatch[1] : "+";
    const body = qualifierMatch ? qualifierMatch[2] : term;
    const equals = body.indexOf("=");
    const name = (equals >= 0 ? body.slice(0, equals) : body).toLowerCase();
    const value = equals >= 0 ? body.slice(equals + 1) : undefined;
    if (name === "all") info.all = qualifier;
    else if (name === "redirect") info.redirect = value;
    else if (name === "exp") info.explanation = value;
    else info.mechanisms.push({ qualifier, mechanism: name, ...(value ? { value } : {}) });
  }
  return info;
}

interface DmarcInfo {
  version?: string;
  policy?: string;
  subdomainPolicy?: string;
  percentage?: number;
  alignmentDkim?: string;
  alignmentSpf?: string;
  aggregateReports?: string[];
  forensicReports?: string[];
  failureOptions?: string;
  reportInterval?: number;
}

function parseDmarc(record: string): DmarcInfo {
  const tags = parseTagList(record);
  const info: DmarcInfo = {};
  if (tags.v) info.version = tags.v;
  if (tags.p) info.policy = tags.p.toLowerCase();
  if (tags.sp) info.subdomainPolicy = tags.sp.toLowerCase();
  if (tags.pct) info.percentage = Number(tags.pct);
  if (tags.adkim) info.alignmentDkim = tags.adkim.toLowerCase();
  if (tags.aspf) info.alignmentSpf = tags.aspf.toLowerCase();
  if (tags.rua) info.aggregateReports = tags.rua.split(",").map((value) => value.trim());
  if (tags.ruf) info.forensicReports = tags.ruf.split(",").map((value) => value.trim());
  if (tags.fo) info.failureOptions = tags.fo.toLowerCase();
  if (tags.ri) info.reportInterval = Number(tags.ri);
  return info;
}

function extractDomain(address: string): string | undefined {
  const match = /@([^\s<>",]+)/u.exec(address);
  if (!match) return undefined;
  const domain = match[1].trim().toLowerCase().replace(/[.>]$/u, "");
  return domain.length > 0 ? domain : undefined;
}

function aligned(domain: string | undefined, fromDomain: string | undefined, mode: string): boolean {
  if (!domain || !fromDomain) return false;
  const candidate = domain.toLowerCase();
  const target = fromDomain.toLowerCase();
  if (candidate === target) return true;
  if (mode === "relaxed") return target.endsWith(`.${candidate}`);
  return false;
}

interface MimePart {
  contentType: string;
  disposition?: string;
  filename?: string;
  size: number;
  headers: string[];
  parts?: MimePart[];
}

function parseMimePart(raw: string): MimePart {
  const { headerText, body } = splitMessage(raw);
  const headers = parseHeaders(headerText);
  const contentTypeHeader = headers.find((header) => header.name.toLowerCase() === "content-type");
  const dispositionHeader = headers.find((header) => header.name.toLowerCase() === "content-disposition");
  const contentType = contentTypeHeader?.value ?? "text/plain";
  const boundaryMatch = /boundary\s*=\s*"?([^";\s]+)"?/iu.exec(contentType);
  const part: MimePart = {
    contentType: contentType.split(";")[0].trim().toLowerCase(),
    size: body.length,
    headers: headers.map((header) => header.name)
  };
  if (dispositionHeader) {
    part.disposition = dispositionHeader.value.split(";")[0].trim().toLowerCase();
    const filename = /filename\s*=\s*"?([^";]+)"?/iu.exec(dispositionHeader.value);
    if (filename) part.filename = filename[1];
  }
  if (boundaryMatch && part.contentType.startsWith("multipart/")) {
    const boundary = `--${boundaryMatch[1]}`;
    const escaped = boundary.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
    const segments = body.split(new RegExp(`(?:^|\\r?\\n)${escaped}`, "u"));
    part.parts = segments
      .slice(1)
      .filter((segment) => segment.trim() !== "" && segment.trim() !== "--")
      .map((segment) => parseMimePart(segment.replace(/^\r?\n/u, "")));
  }
  return part;
}

interface PublicKeyInfo {
  version?: string;
  keyType?: string;
  publicKey?: string;
  flags: string[];
  services: string[];
  notes?: string;
}

function parsePublicKeyRecord(record: string): PublicKeyInfo | undefined {
  const trimmed = record.trim();
  if (!trimmed) return undefined;
  const tags = parseTagList(trimmed);
  if (!tags.p && !tags.k) {
    // Allow a bare base64 key.
    return { publicKey: trimmed.replace(/\s+/gu, ""), flags: [], services: [] };
  }
  const info: PublicKeyInfo = { flags: [], services: [] };
  if (tags.v) info.version = tags.v;
  if (tags.k) info.keyType = tags.k;
  if (tags.p) info.publicKey = tags.p;
  if (tags.t) info.flags = tags.t.split(":").map((value) => value.trim()).filter(Boolean);
  if (tags.s) info.services = tags.s.split(":").map((value) => value.trim()).filter(Boolean);
  if (tags.n) info.notes = tags.n;
  return info;
}

/** Verifies an RSA PKCS#1 v1.5 signature with a DER encoded public key. */
async function verifyRsaSignature(
  publicKey: string | undefined,
  algorithm: string,
  data: string,
  signature: string | undefined
): Promise<{ valid: boolean; error?: string }> {
  if (!publicKey) return { valid: false, error: "No public key was supplied." };
  if (!signature) return { valid: false, error: "The signature is missing." };
  const [name, hashName] = algorithm.split("-");
  if (name !== "rsa") return { valid: false, error: `The algorithm ${algorithm} cannot be verified with a WebCrypto RSA key.` };
  const hash = hashName === "sha1" ? "SHA-1" : hashName === "sha256" ? "SHA-256" : hashName === "sha384" ? "SHA-384" : hashName === "sha512" ? "SHA-512" : undefined;
  if (!hash) return { valid: false, error: `Unsupported hash algorithm ${hashName}.` };
  const keyBytes = decodeBase64(publicKey);
  if (!keyBytes) return { valid: false, error: "The public key is not valid base64." };
  const signatureBytes = decodeBase64(signature);
  if (!signatureBytes) return { valid: false, error: "The signature is not valid base64." };
  try {
    const cryptoKey = await crypto.subtle.importKey(
      "spki",
      keyBytes as unknown as BufferSource,
      { name: "RSASSA-PKCS1-v1_5", hash },
      false,
      ["verify"]
    );
    const valid = await crypto.subtle.verify(
      { name: "RSASSA-PKCS1-v1_5" },
      cryptoKey,
      signatureBytes as unknown as BufferSource,
      encodeUtf8(data) as unknown as BufferSource
    );
    return { valid };
  } catch (error) {
    return { valid: false, error: error instanceof Error ? error.message : "The signature could not be verified." };
  }
}

export async function inspectEmailAuthChain(input: EmailAuthInput): Promise<InspectionResult> {
  const raw = input.message ?? "";
  if (!raw.trim()) throw new InspectionError("Paste the raw message or at least its header block.");
  if (raw.length > MAX_INPUT) throw new InspectionError("Input is larger than the 5 MiB safety limit.");

  const { headerText, body } = splitMessage(raw);
  const headers = parseHeaders(headerText);
  if (headers.length === 0) throw new InspectionError("No header fields were found in the input.");

  const findings: Finding[] = [];
  const valueOf = (name: string): string | undefined =>
    headers.find((header) => header.name.toLowerCase() === name)?.value.trim();

  const fromHeader = valueOf("from");
  const returnPath = valueOf("return-path");
  const fromDomain = extractDomain(fromHeader ?? "") ?? extractDomain(returnPath ?? "");

  const receivedChain = headers
    .filter((header) => header.name.toLowerCase() === "received")
    .map((header) => parseReceived(header.value.trim()));

  const authenticationResults = headers
    .filter((header) => header.name.toLowerCase() === "authentication-results")
    .map((header) => parseAuthenticationResults(header.value.trim()));

  const publicKey = parsePublicKeyRecord(input.publicKeyRecord ?? "");

  const dkimSignatures = headers
    .filter((header) => header.name.toLowerCase() === "dkim-signature")
    .map((header) => {
      const signature = decodeDkimSignature(header);
      const algorithm = (signature.algorithm ?? "rsa-sha256").split("-")[1] ?? "sha256";
      const bodyHash = hashBody(body, algorithm, signature.bodyCanonicalization, signature.bodyLength);
      if (bodyHash && signature.bodyHash) {
        signature.bodyHashMatches = bodyHash === signature.bodyHash;
      }
      const headerHash = computeHeaderHash(
        headers.filter((candidate) => candidate !== header),
        signature.signedHeaders,
        signature.headerCanonicalization,
        algorithm,
        header
      );
      if (headerHash) {
        signature.computedHeaderHash = headerHash.hash;
        signature.missingSignedHeaders = headerHash.missing;
        signature.foldedSignedHeaders = headerHash.foldedHeaders;
        if (publicKey?.publicKey) {
          return verifyRsaSignature(
            publicKey.publicKey,
            signature.algorithm ?? "rsa-sha256",
            headerHash.input,
            signature.signature
          ).then((result) => {
            signature.signatureCryptographic = result.valid;
            // A signature is only accepted when the body also matches the
            // declared body hash (RFC 6376 section 3.7).
            signature.signatureValid = result.valid && signature.bodyHashMatches !== false;
            if (!result.valid) {
              signature.signatureError = result.error ?? "The signature does not match the signed headers and the supplied public key.";
            } else if (signature.bodyHashMatches === false) {
              signature.signatureError = "The body of the message does not match the bh= tag of the signature.";
            }
            return signature;
          });
        }
      }
      return Promise.resolve(signature);
    });

  const resolvedSignatures = await Promise.all(dkimSignatures);

  // ARC sets, grouped by instance number.
  const arcSets = new Map<number, ArcSetInfo>();
  const arcMessageSignatureHeaders = new Map<number, HeaderField>();
  for (const header of headers) {
    const name = header.name.toLowerCase();
    if (name !== "arc-seal" && name !== "arc-message-signature" && name !== "arc-authentication-results") continue;
    const instance = parseInstance(header.value);
    if (instance === undefined) continue;
    const entry = arcSets.get(instance) ?? { instance };
    if (name === "arc-seal") entry.seal = parseTagList(header.value);
    if (name === "arc-message-signature") {
      entry.messageSignature = parseTagList(header.value);
      arcMessageSignatureHeaders.set(instance, header);
    }
    if (name === "arc-authentication-results") {
      entry.authenticationResults = parseTagList(header.value);
      entry.authenticationResultsValue = header.value.trim();
    }
    arcSets.set(instance, entry);
  }

  const arc = [...arcSets.values()].sort((left, right) => left.instance - right.instance);
  const arcIssues: string[] = [];
  if (arc.length > 0) {
    const instances = arc.map((entry) => entry.instance);
    if (instances[0] !== 1) arcIssues.push(`The ARC chain starts at instance ${instances[0]} instead of 1.`);
    for (let index = 1; index < instances.length; index += 1) {
      if (instances[index] !== instances[index - 1] + 1) {
        arcIssues.push(`ARC instance ${instances[index - 1]} is followed by ${instances[index]} instead of ${instances[index - 1] + 1}.`);
      }
    }
    for (const entry of arc) {
      if (!entry.seal) arcIssues.push(`ARC instance ${entry.instance} has no ARC-Seal header.`);
      if (!entry.messageSignature) arcIssues.push(`ARC instance ${entry.instance} has no ARC-Message-Signature header.`);
      if (!entry.authenticationResults) arcIssues.push(`ARC instance ${entry.instance} has no ARC-Authentication-Results header.`);
      const cv = entry.seal?.cv?.toLowerCase();
      if (cv && cv !== "none" && cv !== "pass" && cv !== "fail") {
        arcIssues.push(`ARC instance ${entry.instance} has the invalid chain validation status "${cv}".`);
      }
      if (entry.instance === 1 && cv && cv !== "none") {
        arcIssues.push(`The first ARC set must use cv=none but uses cv=${cv}.`);
      }
      if (entry.instance > 1 && cv === "none") {
        arcIssues.push(`ARC instance ${entry.instance} must report cv=pass or cv=fail instead of cv=none.`);
      }
      if (entry.seal?.h !== undefined) {
        arcIssues.push(`The ARC-Seal of instance ${entry.instance} must not carry an h= tag.`);
      }
      const signedByAms = entry.messageSignature?.h?.split(":").map((name) => name.trim().toLowerCase()) ?? [];
      if (signedByAms.includes("arc-seal")) {
        arcIssues.push(`The ARC-Message-Signature of instance ${entry.instance} must not sign the ARC-Seal.`);
      }
      if (entry.messageSignature?.bh) {
        const algorithm = (entry.messageSignature.a ?? "rsa-sha256").split("-")[1] ?? "sha256";
        const canonicalization = (entry.messageSignature.c ?? "relaxed/relaxed").split("/")[1] ?? "relaxed";
        const computed = hashBody(body, algorithm, canonicalization === "relaxed" ? "relaxed" : "simple");
        if (computed) entry.bodyHashMatches = computed === entry.messageSignature.bh;
        if (entry.bodyHashMatches === false) {
          arcIssues.push(`The body hash of the ARC-Message-Signature of instance ${entry.instance} does not match the message body.`);
        }
      }
      const messageSignatureHeader = arcMessageSignatureHeaders.get(entry.instance);
      if (messageSignatureHeader && entry.messageSignature) {
        const algorithm = (entry.messageSignature.a ?? "rsa-sha256").split("-")[1] ?? "sha256";
        const canonicalization = (entry.messageSignature.c ?? "relaxed/relaxed").split("/")[0] ?? "relaxed";
        const signedHeaders = (entry.messageSignature.h ?? "")
          .split(":")
          .map((name) => name.trim().toLowerCase())
          .filter((name) => name.length > 0);
        const messageHash = computeHeaderHash(
          headers.filter((candidate) => candidate !== messageSignatureHeader),
          signedHeaders,
          canonicalization === "relaxed" ? "relaxed" : "simple",
          algorithm,
          messageSignatureHeader
        );
        if (messageHash) {
          entry.messageSignatureHash = messageHash.hash;
          if (publicKey?.publicKey) {
            const result = await verifyRsaSignature(
              publicKey.publicKey,
              entry.messageSignature.a ?? "rsa-sha256",
              messageHash.input,
              entry.messageSignature.b
            );
            entry.messageSignatureValid = result.valid && entry.bodyHashMatches !== false;
            if (!result.valid) {
              entry.messageSignatureError = result.error ?? "The ARC message signature does not match the signed headers and the supplied public key.";
            } else if (entry.bodyHashMatches === false) {
              entry.messageSignatureError = "The body of the message does not match the bh= tag of the ARC message signature.";
            }
          }
        }
      }
      const set = computeArcSet(headers, entry.instance);
      if (set) {
        entry.setHeaderHash = set.hash;
        if (publicKey?.publicKey && entry.seal?.b) {
          const result = await verifyRsaSignature(
            publicKey.publicKey,
            entry.seal.a ?? "rsa-sha256",
            set.input,
            entry.seal.b
          );
          entry.signatureValid = result.valid;
          if (result.error) entry.signatureError = result.error;
        }
      }
    }
  }

  const spfRecord = input.spfRecord?.trim();
  const dmarcRecord = input.dmarcRecord?.trim();
  const spf = spfRecord ? parseSpf(spfRecord) : undefined;
  const dmarc = dmarcRecord ? parseDmarc(dmarcRecord) : undefined;

  const spfResult = authenticationResults
    .flatMap((entry) => entry.methods)
    .find((method) => method.method === "spf");
  const dkimResult = authenticationResults
    .flatMap((entry) => entry.methods)
    .find((method) => method.method === "dkim");
  const dmarcResult = authenticationResults
    .flatMap((entry) => entry.methods)
    .find((method) => method.method === "dmarc");

  const dkimDomain = resolvedSignatures.find((signature) => signature.domain)?.domain;
  const dkimAligned = aligned(dkimDomain, fromDomain, dmarc?.alignmentDkim ?? "relaxed");
  const spfDomain = spfResult?.properties["smtp.mailfrom"]
    ? extractDomain(spfResult.properties["smtp.mailfrom"])
    : undefined;
  const spfAligned = aligned(spfDomain, fromDomain, dmarc?.alignmentSpf ?? "relaxed");

  const mime = parseMimePart(raw);

  // Findings
  for (const signature of resolvedSignatures) {
    if (signature.bodyHashMatches === false) {
      findings.push(
        finding(
          "warning",
          "DKIM body hash mismatch",
          `The body of the message does not match the bh= tag of the ${signature.domain ?? "DKIM"} signature. The message was modified after it was signed.`,
          "dkimSignatures"
        )
      );
    }
    if (!signature.coversFrom) {
      findings.push(
        finding(
          "warning",
          "DKIM signature does not cover the From header",
          "The h= tag of the signature does not include From, so the signature cannot satisfy DMARC.",
          "dkimSignatures"
        )
      );
    }
    if (signature.missingSignedHeaders.length > 0) {
      findings.push(
        finding(
          "warning",
          "Signed headers are missing from the message",
          `The h= tag lists ${signature.missingSignedHeaders.join(", ")}, which are not present in the message.`,
          "dkimSignatures"
        )
      );
    }
    if (signature.foldedSignedHeaders.length > 0 && signature.headerCanonicalization === "simple") {
      findings.push(
        finding(
          "warning",
          "Folded header signed with simple canonicalization",
          `The signed header ${signature.foldedSignedHeaders.join(", ")} is folded, which is not allowed with the simple canonicalization.`,
          "dkimSignatures"
        )
      );
    }
    if (signature.algorithm === "rsa-sha1" || signature.algorithm === "dsa-sha1") {
      findings.push(
        finding("warning", "DKIM signature uses SHA-1", `${signature.algorithm} is deprecated and rejected by many receivers.`, "dkimSignatures")
      );
    }
    if (signature.signatureValid === false && publicKey?.publicKey) {
      findings.push(
        finding(
          "warning",
          "DKIM signature does not verify",
          signature.signatureError ?? "The signature does not match the signed headers and the supplied public key.",
          "dkimSignatures"
        )
      );
    }
    if (signature.signatureValid === true) {
      findings.push(
        finding("info", "DKIM signature verified", `The ${signature.domain ?? "DKIM"} signature verifies with the supplied public key.`, "dkimSignatures")
      );
    }
  }

  for (const issue of arcIssues) {
    findings.push(finding("warning", "ARC chain problem", issue, "arc"));
  }
  if (arc.length === 0) {
    findings.push(
      finding("info", "No ARC chain", "The message carries no ARC headers, so no authenticated received chain is present.", "arc")
    );
  }
  for (const entry of arc) {
    if (entry.messageSignatureValid === true) {
      findings.push(
        finding(
          "info",
          `ARC message signature of instance ${entry.instance} verified`,
          "The ARC message signature verifies with the supplied public key.",
          "arc"
        )
      );
    }
    if (entry.messageSignatureValid === false && publicKey?.publicKey) {
      findings.push(
        finding(
          "warning",
          `ARC message signature of instance ${entry.instance} does not verify`,
          entry.messageSignatureError ?? "The ARC message signature does not match the signed headers and the supplied public key.",
          "arc"
        )
      );
    }
    if (entry.signatureValid === true) {
      findings.push(
        finding("info", `ARC seal of instance ${entry.instance} verified`, "The ARC seal signature verifies with the supplied public key.", "arc")
      );
    }
    if (entry.signatureValid === false && publicKey?.publicKey) {
      findings.push(
        finding(
          "warning",
          `ARC seal of instance ${entry.instance} does not verify`,
          entry.signatureError ?? "The ARC seal signature does not match the ARC set and the supplied public key.",
          "arc"
        )
      );
    }
  }

  if (dmarcResult && fromDomain) {
    if (!dkimAligned && !spfAligned) {
      findings.push(
        finding(
          "warning",
          "DMARC alignment fails",
          `Neither the DKIM domain (${dkimDomain ?? "unknown"}) nor the SPF domain (${spfDomain ?? "unknown"}) is aligned with the From domain ${fromDomain}.`,
          "dmarc"
        )
      );
    }
  }
  if (dmarc && dmarc.policy && dmarc.policy !== "none") {
    findings.push(
      finding("info", `DMARC policy is ${dmarc.policy}`, `The published DMARC record requests the ${dmarc.policy} policy.`, "dmarc")
    );
  }

  const data = {
    from: fromHeader,
    returnPath,
    fromDomain,
    to: valueOf("to"),
    subject: valueOf("subject"),
    date: valueOf("date"),
    messageId: valueOf("message-id"),
    headerCount: headers.length,
    headers: headers.map((header) => ({ name: header.name, value: header.value.trim(), folded: header.folded })),
    receivedChain,
    authenticationResults,
    dkimSignatures: resolvedSignatures,
    arc: { sets: arc, issues: arcIssues, valid: arcIssues.length === 0 && arc.length > 0 },
    spf: {
      ...(spf ? { record: spf } : {}),
      ...(spfResult ? { result: spfResult.result, domain: spfDomain, properties: spfResult.properties } : {})
    },
    dmarc: {
      ...(dmarc ? { record: dmarc } : {}),
      ...(dmarcResult ? { result: dmarcResult.result, properties: dmarcResult.properties } : {}),
      alignment: { dkim: dkimAligned, spf: spfAligned, fromDomain: fromDomain ?? null }
    },
    publicKey: publicKey ?? null,
    mime
  };

  return {
    summary: {
      from: fromHeader,
      fromDomain,
      dkim: resolvedSignatures[0]?.domain,
      dkimBodyHashValid: resolvedSignatures[0]?.bodyHashMatches,
      dkimSignatureValid: resolvedSignatures[0]?.signatureValid,
      spf: spfResult?.result,
      dmarc: dmarcResult?.result,
      dmarcAligned: dkimAligned || spfAligned,
      arcInstances: arc.length,
      receivedHops: receivedChain.length
    },
    findings,
    data
  };
}
