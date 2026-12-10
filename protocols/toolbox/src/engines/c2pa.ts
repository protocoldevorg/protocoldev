/**
 * Inspector of the manifests of C2PA.
 *
 * The coalition for the provenance of the content publishes the manifests of
 * C2PA as a tree of boxes of JUMBF, the format that carries the JSON, the
 * CBOR, and the certificates of the standard ISO/IEC 19566-5. A manifest
 * states what an assertion of an ingredient says, it gathers the assertions
 * in a claim, and it signs the claim with a certificate.
 *
 * The engine reads the tree of the boxes, tells the manifests of the
 * ingredients from the active manifest, names every assertion, reads the
 * claim and the actions, decodes the signature of COSE with the chain of the
 * certificates that it carries, and recomputes the hash of the asset with the
 * rules that the manifest states, so that a developer sees whether the
 * content still matches the signature that it carries.
 *
 * Everything happens in the page: no file leaves the browser.
 */

import { decode } from "cbor-x";
import { X509Certificate } from "@peculiar/x509";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, finding, InspectionError, type Finding, type InspectionResult } from "./common";

export type C2paMode = "auto" | "manifest" | "asset";

export interface C2paInput {
  mode: C2paMode;
  /** The asset, or a manifest store, as Base64, as hexadecimal, or as Base64url. */
  file: string;
}

/** The names of the boxes of JUMBF that the standard of C2PA defines. */
const C2PA_BOXES: Record<string, string> = {
  c2pa: "the store of the manifests",
  c2ma: "a manifest",
  c2in: "the manifest of an ingredient",
  c2as: "the store of the assertions",
  c2cl: "the claim",
  c2cs: "the signature",
  c2vc: "the credential of the identity"
};

/** The UUID of the box of JUMBF that carries the store of the manifests. */
const C2PA_UUID = "d8fec3d61b0e483c92975828877ec481";

/** A node of the tree of the boxes of JUMBF. */
export interface JumbfNode {
  /** The four letters of the type of the box, as the standard writes them. */
  type: string;
  /** The name that the description of the box carries. */
  label: string;
  /** The type of the content, when the description carries one. */
  contentType?: string;
  /** The identifier of the content, when the description carries one. */
  identifier?: string;
  /** The size of the box, in bytes. */
  size: number;
  /** The children of the box. */
  children: JumbfNode[];
  /** The content of a box that holds data. */
  data?: Uint8Array;
}

/** Reads the description of a box of JUMBF. */
function parseDescription(content: Uint8Array): {
  uuid: string;
  label: string;
  contentType?: string;
  identifier?: string;
  length: number;
} {
  if (content.length < 17) throw new InspectionError("The description of a box of JUMBF is too short.");
  const uuid = bytesToHex(content.slice(0, 16));
  // The byte of the flags says whether the name and the identifier follow.
  const flags = content[16] ?? 0;
  let offset = 17;
  let label = "";
  if (flags & 0x02) {
    const end = content.indexOf(0, offset);
    const stop = end < 0 ? content.length : end;
    label = new TextDecoder().decode(content.slice(offset, stop));
    offset = stop + 1;
  }
  let identifier: string | undefined;
  if (flags & 0x10 && offset + 4 <= content.length) {
    const length = readUint32(content, offset);
    offset += 4;
    identifier = bytesToHex(content.slice(offset, offset + length));
    offset += length;
  }
  return { uuid, label, contentType: undefined, identifier, length: offset };
}

/** Reads a number of 32 bits, in the order of the network. */
function readUint32(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] ?? 0) * 0x1000000 +
      ((bytes[offset + 1] ?? 0) << 16) +
      ((bytes[offset + 2] ?? 0) << 8) +
      (bytes[offset + 3] ?? 0)) >>>
    0
  );
}

/** The names of the four letters of a type of box. */
function boxType(bytes: Uint8Array | number[]): string {
  let text = "";
  for (let index = 0; index < 4; index += 1) {
    const code = bytes[index] ?? 0;
    text += code >= 0x20 && code < 0x7f ? String.fromCharCode(code) : "";
  }
  return text;
}

/**
 * Reads the tree of the boxes of JUMBF.
 *
 * A box holds its size, its type, and its content. A super box holds a
 * description, then the boxes of its content.
 */
export function parseJumbf(bytes: Uint8Array): JumbfNode[] {
  const nodes: JumbfNode[] = [];
  let offset = 0;
  while (offset + 8 <= bytes.length) {
    const size = readUint32(bytes, offset);
    const type = boxType(bytes.slice(offset + 4, offset + 8));
    if (size < 8 || offset + size > bytes.length) {
      throw new InspectionError(`The box of type ${type || "?"} at the offset ${offset} declares a size of ${size} bytes, which does not fit in the file.`);
    }
    const payload = bytes.slice(offset + 8, offset + size);
    if (type === "jumb") {
      const node: JumbfNode = { type: "jumb", label: "", size, children: [] };
      if (payload.length >= 8 && boxType(payload.slice(4, 8)) === "jumd") {
        const descriptionSize = readUint32(payload, 0);
        if (descriptionSize >= 8 && descriptionSize <= payload.length) {
          const description = parseDescription(payload.slice(8, descriptionSize));
          node.label = description.label;
          node.identifier = description.identifier;
          const tag = boxType(description.uuid.slice(0, 8).match(/../gu)?.map((pair) => Number.parseInt(pair, 16)) ?? []);
          node.type = tag.length === 4 ? tag : "uuid";
          node.children = parseJumbf(payload.slice(descriptionSize));
        }
      }
      nodes.push(node);
    } else {
      nodes.push({ type, label: "", size, children: [], data: payload });
    }
    offset += size;
  }
  return nodes;
}

/** Finds the boxes of a type in a tree. */
function findNodes(nodes: JumbfNode[], type: string): JumbfNode[] {
  const found: JumbfNode[] = [];
  for (const node of nodes) {
    if (node.type === type) found.push(node);
    found.push(...findNodes(node.children, type));
  }
  return found;
}

/** Finds the first box of a type in a tree. */
function findNode(nodes: JumbfNode[], type: string): JumbfNode | undefined {
  return findNodes(nodes, type)[0];
}

/** Decodes the content of a box that holds CBOR. */
function cborValue(node: JumbfNode | undefined): unknown {
  if (!node?.data?.length) return undefined;
  try {
    return decode(node.data) as unknown;
  } catch {
    return undefined;
  }
}

/** The box of CBOR that a box of the standard holds, when there is one. */
function cborChild(node: JumbfNode | undefined): JumbfNode | undefined {
  if (!node) return undefined;
  return node.children.find((child) => child.type === "cbor") ?? (node.data ? node : undefined);
}

/** Decodes the content of a box that holds CBOR. */
function decodeCbor(node: JumbfNode | undefined): Record<string, unknown> | undefined {
  const value = cborValue(cborChild(node));
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

/** Decodes the content of a box that holds JSON. */
function decodeJson(node: JumbfNode | undefined): Record<string, unknown> | undefined {
  if (!node?.data?.length) return undefined;
  try {
    const value = JSON.parse(new TextDecoder().decode(node.data)) as unknown;
    if (value && typeof value === "object" && !Array.isArray(value)) {
      return value as Record<string, unknown>;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

/** The labels of the assertions of a store of assertions. */
function assertionLabels(node: JumbfNode | undefined): string[] {
  if (!node) return [];
  return node.children.map((child) => child.label || child.type);
}

/** The bytes of a value of CBOR that holds a byte string. */
function asBytes(value: unknown): Uint8Array | undefined {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (Array.isArray(value) && value.length === 1 && value[0] instanceof Uint8Array) return value[0];
  return undefined;
}

/** The text of a value of CBOR or of JSON. */
function asText(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  if (Array.isArray(value) && value.length > 0) {
    const first = value[0];
    if (typeof first === "string") return first;
    if (first && typeof first === "object") {
      const record = first as Record<string, unknown>;
      if (typeof record.name === "string") return record.name;
    }
  }
  if (value && typeof value === "object") {
    const record = value as Record<string, unknown>;
    if (typeof record.name === "string") return record.name;
  }
  return undefined;
}

/** The names of the algorithms of COSE that the standard of C2PA uses. */
const COSE_ALGORITHMS: Record<string, string> = {
  "-7": "ES256",
  "-8": "EdDSA",
  "-35": "ES384",
  "-36": "ES512",
  "-37": "PS256",
  "-38": "PS384",
  "-39": "PS512",
  "-257": "RS256",
  "-258": "RS384",
  "-259": "RS512"
};

/** Reads the signature of COSE of a manifest. */
function readCoseSignature(node: JumbfNode | undefined): {
  algorithm?: string;
  payloadType?: string;
  timestampTokens: number;
  certificates: Array<Record<string, unknown>>;
  signatureLength: number;
} | undefined {
  const value = cborValue(cborChild(node));
  if (!value) return undefined;
  // The content of the box is the array of COSE_Sign1: the protected header,
  // the unprotected header, the payload, and the signature. The array carries
  // the tag of CBOR that names the structure.
  const tagged = value as { value?: unknown; tag?: number };
  const array = Array.isArray(value) ? value : Array.isArray(tagged.value) ? tagged.value : undefined;
  if (!array || array.length < 4) return undefined;
  const protectedBytes = asBytes(array[0]);
  const unprotected = (array[1] ?? {}) as Record<string, unknown>;
  const signatureBytes = asBytes(array[3]);

  let algorithm: string | undefined;
  const certificates: Array<Record<string, unknown>> = [];
  if (protectedBytes?.length) {
    try {
      const header = decode(copyBytes(protectedBytes)) as Record<string, unknown>;
      const number = header["1"];
      algorithm = typeof number === "number" ? COSE_ALGORITHMS[String(number)] ?? `the algorithm ${number}` : undefined;
      // The header parameter 33 holds the chain of the certificates.
      const chain = header["33"];
      if (Array.isArray(chain)) {
        for (const entry of chain) {
          // The chain holds either the certificates themselves, or the
          // structures of COSE that carry the certificate and its issuer.
          const der = Array.isArray(entry) ? asBytes(entry[0]) : asBytes(entry);
          if (!der?.length) continue;
          const details = describeCertificate(der);
          if (details) certificates.push(details);
        }
      }
    } catch {
      algorithm = undefined;
    }
  }
  if (!algorithm && typeof unprotected.alg === "string") algorithm = unprotected.alg;

  // The time stamp of the signature lives in the unprotected header. The
  // token that it holds is a structure of CMS, which the engine leaves to the
  // reader of X.509.
  const timestamps = unprotected.sigTst as { tstTokens?: unknown[] } | undefined;
  const timestampTokens = Array.isArray(timestamps?.tstTokens) ? timestamps.tstTokens.length : 0;

  return {
    algorithm,
    payloadType: "c2pa.signed",
    timestampTokens,
    certificates,
    signatureLength: signatureBytes?.length ?? 0
  };
}

/** Copies the bytes, so that the decoder of CBOR reads them without a view. */
function copyBytes(bytes: Uint8Array): Uint8Array {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

/** Reads the parts of a certificate that a developer looks for. */
function describeCertificate(der: Uint8Array): Record<string, unknown> | undefined {
  try {
    const copy = new Uint8Array(der.byteLength);
    copy.set(der);
    const certificate = new X509Certificate(copy.buffer);
    return {
      subject: certificate.subject.replace(/\n/gu, ", "),
      issuer: certificate.issuer.replace(/\n/gu, ", "),
      serialNumber: certificate.serialNumber,
      notBefore: certificate.notBefore.toISOString(),
      notAfter: certificate.notAfter.toISOString()
    };
  } catch {
    return undefined;
  }
}

/** The places where the manifest of C2PA hides in a file. */
interface ManifestLocation {
  format: string;
  store: Uint8Array;
  /** The ranges of the file that the manifest occupies. */
  ranges: Array<{ start: number; length: number }>;
}

/**
 * Finds the store of the manifests inside a payload.
 *
 * The header that the format of the file puts before the store holds a few
 * numbers, and the length of that header differs between the versions of the
 * standard, so the engine looks for the box that opens the store.
 */
function findStore(payload: Uint8Array): Uint8Array | undefined {
  for (let index = 4; index + 4 <= payload.length; index += 1) {
    if (payload[index] !== 0x6a || payload[index + 1] !== 0x75 || payload[index + 2] !== 0x6d || payload[index + 3] !== 0x62) {
      continue;
    }
    const start = index - 4;
    const size = readUint32(payload, start);
    if (size >= 8 && start + size <= payload.length) return payload.slice(start, start + size);
  }
  return undefined;
}

/**
 * Finds the manifest of C2PA in a JPEG.
 *
 * The manifest travels in the segments of the application 11, and a manifest
 * that does not fit in one segment is split into several of them. Each
 * segment starts with the letters "JP", the number of the format of C2PA,
 * the number of the manifest, and the number of the part.
 */
function findInJpeg(bytes: Uint8Array): ManifestLocation | undefined {
  if (bytes[0] !== 0xff || bytes[1] !== 0xd8) return undefined;
  const parts: Array<{ manifest: number; part: number; payload: Uint8Array; start: number; length: number }> = [];
  let offset = 2;
  while (offset + 4 <= bytes.length) {
    if (bytes[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    const marker = bytes[offset + 1] ?? 0;
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      offset += 2;
      continue;
    }
    if (marker === 0xda || marker === 0xd9) break;
    const length = (bytes[offset + 2] ?? 0) * 256 + (bytes[offset + 3] ?? 0);
    if (length < 2) break;
    const payload = bytes.slice(offset + 4, offset + 2 + length);
    if (marker === 0xeb && payload[0] === 0x4a && payload[1] === 0x50 && payload[2] === 0x02) {
      parts.push({
        manifest: (payload[3] ?? 0) * 256 + (payload[4] ?? 0),
        part: payload[7] ?? 0,
        payload,
        start: offset,
        length: length + 2
      });
    }
    offset += 2 + length;
  }
  if (!parts.length) return undefined;

  // The parts of one manifest follow one another, and the parts of the
  // manifests of the ingredients follow them.
  const groups = new Map<number, typeof parts>();
  for (const part of parts) {
    const group = groups.get(part.manifest) ?? [];
    group.push(part);
    groups.set(part.manifest, group);
  }
  const first = [...groups.values()][0] ?? [];
  first.sort((left, right) => left.part - right.part);
  // The first part carries the header of the box of JUMBF, and the parts that
  // follow carry it again, so that every part of a file can be read on its
  // own.
  const store = new Uint8Array(
    first.reduce((total, part, index) => total + part.payload.length - (index === 0 ? 8 : 16), 0)
  );
  let cursor = 0;
  first.forEach((part, index) => {
    const start = index === 0 ? 8 : 16;
    store.set(part.payload.slice(start), cursor);
    cursor += part.payload.length - start;
  });
  return {
    format: "JPEG",
    store,
    ranges: parts.map((part) => ({ start: part.start, length: part.length }))
  };
}

/** Finds the manifest of C2PA in a PNG. */
function findInPng(bytes: Uint8Array): ManifestLocation | undefined {
  const signature = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (!signature.every((code, index) => bytes[index] === code)) return undefined;
  let offset = 8;
  while (offset + 8 <= bytes.length) {
    const length = readUint32(bytes, offset);
    const type = new TextDecoder().decode(bytes.slice(offset + 4, offset + 8));
    if (length + 12 > bytes.length) break;
    if (type === "caBX") {
      const store = findStore(bytes.slice(offset + 8, offset + 8 + length));
      if (store) return { format: "PNG", store, ranges: [{ start: offset, length: length + 12 }] };
    }
    offset += 12 + length;
  }
  return undefined;
}

/** Finds the manifest of C2PA in a file of MP4, which is a tree of boxes. */
function findInMp4(bytes: Uint8Array): ManifestLocation | undefined {
  const walk = (start: number, end: number): ManifestLocation | undefined => {
    let offset = start;
    while (offset + 8 <= end) {
      let size = readUint32(bytes, offset);
      const type = boxType(bytes.slice(offset + 4, offset + 8));
      let header = 8;
      if (size === 1) {
        // The size of 64 bits follows the type.
        size = 0;
        for (let index = 0; index < 8; index += 1) size = size * 256 + (bytes[offset + 8 + index] ?? 0);
        header = 16;
      } else if (size === 0) {
        size = end - offset;
      }
      if (size < header || offset + size > end) return undefined;
      if (type === "c2pa") {
        return {
          format: "MP4",
          store: bytes.slice(offset + header, offset + size),
          ranges: [{ start: offset, length: size }]
        };
      }
      // The boxes of the media live in the boxes "moov", "trak", "mdia",
      // "minf", and "stbl".
      if (["moov", "trak", "mdia", "minf", "stbl", "moof", "traf"].includes(type)) {
        const found = walk(offset + header, offset + size);
        if (found) return found;
      }
      offset += size;
    }
    return undefined;
  };
  return walk(0, bytes.length);
}

/** Finds the manifest of C2PA in a file of any of the formats. */
export function findManifest(bytes: Uint8Array): ManifestLocation | undefined {
  return findInJpeg(bytes) ?? findInPng(bytes) ?? findInMp4(bytes);
}

/** Computes the hash of the asset, with the ranges that the manifest excludes. */
export function hashAsset(bytes: Uint8Array, ranges: Array<{ start: number; length: number }>): Uint8Array {
  const parts: Uint8Array[] = [];
  let cursor = 0;
  for (const range of [...ranges].sort((left, right) => left.start - right.start)) {
    if (range.start > cursor) parts.push(bytes.slice(cursor, range.start));
    cursor = Math.max(cursor, range.start + range.length);
  }
  if (cursor < bytes.length) parts.push(bytes.slice(cursor));
  const whole = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    whole.set(part, offset);
    offset += part.length;
  }
  return sha256(whole);
}

/** Reads the bytes of a payload, whether it is hexadecimal or Base64. */
function decodeBinary(raw: string): Uint8Array {
  const compact = raw.replace(/\s+/gu, "");
  if (/^(?:[0-9a-f]{2})+$/iu.test(compact)) {
    const bytes = new Uint8Array(compact.length / 2);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = Number.parseInt(compact.slice(index * 2, index * 2 + 2), 16);
    }
    return bytes;
  }
  const normalized = compact.replace(/-/gu, "+").replace(/_/gu, "/");
  try {
    const binary = atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  } catch {
    throw new InspectionError("The payload is neither hexadecimal nor Base64.");
  }
}

/** Reads a manifest of C2PA. */
export function inspectC2pa(input: C2paInput): InspectionResult {
  const raw = (input.file ?? "").trim();
  if (!raw) throw new InspectionError("Choose an image, a video, or a manifest of C2PA.");
  const bytes = decodeBinary(raw);
  if (!bytes.length) throw new InspectionError("The payload holds no file.");

  const findings: Finding[] = [];
  const location = findManifest(bytes);
  const store = location?.store;
  if (!store?.length || !location) {
    // The payload may be the store of the manifests by itself.
    if (bytes.length < 8 || boxType(bytes.slice(4, 8)) !== "jumb") {
      throw new InspectionError("The file carries no manifest of C2PA.");
    }
    return readManifestStore(
      bytes,
      { format: "the store of the manifests", store: bytes, ranges: [] },
      bytes,
      findings
    );
  }
  return readManifestStore(store, location, bytes, findings);
}

/** Reads a store of the manifests of C2PA. */
function readManifestStore(
  store: Uint8Array,
  location: ManifestLocation,
  asset: Uint8Array,
  findings: Finding[]
): InspectionResult {
  const tree = parseJumbf(store);
  const manifests = findNodes(tree, "c2ma");
  const active = manifests[0];
  const assertionStore = findNode(tree, "c2as");
  // The ingredients of the content travel as assertions of the manifest, and
  // the older version of the standard gave them a box of their own.
  const ingredients = [
    ...findNodes(tree, "c2in"),
    ...(assertionStore?.children.filter((child) => child.label.startsWith("c2pa.ingredient")) ?? [])
  ];
  const claimNode = findNode(tree, "c2cl");
  const signatureNode = findNode(tree, "c2cs");

  const claim = decodeCbor(claimNode);
  const signature = readCoseSignature(signatureNode);

  // The assertion of the hash of the asset.
  const hashAssertion = assertionStore?.children.find((child) => child.label === "c2pa.hash.data");
  const hashData = decodeCbor(hashAssertion);
  const exclusions = Array.isArray(hashData?.exclusions)
    ? (hashData?.exclusions as Array<{ start?: number; length?: number }>)
        .filter((entry) => typeof entry.start === "number" && typeof entry.length === "number")
        .map((entry) => ({ start: entry.start as number, length: entry.length as number }))
    : [];

  const computed = exclusions.length ? hashAsset(asset, exclusions) : undefined;
  const declared = asBytes(hashData?.hash);

  const actions = decodeCbor(assertionStore?.children.find((child) => child.label === "c2pa.actions"));
  const creativeWork = decodeJson(assertionStore?.children.find((child) => child.label.includes("CreativeWork")));

  const certificateChain = signature?.certificates ?? [];
  const now = Date.now();
  for (const certificate of certificateChain) {
    const notAfter = typeof certificate.notAfter === "string" ? Date.parse(certificate.notAfter) : Number.NaN;
    if (Number.isFinite(notAfter) && notAfter < now) {
      findings.push(
        finding(
          "warning",
          "A certificate of the chain has expired",
          `The certificate of "${certificate.subject}" expired on ${certificate.notAfter}.`
        )
      );
    }
  }

  if (!active) {
    findings.push(
      finding("warning", "The store holds no active manifest", "The file carries a store of the manifests, but no manifest of its own.")
    );
  }
  if (!signatureNode) {
    findings.push(finding("warning", "The manifest is not signed", "The store holds no signature of COSE."));
  }
  if (computed && declared) {
    const same = bytesToHex(computed) === bytesToHex(declared);
    findings.push(
      same
        ? finding(
            "ok",
            "The hash of the asset matches the manifest",
            `The SHA-256 of the file, with the ${exclusions.length} range(s) that the manifest excludes, is the hash that the assertion declares.`
          )
        : finding(
            "error",
            "The hash of the asset does not match the manifest",
            `The file computes to ${bytesToHex(computed)}, and the assertion declares ${bytesToHex(declared)}. The content changed after the signature, or the file was rebuilt.`
          )
    );
  } else if (hashAssertion && !declared) {
    findings.push(
      finding("info", "The assertion of the hash carries no digest", "The assertion names the ranges to exclude, but it carries no hash to compare them with.")
    );
  }

  findings.push(
    finding(
      "ok",
      "The manifest was read",
      `The file carries ${manifests.length} manifest(s) and ${ingredients.length} ingredient(s), with ${assertionLabels(assertionStore).length} assertion(s).`
    )
  );

  const summary = {
    format: location.format,
    activeManifest: active?.label || "none",
    manifests: manifests.length,
    ingredients: ingredients.length,
    assertions: assertionLabels(assertionStore).length,
    signed: Boolean(signatureNode),
    signatureAlgorithm: signature?.algorithm ?? "none",
    signatureLength: signature?.signatureLength ?? 0,
    timestampTokens: signature?.timestampTokens ?? 0,
    payloadType: signature?.payloadType ?? "none",
    certificates: certificateChain.length,
    claimGenerator: (claim?.claim_generator as string) ?? "none",
    instanceId: (claim?.instanceID as string) ?? "none",
    assetHashVerified: computed && declared ? bytesToHex(computed) === bytesToHex(declared) : undefined
  };

  const data = {
    tree: tree.map((node) => describeNode(node)),
    claim: claim ?? null,
    actions: actions ?? null,
    creativeWork: creativeWork ?? null,
    hash: hashData
      ? {
          name: asText(hashData.name) ?? null,
          algorithm: (hashData.alg as string) ?? null,
          digest: declared ? bytesToHex(declared) : null,
          exclusions
        }
      : null,
    signature: signature
      ? {
          algorithm: signature.algorithm ?? null,
          payloadType: signature.payloadType ?? null,
          timestampTokens: signature.timestampTokens,
          signatureLength: signature.signatureLength,
          certificates: certificateChain
        }
      : null,
    c2paUuid: C2PA_UUID
  };

  return { summary, findings, data };
}

/** Describes a node of the tree of the boxes, for the result. */
function describeNode(node: JumbfNode): Record<string, unknown> {
  return {
    type: node.type,
    name: C2PA_BOXES[node.type] ?? (node.type === "jumb" ? "a box of JUMBF" : node.type),
    label: node.label || undefined,
    identifier: node.identifier,
    size: node.size,
    children: node.children.map((child) => describeNode(child))
  };
}
