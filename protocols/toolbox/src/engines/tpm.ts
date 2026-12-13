/**
 * Inspector of the structures of TPM 2.0.
 *
 * A trusted platform module answers with structures that carry little text and
 * much meaning: the public area of a key, the attestation that signs the state
 * of the machine, the values of the platform configuration registers. Every one
 * of them is a sequence of numbers whose order the specification fixes, so the
 * only way to read them is to follow the specification byte by byte.
 *
 * The engine reads the structures of the Trusted Computing Group's
 * specification (the revision 1.59 of the "Architecture" and of the
 * "Structures" parts), and it accepts either the structure itself or the
 * whole answer of a command, with its header and its area of authorization.
 */

import { bytesToHex, finding, InspectionError, type Finding, type InspectionResult } from "./common";

export type TpmMode = "public" | "attest" | "pcr";

export interface TpmInput {
  mode: TpmMode;
  /** The structure, as hexadecimal or as Base64. */
  payload: string;
}

// ---------------------------------------------------------------------------
// The constants of the specification
// ---------------------------------------------------------------------------

/** The algorithms of TPM 2.0 (the table "TPM_ALG_ID" of the specification). */
export const TPM_ALGORITHMS: Record<number, string> = {
  0x0000: "TPM_ALG_ERROR",
  0x0001: "TPM_ALG_RSA",
  0x0004: "TPM_ALG_SHA1",
  0x0005: "TPM_ALG_HMAC",
  0x0006: "TPM_ALG_AES",
  0x0007: "TPM_ALG_MGF1",
  0x0008: "TPM_ALG_KEYEDHASH",
  0x000a: "TPM_ALG_XOR",
  0x000b: "TPM_ALG_SHA256",
  0x000c: "TPM_ALG_SHA384",
  0x000d: "TPM_ALG_SHA512",
  0x0010: "TPM_ALG_NULL",
  0x0012: "TPM_ALG_SM3_256",
  0x0013: "TPM_ALG_SM4",
  0x0014: "TPM_ALG_RSASSA",
  0x0015: "TPM_ALG_RSAES",
  0x0016: "TPM_ALG_RSAPSS",
  0x0017: "TPM_ALG_OAEP",
  0x0018: "TPM_ALG_ECDSA",
  0x0019: "TPM_ALG_ECDH",
  0x001a: "TPM_ALG_ECDAA",
  0x001b: "TPM_ALG_SM2",
  0x001c: "TPM_ALG_ECSCHNORR",
  0x001d: "TPM_ALG_ECMQV",
  0x0020: "TPM_ALG_KDF1_SP800_56A",
  0x0021: "TPM_ALG_KDF2",
  0x0022: "TPM_ALG_KDF1_SP800_108",
  0x0023: "TPM_ALG_ECC",
  0x0025: "TPM_ALG_SYMCIPHER",
  0x0026: "TPM_ALG_CAMELLIA",
  0x0027: "TPM_ALG_SHA3_256",
  0x0028: "TPM_ALG_SHA3_384",
  0x0029: "TPM_ALG_SHA3_512",
  0x003f: "TPM_ALG_CMAC",
  0x0040: "TPM_ALG_CTR",
  0x0041: "TPM_ALG_OFB",
  0x0042: "TPM_ALG_CBC",
  0x0043: "TPM_ALG_CFB",
  0x0044: "TPM_ALG_ECB"
};

/** The attributes of an object (the table "TPM_EO" of the specification). */
export const TPM_OBJECT_ATTRIBUTES: Array<[number, string]> = [
  [0x00000002, "fixedTPM"],
  [0x00000010, "fixedParent"],
  [0x00000020, "sensitiveDataOrigin"],
  [0x00000040, "userWithAuth"],
  [0x00000080, "adminWithPolicy"],
  [0x00000400, "noDA"],
  [0x00000800, "encryptedDuplication"],
  [0x00010000, "restricted"],
  [0x00020000, "decrypt"],
  [0x00040000, "sign"],
  [0x00080000, "x509sign"]
];

/** The curves of ECC (the table "TPM_ECC_CURVE" of the specification). */
export const TPM_ECC_CURVES: Record<number, string> = {
  0x0000: "TPM_ECC_NONE",
  0x0001: "TPM_ECC_NIST_P192",
  0x0002: "TPM_ECC_NIST_P224",
  0x0003: "TPM_ECC_NIST_P256",
  0x0004: "TPM_ECC_NIST_P384",
  0x0005: "TPM_ECC_NIST_P521",
  0x0010: "TPM_ECC_BN_P256",
  0x0012: "TPM_ECC_BN_P638",
  0x0020: "TPM_ECC_SM2_P256"
};

/** The kinds of attestation (the table "TPMI_ST_ATTEST" of the specification). */
export const TPM_ATTESTATION_TYPES: Record<number, string> = {
  0x8017: "TPM_ST_ATTEST_CERTIFY",
  0x8018: "TPM_ST_ATTEST_QUOTE",
  0x801a: "TPM_ST_ATTEST_CREATION",
  0x8019: "TPM_ST_ATTEST_SESSION_AUDIT",
  0x801b: "TPM_ST_ATTEST_NV",
  0x801c: "TPM_ST_ATTEST_COMMAND_AUDIT",
  0x801d: "TPM_ST_ATTEST_TIME",
  0x801e: "TPM_ST_ATTEST_CREATION"
};

/** The tags of the tickets (the table "TPMI_ST_CREATION" of the specification). */
export const TPM_TICKET_TAGS: Record<number, string> = {
  0x8021: "TPM_ST_CREATION",
  0x8022: "TPM_ST_VERIFIED"
};

/** The magic number that opens every attestation. */
export const TPM_GENERATED_VALUE = 0xff544347;

/** The tags of the commands and of the answers. */
export const TPM_ST_NO_SESSIONS = 0x8001;
export const TPM_ST_SESSIONS = 0x8002;

// ---------------------------------------------------------------------------
// The reading of the primitives
// ---------------------------------------------------------------------------

export interface TpmReader {
  bytes: Uint8Array;
  offset: number;
}

export function createReader(bytes: Uint8Array, offset = 0): TpmReader {
  return { bytes, offset };
}

function require(reader: TpmReader, count: number, what: string): void {
  if (reader.offset + count > reader.bytes.length) {
    throw new InspectionError(
      `The structure ends too early: ${what} needs ${count} bytes at the offset ${reader.offset}, and only ${reader.bytes.length - reader.offset} remain.`
    );
  }
}

export function readUint8(reader: TpmReader): number {
  require(reader, 1, "a byte");
  return reader.bytes[reader.offset++];
}

export function readUint16(reader: TpmReader): number {
  require(reader, 2, "a number of two bytes");
  const value = (reader.bytes[reader.offset] << 8) | reader.bytes[reader.offset + 1];
  reader.offset += 2;
  return value;
}

export function readUint32(reader: TpmReader): number {
  require(reader, 4, "a number of four bytes");
  const value =
    reader.bytes[reader.offset] * 0x1000000 +
    ((reader.bytes[reader.offset + 1] << 16) |
      (reader.bytes[reader.offset + 2] << 8) |
      reader.bytes[reader.offset + 3]);
  reader.offset += 4;
  return value;
}

export function readUint64(reader: TpmReader): string {
  require(reader, 8, "a number of eight bytes");
  // The counters of TPM 2.0 do not fit in a number of JavaScript, so they
  // travel as text.
  const value = reader.bytes
    .slice(reader.offset, reader.offset + 8)
    .reduce((total, byte) => total * 256n + BigInt(byte), 0n);
  reader.offset += 8;
  return value.toString();
}

/** A TPM2B: a size of two bytes, then the bytes themselves. */
export function readTpm2b(reader: TpmReader, what = "a buffer"): Uint8Array {
  const size = readUint16(reader);
  require(reader, size, what);
  const value = reader.bytes.slice(reader.offset, reader.offset + size);
  reader.offset += size;
  return value;
}

/** A TPM2B_NAME: a size, then the algorithm of the name, then its digest. The
 * length of the digest follows from the algorithm. */
export function readName(reader: TpmReader): { algorithm: number; algorithmName: string; digest: Uint8Array } {
  const content = readTpm2b(reader, "the name");
  if (content.length < 2) {
    throw new InspectionError("The name of an object is too short: it needs its algorithm and its digest.");
  }
  const algorithm = (content[0] << 8) | content[1];
  return { algorithm, algorithmName: algorithmName(algorithm), digest: content.slice(2) };
}

export function algorithmName(algorithm: number): string {
  return TPM_ALGORITHMS[algorithm] ?? `TPM_ALG_0x${algorithm.toString(16).padStart(4, "0")}`;
}

// ---------------------------------------------------------------------------
// The public area of a key
// ---------------------------------------------------------------------------

export interface TpmPublicArea {
  /** The type of the object: RSA, ECC, a keyed hash, or a symmetric cipher. */
  type: number;
  typeName: string;
  /** The algorithm of the name of the object. */
  nameAlgorithm: number;
  nameAlgorithmName: string;
  /** The attributes of the object. */
  attributes: number;
  attributeNames: string[];
  /** The policy of the authorization of the object. */
  authPolicy: Uint8Array;
  /** The symmetric algorithm, when the object is a storage key. */
  symmetric?: { algorithm: number; algorithmName: string; keyBits?: number; mode?: number; modeName?: string };
  /** The scheme of the signature, when the object signs. */
  scheme?: { algorithm: number; algorithmName: string; hash?: number; hashName?: string };
  /** The number of the bits of the key. */
  keyBits?: number;
  /** The exponent of an RSA key. Zero means the default, 65537. */
  exponent?: number;
  /** The curve of an ECC key. */
  curve?: number;
  curveName?: string;
  /** The function of the derivation of a key of an ECC key. */
  kdf?: { algorithm: number; algorithmName: string; hash?: number; hashName?: string };
  /** The unique value of the object: the modulus of RSA, the point of ECC. */
  unique: Uint8Array;
  /** The coordinates of the point of an ECC key. */
  uniqueX?: Uint8Array;
  uniqueY?: Uint8Array;
}

const SYMMETRIC_WITH_MODE = new Set([0x0006, 0x0013, 0x0026]);
const SCHEME_WITH_HASH = new Set([0x0014, 0x0016, 0x0018, 0x001a, 0x001b, 0x001c, 0x001d]);
const SCHEME_OAEP = 0x0017;
const KDF_WITH_HASH = 0x0007;

function readSymmetric(reader: TpmReader): NonNullable<TpmPublicArea["symmetric"]> {
  const algorithm = readUint16(reader);
  const result: NonNullable<TpmPublicArea["symmetric"]> = {
    algorithm,
    algorithmName: algorithmName(algorithm)
  };
  if (algorithm === 0x0010) return result;
  result.keyBits = readUint16(reader);
  if (SYMMETRIC_WITH_MODE.has(algorithm)) {
    result.mode = readUint16(reader);
    result.modeName = algorithmName(result.mode);
  }
  return result;
}

function readScheme(reader: TpmReader): NonNullable<TpmPublicArea["scheme"]> {
  const algorithm = readUint16(reader);
  const result: NonNullable<TpmPublicArea["scheme"]> = {
    algorithm,
    algorithmName: algorithmName(algorithm)
  };
  if (algorithm === 0x0010) return result;
  if (SCHEME_WITH_HASH.has(algorithm)) {
    result.hash = readUint16(reader);
    result.hashName = algorithmName(result.hash);
  } else if (algorithm === SCHEME_OAEP) {
    result.hash = readUint16(reader);
    result.hashName = algorithmName(result.hash);
    readTpm2b(reader, "the label of OAEP");
  }
  return result;
}

/** Reads a TPMT_PUBLIC: the public area of an object. */
export function parsePublicArea(bytes: Uint8Array): TpmPublicArea {
  const reader = createReader(bytes);
  const type = readUint16(reader);
  const nameAlgorithm = readUint16(reader);
  const attributes = readUint32(reader);
  const authPolicy = readTpm2b(reader, "the policy of the authorization");
  const area: TpmPublicArea = {
    type,
    typeName: algorithmName(type),
    nameAlgorithm,
    nameAlgorithmName: algorithmName(nameAlgorithm),
    attributes,
    attributeNames: TPM_OBJECT_ATTRIBUTES.filter(([bit]) => (attributes & bit) !== 0).map(([, name]) => name),
    authPolicy,
    unique: new Uint8Array(0)
  };
  if (type === 0x0001) {
    // TPMS_RSA_PARMS
    area.symmetric = readSymmetric(reader);
    area.scheme = readScheme(reader);
    area.keyBits = readUint16(reader);
    area.exponent = readUint32(reader);
    area.unique = readTpm2b(reader, "the modulus of the key");
  } else if (type === 0x0023) {
    // TPMS_ECC_PARMS
    area.symmetric = readSymmetric(reader);
    area.scheme = readScheme(reader);
    area.curve = readUint16(reader);
    area.curveName = TPM_ECC_CURVES[area.curve] ?? `TPM_ECC_0x${area.curve.toString(16).padStart(4, "0")}`;
    const kdfAlgorithm = readUint16(reader);
    area.kdf = { algorithm: kdfAlgorithm, algorithmName: algorithmName(kdfAlgorithm) };
    if (kdfAlgorithm === KDF_WITH_HASH) {
      const hash = readUint16(reader);
      area.kdf.hash = hash;
      area.kdf.hashName = algorithmName(hash);
    }
    area.uniqueX = readTpm2b(reader, "the first coordinate of the point");
    area.uniqueY = readTpm2b(reader, "the second coordinate of the point");
    area.unique = new Uint8Array(0);
  } else if (type === 0x0008) {
    // TPMS_KEYEDHASH_PARMS
    area.scheme = readScheme(reader);
    area.unique = readTpm2b(reader, "the unique value of the object");
  } else if (type === 0x0025) {
    // TPMS_SYMCIPHER_PARMS
    area.symmetric = readSymmetric(reader);
    area.unique = readTpm2b(reader, "the unique value of the object");
  } else {
    throw new InspectionError(`The type of the object 0x${type.toString(16)} is not known.`);
  }
  return area;
}

// ---------------------------------------------------------------------------
// The attestation
// ---------------------------------------------------------------------------

export interface TpmAttestation {
  /** The magic number that opens every attestation. */
  magic: number;
  /** The kind of attestation. */
  type: number;
  typeName: string;
  /** The name of the key that signed the attestation. */
  qualifiedSigner: { algorithm: number; algorithmName: string; digest: Uint8Array };
  /** The data that the caller added to the attestation. */
  extraData: Uint8Array;
  /** The clock of the chip. */
  clock: {
    /** The time of the clock, in milliseconds since the chip was made. */
    time: string;
    /** The number of times that the chip was reset. */
    resetCount: string;
    /** The number of times that the chip was restarted. */
    restartCount: string;
    /** The bit field of the state of the clock. */
    safe: number;
  };
  /** The version of the firmware of the chip. */
  firmwareVersion: string;
  /** The registers that the quote covers, when the attestation is a quote. */
  pcrSelection?: TpmPcrSelection[];
  /** The digest of the PCR, when the attestation is a quote. */
  pcrDigest?: Uint8Array;
  /** The name and the qualified name, when the attestation certifies a key. */
  certifiedName?: { algorithm: number; algorithmName: string; digest: Uint8Array };
  certifiedQualifiedName?: { algorithm: number; algorithmName: string; digest: Uint8Array };
  /** The name and the digest of the creation, when the attestation is a creation. */
  createdName?: { algorithm: number; algorithmName: string; digest: Uint8Array };
  creationHash?: Uint8Array;
  creationTicket?: TpmTicket;
}

export interface TpmTicket {
  tag: number;
  tagName: string;
  hierarchy: number;
  digest: Uint8Array;
}

/** Reads a TPMT_TK_CREATION or a TPMT_TK_VERIFIED: the tag, the hierarchy, and the digest. */
export function parseTicket(bytes: Uint8Array): TpmTicket {
  const reader = createReader(bytes);
  const tag = readUint16(reader);
  const hierarchy = readUint32(reader);
  const digest = readTpm2b(reader, "the digest of the ticket");
  return {
    tag,
    tagName: TPM_TICKET_TAGS[tag] ?? `TPM_ST_0x${tag.toString(16).padStart(4, "0")}`,
    hierarchy,
    digest
  };
}

/** Reads a TPMS_ATTEST: the attestation of a quote, of a certification, or of a creation. */
export function parseAttestation(bytes: Uint8Array): TpmAttestation {
  const reader = createReader(bytes);
  const magic = readUint32(reader);
  if (magic !== TPM_GENERATED_VALUE) {
    throw new InspectionError(
      `The attestation does not begin with the magic number 0xff544347: it begins with 0x${magic.toString(16).padStart(8, "0")}.`
    );
  }
  const type = readUint16(reader);
  const qualifiedSigner = readName(reader);
  const extraData = readTpm2b(reader, "the extra data of the attestation");
  const clock = {
    time: readUint64(reader),
    resetCount: String(readUint32(reader)),
    restartCount: String(readUint32(reader)),
    safe: readUint8(reader)
  };
  const firmwareVersion = readUint64(reader);
  const attestation: TpmAttestation = {
    magic,
    type,
    typeName: TPM_ATTESTATION_TYPES[type] ?? `TPM_ST_ATTEST_0x${type.toString(16).padStart(4, "0")}`,
    qualifiedSigner,
    extraData,
    clock,
    firmwareVersion
  };
  if (type === 0x8018) {
    // TPMS_QUOTE_INFO: the selection of the registers, then their digest.
    attestation.pcrSelection = parsePcrSelection(reader.bytes.slice(reader.offset));
    reader.offset += pcrSelectionLength(attestation.pcrSelection);
    attestation.pcrDigest = readTpm2b(reader, "the digest of the PCR");
  } else if (type === 0x8017) {
    // TPMS_CERTIFY_INFO
    attestation.certifiedName = readName(reader);
    attestation.certifiedQualifiedName = readName(reader);
  } else if (type === 0x801e || type === 0x801a) {
    // TPMS_CREATION_INFO
    attestation.createdName = readName(reader);
    attestation.creationHash = readTpm2b(reader, "the digest of the creation");
    const tag = readUint16(reader);
    const hierarchy = readUint32(reader);
    const digest = readTpm2b(reader, "the digest of the ticket");
    attestation.creationTicket = {
      tag,
      tagName: TPM_TICKET_TAGS[tag] ?? `TPM_ST_0x${tag.toString(16).padStart(4, "0")}`,
      hierarchy,
      digest
    };
  }
  return attestation;
}

// ---------------------------------------------------------------------------
// The platform configuration registers
// ---------------------------------------------------------------------------

export interface TpmPcrSelection {
  algorithm: number;
  algorithmName: string;
  /** The number of the registers that the selection names. */
  size: number;
  /** The registers that the selection names. */
  pcrs: number[];
}

export interface TpmPcrValues {
  /** The number of times that the registers changed. */
  updateCounter: number;
  /** The selection of the registers that the chip read. */
  selection: TpmPcrSelection[];
  /** The value of every register that the chip read. */
  values: Array<{ algorithm: number; algorithmName: string; digest: Uint8Array }>;
  /** The number of the register that every value belongs to. */
  registers?: number[];
}

/** Reads a TPML_PCR_SELECTION: the selections of the registers. */
export function parsePcrSelection(bytes: Uint8Array): TpmPcrSelection[] {
  const reader = createReader(bytes);
  const count = readUint32(reader);
  const selections: TpmPcrSelection[] = [];
  for (let index = 0; index < count; index += 1) {
    const algorithm = readUint16(reader);
    const size = readUint8(reader);
    require(reader, size, "the bitmap of a selection");
    const bitmap = reader.bytes.slice(reader.offset, reader.offset + size);
    reader.offset += size;
    const pcrs: number[] = [];
    bitmap.forEach((byte, byteIndex) => {
      for (let bit = 0; bit < 8; bit += 1) {
        if ((byte & (1 << bit)) !== 0) pcrs.push(byteIndex * 8 + bit);
      }
    });
    selections.push({
      algorithm,
      algorithmName: algorithmName(algorithm),
      size,
      pcrs
    });
  }
  return selections;
}

/** Reads the answer of TPM2_PCR_Read: the counter, the selection, and the values. */
export function parsePcrValues(bytes: Uint8Array): TpmPcrValues {
  const reader = createReader(bytes);
  const updateCounter = readUint32(reader);
  const selection = parsePcrSelection(bytes.slice(reader.offset));
  reader.offset = bytes.length;
  // The values of the registers follow the selection.
  const selectionReader = createReader(bytes);
  readUint32(selectionReader);
  const selectionLength = pcrSelectionLength(selection);
  selectionReader.offset += selectionLength;
  const count = readUint32(selectionReader);
  // Every value follows the register that the selection names, and it shares
  // the algorithm of the hash of the selection.
  const registers = selection.flatMap((item) =>
    item.pcrs.map((pcr) => ({ pcr, algorithm: item.algorithm }))
  );
  const values: TpmPcrValues["values"] = [];
  for (let index = 0; index < count; index += 1) {
    const digest = readTpm2b(selectionReader, "the value of a register");
    const algorithm = registers[index]?.algorithm ?? 0;
    values.push({ algorithm, algorithmName: algorithmName(algorithm), digest });
  }
  return { updateCounter, selection, values };
}

/** The number of bytes that a selection of registers takes. */
function pcrSelectionLength(selection: TpmPcrSelection[]): number {
  let length = 4;
  for (const item of selection) length += 3 + item.size;
  return length;
}

// ---------------------------------------------------------------------------
// The answers of the commands
// ---------------------------------------------------------------------------

export interface TpmAnswer {
  tag: number;
  tagName: string;
  size: number;
  responseCode: number;
  responseCodeName: string;
  /** The parameters of the answer, without the area of authorization. */
  parameters: Uint8Array;
}

/** The response codes of TPM 2.0 that the reader names. */
export const TPM_RESPONSE_CODES: Record<number, string> = {
  0x000: "TPM_RC_SUCCESS",
  0x01e: "TPM_RC_BAD_TAG",
  0x100: "TPM_RC_INITIALIZE",
  0x101: "TPM_RC_FAILURE",
  0x103: "TPM_RC_SEQUENCE",
  0x10b: "TPM_RC_PRIVATE",
  0x119: "TPM_RC_HMAC",
  0x120: "TPM_RC_DISABLED",
  0x121: "TPM_RC_EXCLUSIVE",
  0x124: "TPM_RC_AUTH_TYPE",
  0x125: "TPM_RC_AUTH_MISSING",
  0x126: "TPM_RC_POLICY",
  0x127: "TPM_RC_PCR",
  0x142: "TPM_RC_COMMAND_SIZE",
  0x143: "TPM_RC_COMMAND_CODE",
  0x144: "TPM_RC_AUTHSIZE",
  0x145: "TPM_RC_AUTH_CONTEXT",
  0x150: "TPM_RC_BAD_CONTEXT",
  0x155: "TPM_RC_SENSITIVE",
  0x901: "TPM_RC_CONTEXT_GAP",
  0x902: "TPM_RC_OBJECT_MEMORY",
  0x903: "TPM_RC_SESSION_MEMORY",
  0x904: "TPM_RC_MEMORY",
  0x907: "TPM_RC_LOCALITY",
  0x908: "TPM_RC_YIELDED",
  0x909: "TPM_RC_CANCELED",
  0x920: "TPM_RC_NV_RATE",
  0x921: "TPM_RC_LOCKOUT",
  0x922: "TPM_RC_RETRY",
  0x923: "TPM_RC_NV_UNAVAILABLE"
};

/** Reads the header of an answer of a command. */
export function parseAnswer(bytes: Uint8Array): TpmAnswer {
  if (bytes.length < 10) {
    throw new InspectionError("The answer of a command needs at least ten bytes: its tag, its size, and its code.");
  }
  const reader = createReader(bytes);
  const tag = readUint16(reader);
  const size = readUint32(reader);
  const responseCode = readUint32(reader);
  const parameters = bytes.slice(reader.offset);
  return {
    tag,
    tagName: tag === TPM_ST_SESSIONS ? "TPM_ST_SESSIONS" : tag === TPM_ST_NO_SESSIONS ? "TPM_ST_NO_SESSIONS" : `TPM_ST_0x${tag.toString(16).padStart(4, "0")}`,
    size,
    responseCode,
    responseCodeName: TPM_RESPONSE_CODES[responseCode] ?? `TPM_RC_0x${responseCode.toString(16).padStart(8, "0")}`,
    parameters
  };
}

/** The offset of the parameters of an answer: after the handles of the answer
 * and the field of the size of the parameters, when the answer carries
 * sessions. */
function parametersOffset(answer: TpmAnswer, handles: number): number {
  const offset = handles * 4;
  if (answer.tag !== TPM_ST_SESSIONS) return offset;
  if (answer.parameters.length < offset + 4) return offset;
  return offset + 4;
}

// ---------------------------------------------------------------------------
// The reading of the payloads
// ---------------------------------------------------------------------------

/** Reads a payload that holds hexadecimal or Base64. */
export function readPayload(payload: string): Uint8Array {
  const text = (payload ?? "").trim();
  if (!text) throw new InspectionError("The payload is empty.");
  const compact = text.replace(/\s+/g, "");
  if (/^[0-9a-fA-F]+$/.test(compact) && compact.length % 2 === 0) {
    const bytes = new Uint8Array(compact.length / 2);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = Number.parseInt(compact.slice(index * 2, index * 2 + 2), 16);
    }
    return bytes;
  }
  const binary = atob(compact.replace(/-/g, "+").replace(/_/g, "/"));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

function startsWith(bytes: Uint8Array, prefix: number[]): boolean {
  if (bytes.length < prefix.length) return false;
  return prefix.every((value, index) => bytes[index] === value);
}

/** The types of the objects that the reader knows. */
function isPublicType(type: number): boolean {
  return type === 0x0001 || type === 0x0008 || type === 0x0023 || type === 0x0025;
}

/** The algorithms of the hashes that the reader knows. */
function isHashAlgorithm(algorithm: number): boolean {
  return algorithm === 0x0004 || algorithm === 0x000b || algorithm === 0x000c || algorithm === 0x000d || algorithm === 0x0012;
}

function looksLikeAnswer(bytes: Uint8Array): boolean {
  if (bytes.length < 10) return false;
  const tag = (bytes[0] << 8) | bytes[1];
  return tag === TPM_ST_NO_SESSIONS || tag === TPM_ST_SESSIONS;
}

function inspectPublic(payload: string): InspectionResult {
  const bytes = readPayload(payload);
  const findings: Finding[] = [];
  let area: TpmPublicArea;
  let answer: TpmAnswer | null = null;
  if (looksLikeAnswer(bytes)) {
    answer = parseAnswer(bytes);
    if (answer.responseCode !== 0) {
      findings.push(finding("error", "The command failed", `The answer carries the code ${answer.responseCodeName}.`));
      return { summary: { mode: "Public area", responseCode: answer.responseCodeName }, findings };
    }
    // The answer of a command that reads or creates a key holds its handle.
    const reader = createReader(answer.parameters, parametersOffset(answer, 1));
    const content = readTpm2b(reader, "the public area");
    area = parsePublicArea(content);
  } else if (isPublicType(bytes[0] * 256 + bytes[1]) && isHashAlgorithm(bytes[2] * 256 + bytes[3])) {
    // The payload is the public area itself.
    area = parsePublicArea(bytes);
  } else {
    // The payload is a TPM2B_PUBLIC: a size, then the public area.
    const reader = createReader(bytes);
    area = parsePublicArea(readTpm2b(reader, "the public area"));
  }

  if (area.type !== 0x0001 && area.type !== 0x0023 && area.type !== 0x0008 && area.type !== 0x0025) {
    findings.push(finding("warning", "The type of the object is unknown", `The type is ${area.typeName}.`));
  }
  if (area.nameAlgorithm !== 0x000b && area.nameAlgorithm !== 0x000c && area.nameAlgorithm !== 0x000d) {
    findings.push(
      finding(
        "warning",
        "The name of the object does not use a hash of the second generation",
        `The name uses ${area.nameAlgorithmName}.`
      )
    );
  }
  if (!area.attributeNames.includes("fixedTPM")) {
    findings.push(
      finding(
        "info",
        "The object is not bound to the chip",
        "The attribute fixedTPM is clear, so the object may live outside the chip."
      )
    );
  }
  if (!area.attributeNames.includes("fixedParent")) {
    findings.push(
      finding(
        "info",
        "The parent of the object is not fixed",
        "The attribute fixedParent is clear, so the object may be duplicated under another parent."
      )
    );
  }
  if (area.attributeNames.includes("restricted") && area.attributeNames.includes("sign")) {
    findings.push(
      finding(
        "ok",
        "The key is a restricted signing key",
        "It can only sign the attestations of the chip."
      )
    );
  }
  if (area.attributeNames.includes("restricted") && area.attributeNames.includes("decrypt")) {
    findings.push(
      finding(
        "ok",
        "The key is a storage key",
        "It holds the children of the hierarchy, and it never leaves the chip."
      )
    );
  }
  if (area.symmetric && area.symmetric.algorithm === 0x0010 && area.attributeNames.includes("decrypt")) {
    findings.push(
      finding(
        "error",
        "The storage key has no symmetric algorithm",
        "The specification asks for a symmetric algorithm for a key that decrypts."
      )
    );
  }
  if (area.authPolicy.length === 0 && area.attributeNames.includes("adminWithPolicy")) {
    findings.push(
      finding(
        "warning",
        "The object waits for a policy that does not exist",
        "The attribute adminWithPolicy is set, but the policy of the authorization is empty."
      )
    );
  }
  if (area.type === 0x0001 && area.exponent === 0) {
    findings.push(
      finding(
        "info",
        "The exponent of the key is the default",
        "An exponent of zero means the exponent of 65537."
      )
    );
  }
  if (area.type === 0x0001 && area.unique.length > 0) {
    const first = area.unique[0] & 0x80;
    findings.push(
      first !== 0
        ? finding("ok", "The modulus of the key is well formed", "Its first bit is set, as a modulus of 2048 bits expects it.")
        : finding(
            "warning",
            "The modulus of the key is unusual",
            "Its first bit is clear: the key may be smaller than the number of bits that it announces."
          )
    );
  }

  return {
    summary: {
      mode: "Public area",
      type: area.typeName,
      nameAlgorithm: area.nameAlgorithmName,
      attributes: area.attributeNames,
      keyBits: area.keyBits,
      curve: area.curveName,
      responseCode: answer?.responseCodeName
    },
    findings,
    data: {
      publicArea: {
        ...area,
        authPolicy: bytesToHex(area.authPolicy),
        unique: bytesToHex(area.unique),
        uniqueX: area.uniqueX ? bytesToHex(area.uniqueX) : undefined,
        uniqueY: area.uniqueY ? bytesToHex(area.uniqueY) : undefined
      }
    }
  };
}

function inspectAttest(payload: string): InspectionResult {
  const bytes = readPayload(payload);
  const findings: Finding[] = [];
  let content: Uint8Array;
  let answer: TpmAnswer | null = null;
  if (startsWith(bytes, [0xff, 0x54, 0x43, 0x47])) {
    content = bytes;
  } else if (bytes.length > 6 && bytes[2] === 0xff && bytes[3] === 0x54 && bytes[4] === 0x43 && bytes[5] === 0x47) {
    content = bytes.slice(2);
  } else if (looksLikeAnswer(bytes)) {
    answer = parseAnswer(bytes);
    if (answer.responseCode !== 0) {
      findings.push(finding("error", "The command failed", `The answer carries the code ${answer.responseCodeName}.`));
      return { summary: { mode: "Attestation", responseCode: answer.responseCodeName }, findings };
    }
    const reader = createReader(answer.parameters, parametersOffset(answer, 0));
    content = readTpm2b(reader, "the attestation");
  } else {
    throw new InspectionError(
      "The payload holds no attestation: it must begin with the magic number 0xff544347."
    );
  }

  const attestation = parseAttestation(content);
  if (attestation.type === 0x8018) {
    findings.push(
      finding(
        "ok",
        "The attestation is a quote",
        `It signs the digest of the selected platform configuration registers.`
      )
    );
    if (attestation.pcrDigest && attestation.pcrDigest.length === 32) {
      findings.push(
        finding(
          "info",
          "The digest of the registers is a SHA-256",
          "Its length is 32 bytes, as a digest of SHA-256 is."
        )
      );
    }
  } else if (attestation.type === 0x8017) {
    findings.push(
      finding("ok", "The attestation certifies a key", "It carries the name and the qualified name of the key.")
    );
  } else if (attestation.type === 0x801e || attestation.type === 0x801a) {
    findings.push(
      finding("ok", "The attestation is a creation", "It carries the name of the object and the digest of its creation.")
    );
  } else {
    findings.push(
      finding(
        "warning",
        "The kind of the attestation is unknown",
        `The kind is ${attestation.typeName}.`
      )
    );
  }
  if (attestation.qualifiedSigner.algorithm !== attestation.qualifiedSigner.algorithm) {
    findings.push(finding("warning", "The signer is unknown", "Its name does not use an algorithm that is known."));
  }
  if (attestation.extraData.length) {
    findings.push(
      finding(
        "info",
        "The attestation carries the data of the caller",
        `It holds ${attestation.extraData.length} bytes: ${new TextDecoder().decode(attestation.extraData)}.`
      )
    );
  } else {
    findings.push(finding("info", "The attestation carries no extra data", "The caller did not ask for a nonce."));
  }
  if (attestation.clock.safe !== 0) {
    findings.push(
      finding(
        "warning",
        "The clock of the chip is not in a safe state",
        `Its bit field is ${attestation.clock.safe}.`
      )
    );
  }
  if (attestation.creationTicket && attestation.creationTicket.hierarchy !== 0x40000001) {
    findings.push(
      finding(
        "info",
        "The ticket of the creation names another hierarchy",
        `The hierarchy is 0x${attestation.creationTicket.hierarchy.toString(16)}.`
      )
    );
  }

  return {
    summary: {
      mode: "Attestation",
      type: attestation.typeName,
      signer: attestation.qualifiedSigner.algorithmName,
      extraData: new TextDecoder().decode(attestation.extraData),
      clock: attestation.clock.time,
      firmwareVersion: attestation.firmwareVersion,
      responseCode: answer?.responseCodeName
    },
    findings,
    data: {
      attestation: {
        ...attestation,
        qualifiedSigner: {
          algorithm: attestation.qualifiedSigner.algorithm,
          algorithmName: attestation.qualifiedSigner.algorithmName,
          digest: bytesToHex(attestation.qualifiedSigner.digest)
        },
        extraData: bytesToHex(attestation.extraData),
        pcrSelection: attestation.pcrSelection,
        pcrDigest: attestation.pcrDigest ? bytesToHex(attestation.pcrDigest) : undefined,
        certifiedName: attestation.certifiedName
          ? { ...attestation.certifiedName, digest: bytesToHex(attestation.certifiedName.digest) }
          : undefined,
        certifiedQualifiedName: attestation.certifiedQualifiedName
          ? { ...attestation.certifiedQualifiedName, digest: bytesToHex(attestation.certifiedQualifiedName.digest) }
          : undefined,
        createdName: attestation.createdName
          ? { ...attestation.createdName, digest: bytesToHex(attestation.createdName.digest) }
          : undefined,
        creationHash: attestation.creationHash ? bytesToHex(attestation.creationHash) : undefined,
        creationTicket: attestation.creationTicket
          ? { ...attestation.creationTicket, digest: bytesToHex(attestation.creationTicket.digest) }
          : undefined
      }
    }
  };
}

function inspectPcr(payload: string): InspectionResult {
  const bytes = readPayload(payload);
  const findings: Finding[] = [];
  let body: Uint8Array;
  let answer: TpmAnswer | null = null;
  if (looksLikeAnswer(bytes)) {
    answer = parseAnswer(bytes);
    if (answer.responseCode !== 0) {
      findings.push(finding("error", "The command failed", `The answer carries the code ${answer.responseCodeName}.`));
      return { summary: { mode: "PCR", responseCode: answer.responseCodeName }, findings };
    }
    body = answer.parameters.slice(parametersOffset(answer, 0));
  } else {
    body = bytes;
  }
  const values = parsePcrValues(body);
  const selected = values.selection.flatMap((item) => item.pcrs);
  values.registers = selected;
  findings.push(
    finding(
      "ok",
      "The chip answered with the values of the registers",
      `It read ${selected.length} registers: ${selected.join(", ")}.`
    )
  );
  if (!selected.length) {
    findings.push(finding("warning", "The selection is empty", "No register was read."));
  }
  if (values.values.length !== selected.length) {
    findings.push(
      finding(
        "warning",
        "The number of the values does not match the selection",
        `The selection names ${selected.length} registers, and the answer holds ${values.values.length} values.`
      )
    );
  }
  for (const [index, item] of values.values.entries()) {
    if (item.digest.length !== 32 && item.digest.length !== 20 && item.digest.length !== 48 && item.digest.length !== 64) {
      findings.push(
        finding(
          "warning",
          "The length of a digest is unusual",
          `The value of the register ${selected[index] ?? index} holds ${item.digest.length} bytes.`
        )
      );
    }
  }
  return {
    summary: {
      mode: "PCR",
      updateCounter: values.updateCounter,
      registers: selected,
      values: values.values.length,
      responseCode: answer?.responseCodeName
    },
    findings,
    data: {
      pcr: {
        updateCounter: values.updateCounter,
        registers: selected,
        selection: values.selection,
        values: values.values.map((item) => ({
          algorithm: item.algorithm,
          algorithmName: item.algorithmName,
          digest: bytesToHex(item.digest)
        }))
      }
    }
  };
}

/** Reads the public area of a key, an attestation, or the values of the registers. */
export function inspectTpm(input: TpmInput): InspectionResult {
  const mode = input.mode ?? "public";
  if (mode === "attest") return inspectAttest(input.payload);
  if (mode === "pcr") return inspectPcr(input.payload);
  return inspectPublic(input.payload);
}
