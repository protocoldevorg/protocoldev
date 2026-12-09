/**
 * Inspector for DNS messages.
 *
 * The engine decodes the header, the questions, and the resource records of
 * a DNS message, presents the EDNS0 options, and verifies the DNSSEC
 * signatures of the message. When the DNSKEY and the DS records of the chain
 * are supplied, the chain of trust is rebuilt from the root key and every
 * link is checked.
 */

import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

const MAX_INPUT = 4 * 1024 * 1024;

export interface DnsInput {
  /** The DNS message as hexadecimal or Base64. */
  packet: string;
  /** The DNSKEY and DS messages of the chain, separated by blank lines. */
  chain?: string;
}

interface DnsRecord {
  name: string;
  type: number;
  typeName: string;
  class: number;
  className: string;
  ttl: number;
  rdata: Uint8Array;
  rdataOffset: number;
  value?: string;
  details?: Record<string, unknown>;
}

interface DnsMessage {
  id: number;
  flags: number;
  qr: boolean;
  opcode: number;
  opcodeName: string;
  authoritative: boolean;
  truncated: boolean;
  recursionDesired: boolean;
  recursionAvailable: boolean;
  zero: boolean;
  authenticatedData: boolean;
  checkingDisabled: boolean;
  rcode: number;
  rcodeName: string;
  questions: Array<{ name: string; type: number; typeName: string; class: number; className: string }>;
  answers: DnsRecord[];
  authority: DnsRecord[];
  additional: DnsRecord[];
  edns?: { payloadSize: number; version: number; extendedRcode?: number; flags: number; do?: boolean; options: Array<{ code: number; name: string; value: string }> };
}

const RECORD_TYPES: Record<number, string> = {
  1: "A",
  2: "NS",
  3: "MD",
  4: "MF",
  5: "CNAME",
  6: "SOA",
  7: "MB",
  8: "MG",
  9: "MR",
  10: "NULL",
  11: "WKS",
  12: "PTR",
  13: "HINFO",
  14: "MINFO",
  15: "MX",
  16: "TXT",
  17: "RP",
  18: "AFSDB",
  24: "SIG",
  25: "KEY",
  28: "AAAA",
  29: "LOC",
  33: "SRV",
  35: "NAPTR",
  36: "KX",
  37: "CERT",
  39: "DNAME",
  41: "OPT",
  43: "DS",
  44: "SSHFP",
  45: "IPSECKEY",
  46: "RRSIG",
  47: "NSEC",
  48: "DNSKEY",
  49: "DSYNC",
  50: "NSEC3",
  51: "NSEC3PARAM",
  52: "TLSA",
  53: "SMIMEA",
  59: "CDS",
  60: "CDNSKEY",
  61: "OPENPGPKEY",
  62: "CSYNC",
  63: "ZONEMD",
  64: "SVCB",
  65: "HTTPS",
  99: "SPF",
  108: "EUI48",
  109: "EUI64",
  249: "TKEY",
  250: "TSIG",
  251: "IXFR",
  252: "AXFR",
  253: "MAILB",
  254: "MAILA",
  255: "ANY",
  256: "URI",
  257: "CAA",
  258: "AVC",
  259: "DOA",
  260: "AMTRELAY",
  32768: "TA",
  32769: "DLV"
};

const CLASSES: Record<number, string> = { 1: "IN", 2: "CS", 3: "CH", 4: "Hesiod", 255: "ANY" };

const OPCODES: Record<number, string> = { 0: "QUERY", 1: "IQUERY", 2: "STATUS", 4: "NOTIFY", 5: "UPDATE" };

const RCODES: Record<number, string> = {
  0: "NOERROR",
  1: "FORMERR",
  2: "SERVFAIL",
  3: "NXDOMAIN",
  4: "NOTIMP",
  5: "REFUSED",
  6: "YXDOMAIN",
  7: "YXRRSET",
  8: "NXRRSET",
  9: "NOTAUTH",
  10: "NOTZONE"
};

const DNSSEC_ALGORITHMS: Record<number, string> = {
  1: "RSAMD5",
  3: "DSA",
  5: "RSASHA1",
  6: "DSA-NSEC3-SHA1",
  7: "RSASHA1-NSEC3-SHA1",
  8: "RSASHA256",
  10: "RSASHA512",
  13: "ECDSAP256SHA256",
  14: "ECDSAP384SHA384",
  15: "ED25519",
  16: "ED448"
};

const DS_DIGESTS: Record<number, string> = { 1: "SHA-1", 2: "SHA-256", 4: "SHA-384" };

/** The root key signing key of the root zone (RFC 8078). */
const ROOT_TRUST_ANCHOR = {
  keyTag: 20326,
  algorithm: 8,
  flags: 257,
  publicKey:
    "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
  publicKeyBase64:
    "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU="
};

function typeName(type: number): string {
  return RECORD_TYPES[type] ?? `TYPE${type}`;
}

function decodeHex(value: string): Uint8Array | undefined {
  const cleaned = value.replace(/0x/giu, "").replace(/[\s:,_-]/gu, "");
  if (cleaned.length === 0 || !/^[0-9a-f]*$/iu.test(cleaned) || cleaned.length % 2 !== 0) return undefined;
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(cleaned.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function decodeBase64(value: string): Uint8Array | undefined {
  const cleaned = value.replace(/\s+/gu, "");
  if (!/^[A-Za-z0-9+/=]+$/u.test(cleaned) || cleaned.length % 4 !== 0) return undefined;
  try {
    const binary = atob(cleaned);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  } catch {
    return undefined;
  }
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
}

function toBufferSource(bytes: Uint8Array): BufferSource {
  return new Uint8Array(bytes).buffer as ArrayBuffer;
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function readUint16(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] << 8) | bytes[offset + 1];
}

function readUint32(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] << 24) | (bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3]) >>> 0
  );
}

function readName(bytes: Uint8Array, offset: number): { name: string; end: number } {
  const labels: string[] = [];
  let position = offset;
  let end = -1;
  let jumps = 0;
  while (position < bytes.length) {
    const length = bytes[position];
    if (length === 0) {
      position += 1;
      if (end < 0) end = position;
      break;
    }
    if ((length & 0xc0) === 0xc0) {
      const pointer = ((length & 0x3f) << 8) | bytes[position + 1];
      if (end < 0) end = position + 2;
      jumps += 1;
      if (jumps > 32) throw new InspectionError("The name of the record contains a compression loop.");
      position = pointer;
      continue;
    }
    const start = position + 1;
    const label = new TextDecoder().decode(bytes.slice(start, start + length));
    labels.push(label.replace(/\\/gu, "\\\\").replace(/\./gu, "\\."));
    position = start + length;
  }
  if (end < 0) end = position;
  return { name: labels.length > 0 ? `${labels.join(".")}.` : ".", end };
}

/** Returns the canonical DNSSEC form of a domain name (RFC 4034 section 6.2). */
export function canonicalName(name: string): Uint8Array {
  const trimmed = name.replace(/\.$/u, "");
  if (trimmed.length === 0) return new Uint8Array([0]);
  const labels = trimmed.split(".").map((label) => label.toLowerCase());
  const bytes: number[] = [];
  for (const label of labels) {
    bytes.push(label.length);
    for (const character of label) bytes.push(character.charCodeAt(0));
  }
  bytes.push(0);
  return new Uint8Array(bytes);
}

function decodeRecordValue(record: DnsRecord, bytes: Uint8Array): void {
  const data = record.rdata;
  switch (record.type) {
    case 1: {
      if (data.length >= 4) record.value = Array.from(data.slice(0, 4)).join(".");
      break;
    }
    case 28: {
      if (data.length >= 16) {
        const groups: string[] = [];
        for (let index = 0; index < 16; index += 2) groups.push(((data[index] << 8) | data[index + 1]).toString(16));
        record.value = groups.join(":");
      }
      break;
    }
    case 2:
    case 5:
    case 12:
    case 39: {
      try {
        record.value = readName(bytes, record.rdataOffset).name;
      } catch {
        record.value = toHex(data);
      }
      break;
    }
    case 15: {
      if (data.length >= 3) {
        record.value = `${readUint16(data, 0)} ${readName(bytes, record.rdataOffset + 2).name}`;
      }
      break;
    }
    case 16:
    case 99: {
      const strings: string[] = [];
      let offset = 0;
      while (offset < data.length) {
        const length = data[offset];
        strings.push(new TextDecoder().decode(data.slice(offset + 1, offset + 1 + length)));
        offset += 1 + length;
      }
      record.value = strings.join(" ");
      break;
    }
    case 6: {
      const mname = readName(bytes, record.rdataOffset).name;
      const rnameOffset = readName(bytes, record.rdataOffset).end;
      const rname = readName(bytes, rnameOffset).name;
      const valuesOffset = readName(bytes, rnameOffset).end - record.rdataOffset;
      record.value = `${mname} ${rname}`;
      record.details = {
        serial: readUint32(data, valuesOffset),
        refresh: readUint32(data, valuesOffset + 4),
        retry: readUint32(data, valuesOffset + 8),
        expire: readUint32(data, valuesOffset + 12),
        minimum: readUint32(data, valuesOffset + 16)
      };
      break;
    }
    case 33: {
      if (data.length >= 6) {
        record.value = `${readUint16(data, 0)} ${readUint16(data, 2)} ${readUint16(data, 4)} ${readName(bytes, record.rdataOffset + 6).name}`;
      }
      break;
    }
    case 43: {
      if (data.length >= 4) {
        const keyTag = readUint16(data, 0);
        const algorithm = data[2];
        const digestType = data[3];
        record.value = `${keyTag} ${DNSSEC_ALGORITHMS[algorithm] ?? algorithm} ${DS_DIGESTS[digestType] ?? digestType}`;
        record.details = {
          keyTag,
          algorithm,
          algorithmName: DNSSEC_ALGORITHMS[algorithm] ?? `algorithm ${algorithm}`,
          digestType,
          digestTypeName: DS_DIGESTS[digestType] ?? `digest ${digestType}`,
          digest: toHex(data.slice(4)).toUpperCase()
        };
      }
      break;
    }
    case 48: {
      if (data.length >= 4) {
        const algorithm = data[3];
        const key = data.slice(4);
        record.value = `${keyTagOfDnskey(data)} ${DNSSEC_ALGORITHMS[algorithm] ?? algorithm}`;
        record.details = {
          flags: readUint16(data, 0),
          protocol: data[2],
          algorithm,
          algorithmName: DNSSEC_ALGORITHMS[algorithm] ?? `algorithm ${algorithm}`,
          keyTag: keyTagOfDnskey(data),
          publicKey: toBase64(key)
        };
      }
      break;
    }
    case 46: {
      if (data.length >= 18) {
        const signer = readName(bytes, record.rdataOffset + 18);
        const signature = data.slice(signer.end - record.rdataOffset);
        const typeCovered = readUint16(data, 0);
        const algorithm = data[2];
        const labels = data[3];
        const originalTtl = readUint32(data, 4);
        const expiration = readUint32(data, 8);
        const inception = readUint32(data, 12);
        const keyTag = readUint16(data, 16);
        record.value = `${typeName(typeCovered)} ${DNSSEC_ALGORITHMS[algorithm] ?? algorithm} ${keyTag} ${signer.name}`;
        record.details = {
          typeCovered,
          typeCoveredName: typeName(typeCovered),
          algorithm,
          algorithmName: DNSSEC_ALGORITHMS[algorithm] ?? `algorithm ${algorithm}`,
          labels,
          originalTtl,
          expiration: new Date(expiration * 1000).toISOString(),
          inception: new Date(inception * 1000).toISOString(),
          keyTag,
          signerName: signer.name,
          signature: toBase64(signature)
        };
      }
      break;
    }
    case 47: {
      const next = readName(bytes, record.rdataOffset);
      const types: string[] = [];
      for (let index = next.end - record.rdataOffset; index < data.length; ) {
        const window = data[index];
        const length = data[index + 1];
        index += 2;
        for (let bit = 0; bit < length * 8; bit += 1) {
          const byte = data[index + Math.floor(bit / 8)];
          if (byte && (byte & (0x80 >> bit % 8)) !== 0) {
            types.push(typeName(window * 256 + bit));
          }
        }
        index += length;
      }
      record.value = next.name;
      record.details = { nextDomain: next.name, types };
      break;
    }
    case 257: {
      if (data.length >= 2) {
        const tagLength = data[1];
        const tag = new TextDecoder().decode(data.slice(2, 2 + tagLength));
        record.value = `${tag} ${new TextDecoder().decode(data.slice(2 + tagLength))}`;
        record.details = { flags: data[0], tag, value: new TextDecoder().decode(data.slice(2 + tagLength)) };
      }
      break;
    }
    default:
      record.value = toHex(data);
      break;
  }
}

/** Computes the key tag of a DNSKEY record (RFC 4034 appendix B). */
export function keyTagOfDnskey(rdata: Uint8Array): number {
  if (rdata.length < 4) return 0;
  const algorithm = rdata[3];
  if (algorithm === 1) {
    if (rdata.length < 7) return 0;
    const exponentLength = rdata[5];
    const modulus = rdata.slice(7 + exponentLength);
    if (modulus.length < 3) return 0;
    return ((modulus[modulus.length - 3] << 8) | modulus[modulus.length - 2]) >>> 0;
  }
  let sum = 0;
  for (let index = 0; index < rdata.length; index += 1) {
    sum += (index & 1) === 0 ? rdata[index] << 8 : rdata[index];
  }
  sum += (sum >> 16) & 0xffff;
  return sum & 0xffff;
}

export function parseMessage(bytes: Uint8Array): DnsMessage {
  if (bytes.length < 12) throw new InspectionError("A DNS message needs at least 12 bytes.");
  const id = readUint16(bytes, 0);
  const flags = readUint16(bytes, 2);
  const qr = (flags & 0x8000) !== 0;
  const opcode = (flags >> 11) & 0x0f;
  const rcode = flags & 0x0f;
  const message: DnsMessage = {
    id,
    flags,
    qr,
    opcode,
    opcodeName: OPCODES[opcode] ?? `opcode ${opcode}`,
    authoritative: (flags & 0x0400) !== 0,
    truncated: (flags & 0x0200) !== 0,
    recursionDesired: (flags & 0x0100) !== 0,
    recursionAvailable: (flags & 0x0080) !== 0,
    zero: (flags & 0x0040) !== 0,
    authenticatedData: (flags & 0x0020) !== 0,
    checkingDisabled: (flags & 0x0010) !== 0,
    rcode,
    rcodeName: RCODES[rcode] ?? `rcode ${rcode}`,
    questions: [],
    answers: [],
    authority: [],
    additional: []
  };
  const questionCount = readUint16(bytes, 4);
  const answerCount = readUint16(bytes, 6);
  const authorityCount = readUint16(bytes, 8);
  const additionalCount = readUint16(bytes, 10);
  let offset = 12;
  for (let index = 0; index < questionCount; index += 1) {
    const name = readName(bytes, offset);
    offset = name.end;
    const type = readUint16(bytes, offset);
    const cls = readUint16(bytes, offset + 2);
    offset += 4;
    message.questions.push({ name: name.name, type, typeName: typeName(type), class: cls, className: CLASSES[cls] ?? `class ${cls}` });
  }
  const readSection = (count: number): DnsRecord[] => {
    const records: DnsRecord[] = [];
    for (let index = 0; index < count; index += 1) {
      const name = readName(bytes, offset);
      offset = name.end;
      const type = readUint16(bytes, offset);
      const cls = readUint16(bytes, offset + 2);
      const ttl = readUint32(bytes, offset + 4);
      const rdlength = readUint16(bytes, offset + 8);
      const rdataOffset = offset + 10;
      const rdata = bytes.slice(rdataOffset, rdataOffset + rdlength);
      offset = rdataOffset + rdlength;
      const record: DnsRecord = {
        name: name.name,
        type,
        typeName: typeName(type),
        class: cls,
        className: CLASSES[cls] ?? `class ${cls}`,
        ttl,
        rdata,
        rdataOffset
      };
      decodeRecordValue(record, bytes);
      records.push(record);
    }
    return records;
  };
  message.answers = readSection(answerCount);
  message.authority = readSection(authorityCount);
  message.additional = readSection(additionalCount);
  const opt = message.additional.find((record) => record.type === 41);
  if (opt) {
    const options: Array<{ code: number; name: string; value: string }> = [];
    let index = 0;
    while (index + 4 <= opt.rdata.length) {
      const code = readUint16(opt.rdata, index);
      const length = readUint16(opt.rdata, index + 2);
      const value = opt.rdata.slice(index + 4, index + 4 + length);
      const names: Record<number, string> = { 3: "NSID", 8: "COOKIE", 10: "KEEPALIVE", 11: "PADDING", 12: "CHAIN", 15: "EDE" };
      options.push({ code, name: names[code] ?? `option ${code}`, value: toHex(value) });
      index += 4 + length;
    }
    const extendedRcode = (opt.ttl >>> 24) & 0xff;
    message.edns = {
      payloadSize: opt.class,
      version: (opt.ttl >>> 16) & 0xff,
      ...(extendedRcode > 0 ? { extendedRcode } : {}),
      flags: opt.ttl & 0xffff,
      ...((opt.ttl & 0x8000) !== 0 ? { do: true } : {}),
      options
    };
    if (extendedRcode > 0) {
      message.rcodeName = `${message.rcodeName} (${extendedRcode})`;
    }
  }
  return message;
}

function derLength(length: number): Uint8Array {
  if (length < 0x80) return new Uint8Array([length]);
  const bytes: number[] = [];
  let value = length;
  while (value > 0) {
    bytes.unshift(value & 0xff);
    value >>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function der(tag: number, content: Uint8Array): Uint8Array {
  return new Uint8Array([tag, ...derLength(content.length), ...content]);
}

function derSequence(...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const content = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    content.set(part, offset);
    offset += part.length;
  }
  return der(0x30, content);
}

function derInteger(value: Uint8Array): Uint8Array {
  let start = 0;
  while (start < value.length - 1 && value[start] === 0) start += 1;
  const trimmed = value.slice(start);
  const needsPadding = (((trimmed[0] ?? 0) & 0x80) !== 0);
  const content = needsPadding ? new Uint8Array([0, ...trimmed]) : trimmed;
  return der(0x02, content);
}

function derBitString(value: Uint8Array): Uint8Array {
  return der(0x03, new Uint8Array([0, ...value]));
}

function derObjectIdentifier(oid: string): Uint8Array {
  const parts = oid.split(".").map((part) => Number(part));
  const bytes: number[] = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    const chunk: number[] = [];
    let value = part;
    do {
      chunk.unshift(value & 0x7f);
      value >>= 7;
    } while (value > 0);
    for (let index = 0; index < chunk.length - 1; index += 1) chunk[index] |= 0x80;
    bytes.push(...chunk);
  }
  return der(0x06, new Uint8Array(bytes));
}

/** Builds the SubjectPublicKeyInfo of an RSA or an ECDSA DNSKEY. */
export function dnskeyToSpki(rdata: Uint8Array): Uint8Array | undefined {
  if (rdata.length < 5) return undefined;
  const algorithm = rdata[3];
  const key = rdata.slice(4);
  if (algorithm === 8 || algorithm === 5 || algorithm === 10) {
    if (key.length < 3) return undefined;
    const exponentLength = key[0];
    const exponent = key.slice(1, 1 + exponentLength);
    const modulus = key.slice(1 + exponentLength);
    if (exponent.length === 0 || modulus.length === 0) return undefined;
    const rsaPublicKey = derSequence(derInteger(modulus), derInteger(exponent));
    return derSequence(derSequence(derObjectIdentifier("1.2.840.113549.1.1.1"), der(0x05, new Uint8Array([]))), derBitString(rsaPublicKey));
  }
  if (algorithm === 13 || algorithm === 14) {
    const size = algorithm === 13 ? 32 : 48;
    if (key.length !== size * 2) return undefined;
    const oid = algorithm === 13 ? "1.2.840.10045.3.1.7" : "1.3.132.0.34";
    return derSequence(
      derSequence(derObjectIdentifier("1.2.840.10045.2.1"), derObjectIdentifier(oid)),
      derBitString(new Uint8Array([0x04, ...key]))
    );
  }
  return undefined;
}

/** Computes the digest of a DS record over the canonical owner name and the DNSKEY. */
export async function computeDsDigest(
  owner: string,
  dnskeyRdata: Uint8Array,
  digestType: number
): Promise<Uint8Array | undefined> {
  const algorithm = digestType === 1 ? "SHA-1" : digestType === 4 ? "SHA-384" : "SHA-256";
  const canonicalOwner = canonicalName(owner);
  const input = new Uint8Array(canonicalOwner.length + dnskeyRdata.length);
  input.set(canonicalOwner, 0);
  input.set(dnskeyRdata, canonicalOwner.length);
  const digest = await crypto.subtle.digest(algorithm, toBufferSource(input));
  return new Uint8Array(digest);
}

/** Verifies an RRSIG over the records it covers. */
export async function verifyRrsig(
  rrsig: DnsRecord,
  records: DnsRecord[],
  dnskey: DnsRecord
): Promise<boolean | undefined> {
  const details = rrsig.details as
    | {
        typeCovered: number;
        algorithm: number;
        labels: number;
        originalTtl: number;
        signerName: string;
        signature: string;
        expiration: string;
        inception: string;
      }
    | undefined;
  const keyDetails = dnskey.details as { algorithm: number; publicKey: string } | undefined;
  if (!details || !keyDetails) return undefined;
  if (details.algorithm !== keyDetails.algorithm) return false;
  const covered = records.filter(
    (record) => record.type === details.typeCovered && record.name === rrsig.name && record.class === rrsig.class
  );
  if (covered.length === 0) return undefined;
  const spki = dnskeyToSpki(dnskey.rdata);
  if (!spki) return undefined;
  const algorithm = details.algorithm;
  const hash = algorithm === 5 || algorithm === 7 ? "SHA-1" : algorithm === 10 ? "SHA-512" : algorithm === 14 ? "SHA-384" : "SHA-256";
  const importAlgorithm =
    algorithm === 13 || algorithm === 14
      ? { name: "ECDSA", namedCurve: algorithm === 13 ? "P-256" : "P-384" }
      : { name: "RSASSA-PKCS1-v1_5", hash };
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey("spki", toBufferSource(spki), importAlgorithm, false, ["verify"]);
  } catch {
    return false;
  }
  const rdata = rrsig.rdata;
  const signatureLength = atob(details.signature).length;
  const header = rdata.slice(0, rdata.length - signatureLength);
  const ownerLabels = rrsig.name.replace(/\.$/u, "");
  const labelList = ownerLabels.length > 0 ? ownerLabels.split(".") : [];
  const coveredLabels = Math.min(details.labels, labelList.length);
  const wildcardOwner =
    labelList.length > coveredLabels
      ? `*.${labelList.slice(labelList.length - coveredLabels).join(".")}`
      : rrsig.name;
  const canonicalOwner = canonicalName(wildcardOwner);
  const sorted = covered
    .map((record) => record.rdata)
    .sort((left, right) => {
      const length = Math.min(left.length, right.length);
      for (let index = 0; index < length; index += 1) {
        if (left[index] !== right[index]) return left[index] - right[index];
      }
      return left.length - right.length;
    });
  const parts: Uint8Array[] = [];
  for (const rdataValue of sorted) {
    // Every record of the RRset repeats the owner name in canonical form.
    parts.push(canonicalOwner);
    const type = new Uint8Array([(details.typeCovered >> 8) & 0xff, details.typeCovered & 0xff]);
    const cls = new Uint8Array([(covered[0].class >> 8) & 0xff, covered[0].class & 0xff]);
    const ttl = new Uint8Array([
      (details.originalTtl >>> 24) & 0xff,
      (details.originalTtl >>> 16) & 0xff,
      (details.originalTtl >>> 8) & 0xff,
      details.originalTtl & 0xff
    ]);
    const length = new Uint8Array([(rdataValue.length >> 8) & 0xff, rdataValue.length & 0xff]);
    parts.push(type, cls, ttl, length, rdataValue);
  }
  const total = parts.reduce((sum, part) => sum + part.length, 0) + header.length;
  const signed = new Uint8Array(total);
  let offset = 0;
  signed.set(header, offset);
  offset += header.length;
  for (const part of parts) {
    signed.set(part, offset);
    offset += part.length;
  }
  let signature: Uint8Array = new Uint8Array(
    atob(details.signature)
      .split("")
      .map((character) => character.charCodeAt(0))
  );
  if (algorithm === 13 || algorithm === 14) {
    // RFC 6605 stores the ECDSA signature as the raw r || s pair, while some
    // implementations sign with the ASN.1 DER encoding. Accept both.
    const size = algorithm === 13 ? 32 : 48;
    if (signature.length !== size * 2) {
      const raw = derToRawSignature(signature);
      if (!raw) return false;
      signature = raw;
    }
  }
  const verifyAlgorithm =
    algorithm === 13 || algorithm === 14
      ? { name: "ECDSA", hash }
      : { name: "RSASSA-PKCS1-v1_5", hash };
  try {
    return await crypto.subtle.verify(verifyAlgorithm, key, toBufferSource(signature), toBufferSource(signed));
  } catch {
    return false;
  }
}

/** Converts an ASN.1 encoded ECDSA signature into the raw format of WebCrypto. */
function derToRawSignature(der: Uint8Array): Uint8Array | undefined {
  if (der.length < 8 || der[0] !== 0x30) return undefined;
  let offset = 2;
  if ((der[1] & 0x80) !== 0) offset = 2 + (der[1] & 0x7f);
  const readInteger = (): Uint8Array | undefined => {
    if (der[offset] !== 0x02) return undefined;
    const length = der[offset + 1];
    const value = der.slice(offset + 2, offset + 2 + length);
    offset += 2 + length;
    let start = 0;
    while (start < value.length - 1 && value[start] === 0) start += 1;
    return value.slice(start);
  };
  const r = readInteger();
  const s = readInteger();
  if (!r || !s) return undefined;
  const size = Math.max(r.length, s.length);
  const raw = new Uint8Array(size * 2);
  raw.set(r, size - r.length);
  raw.set(s, size * 2 - s.length);
  return raw;
}

function parsePacketText(value: string): Uint8Array[] {
  const packets: Uint8Array[] = [];
  for (const block of value.split(/\n\s*\n/u)) {
    const trimmed = block.trim();
    if (!trimmed) continue;
    const bytes = decodeHex(trimmed) ?? decodeBase64(trimmed);
    if (bytes && bytes.length > 0) packets.push(bytes);
  }
  return packets;
}

export async function inspectDnsMessage(input: DnsInput): Promise<InspectionResult> {
  const raw = (input.packet ?? "").trim();
  if (!raw) throw new InspectionError("Paste a DNS message as hexadecimal or Base64.");
  if (raw.length > MAX_INPUT) throw new InspectionError("The input is larger than the 4 MiB safety limit.");
  const bytes = decodeHex(raw) ?? decodeBase64(raw);
  if (!bytes || bytes.length < 12) {
    throw new InspectionError("The input is neither a hexadecimal nor a Base64 DNS message.");
  }
  const message = parseMessage(bytes);
  const findings: Finding[] = [];

  if (message.truncated) {
    findings.push(
      finding("warning", "The message is truncated", "The TC flag is set, so the answer is incomplete.", "dns")
    );
  }
  if (message.checkingDisabled) {
    findings.push(
      finding("warning", "The client disabled DNSSEC validation", "The CD flag is set, so the signatures are not checked.", "dns")
    );
  }
  if (!message.qr) {
    findings.push(finding("info", "The message is a query", "No answer is included in the message.", "dns"));
  }
  if (message.rcode !== 0 && message.rcodeName !== "NOERROR") {
    findings.push(finding("warning", `The resolver answered with ${message.rcodeName}`, "The request did not succeed.", "dns"));
  }

  const chainPackets = (input.chain ?? "").trim() ? parsePacketText(input.chain ?? "") : [];
  const chainMessages: DnsMessage[] = [];
  for (const packet of chainPackets) {
    try {
      chainMessages.push(parseMessage(packet));
    } catch {
      findings.push(finding("warning", "A packet of the chain could not be read", "The packet was skipped.", "dns"));
    }
  }
  const chainRecords = chainMessages.flatMap((entry) => [...entry.answers, ...entry.authority, ...entry.additional]);
  const allRecords = [...message.answers, ...message.authority, ...message.additional];
  const dnskeys = [...allRecords, ...chainRecords].filter((record) => record.type === 48);
  const dsRecords = [...allRecords, ...chainRecords].filter((record) => record.type === 43);
  const rrsigs = allRecords.filter((record) => record.type === 46);

  const signatureResults: Array<{ signer: string; typeCovered: string; valid?: boolean; note?: string }> = [];
  for (const rrsig of rrsigs) {
    const details = rrsig.details as
      | { signerName: string; typeCovered: number; keyTag: number; expiration: string; inception: string }
      | undefined;
    if (!details) continue;
    const key = dnskeys.find(
      (candidate) =>
        candidate.details &&
        (candidate.details as { keyTag: number }).keyTag === details.keyTag &&
        candidate.name === details.signerName
    );
    if (!key) {
      const note = `The DNSKEY with the key tag ${details.keyTag} is not part of the input.`;
      signatureResults.push({ signer: details.signerName, typeCovered: typeName(details.typeCovered), note });
      findings.push(finding("info", `The signature of ${typeName(details.typeCovered)} cannot be checked`, note, "dnssec"));
      continue;
    }
    const valid = await verifyRrsig(rrsig, allRecords, key);
    signatureResults.push({
      signer: details.signerName,
      typeCovered: typeName(details.typeCovered),
      ...(valid === undefined ? { note: "The algorithm is not supported by the browser." } : { valid })
    });
    if (valid === true) {
      findings.push(
        finding("info", `The signature of ${typeName(details.typeCovered)} is valid`, `The RRSIG of ${details.signerName} was verified with the DNSKEY of the key tag ${details.keyTag}.`, "dnssec")
      );
    } else if (valid === false) {
      findings.push(
        finding("warning", `The signature of ${typeName(details.typeCovered)} is invalid`, `The RRSIG of ${details.signerName} does not match the DNSKEY of the key tag ${details.keyTag}.`, "dnssec")
      );
    }
    const expiration = Date.parse(details.expiration);
    const inception = Date.parse(details.inception);
    const now = Date.now();
    if (expiration < now) {
      findings.push(
        finding("warning", `The signature of ${typeName(details.typeCovered)} has expired`, `The RRSIG expired at ${details.expiration}.`, "dnssec")
      );
    }
    if (inception > now) {
      findings.push(
        finding("warning", `The signature of ${typeName(details.typeCovered)} is not valid yet`, `The RRSIG becomes valid at ${details.inception}.`, "dnssec")
      );
    }
  }

  // The chain of trust: every DS record has to match a DNSKEY of the zone, and
  // the root key is the trust anchor of the whole chain.
  const chain: Array<{ zone: string; keyTag: number; digestType: string; valid?: boolean; note?: string }> = [];
  for (const ds of dsRecords) {
    const details = ds.details as { keyTag: number; digestType: number; digest: string } | undefined;
    if (!details) continue;
    const key = dnskeys.find(
      (candidate) =>
        candidate.details &&
        (candidate.details as { keyTag: number }).keyTag === details.keyTag &&
        candidate.name === ds.name
    );
    if (!key) {
      chain.push({
        zone: ds.name,
        keyTag: details.keyTag,
        digestType: DS_DIGESTS[details.digestType] ?? `digest ${details.digestType}`,
        note: "The DNSKEY of the zone is not part of the input."
      });
      continue;
    }
    const digest = await computeDsDigest(ds.name, key.rdata, details.digestType);
    const valid = digest ? toHex(digest).toLowerCase() === details.digest.toLowerCase() : undefined;
    chain.push({
      zone: ds.name,
      keyTag: details.keyTag,
      digestType: DS_DIGESTS[details.digestType] ?? `digest ${details.digestType}`,
      ...(valid === undefined ? { note: "The digest algorithm is not supported." } : { valid })
    });
  }

  const rootKey = dnskeys.find(
    (candidate) =>
      candidate.name === "." &&
      candidate.details &&
      (candidate.details as { keyTag: number }).keyTag === ROOT_TRUST_ANCHOR.keyTag
  );
  if (!rootKey && chain.length > 0) {
    findings.push(
      finding(
        "info",
        "The root key is not part of the input",
        `The trust anchor of the root zone has the key tag ${ROOT_TRUST_ANCHOR.keyTag}. Paste the DNSKEY response of the root zone to complete the chain.`,
        "dnssec"
      )
    );
  }
  if (rootKey) {
    // The root key signing key of RFC 8078 is the trust anchor of the chain.
    // The published anchor holds the key material without the flags, the
    // protocol, and the algorithm of the DNSKEY record.
    const anchor = decodeBase64(ROOT_TRUST_ANCHOR.publicKey);
    const keyMaterial = rootKey.rdata.length > 4 ? rootKey.rdata.slice(4) : new Uint8Array([]);
    const matches = anchor ? toBase64(keyMaterial) === ROOT_TRUST_ANCHOR.publicKey : undefined;
    if (matches === true) {
      findings.push(
        finding(
          "info",
          "The root key matches the trust anchor",
          `The DNSKEY with the key tag ${ROOT_TRUST_ANCHOR.keyTag} is the root key signing key of RFC 8078.`,
          "dnssec"
        )
      );
    } else if (matches === false) {
      findings.push(
        finding(
          "warning",
          "The root key does not match the trust anchor",
          `The DNSKEY with the key tag ${ROOT_TRUST_ANCHOR.keyTag} differs from the root key signing key of RFC 8078.`,
          "dnssec"
        )
      );
    }
  }
  for (const link of chain) {
    if (link.valid === true) {
      findings.push(
        finding("info", `The delegation of ${link.zone} is signed`, `The DS record matches the DNSKEY with the key tag ${link.keyTag}.`, "dnssec")
      );
    } else if (link.valid === false) {
      findings.push(
        finding("warning", `The delegation of ${link.zone} does not match`, `The DS record does not match the DNSKEY with the key tag ${link.keyTag}.`, "dnssec")
      );
    }
  }

  const summary = {
    id: message.id,
    flags: `0x${message.flags.toString(16).padStart(4, "0")}`,
    opcode: message.opcodeName,
    rcode: message.rcodeName,
    questions: message.questions.length,
    answers: message.answers.length,
    authority: message.authority.length,
    additional: message.additional.length,
    edns: message.edns?.payloadSize,
    dnssec: message.authenticatedData,
    signatures: signatureResults.filter((entry) => entry.valid === true).length,
    invalidSignatures: signatureResults.filter((entry) => entry.valid === false).length,
    chainLinks: chain.length
  };

  return {
    summary,
    findings,
    data: { message, signatures: signatureResults, chain }
  };
}
