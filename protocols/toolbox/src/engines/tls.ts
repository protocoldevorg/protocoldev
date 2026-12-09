/*
 * Browser adaptation of read-tls-client-hello's ClientHello parsing and
 * JA3/JA4 fingerprint approach (Apache-2.0). Modified for Uint8Array and
 * browser use, with stricter validation, extension decoding, and findings.
 */
import { md5 } from "@noble/hashes/legacy.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  CIPHER_SUITES,
  COMPRESSION_METHODS,
  EC_POINT_FORMATS,
  EXTENSIONS,
  SIGNATURE_ALGORITHMS,
  SUPPORTED_GROUPS,
  TLS_VERSIONS
} from "read-tls-client-hello/dist/lookup-tables.js";
import { bytesToHex, finding, InspectionError, type Finding, type InspectionResult } from "./common";
import { parseBinaryInput } from "./bytes";

const MAX_INPUT = 8 * 1024 * 1024;
const EXT_SNI = 0x0000;
const EXT_SUPPORTED_GROUPS = 0x000a;
const EXT_EC_POINT_FORMATS = 0x000b;
const EXT_SIGNATURE_ALGORITHMS = 0x000d;
const EXT_ALPN = 0x0010;
const EXT_SUPPORTED_VERSIONS = 0x002b;
const EXT_KEY_SHARE = 0x0033;

export function isTlsGrease(value: number): boolean {
  return (value & 0x0f0f) === 0x0a0a;
}

function hex4(value: number): string {
  return value.toString(16).padStart(4, "0");
}

function sha256Prefix(value: string): string {
  return bytesToHex(sha256(new TextEncoder().encode(value))).slice(0, 12);
}

class Reader {
  private offset = 0;

  constructor(private readonly source: Uint8Array) {}

  get remaining(): number {
    return this.source.byteLength - this.offset;
  }

  get position(): number {
    return this.offset;
  }

  private require(length: number, label: string): void {
    if (length < 0 || this.offset + length > this.source.byteLength) {
      throw new InspectionError(`Truncated ClientHello while reading ${label}.`);
    }
  }

  u8(label = "a byte"): number {
    this.require(1, label);
    return this.source[this.offset++];
  }

  u16(label = "a 16-bit value"): number {
    this.require(2, label);
    const value = (this.source[this.offset] << 8) | this.source[this.offset + 1];
    this.offset += 2;
    return value;
  }

  u24(label = "a 24-bit value"): number {
    this.require(3, label);
    const value = (this.source[this.offset] << 16) | (this.source[this.offset + 1] << 8) | this.source[this.offset + 2];
    this.offset += 3;
    return value;
  }

  bytes(length: number, label = "a byte string"): Uint8Array {
    this.require(length, label);
    const value = this.source.subarray(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }
}

export interface TlsExtensionInfo {
  id: number;
  name: string;
  length: number;
  grease: boolean;
  data?: Record<string, unknown>;
}

export interface TlsClientHello {
  legacyVersion: number;
  legacyVersionName: string;
  random: string;
  sessionIdLength: number;
  cipherSuites: Array<{ id: number; name: string; grease: boolean }>;
  compressionMethods: Array<{ id: number; name: string }>;
  extensions: TlsExtensionInfo[];
  sni?: string;
  alpn?: string[];
  supportedVersions?: number[];
  supportedGroups?: number[];
  signatureAlgorithms?: number[];
  keyShareGroups?: number[];
  ja3: string;
  ja3String: string;
  ja4: string;
}

function parseSni(data: Uint8Array): { serverName?: string } {
  const reader = new Reader(data);
  const listLength = reader.u16("the SNI extension length");
  // The list length includes the entries, but not the two-byte prefix.
  const target = reader.position + listLength;
  while (reader.position < target) {
    const type = reader.u8("an SNI name type");
    const length = reader.u16("an SNI name length");
    const name = reader.bytes(length, "an SNI server name");
    if (type === 0) return { serverName: new TextDecoder().decode(name) };
  }
  return {};
}

function parseAlpn(data: Uint8Array): string[] {
  const reader = new Reader(data);
  const listLength = reader.u16("the ALPN protocol list length");
  const target = reader.position + listLength;
  const protocols: string[] = [];
  while (reader.position < target) {
    const length = reader.u8("an ALPN protocol length");
    const protocol = reader.bytes(length, "an ALPN protocol");
    protocols.push(new TextDecoder().decode(protocol));
  }
  return protocols;
}

function parseUint16List(data: Uint8Array, lengthBytes: 1 | 2): number[] {
  const reader = new Reader(data);
  const listLength = lengthBytes === 1 ? reader.u8("a list length") : reader.u16("a list length");
  const target = reader.position + listLength;
  const values: number[] = [];
  while (reader.position < target) values.push(reader.u16("a list entry"));
  return values;
}

function parseByteList(data: Uint8Array): number[] {
  const reader = new Reader(data);
  const listLength = reader.u8("a list length");
  return Array.from(reader.bytes(listLength, "a list entry"));
}

function parseKeyShare(data: Uint8Array): number[] {
  const reader = new Reader(data);
  const listLength = reader.u16("the key-share list length");
  const target = reader.position + listLength;
  const groups: number[] = [];
  while (reader.position < target) {
    groups.push(reader.u16("a key-share group"));
    const length = reader.u16("a key-share length");
    reader.bytes(length, "a key-share entry");
  }
  return groups;
}

function extensionData(id: number, data: Uint8Array): Record<string, unknown> | undefined {
  try {
    if (id === EXT_SNI) return parseSni(data);
    if (id === EXT_ALPN) return { protocols: parseAlpn(data) };
    if (id === EXT_SUPPORTED_GROUPS) return { groups: parseUint16List(data, 2) };
    if (id === EXT_EC_POINT_FORMATS) return { formats: parseByteList(data) };
    if (id === EXT_SIGNATURE_ALGORITHMS) return { algorithms: parseUint16List(data, 2) };
    if (id === EXT_SUPPORTED_VERSIONS) return { versions: parseUint16List(data, 1) };
    if (id === EXT_KEY_SHARE) return { groups: parseKeyShare(data) };
    return undefined;
  } catch {
    return undefined;
  }
}

function parseClientHello(input: Uint8Array): TlsClientHello {
  if (input.byteLength > MAX_INPUT) throw new InspectionError("ClientHello is larger than the 8 MiB safety limit.");
  if (input.byteLength < 4) throw new InspectionError("Enter at least a complete TLS handshake header for a ClientHello.");

  let handshake = input;
  let recordVersion: number | undefined;
  if (input[0] === 0x16) {
    if (input.byteLength < 5) throw new InspectionError("The TLS record header is truncated.");
    recordVersion = (input[1] << 8) | input[2];
    const recordLength = (input[3] << 8) | input[4];
    if (input.byteLength < 5 + recordLength) throw new InspectionError(`The TLS record claims ${recordLength} bytes, but only ${input.byteLength - 5} are available.`);
    handshake = input.subarray(5, 5 + recordLength);
  } else if (input[0] !== 0x01) {
    throw new InspectionError("Input must be a TLS handshake record (content type 0x16) or a ClientHello handshake message (type 0x01).");
  }

  const reader = new Reader(handshake);
  const handshakeType = reader.u8("the handshake type");
  if (handshakeType !== 0x01) throw new InspectionError(`The handshake message is type ${handshakeType}, not ClientHello (type 1).`);
  const handshakeLength = reader.u24("the ClientHello length");
  if (handshakeLength !== reader.remaining) throw new InspectionError(`The ClientHello length says ${handshakeLength} bytes, but ${reader.remaining} bytes remain.`);

  const legacyVersion = reader.u16("the legacy protocol version");
  const random = reader.bytes(32, "the client random");
  const sessionIdLength = reader.u8("the session ID length");
  const sessionId = reader.bytes(sessionIdLength, "the session ID");
  const cipherLength = reader.u16("the cipher-suite list length");
  if (cipherLength % 2 !== 0) throw new InspectionError("The cipher-suite list length must be even.");
  const cipherBytes = reader.bytes(cipherLength, "the cipher-suite list");
  const cipherSuites: TlsClientHello["cipherSuites"] = [];
  for (let index = 0; index < cipherBytes.byteLength; index += 2) {
    const id = (cipherBytes[index] << 8) | cipherBytes[index + 1];
    cipherSuites.push({ id, name: CIPHER_SUITES[id] ?? `Unknown cipher suite 0x${hex4(id)}`, grease: isTlsGrease(id) });
  }
  const compressionLength = reader.u8("the compression-method list length");
  const compressionBytes = reader.bytes(compressionLength, "the compression-method list");
  const compressionMethods = Array.from(compressionBytes, (value: number) => ({ id: value, name: COMPRESSION_METHODS[value] ?? `Unknown compression method ${value}` }));

  const extensions: TlsExtensionInfo[] = [];
  if (reader.remaining >= 2) {
    const extensionsLength = reader.u16("the extension list length");
    if (reader.remaining !== extensionsLength) throw new InspectionError(`The extension list length says ${extensionsLength} bytes, but ${reader.remaining} bytes remain.`);
    while (reader.remaining >= 4) {
      const id = reader.u16("an extension type");
      const length = reader.u16("an extension length");
      const data = reader.bytes(length, "an extension payload");
      extensions.push({ id, name: EXTENSIONS[id] ?? `Unknown extension 0x${hex4(id)}`, length, grease: isTlsGrease(id), data: extensionData(id, data) });
    }
  }

  const sniExtension = extensions.find((extension) => extension.id === EXT_SNI)?.data?.serverName;
  const alpnExtension = stringArray(extensions.find((extension) => extension.id === EXT_ALPN)?.data?.protocols);
  const supportedVersions = numberArray(extensions.find((extension) => extension.id === EXT_SUPPORTED_VERSIONS)?.data?.versions);
  const supportedGroups = numberArray(extensions.find((extension) => extension.id === EXT_SUPPORTED_GROUPS)?.data?.groups);
  const signatureAlgorithms = numberArray(extensions.find((extension) => extension.id === EXT_SIGNATURE_ALGORITHMS)?.data?.algorithms);
  const keyShareGroups = numberArray(extensions.find((extension) => extension.id === EXT_KEY_SHARE)?.data?.groups);

  const ciphers = cipherSuites.filter((cipher) => !cipher.grease);
  const extensionIds = extensions.filter((extension) => !extension.grease).map((extension) => extension.id);
  const groups = supportedGroups.filter((group) => !isTlsGrease(group));
  const curveFormats = numberArray(extensions.find((extension) => extension.id === EXT_EC_POINT_FORMATS)?.data?.formats);
  const formats = curveFormats;
  const ja3String = [legacyVersion, ciphers.map((cipher) => cipher.id).join("-"), extensionIds.join("-"), groups.join("-"), formats.join("-")].join(",");
  const ja3 = bytesToHex(md5(ja3String));

  const version = supportedVersions.length
    ? Math.max(...supportedVersions.filter((item) => !isTlsGrease(item)), legacyVersion)
    : legacyVersion;
  const versionCode = version === 0x0304 ? "13" : version === 0x0303 ? "12" : version === 0x0302 ? "11" : version === 0x0301 ? "10" : "00";
  const firstAlpn = alpnExtension.length > 0 ? alpnExtension[0] : "";
  const alpnCode = firstAlpn.length > 1 ? `${firstAlpn[0]}${firstAlpn[firstAlpn.length - 1]}` : firstAlpn.length === 1 ? `${firstAlpn[0]}${firstAlpn[0]}` : "00";
  const ja4A = `t${versionCode}${sniExtension ? "d" : "i"}${String(Math.min(99, ciphers.length)).padStart(2, "0")}${String(Math.min(99, extensionIds.length)).padStart(2, "0")}${alpnCode}`;
  const ja4B = ciphers.length ? sha256Prefix(ciphers.map((cipher) => hex4(cipher.id)).sort().join(",")) : "000000000000";
  const ja4Extensions = extensionIds.filter((id) => id !== EXT_SNI && id !== EXT_ALPN).sort((left, right) => left - right).map(hex4).join(",");
  const ja4Signatures = signatureAlgorithms.filter((item) => !isTlsGrease(item)).map(hex4).join(",");
  const ja4C = sha256Prefix(`${ja4Extensions}${ja4Signatures ? `_${ja4Signatures}` : ""}`);

  return {
    legacyVersion,
    legacyVersionName: TLS_VERSIONS[legacyVersion] ?? `Unknown version 0x${hex4(legacyVersion)}`,
    random: bytesToHex(random),
    sessionIdLength,
    cipherSuites,
    compressionMethods,
    extensions,
    ...(typeof sniExtension === "string" ? { sni: sniExtension } : {}),
    ...(alpnExtension.length ? { alpn: alpnExtension } : {}),
    ...(supportedVersions.length ? { supportedVersions } : {}),
    ...(supportedGroups.length ? { supportedGroups } : {}),
    ...(signatureAlgorithms.length ? { signatureAlgorithms } : {}),
    ...(keyShareGroups.length ? { keyShareGroups } : {}),
    ja3,
    ja3String,
    ja4: `${ja4A}_${ja4B}_${ja4C}`
  };
}

function numberArray(value: unknown): number[] {
  return Array.isArray(value) ? value.filter((item): item is number => typeof item === "number") : [];
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

function weakCipher(name: string): boolean {
  return /NULL|EXPORT|RC4|DES|MD5|anon/i.test(name);
}

export function inspectTlsClientHello(raw: string): InspectionResult {
  const input = parseBinaryInput(raw);
  const hello = parseClientHello(input.bytes);
  const findings: Finding[] = [];
  const version = hello.supportedVersions?.length ? Math.max(...hello.supportedVersions) : hello.legacyVersion;
  if (version === 0x0301 || version === 0x0302 || version === 0x0300) findings.push(finding("warning", "Legacy TLS version offered", `The ClientHello offers ${TLS_VERSIONS[version] ?? `version 0x${hex4(version)}`}; TLS 1.2 or newer should be preferred.`));
  if (!hello.sni) findings.push(finding("info", "No SNI server name", "The ClientHello does not include a server_name extension."));
  if (!hello.alpn?.length) findings.push(finding("info", "No ALPN protocol list", "The ClientHello does not advertise application protocols."));
  if (hello.compressionMethods.some((method) => method.id !== 0)) findings.push(finding("warning", "Legacy compression method offered", "Compression methods other than null are obsolete and should not be negotiated."));
  const weak = hello.cipherSuites.filter((cipher) => !cipher.grease && weakCipher(cipher.name));
  if (weak.length) findings.push(finding("warning", "Obsolete cipher suite offered", `The ClientHello includes ${weak.length} legacy or export-grade cipher suite(s), including ${weak.slice(0, 3).map((cipher) => cipher.name).join(", ")}.`));
  if (hello.extensions.some((extension) => extension.grease)) findings.push(finding("info", "GREASE values present", "The ClientHello uses RFC 8701 GREASE placeholders; these are excluded from JA3 and JA4 fingerprints."));
  const offeredGroups = [...(hello.supportedGroups ?? []), ...(hello.keyShareGroups ?? [])];
  if (offeredGroups.some((group) => /MLKEM|KYBER/i.test(SUPPORTED_GROUPS[group] ?? ""))) findings.push(finding("info", "Post-quantum key exchange detected", "A post-quantum or hybrid group appears in the supported-groups or key-share extensions."));
  if (!findings.length) findings.push(finding("ok", "ClientHello parsed", "The handshake structure, extensions, and fingerprints were decoded successfully."));

  return {
    summary: {
      legacyVersion: hello.legacyVersionName,
      negotiatedVersion: TLS_VERSIONS[version] ?? `Unknown version 0x${hex4(version)}`,
      cipherSuiteCount: hello.cipherSuites.filter((cipher) => !cipher.grease).length,
      extensionCount: hello.extensions.filter((extension) => !extension.grease).length,
      ja3: hello.ja3,
      ja4: hello.ja4
    },
    findings,
    data: hello
  };
}
