/**
 * SSH wire and certificate inspector.
 *
 * Decodes OpenSSH public keys and certificates (the `ssh-…-cert-v01@openssh.com`
 * format), computes their fingerprints and inspects the SSH binary packet
 * protocol, including the KEXINIT algorithm negotiation (RFC 4253, RFC 8332).
 */

import { base64nopad } from "@scure/base";
import { sha256 } from "@noble/hashes/sha2.js";
import { finding, InspectionError, type Finding, type InspectionResult } from "./common";
import { parseBinaryInput } from "./bytes";

const MAX_INPUT = 4 * 1024 * 1024;

export type SshInputMode = "auto" | "key" | "packet";

const CERT_SUFFIX = "-cert-v01@openssh.com";

/** SSH message numbers from RFC 4250 section 4.1.2 and RFC 4253. */
const MESSAGE_NAMES: Record<number, string> = {
  1: "SSH_MSG_DISCONNECT",
  2: "SSH_MSG_IGNORE",
  3: "SSH_MSG_UNIMPLEMENTED",
  4: "SSH_MSG_DEBUG",
  5: "SSH_MSG_SERVICE_REQUEST",
  6: "SSH_MSG_SERVICE_ACCEPT",
  7: "SSH_MSG_EXT_INFO",
  20: "SSH_MSG_KEXINIT",
  21: "SSH_MSG_NEWKEYS",
  30: "SSH_MSG_KEX_ECDH_INIT",
  31: "SSH_MSG_KEX_ECDH_REPLY",
  50: "SSH_MSG_USERAUTH_REQUEST",
  51: "SSH_MSG_USERAUTH_FAILURE",
  52: "SSH_MSG_USERAUTH_SUCCESS",
  53: "SSH_MSG_USERAUTH_BANNER",
  60: "SSH_MSG_USERAUTH_INFO_REQUEST",
  80: "SSH_MSG_GLOBAL_REQUEST",
  81: "SSH_MSG_REQUEST_SUCCESS",
  82: "SSH_MSG_REQUEST_FAILURE"
};

/** Algorithms that are considered weak or broken and should not be negotiated. */
const WEAK_ALGORITHMS: Record<string, string> = {
  "arcfour": "RC4 is broken and removed from OpenSSH defaults.",
  "arcfour128": "RC4 is broken and removed from OpenSSH defaults.",
  "3des-cbc": "Triple DES with CBC is vulnerable to Sweet32 and is disabled by OpenSSH.",
  "3des-ctr": "Triple DES is deprecated and disabled by OpenSSH.",
  "des-cbc": "DES has a 56 bit key and is broken.",
  "blowfish-cbc": "Blowfish is deprecated by OpenSSH.",
  "cast128-cbc": "CAST is deprecated by OpenSSH.",
  "hmac-md5": "HMAC-MD5 is deprecated and disabled by OpenSSH.",
  "hmac-md5-96": "HMAC-MD5 is deprecated and disabled by OpenSSH.",
  "hmac-sha1": "HMAC-SHA1 is deprecated by OpenSSH.",
  "hmac-sha1-96": "HMAC-SHA1 is deprecated by OpenSSH.",
  "diffie-hellman-group1-sha1": "The 1024 bit Diffie-Hellman group is too small.",
  "diffie-hellman-group-exchange-sha1": "The SHA1 key exchange is deprecated by OpenSSH.",
  "ssh-rsa": "ssh-rsa signs with SHA-1 and is disabled by OpenSSH.",
  "ssh-dss": "DSA is disabled by OpenSSH.",
  "rsa-sha1": "RSA with SHA-1 is disabled by OpenSSH.",
  "none": "The none algorithm provides no protection."
};

const CURVE_BITS: Record<string, number> = {
  "nistp256": 256,
  "nistp384": 384,
  "nistp521": 521
};

interface SshString {
  value: Uint8Array;
  next: number;
}

class Reader {
  private offset: number;

  constructor(private readonly data: Uint8Array) {
    this.offset = 0;
  }

  get position(): number {
    return this.offset;
  }

  get remaining(): number {
    return this.data.byteLength - this.offset;
  }

  u8(): number {
    if (this.remaining < 1) throw new InspectionError("Unexpected end of the SSH data.");
    return this.data[this.offset++];
  }

  u32(): number {
    if (this.remaining < 4) throw new InspectionError("Unexpected end of the SSH data.");
    const value =
      ((this.data[this.offset] << 24) |
        (this.data[this.offset + 1] << 16) |
        (this.data[this.offset + 2] << 8) |
        this.data[this.offset + 3]) >>> 0;
    this.offset += 4;
    return value;
  }

  u64(): bigint {
    if (this.remaining < 8) throw new InspectionError("Unexpected end of the SSH data.");
    let value = 0n;
    for (let index = 0; index < 8; index += 1) value = (value << 8n) | BigInt(this.data[this.offset + index]);
    this.offset += 8;
    return value;
  }

  take(length: number): Uint8Array {
    if (length < 0 || this.remaining < length) throw new InspectionError("Unexpected end of the SSH data.");
    const value = this.data.subarray(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }

  /** Raw bytes between two positions, used to copy key material verbatim. */
  raw(start: number, end: number): Uint8Array {
    return this.data.subarray(start, end);
  }

  string(): SshString {
    const length = this.u32();
    return { value: this.take(length), next: this.offset };
  }

  text(): string {
    const value = this.string().value;
    return new TextDecoder().decode(value);
  }

  nameList(): string[] {
    const value = this.text();
    return value.length === 0 ? [] : value.split(",");
  }
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

function toBase64(bytes: Uint8Array): string {
  return base64nopad.encode(bytes);
}

function mpintBits(bytes: Uint8Array): number {
  let index = 0;
  while (index < bytes.byteLength && bytes[index] === 0) index += 1;
  if (index >= bytes.byteLength) return 0;
  let bits = (bytes.byteLength - index) * 8;
  const top = bytes[index];
  let mask = 0x80;
  while (mask > 0 && (top & mask) === 0) {
    bits -= 1;
    mask >>= 1;
  }
  return bits;
}

function fingerprint(blob: Uint8Array): string {
  return `SHA256:${toBase64(sha256(blob))}`;
}

function unixTimeToIso(seconds: bigint): string {
  const milliseconds = Number(seconds) * 1000;
  if (!Number.isFinite(milliseconds)) return "invalid";
  try {
    return new Date(milliseconds).toISOString();
  } catch {
    return "invalid";
  }
}

interface PublicKeyInfo {
  type: string;
  bits?: number;
  curve?: string;
  exponent?: string;
  comment?: string;
  fingerprint: string;
}

interface CertificateInfo {
  type: string;
  baseType: string;
  publicKeyBlob: Uint8Array;
  serial: string;
  kind: "user" | "host" | "unknown";
  keyId: string;
  principals: string[];
  validAfter: string;
  validBefore: string;
  criticalOptions: Array<{ name: string; value: string }>;
  extensions: Array<{ name: string; value: string }>;
  signingKeyType: string;
  signingKeyFingerprint: string;
  signatureType: string;
  signatureLength: number;
  nonce: string;
}

function buildKeyBlob(baseType: string, material: Uint8Array): Uint8Array {
  const typeBytes = new TextEncoder().encode(baseType);
  const blob = new Uint8Array(4 + typeBytes.byteLength + material.byteLength);
  const view = new DataView(blob.buffer);
  view.setUint32(0, typeBytes.byteLength);
  blob.set(typeBytes, 4);
  blob.set(material, 4 + typeBytes.byteLength);
  return blob;
}

function decodePublicKeyBlob(blob: Uint8Array): PublicKeyInfo {
  const reader = new Reader(blob);
  const type = reader.text();
  const info: PublicKeyInfo = { type, fingerprint: fingerprint(blob) };
  switch (type) {
    case "ssh-ed25519": {
      const key = reader.string().value;
      info.bits = key.byteLength * 8;
      break;
    }
    case "ssh-rsa": {
      const exponent = reader.string().value;
      const modulus = reader.string().value;
      info.bits = mpintBits(modulus);
      info.exponent = bytesToHex(exponent).replace(/^00/u, "");
      break;
    }
    case "ecdsa-sha2-nistp256":
    case "ecdsa-sha2-nistp384":
    case "ecdsa-sha2-nistp521": {
      const curve = reader.text();
      const point = reader.string().value;
      info.curve = curve;
      info.bits = CURVE_BITS[curve] ?? point.byteLength * 8;
      break;
    }
    case "ssh-dss": {
      const p = reader.string().value;
      info.bits = mpintBits(p);
      break;
    }
    case "sk-ssh-ed25519@openssh.com":
    case "sk-ecdsa-sha2-nistp256@openssh.com": {
      const key = reader.string().value;
      info.bits = key.byteLength * 8;
      break;
    }
    default:
      break;
  }
  return info;
}

function decodeOptions(reader: Reader): Array<{ name: string; value: string }> {
  const data = reader.string().value;
  const inner = new Reader(data);
  const options: Array<{ name: string; value: string }> = [];
  while (inner.remaining >= 4) {
    const name = inner.text();
    const value = inner.string().value;
    options.push({ name, value: bytesToHex(value) });
  }
  return options;
}

/**
 * Reads the key material that a certificate stores after its nonce. OpenSSH
 * keeps the key blob without the leading type string, so the material is
 * copied verbatim and the type is added back when the blob is rebuilt.
 */
function readCertificateKeyMaterial(reader: Reader, baseType: string): Uint8Array {
  const start = reader.position;
  switch (baseType) {
    case "ssh-ed25519":
      reader.string();
      break;
    case "ssh-rsa":
      reader.string();
      reader.string();
      break;
    case "ecdsa-sha2-nistp256":
    case "ecdsa-sha2-nistp384":
    case "ecdsa-sha2-nistp521":
      reader.string();
      reader.string();
      break;
    case "ssh-dss":
      reader.string();
      reader.string();
      reader.string();
      reader.string();
      break;
    case "sk-ssh-ed25519@openssh.com":
    case "sk-ecdsa-sha2-nistp256@openssh.com":
      reader.string();
      reader.string();
      break;
    default:
      throw new InspectionError(`Unsupported certificate key type ${baseType}.`);
  }
  return reader.raw(start, reader.position);
}

function decodeCertificateBlob(blob: Uint8Array): CertificateInfo {
  const reader = new Reader(blob);
  const type = reader.text();
  const baseType = type.replace(/-cert-v01@openssh\.com$/u, "");
  const nonce = reader.string().value;
  const material = readCertificateKeyMaterial(reader, baseType);
  const serial = reader.u64();
  const certType = reader.u32();
  const keyId = reader.text();
  const principalsBlob = reader.string().value;
  const validAfter = reader.u64();
  const validBefore = reader.u64();
  const criticalOptions = decodeOptions(reader);
  const extensions = decodeOptions(reader);
  reader.string(); // reserved
  const signatureKey = reader.string().value;
  const signature = reader.string().value;

  const principalsReader = new Reader(principalsBlob);
  const principals: string[] = [];
  while (principalsReader.remaining >= 4) principals.push(principalsReader.text());

  const signingKey = decodePublicKeyBlob(signatureKey);
  const signatureReader = new Reader(signature);
  const signatureType = signatureReader.text();

  return {
    type,
    baseType,
    publicKeyBlob: buildKeyBlob(baseType, material),
    serial: serial.toString(),
    kind: certType === 1 ? "user" : certType === 2 ? "host" : "unknown",
    keyId,
    principals,
    validAfter: unixTimeToIso(validAfter),
    validBefore: unixTimeToIso(validBefore),
    criticalOptions,
    extensions,
    signingKeyType: signingKey.type,
    signingKeyFingerprint: signingKey.fingerprint,
    signatureType,
    signatureLength: signature.byteLength,
    nonce: bytesToHex(nonce)
  };
}

interface KexInitInfo {
  cookie: string;
  kexAlgorithms: string[];
  hostKeyAlgorithms: string[];
  encryptionClientToServer: string[];
  encryptionServerToClient: string[];
  macClientToServer: string[];
  macServerToClient: string[];
  compressionClientToServer: string[];
  compressionServerToClient: string[];
  languagesClientToServer: string[];
  languagesServerToClient: string[];
  firstKexPacketFollows: boolean;
  reserved: number;
}

function decodeKexInit(payload: Uint8Array): KexInitInfo {
  const reader = new Reader(payload);
  reader.u8(); // message type
  const cookie = bytesToHex(reader.take(16));
  const kexAlgorithms = reader.nameList();
  const hostKeyAlgorithms = reader.nameList();
  const encryptionClientToServer = reader.nameList();
  const encryptionServerToClient = reader.nameList();
  const macClientToServer = reader.nameList();
  const macServerToClient = reader.nameList();
  const compressionClientToServer = reader.nameList();
  const compressionServerToClient = reader.nameList();
  const languagesClientToServer = reader.nameList();
  const languagesServerToClient = reader.nameList();
  const firstKexPacketFollows = reader.u8() !== 0;
  const reserved = reader.u32();
  return {
    cookie,
    kexAlgorithms,
    hostKeyAlgorithms,
    encryptionClientToServer,
    encryptionServerToClient,
    macClientToServer,
    macServerToClient,
    compressionClientToServer,
    compressionServerToClient,
    languagesClientToServer,
    languagesServerToClient,
    firstKexPacketFollows,
    reserved
  };
}

interface PacketInfo {
  packetLength: number;
  paddingLength: number;
  payloadLength: number;
  messageType: number;
  messageName: string;
  kexInit?: KexInitInfo;
}

function looksLikeKeyText(input: string): boolean {
  return /^(?:ssh-|ecdsa-|sk-|rsa-sha2-)/u.test(input.trim());
}

function parseKeyText(input: string): { blob: Uint8Array; type: string; comment?: string } {
  const parts = input.trim().split(/\s+/u);
  if (parts.length < 2) throw new InspectionError("The OpenSSH key line needs a key type and a base64 blob.");
  const type = parts[0];
  const comment = parts.slice(2).join(" ") || undefined;
  let blob: Uint8Array;
  try {
    blob = parseBinaryInput(parts[1]).bytes;
  } catch {
    throw new InspectionError("The base64 payload of the OpenSSH key line could not be decoded.");
  }
  return { blob, type, comment };
}

function weakAlgorithmFindings(lists: Array<{ label: string; algorithms: string[] }>): Finding[] {
  const findings: Finding[] = [];
  const reported = new Set<string>();
  for (const list of lists) {
    for (const algorithm of list.algorithms) {
      const reason = WEAK_ALGORITHMS[algorithm];
      if (!reason) continue;
      const key = `${algorithm}|${list.label}`;
      if (reported.has(key)) continue;
      reported.add(key);
      findings.push(
        finding("warning", `Weak algorithm offered: ${algorithm}`, `${reason} Offered in ${list.label}.`, list.label)
      );
    }
  }
  return findings;
}

export function inspectSsh(input: string, mode: SshInputMode = "auto"): InspectionResult {
  const trimmed = input.trim();
  if (!trimmed) throw new InspectionError("Paste an OpenSSH key, a certificate, or raw SSH packet bytes.");

  const findings: Finding[] = [];
  const textMode = looksLikeKeyText(trimmed);

  if (mode === "key" || (mode === "auto" && textMode)) {
    const { blob, type, comment } = parseKeyText(trimmed);
    const isCertificate = type.endsWith(CERT_SUFFIX);
    const data: Record<string, unknown> = {
      format: isCertificate ? "OpenSSH certificate" : "OpenSSH public key",
      keyType: type,
      ...(comment ? { comment } : {})
    };
    if (isCertificate) {
      const certificate = decodeCertificateBlob(blob);
      const publicKey = decodePublicKeyBlob(certificate.publicKeyBlob);
      data.certificate = certificate;
      data.publicKey = publicKey;
      // `ssh-keygen -lf` prints the fingerprint of the certified key, so the
      // certificate digest is reported separately.
      data.fingerprint = publicKey.fingerprint;
      data.certificateDigest = fingerprint(blob);
      if (certificate.kind === "host") {
        findings.push(finding("info", "Host certificate", "The certificate signs a host key instead of a user key."));
      }
      if (certificate.criticalOptions.length > 0) {
        findings.push(
          finding(
            "warning",
            "Critical options present",
            `The certificate carries critical options that a client must understand: ${certificate.criticalOptions
              .map((option) => option.name)
              .join(", ")}.`
          )
        );
      }
      if (certificate.validBefore !== "invalid" && new Date(certificate.validBefore).getTime() < Date.now()) {
        findings.push(finding("warning", "Certificate expired", `The certificate expired at ${certificate.validBefore}.`));
      }
    } else {
      data.publicKey = decodePublicKeyBlob(blob);
      data.fingerprint = (data.publicKey as PublicKeyInfo).fingerprint;
      if (type.endsWith("ssh-rsa") || type.endsWith("ssh-dss")) {
        findings.push(
          finding("warning", "SHA-1 signature algorithm", `${type} signs with SHA-1 and is rejected by current OpenSSH clients.`)
        );
      }
    }
    return {
      summary: {
        format: data.format as string,
        keyType: type,
        fingerprint: data.fingerprint as string,
        ...(isCertificate ? { keyId: (data.certificate as CertificateInfo).keyId, serial: (data.certificate as CertificateInfo).serial } : {}),
        ...(comment ? { comment } : {})
      },
      findings,
      data
    };
  }

  const bytes = parseBinaryInput(trimmed).bytes;
  if (bytes.byteLength > MAX_INPUT) throw new InspectionError("Input is larger than the 4 MiB safety limit.");

  const packets: PacketInfo[] = [];
  let cursor = 0;
  let banner: string | undefined;

  // Skip the version exchange banner when the capture starts with it.
  if (bytes.byteLength > 4 && bytes[0] === 0x53 && bytes[1] === 0x53 && bytes[2] === 0x48 && bytes[3] === 0x2d) {
    const end = bytes.indexOf(0x0a);
    if (end > 0) {
      banner = new TextDecoder().decode(bytes.subarray(0, end)).trim();
      cursor = end + 1;
    }
  }

  while (cursor + 5 <= bytes.byteLength) {
    const reader = new Reader(bytes.subarray(cursor));
    const packetLength = reader.u32();
    if (packetLength < 8 || packetLength > bytes.byteLength - cursor - 4) {
      if (packets.length === 0) {
        throw new InspectionError(
          `The first SSH packet declares ${packetLength} bytes, which does not fit in the remaining data. Paste a complete SSH packet or key.`
        );
      }
      break;
    }
    const paddingLength = reader.u8();
    const payloadLength = packetLength - paddingLength - 1;
    if (payloadLength < 1) throw new InspectionError("The SSH packet declares an empty payload.");
    const payload = reader.take(payloadLength);
    const messageType = payload[0];
    const packet: PacketInfo = {
      packetLength,
      paddingLength,
      payloadLength,
      messageType,
      messageName: MESSAGE_NAMES[messageType] ?? `SSH_MSG_${messageType}`
    };
    if (messageType === 20) packet.kexInit = decodeKexInit(payload);
    packets.push(packet);
    cursor += 4 + packetLength;
  }

  if (packets.length === 0) {
    throw new InspectionError("No SSH binary packet was found in the input.");
  }

  const data = {
    format: "SSH binary packet",
    ...(banner ? { banner } : {}),
    packetCount: packets.length,
    packets
  };

  for (const packet of packets) {
    if (!packet.kexInit) continue;
    const kex = packet.kexInit;
    findings.push(
      ...weakAlgorithmFindings([
        { label: "key exchange algorithms", algorithms: kex.kexAlgorithms },
        { label: "host key algorithms", algorithms: kex.hostKeyAlgorithms },
        { label: "encryption (client to server)", algorithms: kex.encryptionClientToServer },
        { label: "encryption (server to client)", algorithms: kex.encryptionServerToClient },
        { label: "MAC (client to server)", algorithms: kex.macClientToServer },
        { label: "MAC (server to client)", algorithms: kex.macServerToClient }
      ])
    );
    if (!kex.hostKeyAlgorithms.some((algorithm) => algorithm.includes("rsa-sha2-256") || algorithm.includes("rsa-sha2-512") || algorithm.includes("ed25519") || algorithm.includes("ecdsa"))) {
      findings.push(
        finding("warning", "No modern host key algorithm", "The host key algorithms do not include RSA-SHA2, Ed25519 or ECDSA.")
      );
    }
    if (!kex.kexAlgorithms.some((algorithm) => algorithm.includes("curve25519") || algorithm.includes("ecdh") || algorithm.includes("sntrup") || algorithm.includes("mlkem"))) {
      findings.push(
        finding("warning", "No modern key exchange algorithm", "The key exchange list does not include Curve25519, ECDH or a post-quantum hybrid.")
      );
    }
  }

  const first = packets[0];
  return {
    summary: {
      format: data.format,
      ...(banner ? { banner } : {}),
      packetCount: packets.length,
      messageType: first.messageName,
      ...(first.kexInit
        ? {
            kexAlgorithms: first.kexInit.kexAlgorithms,
            hostKeyAlgorithms: first.kexInit.hostKeyAlgorithms,
            encryption: first.kexInit.encryptionClientToServer
          }
        : {})
    },
    findings,
    data
  };
}
