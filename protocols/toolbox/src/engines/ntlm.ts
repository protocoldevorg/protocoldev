/**
 * NTLM (MS-NLMP) message inspector.
 *
 * Decodes the three NTLMSSP messages used by the NTLM challenge/response
 * handshake: NEGOTIATE (type 1), CHALLENGE (type 2) and AUTHENTICATE (type 3),
 * including the negotiate flags, the target info AV_PAIRs and the NTLMv2
 * response structure described in MS-NLMP 3.3.3.5.
 */

import { finding, InspectionError, type Finding, type InspectionResult } from "./common";
import { parseBinaryInput } from "./bytes";

const SIGNATURE = "4e544c4d53535000";
const MAX_INPUT = 1024 * 1024;

export type NtlmMessageKind = "negotiate" | "challenge" | "authenticate";

const MESSAGE_NAMES: Record<number, { kind: NtlmMessageKind; name: string }> = {
  1: { kind: "negotiate", name: "NTLM Type 1 (Negotiate)" },
  2: { kind: "challenge", name: "NTLM Type 2 (Challenge)" },
  3: { kind: "authenticate", name: "NTLM Type 3 (Authenticate)" }
};

/** MS-NLMP 2.2.2.5 negotiate flags. */
const NEGOTIATE_FLAGS: Record<string, string> = {
  "2147483648": "NTLMSSP_NEGOTIATE_56",
  "1073741824": "NTLMSSP_NEGOTIATE_KEY_EXCH",
  "536870912": "NTLMSSP_NEGOTIATE_128",
  "33554432": "NTLMSSP_NEGOTIATE_VERSION",
  "8388608": "NTLMSSP_NEGOTIATE_TARGET_INFO",
  "1048576": "NTLMSSP_NEGOTIATE_IDENTIFY",
  "524288": "NTLMSSP_NEGOTIATE_EXTENDED_SESSION_SECURITY",
  "262144": "NTLMSSP_NEGOTIATE_TARGET",
  "32768": "NTLMSSP_NEGOTIATE_ALWAYS_SIGN",
  "8192": "NTLMSSP_NEGOTIATE_OEM_WORKSTATION_SUPPLIED",
  "4096": "NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED",
  "2048": "NTLMSSP_NEGOTIATE_ANONYMOUS",
  "1024": "NTLMSSP_NEGOTIATE_NT_ONLY",
  "512": "NTLMSSP_NEGOTIATE_NTLM",
  "128": "NTLMSSP_NEGOTIATE_LM_KEY",
  "64": "NTLMSSP_NEGOTIATE_DATAGRAM",
  "32": "NTLMSSP_NEGOTIATE_SEAL",
  "16": "NTLMSSP_NEGOTIATE_SIGN",
  "4": "NTLMSSP_REQUEST_TARGET",
  "1": "NTLMSSP_NEGOTIATE_UNICODE"
};

/** MS-NLMP 2.2.2.1 AV_PAIR identifiers. */
const AV_PAIR_NAMES: Record<number, string> = {
  0: "MsvAvEOL",
  1: "MsvAvNbComputerName",
  2: "MsvAvNbDomainName",
  3: "MsvAvDnsComputerName",
  4: "MsvAvDnsDomainName",
  5: "MsvAvDnsTreeName",
  6: "MsvAvFlags",
  7: "MsvAvTimestamp",
  8: "MsvAvSingleHost",
  9: "MsvAvTargetName",
  10: "MsvAvChannelBindings",
  11: "MsvAvResourceSupport",
  12: "MsvAvResourceType",
  13: "MsvAvDisplayName",
  14: "MsvAvServicePrincipalName"
};

/** AV pairs that carry UTF-16LE strings; the NetBIOS names stay in ASCII. */
const AV_PAIR_TEXT_ENCODING: Record<number, "utf16" | "ascii"> = {
  1: "ascii",
  2: "ascii",
  3: "utf16",
  4: "utf16",
  5: "utf16",
  9: "utf16",
  13: "utf16",
  14: "utf16"
};

interface AvPair {
  id: number;
  name: string;
  length: number;
  value?: string;
  timestamp?: string;
  flags?: number;
  hex?: string;
}

interface FlagInfo {
  value: number;
  hex: string;
  names: string[];
}

interface SecurityBuffer {
  length: number;
  maxLength: number;
  offset: number;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

function readU16(bytes: Uint8Array, offset: number): number | undefined {
  if (offset < 0 || offset + 2 > bytes.byteLength) return undefined;
  return bytes[offset] | (bytes[offset + 1] << 8);
}

function readU32(bytes: Uint8Array, offset: number): number | undefined {
  if (offset < 0 || offset + 4 > bytes.byteLength) return undefined;
  return (
    (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0
  );
}

function readBytes(bytes: Uint8Array, offset: number, length: number): Uint8Array | undefined {
  if (offset < 0 || length < 0 || offset + length > bytes.byteLength) return undefined;
  return bytes.subarray(offset, offset + length);
}

function decodeText(bytes: Uint8Array, unicode: boolean): string {
  if (bytes.byteLength === 0) return "";
  if (unicode) {
    try {
      return new TextDecoder("utf-16le").decode(bytes);
    } catch {
      return bytesToHex(bytes);
    }
  }
  try {
    return new TextDecoder("windows-1252").decode(bytes);
  } catch {
    return bytesToHex(bytes);
  }
}

function decodeFlags(value: number): FlagInfo {
  const names: string[] = [];
  for (const [mask, name] of Object.entries(NEGOTIATE_FLAGS)) {
    if ((value & Number(mask)) !== 0) names.push(name);
  }
  return { value, hex: `0x${(value >>> 0).toString(16).padStart(8, "0")}`, names };
}

function fileTimeToIso(bytes: Uint8Array): string | undefined {
  if (bytes.byteLength < 8) return undefined;
  let ticks = 0n;
  for (let index = 7; index >= 0; index -= 1) ticks = (ticks << 8n) | BigInt(bytes[index]);
  const milliseconds = Number(ticks / 10_000n) - 11_644_473_600_000;
  if (!Number.isFinite(milliseconds)) return undefined;
  try {
    return new Date(milliseconds).toISOString();
  } catch {
    return undefined;
  }
}

/** Parses an AV_PAIR list (MS-NLMP 2.2.2.1). */
function decodeAvPairs(bytes: Uint8Array): { pairs: AvPair[]; error?: string } {
  const pairs: AvPair[] = [];
  let offset = 0;
  while (offset + 4 <= bytes.byteLength) {
    const id = readU16(bytes, offset);
    const length = readU16(bytes, offset + 2);
    if (id === undefined || length === undefined) break;
    offset += 4;
    if (id === 0) break;
    const value = readBytes(bytes, offset, length);
    if (!value) {
      return { pairs, error: `AV pair ${id} claims ${length} bytes but the buffer ends early.` };
    }
    offset += length;
    const name = AV_PAIR_NAMES[id] ?? `MsvAvUnknown(${id})`;
    const pair: AvPair = { id, name, length };
    const encoding = AV_PAIR_TEXT_ENCODING[id];
    if (encoding) {
      pair.value = decodeText(value, encoding === "utf16");
    } else if (id === 7) {
      pair.timestamp = fileTimeToIso(value);
      pair.hex = bytesToHex(value);
    } else if (id === 6 && value.byteLength >= 4) {
      pair.flags = readU32(value, 0);
    } else {
      pair.hex = bytesToHex(value);
    }
    pairs.push(pair);
  }
  return { pairs };
}

/** Reads a security buffer descriptor (length, max length, offset). */
function readSecurityBuffer(bytes: Uint8Array, offset: number): SecurityBuffer | undefined {
  const length = readU16(bytes, offset);
  const maxLength = readU16(bytes, offset + 2);
  const bufferOffset = readU32(bytes, offset + 4);
  if (length === undefined || maxLength === undefined || bufferOffset === undefined) return undefined;
  return { length, maxLength, offset: bufferOffset };
}

function readPayload(
  bytes: Uint8Array,
  buffer: SecurityBuffer | undefined,
  unicode: boolean
): { text?: string; hex?: string } {
  if (!buffer || buffer.length === 0) return {};
  const payload = readBytes(bytes, buffer.offset, buffer.length);
  if (!payload) return { hex: undefined };
  return { text: decodeText(payload, unicode), hex: bytesToHex(payload) };
}

interface NtlmV2Response {
  layout: "proof-prefix" | "proof-suffix" | "unknown";
  version?: number;
  hiVersion?: number;
  timestamp?: string;
  clientChallenge?: string;
  proofString?: string;
  avPairs: AvPair[];
  rawLength: number;
}

/**
 * Parses an NTLMv2 response blob. MS-NLMP 3.3.3.5 places the NT proof string
 * after the AV pairs while Impacket and other tooling place it in front, so
 * both layouts are recognised.
 */
function decodeNtlmV2Response(bytes: Uint8Array): NtlmV2Response | undefined {
  if (bytes.byteLength < 28) return undefined;
  let cursor = 0;
  let proofPrefix = false;
  if (bytes[0] === 0x01 && bytes[1] === 0x01) {
    cursor = 0;
  } else if (bytes[16] === 0x01 && bytes[17] === 0x01) {
    proofPrefix = true;
    cursor = 16;
  } else {
    return undefined;
  }

  const version = bytes[cursor];
  const hiVersion = bytes[cursor + 1];
  const timestampBytes = readBytes(bytes, cursor + 8, 8);
  const clientChallenge = readBytes(bytes, cursor + 16, 8);
  const avStart = cursor + 28;

  // The AV pairs run until the EOL marker; the canonical layout adds four
  // reserved bytes and the 16 byte proof string after them.
  let end = avStart;
  let avEnd = avStart;
  while (end + 4 <= bytes.byteLength) {
    const id = readU16(bytes, end);
    const length = readU16(bytes, end + 2);
    if (id === undefined || length === undefined) break;
    if (id === 0) {
      avEnd = end + 4;
      break;
    }
    end += 4 + length;
    avEnd = end;
  }

  const avBytes = readBytes(bytes, avStart, Math.max(0, avEnd - avStart)) ?? new Uint8Array(0);
  const { pairs } = decodeAvPairs(avBytes);

  let proofString: string | undefined;
  let layout: NtlmV2Response["layout"] = "unknown";
  if (proofPrefix) {
    proofString = bytesToHex(bytes.subarray(0, 16));
    layout = "proof-prefix";
  } else if (bytes.byteLength >= 16) {
    proofString = bytesToHex(bytes.subarray(bytes.byteLength - 16));
    layout = "proof-suffix";
  }

  return {
    layout,
    version,
    hiVersion,
    timestamp: timestampBytes ? fileTimeToIso(timestampBytes) : undefined,
    clientChallenge: clientChallenge ? bytesToHex(clientChallenge) : undefined,
    proofString,
    avPairs: pairs,
    rawLength: bytes.byteLength
  };
}

interface NtlmMessage {
  messageType: number;
  messageName: string;
  kind: NtlmMessageKind;
  flags: FlagInfo;
  domain?: string;
  user?: string;
  workstation?: string;
  targetName?: string;
  serverChallenge?: string;
  targetInfo?: { pairs: AvPair[] };
  lmResponse?: { length: number; hex: string };
  ntResponse?: {
    length: number;
    hex: string;
    version: "NTLMv1" | "NTLMv2" | "unknown";
    v2?: NtlmV2Response;
  };
  sessionKey?: { length: number };
  encryptedRandomSessionKey?: { length: number };
  mic?: { length: number; hex: string };
  version?: { productMajor: number; productMinor: number; build: number; reserved: number; ntlmRevision: number };
}

function decodeVersion(bytes: Uint8Array): NtlmMessage["version"] {
  return {
    productMajor: bytes[0] ?? 0,
    productMinor: bytes[1] ?? 0,
    build: readU16(bytes, 2) ?? 0,
    reserved: readU16(bytes, 4) ?? 0,
    ntlmRevision: bytes[7] ?? 0
  };
}

function decodeNegotiate(bytes: Uint8Array): NtlmMessage {
  // NEGOTIATE_MESSAGE: signature (8), message type (4), flags (4), then the
  // domain and workstation security buffers.
  const flags = readU32(bytes, 12) ?? 0;
  const unicode = (flags & 0x00000001) !== 0;
  const domainBuffer = readSecurityBuffer(bytes, 16);
  const workstationBuffer = readSecurityBuffer(bytes, 24);
  const domain = readPayload(bytes, domainBuffer, unicode);
  const workstation = readPayload(bytes, workstationBuffer, unicode);
  return {
    messageType: 1,
    messageName: MESSAGE_NAMES[1].name,
    kind: "negotiate",
    flags: decodeFlags(flags),
    ...(domain.text !== undefined ? { domain: domain.text } : {}),
    ...(workstation.text !== undefined ? { workstation: workstation.text } : {}),
    ...((flags & 0x02000000) !== 0 && bytes.byteLength >= 40
      ? { version: decodeVersion(bytes.subarray(32, 40)) }
      : {})
  };
}

function decodeChallenge(bytes: Uint8Array): NtlmMessage {
  const targetNameBuffer = readSecurityBuffer(bytes, 12);
  const flags = readU32(bytes, 20) ?? 0;
  const unicode = (flags & 0x00000001) !== 0;
  const targetName = readPayload(bytes, targetNameBuffer, unicode);
  const serverChallenge = readBytes(bytes, 24, 8);
  const targetInfoBuffer = readSecurityBuffer(bytes, 40);
  const targetInfoBytes = targetInfoBuffer ? readBytes(bytes, targetInfoBuffer.offset, targetInfoBuffer.length) : undefined;
  const targetInfo = targetInfoBytes ? decodeAvPairs(targetInfoBytes) : undefined;
  return {
    messageType: 2,
    messageName: MESSAGE_NAMES[2].name,
    kind: "challenge",
    flags: decodeFlags(flags),
    ...(targetName.text !== undefined ? { targetName: targetName.text } : {}),
    ...(serverChallenge ? { serverChallenge: bytesToHex(serverChallenge) } : {}),
    ...(targetInfo ? { targetInfo: { pairs: targetInfo.pairs } } : {}),
    ...((flags & 0x02000000) !== 0 && bytes.byteLength >= 56
      ? { version: decodeVersion(bytes.subarray(48, 56)) }
      : {})
  };
}

function decodeAuthenticate(bytes: Uint8Array): NtlmMessage {
  const lmBuffer = readSecurityBuffer(bytes, 12);
  const ntBuffer = readSecurityBuffer(bytes, 20);
  const domainBuffer = readSecurityBuffer(bytes, 28);
  const userBuffer = readSecurityBuffer(bytes, 36);
  const workstationBuffer = readSecurityBuffer(bytes, 44);
  const sessionKeyBuffer = readSecurityBuffer(bytes, 52);
  const flags = readU32(bytes, 60) ?? 0;
  const unicode = (flags & 0x00000001) !== 0;

  const lmBytes = lmBuffer ? readBytes(bytes, lmBuffer.offset, lmBuffer.length) : undefined;
  const ntBytes = ntBuffer ? readBytes(bytes, ntBuffer.offset, ntBuffer.length) : undefined;
  const domain = readPayload(bytes, domainBuffer, unicode);
  const user = readPayload(bytes, userBuffer, unicode);
  const workstation = readPayload(bytes, workstationBuffer, unicode);

  let version: NtlmMessage["version"];
  let mic: NtlmMessage["mic"];
  if ((flags & 0x02000000) !== 0 && bytes.byteLength >= 72) {
    version = decodeVersion(bytes.subarray(64, 72));
    const micBytes = readBytes(bytes, 72, 16);
    if (micBytes) mic = { length: 16, hex: bytesToHex(micBytes) };
  }

  let ntResponse: NtlmMessage["ntResponse"];
  if (ntBytes && ntBytes.byteLength > 0) {
    const v2 = decodeNtlmV2Response(ntBytes);
    const versionName: "NTLMv1" | "NTLMv2" | "unknown" = v2
      ? "NTLMv2"
      : ntBytes.byteLength === 24
        ? "NTLMv1"
        : "unknown";
    ntResponse = { length: ntBytes.byteLength, hex: bytesToHex(ntBytes), version: versionName, ...(v2 ? { v2 } : {}) };
  }

  return {
    messageType: 3,
    messageName: MESSAGE_NAMES[3].name,
    kind: "authenticate",
    flags: decodeFlags(flags),
    ...(domain.text !== undefined ? { domain: domain.text } : {}),
    ...(user.text !== undefined ? { user: user.text } : {}),
    ...(workstation.text !== undefined ? { workstation: workstation.text } : {}),
    ...(lmBytes ? { lmResponse: { length: lmBytes.byteLength, hex: bytesToHex(lmBytes) } } : {}),
    ...(ntResponse ? { ntResponse } : {}),
    ...(sessionKeyBuffer && sessionKeyBuffer.length > 0
      ? { sessionKey: { length: sessionKeyBuffer.length } }
      : {}),
    ...(version ? { version } : {}),
    ...(mic ? { mic } : {})
  };
}

/** Strips an `Authorization: NTLM <base64>` prefix when present. */
function stripHeaderPrefix(input: string): { value: string; prefix?: string } {
  const trimmed = input.trim();
  const match = /^(?:authorization\s*:\s*)?ntlm\s+([A-Za-z0-9+/=]+)$/iu.exec(trimmed);
  if (match) return { value: match[1], prefix: trimmed.slice(0, trimmed.length - match[1].length).trim() };
  return { value: trimmed };
}

function summarize(message: NtlmMessage): Record<string, unknown> {
  const summary: Record<string, unknown> = {
    messageType: message.messageName,
    flags: message.flags.names
  };
  if (message.domain) summary.domain = message.domain;
  if (message.user) summary.user = message.user;
  if (message.kind === "authenticate" && message.workstation) summary.workstation = message.workstation;
  if (message.targetName) summary.targetName = message.targetName;
  if (message.serverChallenge) summary.serverChallenge = message.serverChallenge;
  if (message.targetInfo) {
    const dns = message.targetInfo.pairs.find((pair) => pair.name === "MsvAvDnsDomainName");
    const computer = message.targetInfo.pairs.find((pair) => pair.name === "MsvAvDnsComputerName");
    if (dns?.value) summary.dnsDomain = dns.value;
    if (computer?.value) summary.dnsComputer = computer.value;
  }
  if (message.ntResponse) summary.ntResponse = message.ntResponse.version;
  return summary;
}

export function inspectNtlm(input: string): InspectionResult {
  const { value, prefix } = stripHeaderPrefix(input);
  if (!value) throw new InspectionError("Paste an NTLM token, for example the base64 payload of an `Authorization: NTLM …` header.");
  const parsed = parseBinaryInput(value);
  const bytes = parsed.bytes;
  if (bytes.byteLength > MAX_INPUT) throw new InspectionError("Input is larger than the 1 MiB safety limit.");
  if (bytes.byteLength < 12) throw new InspectionError("The input is too short to be an NTLMSSP message.");

  const signature = bytesToHex(bytes.subarray(0, 8));
  if (signature !== SIGNATURE) {
    throw new InspectionError("Expected the NTLMSSP signature `NTLMSSP\\0` at the start of the message.");
  }

  const messageType = readU32(bytes, 8);
  if (messageType === undefined || !MESSAGE_NAMES[messageType]) {
    throw new InspectionError(`Unsupported NTLMSSP message type ${messageType ?? "?"}.`);
  }

  const message =
    messageType === 1
      ? decodeNegotiate(bytes)
      : messageType === 2
        ? decodeChallenge(bytes)
        : decodeAuthenticate(bytes);

  const findings: Finding[] = [];
  if (prefix) {
    findings.push(finding("info", "Authorization header prefix removed", "The `Authorization: NTLM …` prefix was stripped before decoding."));
  }

  const flagNames = message.flags.names;
  if (flagNames.includes("NTLMSSP_NEGOTIATE_ANONYMOUS")) {
    findings.push(finding("warning", "Anonymous NTLM authentication", "The message requests an anonymous NTLM session."));
  }
  if (message.kind === "authenticate") {
    if (!flagNames.includes("NTLMSSP_NEGOTIATE_EXTENDED_SESSION_SECURITY")) {
      findings.push(
        finding("warning", "Extended session security is not negotiated", "NTLMv1 responses are replayable and expose the NT hash to offline attacks.")
      );
    }
    if (message.ntResponse?.version === "NTLMv1") {
      findings.push(
        finding("warning", "NTLMv1 response", "The NT response is 24 bytes, which is the NTLMv1 format derived from the NT hash.")
      );
    }
    if (message.mic && /^0+$/u.test(message.mic.hex)) {
      findings.push(finding("info", "MIC field is present but empty", "The 16 byte message integrity code field is all zeroes."));
    }
  }
  if (message.kind === "challenge" && message.targetInfo?.pairs.length === 0) {
    findings.push(finding("info", "No target info in the challenge", "The server did not send an AV_PAIR list, so the client cannot build an NTLMv2 response."));
  }

  return { summary: summarize(message), findings, data: message };
}
