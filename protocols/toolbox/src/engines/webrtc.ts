/**
 * WebRTC inspector for SDP session descriptions and STUN/TURN packets.
 *
 * The engine parses SDP offers and answers, compares them (codecs, payload
 * types, ICE credentials, DTLS roles, and candidates), and decodes STUN and
 * TURN messages including the address attributes, the error code, and the
 * fingerprint.
 */

import { bytesToHex, finding, InspectionError, type Finding, type InspectionResult } from "./common";

const MAX_INPUT = 5 * 1024 * 1024;

export type WebRtcMode = "auto" | "sdp" | "compare" | "stun";

export interface WebRtcInput {
  /** The SDP text, the offer, or the hexadecimal STUN packet. */
  input: string;
  /** The answer session description for the offer and answer comparison. */
  answer?: string;
  /** Mode of the inspection. */
  mode?: WebRtcMode;
  /** Password used for the MESSAGE-INTEGRITY check of a STUN message. */
  password?: string;
}

interface IceCandidate {
  foundation?: string;
  component?: number;
  protocol?: string;
  priority?: number;
  address?: string;
  port?: number;
  type?: string;
  relatedAddress?: string;
  relatedPort?: number;
  extensions: Record<string, string>;
}

interface SdpMedia {
  index: number;
  type: string;
  port: number;
  portCount: number;
  protocol: string;
  formats: string[];
  mid?: string;
  direction?: string;
  connection?: string;
  rtcp?: string;
  bandwidth?: string;
  rtpmap: Record<string, { codec: string; clockRate?: number; channels?: number }>;
  fmtp: Record<string, string>;
  rtcpFb: Record<string, string[]>;
  extmap: Record<string, string>;
  candidates: IceCandidate[];
  iceUfrag?: string;
  icePwd?: string;
  iceOptions?: string[];
  fingerprint?: { algorithm: string; value: string };
  setup?: string;
  ssrcs: Array<{ id: number; attributes: Record<string, string> }>;
  ssrcGroups: Array<{ semantics: string; ids: number[] }>;
  rtcpMux?: boolean;
  rtcpReducedSize?: boolean;
  sctpPort?: number;
  maxMessageSize?: number;
  msid?: string;
  bundleOnly?: boolean;
  attributes: string[];
}

interface SdpSession {
  version?: string;
  origin?: { username: string; sessionId: string; version: string; netType: string; addrType: string; address: string };
  name?: string;
  timing?: { start?: string; stop?: string };
  connection?: string;
  bandwidth?: string;
  groups: Array<{ semantics: string; mids: string[] }>;
  attributes: string[];
  media: SdpMedia[];
}

function splitLines(value: string): string[] {
  return value.replace(/\r\n/gu, "\n").replace(/\r/gu, "\n").split("\n");
}

function parseOrigin(value: string): SdpSession["origin"] {
  const parts = value.split(" ");
  return {
    username: parts[0] ?? "",
    sessionId: parts[1] ?? "",
    version: parts[2] ?? "",
    netType: parts[3] ?? "",
    addrType: parts[4] ?? "",
    address: parts.slice(5).join(" ")
  };
}

function parseCandidate(value: string): IceCandidate {
  const parts = value.split(" ");
  const candidate: IceCandidate = { extensions: {} };
  if (parts[0]) candidate.foundation = parts[0];
  if (parts[1]) candidate.component = Number(parts[1]);
  if (parts[2]) candidate.protocol = parts[2];
  if (parts[3]) candidate.priority = Number(parts[3]);
  if (parts[4]) candidate.address = parts[4];
  if (parts[5]) candidate.port = Number(parts[5]);
  for (let index = 6; index < parts.length; index += 2) {
    const key = parts[index];
    const value2 = parts[index + 1];
    if (!key) continue;
    if (key === "raddr") candidate.relatedAddress = value2;
    else if (key === "rport") candidate.relatedPort = value2 ? Number(value2) : undefined;
    else candidate.extensions[key] = value2 ?? "";
  }
  if (candidate.extensions["typ"]) candidate.type = candidate.extensions["typ"];
  return candidate;
}

/** Parses an SDP session description. */
export function parseSdp(text: string): SdpSession {
  const session: SdpSession = { groups: [], attributes: [], media: [] };
  let media: SdpMedia | undefined;
  const lines = splitLines(text).filter((line) => line.trim().length > 0);
  for (const line of lines) {
    const separator = line.indexOf(":");
    const type = line.slice(0, 1);
    const body = line.slice(2);
    const value = separator > 0 ? line.slice(separator + 1) : "";
    if (type === "v") {
      session.version = body.trim();
      continue;
    }
    if (type === "o") {
      session.origin = parseOrigin(body.trim());
      continue;
    }
    if (type === "s") {
      session.name = body.trim();
      continue;
    }
    if (type === "t") {
      const [start, stop] = body.trim().split(" ");
      session.timing = { ...(start ? { start } : {}), ...(stop ? { stop } : {}) };
      continue;
    }
    if (type === "m") {
      const parts = body.trim().split(" ");
      const portField = parts[1] ?? "0";
      const [port, count] = portField.split("/");
      media = {
        index: session.media.length,
        type: parts[0] ?? "",
        port: Number(port),
        portCount: count ? Number(count) : 1,
        protocol: parts[2] ?? "",
        formats: parts.slice(3),
        rtpmap: {},
        fmtp: {},
        rtcpFb: {},
        extmap: {},
        candidates: [],
        ssrcs: [],
        ssrcGroups: [],
        attributes: []
      };
      session.media.push(media);
      continue;
    }
    if (!media) {
      if (type === "c") session.connection = body.trim();
      else if (type === "b") session.bandwidth = body.trim();
      else if (type === "a") {
        if (body.startsWith("group:")) {
          const [semantics, ...mids] = body.slice("group:".length).split(" ");
          session.groups.push({ semantics, mids });
        } else {
          session.attributes.push(body);
        }
      }
      continue;
    }
    switch (type) {
      case "c":
        media.connection = body.trim();
        break;
      case "b":
        media.bandwidth = body.trim();
        break;
      case "a": {
        media.attributes.push(body);
        const attribute = body;
        if (attribute.startsWith("mid:")) media.mid = attribute.slice("mid:".length).trim();
        else if (["sendrecv", "sendonly", "recvonly", "inactive"].includes(attribute)) media.direction = attribute;
        else if (attribute.startsWith("rtpmap:")) {
          const [payload, description] = attribute.slice("rtpmap:".length).split(" ");
          const [codec, rate, channels] = (description ?? "").split("/");
          if (payload) {
            media.rtpmap[payload] = {
              codec: codec ?? "",
              ...(rate ? { clockRate: Number(rate) } : {}),
              ...(channels ? { channels: Number(channels) } : {})
            };
          }
        } else if (attribute.startsWith("fmtp:")) {
          const [payload, parameters] = attribute.slice("fmtp:".length).split(" ");
          if (payload) media.fmtp[payload] = parameters ?? "";
        } else if (attribute.startsWith("rtcp-fb:")) {
          const [payload, feedback] = attribute.slice("rtcp-fb:".length).split(" ");
          if (payload) media.rtcpFb[payload] = [...(media.rtcpFb[payload] ?? []), feedback ?? ""];
        } else if (attribute.startsWith("extmap:")) {
          const [id, uri] = attribute.slice("extmap:".length).split(" ");
          if (id) media.extmap[id] = uri ?? "";
        } else if (attribute.startsWith("candidate:")) {
          media.candidates.push(parseCandidate(attribute.slice("candidate:".length)));
        } else if (attribute.startsWith("ice-ufrag:")) media.iceUfrag = attribute.slice("ice-ufrag:".length).trim();
        else if (attribute.startsWith("ice-pwd:")) media.icePwd = attribute.slice("ice-pwd:".length).trim();
        else if (attribute.startsWith("ice-options:")) media.iceOptions = attribute.slice("ice-options:".length).split(" ");
        else if (attribute.startsWith("fingerprint:")) {
          const [algorithm, value2] = attribute.slice("fingerprint:".length).trim().split(" ");
          media.fingerprint = { algorithm: algorithm ?? "", value: value2 ?? "" };
        } else if (attribute.startsWith("setup:")) media.setup = attribute.slice("setup:".length).trim();
        else if (attribute.startsWith("ssrc-group:")) {
          const [semantics, ...ids] = attribute.slice("ssrc-group:".length).split(" ");
          media.ssrcGroups.push({ semantics, ids: ids.map((id) => Number(id)) });
        } else if (attribute.startsWith("ssrc:")) {
          const [id, ...rest] = attribute.slice("ssrc:".length).split(" ");
          const ssrc = media.ssrcs.find((entry) => entry.id === Number(id));
          const attributes = ssrc?.attributes ?? {};
          if (rest.length > 0) attributes[rest[0]] = rest.slice(1).join(" ");
          if (!ssrc) media.ssrcs.push({ id: Number(id), attributes });
        } else if (attribute === "rtcp-mux") media.rtcpMux = true;
        else if (attribute === "rtcp-rsize") media.rtcpReducedSize = true;
        else if (attribute === "bundle-only") media.bundleOnly = true;
        else if (attribute.startsWith("sctp-port:")) media.sctpPort = Number(attribute.slice("sctp-port:".length));
        else if (attribute.startsWith("max-message-size:")) {
          media.maxMessageSize = Number(attribute.slice("max-message-size:".length));
        } else if (attribute.startsWith("msid:")) media.msid = attribute.slice("msid:".length);
        else if (attribute.startsWith("rtcp:")) media.rtcp = body.trim();
        break;
      }
      default:
        break;
    }
  }
  return session;
}

interface CodecComparison {
  mid?: string;
  mediaType: string;
  payloadType: string;
  offer?: string;
  answer?: string;
  issue?: string;
}

interface MediaComparison {
  mid?: string;
  offerType: string;
  answerType: string;
  codecs: CodecComparison[];
  missingInAnswer: string[];
  extraInAnswer: string[];
  direction?: string;
  issues: string[];
}

/** Compares an offer with an answer and reports the mismatches. */
export function compareSdp(offerText: string, answerText: string): MediaComparison[] {
  const offer = parseSdp(offerText);
  const answer = parseSdp(answerText);
  const comparisons: MediaComparison[] = [];
  const answerByMid = new Map(answer.media.map((media) => [media.mid ?? String(media.index), media]));
  for (const offerMedia of offer.media) {
    const key = offerMedia.mid ?? String(offerMedia.index);
    const answerMedia = answerByMid.get(key);
    const comparison: MediaComparison = {
      mid: offerMedia.mid,
      offerType: offerMedia.type,
      answerType: answerMedia?.type ?? "",
      codecs: [],
      missingInAnswer: [],
      extraInAnswer: [],
      issues: []
    };
    if (!answerMedia) {
      comparison.issues.push(`The answer does not contain the media section ${key}.`);
      comparisons.push(comparison);
      continue;
    }
    if (offerMedia.type !== answerMedia.type) {
      comparison.issues.push(`The answer changes the media type from ${offerMedia.type} to ${answerMedia.type}.`);
    }
    const offerFormats = new Set(offerMedia.formats);
    const answerFormats = new Set(answerMedia.formats);
    for (const format of answerMedia.formats) {
      if (!offerFormats.has(format)) {
        comparison.extraInAnswer.push(format);
        comparison.codecs.push({
          mid: offerMedia.mid,
          mediaType: offerMedia.type,
          payloadType: format,
          answer: answerMedia.rtpmap[format]?.codec ?? format,
          issue: "The answer uses a payload type that the offer does not contain."
        });
        continue;
      }
      const offerCodec = offerMedia.rtpmap[format];
      const answerCodec = answerMedia.rtpmap[format];
      if (!offerCodec || !answerCodec) continue;
      const issue = describeCodecDifference(offerCodec, answerCodec, offerMedia.fmtp[format], answerMedia.fmtp[format]);
      comparison.codecs.push({
        mid: offerMedia.mid,
        mediaType: offerMedia.type,
        payloadType: format,
        offer: `${offerCodec.codec}/${offerCodec.clockRate ?? ""}${offerCodec.channels ? `/${offerCodec.channels}` : ""}`,
        answer: `${answerCodec.codec}/${answerCodec.clockRate ?? ""}${answerCodec.channels ? `/${answerCodec.channels}` : ""}`,
        ...(issue ? { issue } : {})
      });
    }
    for (const format of offerMedia.formats) {
      if (!answerFormats.has(format)) comparison.missingInAnswer.push(format);
    }
    comparison.direction = answerMedia.direction;
    const directionIssue = describeDirectionMismatch(offerMedia.direction, answerMedia.direction);
    if (directionIssue) comparison.issues.push(directionIssue);
    if (offerMedia.iceUfrag && answerMedia.iceUfrag && offerMedia.iceUfrag === answerMedia.iceUfrag) {
      comparison.issues.push("The answer reuses the ICE username fragment of the offer.");
    }
    if (offerMedia.icePwd && answerMedia.icePwd && offerMedia.icePwd === answerMedia.icePwd) {
      comparison.issues.push("The answer reuses the ICE password of the offer.");
    }
    if (offerMedia.setup === "active" && answerMedia.setup === "active") {
      comparison.issues.push("Both sides claim the active DTLS role.");
    }
    if (offerMedia.setup === "passive" && answerMedia.setup === "passive") {
      comparison.issues.push("Both sides claim the passive DTLS role.");
    }
    if (offerMedia.rtcpMux && !answerMedia.rtcpMux) {
      comparison.issues.push("The answer drops the rtcp-mux negotiation of the offer.");
    }
    comparisons.push(comparison);
  }
  return comparisons;
}

function describeDirectionMismatch(offer?: string, answer?: string): string | undefined {
  if (!offer || !answer) return undefined;
  // RFC 3264 section 6.1: the answer may narrow the direction of the offer but
  // must never widen it.
  if (offer === "sendonly" && (answer === "sendrecv" || answer === "sendonly")) {
    return "The answer sends media although the offer only asked to receive it.";
  }
  if (offer === "recvonly" && (answer === "sendrecv" || answer === "recvonly")) {
    return "The answer receives media although the offer only asked to send it.";
  }
  if (offer === "inactive" && answer !== "inactive") {
    return "The answer activates a media section that the offer declared inactive.";
  }
  return undefined;
}

function describeCodecDifference(
  offer: { codec: string; clockRate?: number; channels?: number },
  answer: { codec: string; clockRate?: number; channels?: number },
  offerParameters?: string,
  answerParameters?: string
): string | undefined {
  if (offer.codec.toLowerCase() !== answer.codec.toLowerCase()) {
    return `The answer maps the payload type to ${answer.codec} instead of ${offer.codec}.`;
  }
  if (offer.clockRate !== answer.clockRate) {
    return `The answer uses the clock rate ${answer.clockRate} instead of ${offer.clockRate}.`;
  }
  if (offer.channels !== answer.channels) {
    return `The answer uses ${answer.channels ?? 1} channels instead of ${offer.channels ?? 1}.`;
  }
  if (offerParameters !== answerParameters && answerParameters !== undefined) {
    const parameters = new Map(
      answerParameters
        .split(";")
        .map((part) => part.split("="))
        .filter(([key]) => Boolean(key))
        .map(([key, value]) => [key.trim(), (value ?? "").trim()])
    );
    // The answerer may adjust the parameters of a format, but the parameters
    // that describe the payload itself have to stay the same.
    for (const part of (offerParameters ?? "").split(";")) {
      const [key, value] = part.split("=");
      const name = key?.trim();
      if (!name || !["profile-id", "apt", "channel-count", "sprop-parameter-sets"].includes(name)) continue;
      if (!parameters.has(name)) {
        return `The answer drops the ${name} parameter of the offer.`;
      }
      if (value !== undefined && parameters.get(name) !== value.trim() && name !== "sprop-parameter-sets") {
        return `The answer changes the ${name} parameter of the offer.`;
      }
    }
  }
  return undefined;
}

const STUN_MAGIC_COOKIE = 0x2112a442;

const STUN_ATTRIBUTES: Record<number, string> = {
  0x0001: "MAPPED-ADDRESS",
  0x0002: "RESPONSE-ADDRESS",
  0x0003: "CHANGE-REQUEST",
  0x0004: "SOURCE-ADDRESS",
  0x0005: "CHANGED-ADDRESS",
  0x0006: "USERNAME",
  0x0008: "MESSAGE-INTEGRITY",
  0x0009: "ERROR-CODE",
  0x000a: "UNKNOWN-ATTRIBUTES",
  0x000c: "CHANNEL-NUMBER",
  0x000d: "LIFETIME",
  0x0012: "XOR-PEER-ADDRESS",
  0x0013: "DATA",
  0x0014: "REALM",
  0x0015: "NONCE",
  0x0016: "XOR-RELAYED-ADDRESS",
  0x0018: "EVEN-PORT",
  0x0019: "REQUESTED-TRANSPORT",
  0x001a: "DONT-FRAGMENT",
  0x0020: "XOR-MAPPED-ADDRESS",
  0x0022: "RESERVATION-TOKEN",
  0x0024: "PRIORITY",
  0x0025: "USE-CANDIDATE",
  0x0026: "PADDING",
  0x8022: "SOFTWARE",
  0x8023: "ALTERNATE-SERVER",
  0x8028: "FINGERPRINT",
  0x8029: "ICE-CONTROLLED",
  0x802a: "ICE-CONTROLLING",
  0x802b: "RESPONSE-ORIGIN",
  0x802c: "OTHER-ADDRESS",
  0x802e: "CONNECTION-ID"
};

const STUN_METHODS: Record<number, string> = {
  0x001: "Binding",
  0x002: "SharedSecret",
  0x003: "Allocate",
  0x004: "Refresh",
  0x006: "Send",
  0x007: "Data",
  0x008: "CreatePermission",
  0x009: "ChannelBind"
};

const STUN_CLASSES = ["Request", "Indication", "Success response", "Error response"];

/**
 * Decodes the method and the class of the message type field as described in
 * RFC 8489 section 6. The 12 method bits are spread over the type field and
 * the two class bits sit at bit 4 and bit 8.
 */
export function decodeStunType(type: number): { method: number; class: number } {
  const method = (type & 0x000f) | (((type >> 5) & 0x0007) << 4) | (((type >> 9) & 0x001f) << 7);
  const messageClass = ((type >> 4) & 0x1) | ((type >> 7) & 0x2);
  return { method, class: messageClass };
}

interface StunAttribute {
  type: number;
  name: string;
  length: number;
  value?: string;
  address?: string;
  port?: number;
  errorCode?: number;
  errorReason?: string;
}

interface StunMessage {
  type: number;
  class: string;
  method?: string;
  length: number;
  transactionId: string;
  attributes: StunAttribute[];
  fingerprintValid?: boolean;
  messageIntegrityValid?: boolean;
  integrityOffset?: number;
}

/** Decodes the CRC-32 of the fingerprint attribute. */
function crc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function decodeAddress(bytes: Uint8Array, xor: boolean, transactionId: Uint8Array): { address: string; port: number } {
  if (bytes.length < 4) return { address: "unknown", port: 0 };
  const family = bytes[1];
  const port = ((bytes[2] << 8) | bytes[3]) ^ (xor ? STUN_MAGIC_COOKIE >>> 16 : 0);
  if (family === 0x01) {
    const raw = bytes.slice(4, 8);
    const value = xor
      ? raw.map((byte, index) => byte ^ ((STUN_MAGIC_COOKIE >>> (24 - index * 8)) & 0xff))
      : raw;
    return { address: Array.from(value).join("."), port };
  }
  if (family === 0x02) {
    const raw = bytes.slice(4, 20);
    // The IPv6 address is masked with the magic cookie followed by the
    // transaction ID (RFC 5389 section 15.2).
    const mask = new Uint8Array(16);
    for (let index = 0; index < 4; index += 1) mask[index] = (STUN_MAGIC_COOKIE >>> (24 - index * 8)) & 0xff;
    mask.set(transactionId.slice(0, 12), 4);
    const value = xor ? raw.map((byte, index) => byte ^ mask[index]) : raw;
    const groups: string[] = [];
    for (let index = 0; index < 16; index += 2) {
      groups.push(((value[index] << 8) | value[index + 1]).toString(16));
    }
    return { address: groups.join(":"), port };
  }
  return { address: `family ${family}`, port };
}

/** Parses a STUN or TURN message. */
export function parseStun(bytes: Uint8Array): StunMessage {
  if (bytes.length < 20) throw new InspectionError("A STUN message needs at least 20 bytes.");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const type = view.getUint16(0);
  const length = view.getUint16(2);
  const cookie = view.getUint32(4);
  if (cookie !== STUN_MAGIC_COOKIE) {
    throw new InspectionError("The packet does not start with the STUN magic cookie.");
  }
  const transactionId = Array.from(bytes.slice(8, 20))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
  const messageClass = STUN_CLASSES[decodeStunType(type).class] ?? "Unknown";
  const method = STUN_METHODS[decodeStunType(type).method];

  const attributes: StunAttribute[] = [];
  let offset = 20;
  const end = Math.min(20 + length, bytes.length);
  let fingerprintOffset: number | undefined;
  let integrityOffset: number | undefined;
  while (offset + 4 <= end) {
    const attributeType = view.getUint16(offset);
    const attributeLength = view.getUint16(offset + 2);
    const valueStart = offset + 4;
    const value = bytes.slice(valueStart, valueStart + attributeLength);
    const name = STUN_ATTRIBUTES[attributeType] ?? `UNKNOWN (0x${attributeType.toString(16)})`;
    const attribute: StunAttribute = { type: attributeType, name, length: attributeLength };
    switch (attributeType) {
      case 0x0001:
      case 0x0004:
      case 0x0005:
      case 0x0012:
      case 0x0016:
      case 0x0020:
      case 0x0002: {
        const address = decodeAddress(
          value,
          attributeType === 0x0012 || attributeType === 0x0016 || attributeType === 0x0020,
          bytes.slice(8, 20)
        );
        attribute.address = address.address;
        attribute.port = address.port;
        break;
      }
      case 0x0009: {
        if (value.length >= 4) {
          attribute.errorCode = (value[2] & 0x07) * 100 + value[3];
          attribute.errorReason = new TextDecoder().decode(value.slice(4)).replace(/\0+$/u, "");
        }
        break;
      }
      case 0x0008:
        integrityOffset = offset;
        attribute.value = bytesToBase64(value);
        break;
      case 0x8028:
        fingerprintOffset = offset;
        attribute.value = bytesToHex(value);
        break;
      case 0x0006:
      case 0x0014:
      case 0x0015:
      case 0x8022:
      case 0x0024:
      case 0x8029:
      case 0x802a:
        attribute.value = new TextDecoder().decode(value).replace(/\0+$/u, "");
        break;
      default:
        attribute.value = bytesToHex(value);
        break;
    }
    attributes.push(attribute);
    offset = valueStart + attributeLength + ((4 - (attributeLength % 4)) % 4);
  }

  const message: StunMessage = {
    type,
    class: messageClass,
    ...(method ? { method } : {}),
    length,
    transactionId,
    attributes
  };

  if (fingerprintOffset !== undefined) {
    const expected = view.getUint32(fingerprintOffset + 4) >>> 0;
    // The CRC-32 covers the message up to the FINGERPRINT attribute with the
    // length field adjusted to the end of that attribute (RFC 5389 section 15.5).
    const input = bytes.slice(0, fingerprintOffset).slice();
    new DataView(input.buffer, input.byteOffset, input.byteLength).setUint16(2, fingerprintOffset - 20 + 8);
    const computed = (crc32(input) ^ 0x5354554e) >>> 0;
    message.fingerprintValid = computed === expected;
  }
  if (integrityOffset !== undefined) {
    message.integrityOffset = integrityOffset;
  }
  return message;
}

/**
 * Verifies the MESSAGE-INTEGRITY attribute of a STUN message with the short
 * term credential key, which is the ICE password or the TURN password of the
 * session (RFC 5389 section 15.4).
 */
export async function verifyStunIntegrity(
  bytes: Uint8Array,
  integrityOffset: number,
  password: string
): Promise<boolean> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );
  // The HMAC covers the message up to the MESSAGE-INTEGRITY attribute with
  // the length field adjusted to the end of that attribute.
  const input = bytes.slice(0, integrityOffset).slice();
  new DataView(input.buffer, input.byteOffset, input.byteLength).setUint16(2, integrityOffset - 20 + 24);
  const expected = bytes.slice(integrityOffset + 4, integrityOffset + 24);
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, input));
  if (signature.length !== expected.length) return false;
  let difference = 0;
  for (let index = 0; index < signature.length; index += 1) difference |= signature[index] ^ expected[index];
  return difference === 0;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function parseHex(value: string): Uint8Array | undefined {
  const cleaned = value.replace(/0x/giu, "").replace(/[\s:,_-]/gu, "");
  if (!/^[0-9a-f]*$/iu.test(cleaned) || cleaned.length % 2 !== 0) return undefined;
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(cleaned.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function looksLikeSdp(value: string): boolean {
  return /^\s*v=0\s*$/mu.test(value) || /(^|\n)m=/u.test(value);
}

function looksLikeStun(value: string): boolean {
  const bytes = parseHex(value);
  if (!bytes || bytes.length < 20) return false;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return view.getUint32(4) === STUN_MAGIC_COOKIE;
}

export async function inspectWebRtc(input: WebRtcInput): Promise<InspectionResult> {
  const raw = (input.input ?? "").trim();
  if (!raw) throw new InspectionError("Paste an SDP session description or a hexadecimal STUN packet.");
  if (raw.length > MAX_INPUT) throw new InspectionError("Input is larger than the 5 MiB safety limit.");

  const mode = input.mode ?? "auto";
  const findings: Finding[] = [];

  let effective = mode;
  if (mode === "auto") {
    if (looksLikeStun(raw)) effective = "stun";
    else if (looksLikeSdp(raw)) effective = input.answer?.trim() ? "compare" : "sdp";
    else effective = "sdp";
  }

  if (effective === "stun") {
    const bytes = parseHex(raw);
    if (!bytes) throw new InspectionError("The STUN packet is not valid hexadecimal.");
    const message = parseStun(bytes);
    if (message.fingerprintValid === false) {
      findings.push(
        finding("warning", "The STUN fingerprint does not match", "The CRC-32 fingerprint of the message is wrong.", "stun")
      );
    }
    if (message.fingerprintValid === true) {
      findings.push(finding("info", "The STUN fingerprint is valid", "The CRC-32 fingerprint of the message matches its content.", "stun"));
    }
    const password = (input.password ?? "").trim();
    if (message.integrityOffset !== undefined && password) {
      const valid = await verifyStunIntegrity(bytes, message.integrityOffset, password);
      message.messageIntegrityValid = valid;
      findings.push(
        valid
          ? finding("info", "The MESSAGE-INTEGRITY is valid", "The HMAC-SHA1 of the message matches the supplied password.", "stun")
          : finding("warning", "The MESSAGE-INTEGRITY does not match", "The HMAC-SHA1 of the message differs from the supplied password.", "stun")
      );
    } else if (message.integrityOffset !== undefined) {
      findings.push(
        finding(
          "info",
          "The message carries a MESSAGE-INTEGRITY",
          "Supply the ICE or TURN password to verify the HMAC-SHA1 of the message.",
          "stun"
        )
      );
    }
    const errorAttribute = message.attributes.find((attribute) => attribute.type === 0x0009);
    if (errorAttribute) {
      findings.push(
        finding(
          "warning",
          `The STUN message reports the error ${errorAttribute.errorCode}`,
          errorAttribute.errorReason ?? "No reason phrase was included.",
          "stun"
        )
      );
    }
    return {
      summary: {
        class: message.class,
        method: message.method,
        length: message.length,
        transactionId: message.transactionId,
        attributes: message.attributes.length,
        fingerprintValid: message.fingerprintValid,
        messageIntegrityValid: message.messageIntegrityValid
      },
      findings,
      data: message
    };
  }

  const session = parseSdp(raw);
  if (session.media.length === 0 && !session.version) {
    throw new InspectionError("The input does not look like an SDP session description.");
  }

  const data: Record<string, unknown> = { session };
  if (effective === "compare") {
    const answerText = (input.answer ?? "").trim();
    if (!answerText) throw new InspectionError("Paste the answer session description for the comparison.");
    const comparisons = compareSdp(raw, answerText);
    data.comparison = comparisons;
    for (const comparison of comparisons) {
      for (const issue of comparison.issues) {
        findings.push(finding("warning", `The answer does not match the offer (${comparison.mid ?? comparison.offerType})`, issue, "comparison"));
      }
      for (const codec of comparison.codecs) {
        if (codec.issue) {
          findings.push(
            finding(
              "warning",
              `The codec of payload type ${codec.payloadType} does not match`,
              codec.issue,
              "comparison"
            )
          );
        }
      }
    }
    return {
      summary: {
        offerMedia: session.media.length,
        answerMedia: (parseSdp(answerText).media ?? []).length,
        issues: findings.filter((item) => item.severity === "warning").length,
        codecs: comparisons.reduce((sum, comparison) => sum + comparison.codecs.length, 0)
      },
      findings,
      data
    };
  }

  for (const media of session.media) {
    if (media.type === "audio" || media.type === "video") {
      const codecs = Object.entries(media.rtpmap).map(([payload, value]) => `${payload} ${value.codec}`);
      if (codecs.length === 0) {
        findings.push(
          finding("warning", `The ${media.type} section has no codec`, "The media section does not contain an rtpmap attribute.", "sdp")
        );
      }
    }
    if (media.candidates.length === 0) {
      findings.push(
        finding("info", `The ${media.type} section has no candidates`, "No ICE candidate was offered, so the peer reflexive candidates are used.", "sdp")
      );
    }
    if (!media.fingerprint) {
      findings.push(
        finding("warning", `The ${media.type} section has no fingerprint`, "Without a DTLS fingerprint the media cannot be protected.", "sdp")
      );
    }
    if (media.direction === "sendonly" && media.type === "video") {
      findings.push(
        finding("info", `The ${media.type} section only sends`, "The session description requests a one way video stream.", "sdp")
      );
    }
  }

  return {
    summary: {
      version: session.version,
      media: session.media.length,
      types: session.media.map((media) => media.type).join(", "),
      candidates: session.media.reduce((sum, media) => sum + media.candidates.length, 0),
      iceUfrag: session.media[0]?.iceUfrag,
      fingerprint: session.media[0]?.fingerprint?.algorithm
    },
    findings,
    data
  };
}
