/**
 * Inspector for EMV chip card messages.
 *
 * The engine decodes the APDU of ISO 7816-4, explains the status word, and
 * parses the BER-TLV data of the EMV application layer. The values of the
 * tags are interpreted with the formats of the EMV specification, and the
 * findings point at the data that must not leave the terminal, such as the
 * cardholder number or the track data.
 */

import { parseLength } from "@tomkp/ber-tlv";
import { EMV_TAGS } from "./emv-tags";
import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

const MAX_INPUT = 256 * 1024;

export interface EmvInput {
  /** The APDU or the BER-TLV data as hexadecimal. */
  data: string;
}

/** The status words of ISO 7816-4 with their meaning. */
const STATUS_WORDS: Record<string, string> = {
  "9000": "Successful processing",
  "6282": "End of file or record reached before reading Le bytes",
  "6283": "Selected file invalidated",
  "6300": "Authentication failed",
  "6400": "Execution error",
  "6581": "Memory failure",
  "6700": "Wrong length",
  "6982": "Security status not satisfied",
  "6983": "Authentication method blocked",
  "6985": "Conditions of use not satisfied",
  "6986": "Command not allowed, no current EF",
  "6987": "Expected secure messaging data objects missing",
  "6A80": "Incorrect data in the command data field",
  "6A81": "Function not supported",
  "6A82": "File or application not found",
  "6A83": "Record not found",
  "6A84": "Not enough memory space in the file",
  "6A86": "Incorrect parameters P1-P2",
  "6A87": "Lc inconsistent with TLV structure",
  "6A88": "Referenced data or reference data not found",
  "6D00": "Instruction code not supported or invalid",
  "6E00": "Class not supported",
  "6F00": "No precise diagnosis"
};

/** The first byte of a status word that a card can return. */
const STATUS_FIRST_BYTES = new Set([0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x90, 0x91]);

/** The instruction codes of ISO 7816-4 that the EMV flow uses. */
const INSTRUCTIONS: Record<string, string> = {
  "04": "DEACTIVATE FILE",
  "0E": "ERASE BINARY",
  "20": "VERIFY",
  "22": "MANAGE SECURITY ENVIRONMENT",
  "24": "CHANGE REFERENCE DATA",
  "2C": "RESET RETRY COUNTER",
  "2E": "PERFORM SECURITY OPERATION",
  "44": "ACTIVATE FILE",
  "46": "GENERATE ASYMMETRIC KEY PAIR",
  "70": "MANAGE CHANNEL",
  "82": "EXTERNAL AUTHENTICATE",
  "84": "GET CHALLENGE",
  "86": "GENERATE PUBLIC KEY PAIR",
  "88": "INTERNAL AUTHENTICATE",
  "A4": "SELECT FILE",
  "AE": "GENERATE KEY",
  "B0": "READ BINARY",
  "B2": "READ RECORD",
  "CA": "GET DATA",
  "D0": "WRITE BINARY",
  "D2": "WRITE RECORD",
  "D6": "UPDATE BINARY",
  "E2": "APPEND RECORD"
};

/** The bits of the Application Interchange Profile of tag 82. */
const AIP_BITS: Array<[number, number, string]> = [
  [0, 0x40, "Static data authentication supported"],
  [0, 0x20, "Dynamic data authentication supported"],
  [0, 0x10, "Cardholder verification supported"],
  [0, 0x08, "Terminal risk management to be performed"],
  [0, 0x04, "Issuer authentication supported"],
  [0, 0x01, "Cardholder data authentication supported"],
  [1, 0x80, "Magnetic stripe secure messaging supported"],
  [1, 0x40, "EMV mode supported"]
];

/** The bits of the Terminal Verification Results of tag 95. */
const TVR_BITS: Array<[number, number, string]> = [
  [0, 0x80, "Offline data authentication not performed"],
  [0, 0x40, "Static data authentication failed"],
  [0, 0x20, "Dynamic data authentication failed"],
  [0, 0x10, "Card on the exception file"],
  [0, 0x08, "Cardholder data authentication failed"],
  [0, 0x04, "Unknown card"],
  [0, 0x02, "Suspected fraud"],
  [0, 0x01, "Card has not been read"],
  [1, 0x80, "Chip and terminal versions differ"],
  [1, 0x40, "Expired application"],
  [1, 0x20, "Application not yet effective"],
  [1, 0x10, "Service not allowed"],
  [1, 0x08, "New card"],
  [2, 0x80, "Cardholder verification not successful"],
  [2, 0x40, "Unrecognised cardholder verification method"],
  [2, 0x20, "PIN try limit exceeded"],
  [2, 0x10, "PIN required, pad not present"],
  [2, 0x08, "PIN required, pad present but PIN not entered"],
  [2, 0x04, "Online PIN entered"],
  [3, 0x80, "Transaction exceeds the floor limit"],
  [3, 0x40, "Lower consecutive offline limit exceeded"],
  [3, 0x20, "Upper consecutive offline limit exceeded"],
  [3, 0x10, "Transaction selected randomly for online processing"],
  [3, 0x08, "Merchant forced the transaction online"],
  [4, 0x80, "Default terminal data object list used"],
  [4, 0x40, "Issuer authentication failed"],
  [4, 0x20, "Script failed before the final generate AC"],
  [4, 0x10, "Script failed after the final generate AC"]
];

/** The methods of the cardholder verification of the CVM list of tag 8E. */
const CVM_METHODS: Record<number, string> = {
  0x00: "Fail CVM",
  0x01: "Plaintext PIN by the integrated circuit card",
  0x02: "Enciphered PIN online",
  0x03: "Plaintext PIN and enciphered PIN online",
  0x04: "Enciphered PIN by the integrated circuit card",
  0x05: "Enciphered PIN by the integrated circuit card and enciphered PIN online",
  0x1e: "Signature",
  0x1f: "No cardholder verification"
};

/** The conditions of the cardholder verification of the CVM list of tag 8E. */
const CVM_CONDITIONS: Record<number, string> = {
  0x00: "Always",
  0x01: "If unattended cash",
  0x02: "If not unattended cash or manual or PIN entry",
  0x03: "If the terminal supports the method",
  0x04: "If manual cash entry",
  0x05: "If the purchase includes cashback",
  0x06: "If the transaction is in the application currency and under the amount X",
  0x07: "If the transaction is in the application currency and over the amount X",
  0x08: "If the transaction is in the application currency and under the amount Y",
  0x09: "If the transaction is in the application currency and over the amount Y"
};

/** The meaning of the digits of the service code of tag 5F30. */
const SERVICE_CODE_DIGITS: Array<[number, string]> = [
  [0, "International interchange or private use"],
  [1, "International interchange"],
  [2, "International interchange, integrated circuit card"],
  [5, "National interchange"],
  [6, "National interchange, integrated circuit card"],
  [7, "Private use"]
];

function decodeHex(value: string): Uint8Array | undefined {
  const cleaned = value.replace(/0x/giu, "").replace(/[\s:,_-]/gu, "");
  if (cleaned.length === 0 || !/^[0-9a-f]*$/iu.test(cleaned) || cleaned.length % 2 !== 0) return undefined;
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(cleaned.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
}

function toAscii(bytes: Uint8Array): string {
  let text = "";
  for (const byte of bytes) {
    if (byte >= 0x20 && byte < 0x7f) text += String.fromCharCode(byte);
    else text += ".";
  }
  return text.trim();
}

/** The digits of a packed BCD number of the EMV specification. */
function bcdDigits(bytes: Uint8Array): string {
  let digits = "";
  for (const byte of bytes) {
    digits += (byte >> 4).toString(10);
    digits += (byte & 0x0f).toString(10);
  }
  return digits;
}

/** The hexadecimal digits of a packed BCD number, as the card writes them. */
function bcdHex(bytes: Uint8Array): string {
  return toHex(bytes).toUpperCase();
}

function decodeDate(bytes: Uint8Array): string | undefined {
  if (bytes.length !== 3) return undefined;
  const hex = bcdHex(bytes);
  const year = Number(hex.slice(0, 2));
  const month = Number(hex.slice(2, 4));
  const day = Number(hex.slice(4, 6));
  if (!month || month > 12 || !day || day > 31) return undefined;
  const century = year > 70 ? 1900 : 2000;
  return `${century + year}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
}

/** Masks the cardholder number like the receipts of the terminals do. */
function maskPan(digits: string): string {
  if (digits.length < 8) return digits;
  return `${"*".repeat(digits.length - 4)}${digits.slice(-4)}`;
}

export interface EmvTagNode {
  tag: string;
  name: string;
  length: number;
  value?: string;
  masked?: string;
  details?: string[];
  children?: EmvTagNode[];
}

/** The tag number of the EMV tags, as the hexadecimal number of its bytes. */
function tagHex(number: number): string {
  return number.toString(16).toUpperCase().padStart(2, "0");
}

function tagName(tag: string): string {
  return EMV_TAGS[tag] ?? `UNKNOWN_${tag}`;
}

/** Reads the tag of an EMV data object. ISO 7816-4 allows one or two bytes. */
function readTag(data: Uint8Array, offset: number): { number: number; bytes: number } | undefined {
  const first = data[offset];
  if (first === undefined) return undefined;
  if ((first & 0x1f) === 0x1f) {
    const second = data[offset + 1];
    if (second === undefined) return undefined;
    return { number: (first << 8) | second, bytes: 2 };
  }
  return { number: first, bytes: 1 };
}

/** Reads the length of a BER-TLV object. */
function readLength(data: Uint8Array, offset: number): { length: number; bytes: number } | undefined {
  try {
    const result = parseLength(data, offset);
    if (!Number.isFinite(result.length) || result.length < 0) return undefined;
    return { length: result.length, bytes: result.bytesRead };
  } catch {
    return undefined;
  }
}

function decodeAmount(bytes: Uint8Array): string {
  return bcdDigits(bytes);
}

function decodeCurrency(bytes: Uint8Array): string | undefined {
  if (bytes.length !== 2) return undefined;
  const digits = bcdDigits(bytes);
  if (digits.length !== 4) return undefined;
  return `${digits.slice(0, 3)} with ${digits.slice(3)} decimal digits`;
}

function decodeServiceCode(bytes: Uint8Array): { value: string; details: string[] } | undefined {
  if (bytes.length < 3) return undefined;
  const digits = bcdHex(bytes).slice(0, 3);
  const details: string[] = [];
  const first = SERVICE_CODE_DIGITS.find(([value]) => value === Number(digits[0]));
  if (first) details.push(`Digit 1: ${first[1]}`);
  details.push(`Digit 2: ${digits[1] === "2" ? "Positive authorisation" : digits[1] === "1" ? "Negative authorisation" : "No restrictions"}`);
  details.push(`Digit 3: ${digits[2] === "0" ? "No restrictions, PIN required" : digits[2] === "1" ? "No restrictions" : digits[2] === "2" ? "Goods and services only" : digits[2] === "3" ? "Automatic teller machine only, PIN required" : digits[2] === "4" ? "Cash only" : "No restrictions, PIN required if possible"}`);
  return { value: digits, details };
}

function decodeAip(bytes: Uint8Array): { value: string; details: string[] } {
  const details: string[] = [];
  for (const [index, mask, name] of AIP_BITS) {
    const byte = bytes[index];
    if (byte !== undefined && (byte & mask) !== 0) details.push(name);
  }
  return { value: bcdHex(bytes), details };
}

function decodeTvr(bytes: Uint8Array): { value: string; details: string[] } {
  const details: string[] = [];
  for (const [index, mask, name] of TVR_BITS) {
    const byte = bytes[index];
    if (byte !== undefined && (byte & mask) !== 0) details.push(name);
  }
  return { value: bcdHex(bytes), details };
}

function decodeAfl(bytes: Uint8Array): { value: string; details: string[] } {
  const details: string[] = [];
  for (let index = 0; index + 4 <= bytes.length; index += 4) {
    const sfi = bytes[index] >> 3;
    const first = bytes[index + 1];
    const last = bytes[index + 2];
    const offline = bytes[index + 3] & 0x04 ? " with offline authorisation data" : "";
    details.push(`SFI ${sfi}, records ${first}-${last}${offline}`);
  }
  return { value: bcdHex(bytes), details };
}

function decodeCvmList(bytes: Uint8Array): { value: string; details: string[] } {
  const details: string[] = [];
  if (bytes.length < 8) return { value: bcdHex(bytes), details };
  const amountX = (bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3];
  const amountY = (bytes[4] << 24) | (bytes[5] << 16) | (bytes[6] << 8) | bytes[7];
  details.push(`Amount X: ${amountX}`, `Amount Y: ${amountY}`);
  for (let index = 8; index + 1 < bytes.length; index += 2) {
    const method = bytes[index] & 0x3f;
    const condition = bytes[index + 1];
    const continueOnFailure = (bytes[index] & 0x40) !== 0;
    details.push(
      `${CVM_METHODS[method] ?? `Unknown method ${method}`}, ${CVM_CONDITIONS[condition] ?? `Unknown condition ${condition}`}${continueOnFailure ? ", continue on failure" : ""}`
    );
  }
  return { value: bcdHex(bytes), details };
}

/** The data object list of the tags 8C, 8D and 9F38. */
function decodeDol(bytes: Uint8Array): { value: string; details: string[] } {
  const details: string[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    const tag = readTag(bytes, offset);
    if (!tag) break;
    offset += tag.bytes;
    const length = bytes[offset];
    if (length === undefined) break;
    offset += 1;
    const hex = tagHex(tag.number);
    details.push(`${hex} ${tagName(hex)} (${length} bytes)`);
  }
  return { value: bcdHex(bytes), details };
}

function decodeTrack2(bytes: Uint8Array): { value: string; masked: string; details: string[] } {
  const hex = bcdHex(bytes);
  const separator = hex.indexOf("D");
  if (separator < 0) {
    return { value: hex, masked: hex, details: ["The separator of the track data is missing"] };
  }
  const pan = hex.slice(0, separator);
  const rest = hex.slice(separator + 1);
  const expiry = rest.slice(0, 4);
  const serviceCode = rest.slice(4, 7);
  const discretionary = rest.slice(7).replace(/F+$/u, "");
  const details: string[] = [];
  if (expiry.length === 4) {
    details.push(`Expiry: 20${expiry.slice(0, 2)}-${expiry.slice(2, 4)}`);
  }
  if (serviceCode.length === 3) details.push(`Service code: ${serviceCode}`);
  if (discretionary) details.push(`Discretionary data: ${discretionary}`);
  return { value: hex, masked: `${maskPan(pan)}D${rest}`, details };
}

/** Interprets the value of a tag with the format of the EMV specification. */
function interpretValue(tag: string, value: Uint8Array): { value?: string; masked?: string; details?: string[] } {
  switch (tag) {
    case "4F":
    case "9F06":
      return { value: bcdHex(value) };
    case "50":
    case "5F20":
    case "5F2D":
    case "9F12":
    case "9F16":
    case "5F50":
      return { value: toAscii(value) };
    case "57":
      return decodeTrack2(value);
    case "5A": {
      // The EMV specification packs the cardholder number in BCD, but some
      // issuers send the digits as the characters of ASCII.
      const ascii = value.every((byte) => byte >= 0x30 && byte <= 0x39) ? toAscii(value) : undefined;
      const digits = ascii ?? bcdHex(value).replace(/F+$/u, "");
      return { value: digits, masked: maskPan(digits) };
    }
    case "5F24":
    case "5F25":
    case "9A":
      return { value: decodeDate(value) ?? bcdHex(value) };
    case "5F28":
    case "9F1A":
      return { value: String(((value[0] ?? 0) << 8) | (value[1] ?? 0)) };
    case "5F2A":
    case "5F36":
    case "9F3C":
    case "9F3D":
    case "9F43":
    case "9F44":
      return { value: decodeCurrency(value) ?? bcdHex(value) };
    case "5F30":
      return decodeServiceCode(value) ?? { value: bcdHex(value) };
    case "82":
      return decodeAip(value);
    case "95":
    case "9F0D":
    case "9F0E":
    case "9F0F":
      return decodeTvr(value);
    case "94":
      return decodeAfl(value);
    case "8E":
      return decodeCvmList(value);
    case "8C":
    case "8D":
    case "9F38":
      return decodeDol(value);
    case "9F02":
    case "9F03":
      return { value: decodeAmount(value), details: ["The amount is in the minor units of the currency"] };
    case "9F27": {
      const cid = value[0] ?? 0;
      const type = cid === 0x00 ? "authorization declined" : cid === 0x40 ? "transaction certificate" : cid === 0x80 ? "authorisation request cryptogram" : "reserved";
      return { value: bcdHex(value), details: [`Cryptogram type: ${type}`] };
    }
    default:
      return { value: bcdHex(value) };
  }
}

/** The tags that hold a template of other data objects. */
const TEMPLATE_TAGS = new Set(["61", "6F", "70", "71", "72", "77", "A5", "BF0C"]);

/** The tags that hold data that the terminal must not keep in a log. */
const SENSITIVE_TAGS: Record<string, string> = {
  "5A": "The cardholder number",
  "57": "The track equivalent data",
  "99": "The transaction PIN data",
  "9F1F": "The track 1 discretionary data"
};

export interface EmvTag {
  tag: string;
  name: string;
  length: number;
  value?: string;
  masked?: string;
  details?: string[];
  children?: EmvTag[];
}

interface TlvParse {
  nodes: EmvTag[];
  consumed: number;
  truncated: boolean;
}

/** Parses the BER-TLV data of the EMV application layer. */
function parseTlv(data: Uint8Array, offset = 0, depth = 0): TlvParse {
  const nodes: EmvTag[] = [];
  let cursor = offset;
  let truncated = false;
  while (cursor < data.length) {
    const tag = readTag(data, cursor);
    if (!tag) {
      truncated = true;
      break;
    }
    cursor += tag.bytes;
    const length = readLength(data, cursor);
    if (!length) {
      truncated = true;
      break;
    }
    cursor += length.bytes;
    const valueStart = cursor;
    const valueEnd = valueStart + length.length;
    if (valueEnd > data.length) {
      const hex = tagHex(tag.number);
      nodes.push({
        tag: hex,
        name: tagName(hex),
        length: data.length - valueStart,
        value: bcdHex(data.slice(valueStart))
      });
      truncated = true;
      cursor = data.length;
      break;
    }
    const value = data.slice(valueStart, valueEnd);
    const hex = tagHex(tag.number);
    const node: EmvTag = { tag: hex, name: tagName(hex), length: length.length };
    if (TEMPLATE_TAGS.has(hex) && depth < 8) {
      const children = parseTlv(data, valueStart, depth + 1);
      node.children = children.nodes;
      if (children.truncated) truncated = true;
    } else {
      Object.assign(node, interpretValue(hex, value));
    }
    nodes.push(node);
    cursor = valueEnd;
  }
  return { nodes, consumed: cursor - offset, truncated };
}

interface Apdu {
  cla: number;
  ins: number;
  p1: number;
  p2: number;
  lc?: number;
  data?: Uint8Array;
  le?: number;
}

/** Decodes an APDU of ISO 7816-4. */
export function parseApdu(bytes: Uint8Array): Apdu {
  const apdu: Apdu = { cla: bytes[0], ins: bytes[1], p1: bytes[2], p2: bytes[3] };
  let offset = 4;
  const remaining = bytes.length - offset;
  if (remaining === 1) {
    apdu.le = bytes[offset];
    offset += 1;
  } else if (remaining > 1) {
    const lc = bytes[offset];
    offset += 1;
    if (lc === 0 && remaining === 2) {
      apdu.le = 256;
    } else if (lc + 1 <= remaining) {
      apdu.lc = lc;
      apdu.data = bytes.slice(offset, offset + lc);
      offset += lc;
      if (offset < bytes.length) {
        apdu.le = bytes[offset] === 0 ? 256 : bytes[offset];
        offset += 1;
      }
    } else {
      apdu.lc = lc;
      apdu.data = bytes.slice(offset);
      offset = bytes.length;
    }
  }
  return apdu;
}

interface StatusWord {
  sw1: number;
  sw2: number;
  code: string;
  meaning: string;
}

function statusWordOf(bytes: Uint8Array): StatusWord | undefined {
  if (bytes.length < 3) return undefined;
  const sw1 = bytes[bytes.length - 2];
  const sw2 = bytes[bytes.length - 1];
  if (!STATUS_FIRST_BYTES.has(sw1)) return undefined;
  const code = `${sw1.toString(16).padStart(2, "0").toUpperCase()}${sw2.toString(16).padStart(2, "0").toUpperCase()}`;
  const known = STATUS_WORDS[code] !== undefined || sw1 === 0x61 || (sw1 === 0x63 && (sw2 & 0xf0) === 0xc0);
  if (!known) return undefined;
  return { sw1, sw2, code, meaning: STATUS_WORDS[code] ?? "Unknown status word" };
}

function collectTags(nodes: EmvTag[], found: Map<string, EmvTag[]> = new Map()): Map<string, EmvTag[]> {
  for (const node of nodes) {
    const list = found.get(node.tag) ?? [];
    list.push(node);
    found.set(node.tag, list);
    if (node.children) collectTags(node.children, found);
  }
  return found;
}

export async function inspectEmv(input: EmvInput): Promise<InspectionResult> {
  const raw = (input.data ?? "").trim();
  if (!raw) throw new InspectionError("Paste an APDU or a BER-TLV message as hexadecimal.");
  if (raw.length > MAX_INPUT) throw new InspectionError("The input is larger than the 256 KiB safety limit.");
  const bytes = decodeHex(raw);
  if (!bytes || bytes.length === 0) {
    throw new InspectionError("The input is not a hexadecimal APDU or BER-TLV message.");
  }

  const findings: Finding[] = [];
  const summary: Record<string, unknown> = {};

  // The status word of a response is the last two bytes. When the rest of the
  // message is a valid BER-TLV structure the bytes belong to the response.
  const status = statusWordOf(bytes);
  let payload = bytes;
  let statusIsTrailer = false;
  if (status) {
    const candidate = bytes.slice(0, bytes.length - 2);
    const parsed = parseTlv(candidate);
    if (parsed.nodes.length > 0 && parsed.consumed === candidate.length) {
      payload = candidate;
      statusIsTrailer = true;
    }
  }

  const parsed = parseTlv(payload);
  let nodes: EmvTag[] = [];
  let complete = false;
  if (parsed.nodes.length > 0 && parsed.consumed === payload.length && !parsed.truncated) {
    nodes = parsed.nodes;
    complete = true;
  }

  let apdu: Apdu | undefined;
  if (!complete && bytes.length >= 4 && !statusIsTrailer) {
    // The message may be a command APDU with a data field.
    apdu = parseApdu(bytes);
    if (apdu.data && apdu.data.length > 0) {
      const dataParsed = parseTlv(apdu.data);
      if (dataParsed.nodes.length > 0 && dataParsed.consumed === apdu.data.length && !dataParsed.truncated) {
        nodes = dataParsed.nodes;
        complete = true;
      }
    }
  }

  const instruction = apdu ? INSTRUCTIONS[apdu.ins.toString(16).toUpperCase().padStart(2, "0")] : undefined;
  if (apdu) {
    const data = apdu.data;
    const printable = data && data.length > 0 && data.every((byte) => byte >= 0x20 && byte < 0x7f) ? toAscii(data) : undefined;
    summary.apdu = {
      cla: `0x${apdu.cla.toString(16).padStart(2, "0")}`,
      ins: `0x${apdu.ins.toString(16).padStart(2, "0")}`,
      instruction: instruction ?? "Unknown instruction",
      p1: `0x${apdu.p1.toString(16).padStart(2, "0")}`,
      p2: `0x${apdu.p2.toString(16).padStart(2, "0")}`,
      lc: apdu.lc,
      data: data ? toHex(data).toUpperCase() : undefined,
      dataText: printable,
      le: apdu.le
    };
  }

  if (status) {
    summary.status = `${status.code} ${status.meaning}`;
    if (status.code === "9000") {
      findings.push(finding("info", "The command was successful", "The status word 9000 reports a successful processing.", "emv"));
    } else if (status.sw1 === 0x61) {
      findings.push(
        finding("info", "The card expects more data", `The status word ${status.code} reports ${status.sw2} more bytes.`, "emv")
      );
    } else if (status.sw1 === 0x63 && (status.sw2 & 0xf0) === 0xc0) {
      findings.push(
        finding(
          "warning",
          "The verification failed",
          `The status word ${status.code} reports that the verification failed with ${status.sw2 & 0x0f} tries left.`,
          "emv"
        )
      );
    } else {
      findings.push(finding("warning", `The command failed with ${status.code}`, status.meaning, "emv"));
    }
  } else if (apdu) {
    findings.push(
      finding(
        "info",
        "The message is a command without a status word",
        "The bytes hold the header and the data field of an APDU. A response carries the status word 9000 in its last two bytes.",
        "emv"
      )
    );
  }

  if (complete && nodes.length > 0) {
    const tags = collectTags(nodes);
    summary.format = "BER-TLV";
    summary.tags = nodes.length;
    summary.constructed = nodes.filter((node) => node.children).length;
    summary.names = [...new Set(nodes.map((node) => node.name))].slice(0, 12);

    for (const [tag, description] of Object.entries(SENSITIVE_TAGS)) {
      const node = tags.get(tag)?.[0];
      if (!node) continue;
      findings.push(
        finding(
          "warning",
          `The message contains ${description.toLowerCase()}`,
          `The tag ${tag} holds ${node.masked ?? node.value ?? "the data"}. A log or a support file must not keep it in full.`,
          "emv"
        )
      );
    }
    const unknown = nodes.filter((node) => node.name.startsWith("UNKNOWN_"));
    if (unknown.length > 0) {
      findings.push(
        finding(
          "info",
          `${unknown.length} tags are not part of the dictionary`,
          `The tags ${unknown.slice(0, 6).map((node) => node.tag).join(", ")} are not in the EMV dictionary.`,
          "emv"
        )
      );
    }
  } else if (!status && !apdu) {
    findings.push(
      finding("warning", "The message could not be read", "The bytes are neither a valid APDU nor a BER-TLV structure.", "emv")
    );
  }

  if (parsed.truncated) {
    findings.push(
      finding(
        "warning",
        "The length of a data object exceeds the message",
        "A data object announces more bytes than the message holds. The capture is truncated.",
        "emv"
      )
    );
  }

  return {
    summary,
    findings,
    data: { apdu, status, tags: nodes }
  };
}
