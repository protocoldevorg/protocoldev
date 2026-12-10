/**
 * Inspector for the Session Initiation Protocol.
 *
 * The engine reads the four layers that a developer meets when a session
 * capture reaches the desk:
 *
 * - The messages of SIP themselves: the request line or the status line, the
 *   headers with their short forms, the body, and the checks that the
 *   specification of the protocol demands of a message.
 * - The transactions and the dialogs of a capture, which the engine groups
 *   and draws as a ladder diagram.
 * - The session description, the body of the messages that carry it, with
 *   the media, the codecs, and the candidates.
 * - The media themselves, the packets of RTP and the reports of RTCP, with
 *   the statistics of the reception.
 *
 * The response codes are explained with the meaning of the specification and
 * with the hint that points at the mistake that a client usually makes.
 * The authentication by digest can be verified, so that a developer sees
 * whether the answer of the server follows from the password.
 */

import { bytesToHex, finding, InspectionError, type Finding, type InspectionResult } from "./common";
import { md5 } from "@noble/hashes/legacy.js";

const MAX_INPUT = 8 * 1024 * 1024;

/** The methods of SIP that the specification defines. */
const SIP_METHODS = [
  "INVITE",
  "ACK",
  "BYE",
  "CANCEL",
  "OPTIONS",
  "REGISTER",
  "PRACK",
  "SUBSCRIBE",
  "NOTIFY",
  "PUBLISH",
  "INFO",
  "REFER",
  "MESSAGE",
  "UPDATE",
  "PATCH"
];

/** The short forms of the headers of SIP, with the name that the specification gives them. */
const COMPACT_HEADERS: Record<string, string> = {
  a: "Accept-Contact",
  b: "Referred-By",
  c: "Content-Type",
  d: "Request-Disposition",
  e: "Content-Encoding",
  f: "From",
  i: "Call-ID",
  j: "Reject-Contact",
  k: "Supported",
  l: "Content-Length",
  m: "Contact",
  n: "Identity-Info",
  o: "Event",
  r: "Refer-To",
  s: "Subject",
  t: "To",
  u: "Allow-Events",
  v: "Via",
  x: "Session-Expires",
  y: "Identity"
};

/**
 * Reads the parameters of a challenge or of credentials of digest.
 *
 * The parameters of these headers stand one after the other, separated by a
 * comma, and the values may be quoted.
 */
function parseDigestParameters(value: string): Record<string, string> {
  const parameters: Record<string, string> = {};
  let current = "";
  let inQuotes = false;
  const parts: string[] = [];
  const rest = value.slice(value.indexOf(" ") + 1);
  for (const character of rest) {
    if (character === '"') inQuotes = !inQuotes;
    if (character === "," && !inQuotes) {
      parts.push(current);
      current = "";
      continue;
    }
    current += character;
  }
  parts.push(current);
  for (const part of parts) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    const name = part.slice(0, index).trim().toLowerCase();
    const raw = part.slice(index + 1).trim();
    parameters[name] = raw.replace(/^"(.*)"$/u, "$1");
  }
  return parameters;
}

/** The headers that every message needs, per the method of the request. */
const REQUIRED_REQUEST_HEADERS = ["Via", "To", "From", "Call-ID", "CSeq", "Max-Forwards"];
const REQUIRED_RESPONSE_HEADERS = ["Via", "To", "From", "Call-ID", "CSeq"];

/**
 * The response codes of SIP.
 *
 * The list holds the codes of the base specification and the codes of the
 * extensions that a developer meets in the field. Every code carries the
 * meaning of the specification and the hint that names the mistake that
 * usually causes it.
 */
const SIP_STATUS: Record<number, { reason: string; meaning: string; hint?: string }> = {
  100: { reason: "Trying", meaning: "The request is being processed.", hint: "The provisional answer of a proxy; the client waits for a final answer." },
  180: { reason: "Ringing", meaning: "The user of the destination is being alerted." },
  181: { reason: "Call Is Being Forwarded", meaning: "The proxy forwards the request to another server." },
  182: { reason: "Queued", meaning: "The user is offline, the request waits in the queue of the server." },
  183: { reason: "Session Progress", meaning: "The session is established, but the body of the answer is not ready yet." },
  199: { reason: "Early Dialog Terminated", meaning: "The early dialog was ended before the final answer." },
  200: { reason: "OK", meaning: "The request was accepted." },
  202: { reason: "Accepted", meaning: "The request was accepted, but the service is not carried out yet." },
  204: { reason: "No Notification", meaning: "The subscription does not exist; the answer tells the client to stop the reports." },
  300: { reason: "Multiple Choices", meaning: "The request can be sent to several addresses; the answer lists them." },
  301: { reason: "Moved Permanently", meaning: "The user moved; the address of the header Contact is the new one." },
  302: { reason: "Moved Temporarily", meaning: "The user moved for a while; the client should use the address of the header Contact." },
  305: { reason: "Use Proxy", meaning: "The request must be sent to the proxy of the header Contact." },
  380: { reason: "Alternative Service", meaning: "The service is not available at the destination; the header Contact names the alternative." },
  400: { reason: "Bad Request", meaning: "The request could not be understood because the syntax is wrong.", hint: "Check the first line, the headers, and the line endings of the message." },
  401: { reason: "Unauthorized", meaning: "The server asks for the credentials of the client.", hint: "The client has to answer with a header Authorization that holds the digest of the password." },
  402: { reason: "Payment Required", meaning: "The service needs a payment." },
  403: { reason: "Forbidden", meaning: "The server understood the request, but refuses to carry it out.", hint: "The credentials are valid, but the account may not use the service, or the domain of the request is not allowed." },
  404: { reason: "Not Found", meaning: "The server has no user or no domain of that name.", hint: "The domain of the request URI does not match the domains that the server serves." },
  405: { reason: "Method Not Allowed", meaning: "The method of the request is not supported by the resource.", hint: "The header Allow of the answer lists the methods that the resource supports." },
  406: { reason: "Not Acceptable", meaning: "The answer holds none of the media that the client offered." },
  407: { reason: "Proxy Authentication Required", meaning: "The proxy asks for the credentials of the client.", hint: "The client has to answer with a header Proxy-Authorization." },
  408: { reason: "Request Timeout", meaning: "The server did not receive a final answer of the server upstream in time." },
  409: { reason: "Conflict", meaning: "The request cannot be carried out because of a conflict with the state of the resource." },
  410: { reason: "Gone", meaning: "The address of the user existed, but it is not available any more." },
  411: { reason: "Length Required", meaning: "The server refuses a request without a body without a header Content-Length." },
  412: { reason: "Conditional Request Failed", meaning: "The condition of a header of the request is not met." },
  413: { reason: "Request Entity Too Large", meaning: "The body of the request is too large for the server." },
  414: { reason: "Request-URI Too Long", meaning: "The address of the request is too long for the server." },
  415: { reason: "Unsupported Media Type", meaning: "The body of the request has a type that the server does not support.", hint: "The header Content-Type of the request must name a type that the server knows, such as application/sdp." },
  416: { reason: "Unsupported URI Scheme", meaning: "The scheme of the address of the request is not supported." },
  417: { reason: "Unknown Resource-Priority", meaning: "The header Resource-Priority holds a value that the server does not know." },
  420: { reason: "Bad Extension", meaning: "The request asks for an extension that the server does not support." },
  421: { reason: "Extension Required", meaning: "The server needs an extension that the request does not carry.", hint: "The header of the answer names the extension that the client has to send." },
  422: { reason: "Session Interval Too Small", meaning: "The interval of the session that the client asked for is too small." },
  423: { reason: "Interval Too Brief", meaning: "The server cannot handle the interval of the session that the client asked for." },
  428: { reason: "Use Identity Header", meaning: "The server wants the client to identify itself with a header Identity." },
  429: { reason: "Provide Referrer Identity", meaning: "The client has to identify itself with a header Referrer-Identity." },
  430: { reason: "Flow Failed", meaning: "The flow of the media failed." },
  433: { reason: "Anonymity Disallowed", meaning: "The request is anonymous, but the server does not allow it." },
  436: { reason: "Bad Identity-Info", meaning: "The header Identity-Info holds a value that the server does not understand." },
  437: { reason: "Unsupported Certificate", meaning: "The certificate of the client is not supported." },
  438: { reason: "Invalid Identity Header", meaning: "The header Identity holds an invalid value." },
  439: { reason: "First Hop Lacks Outbound Support", meaning: "The first hop of the network does not support the connection of the client." },
  470: { reason: "Consent Needed", meaning: "The user has to give the consent before the call continues." },
  480: { reason: "Temporarily Unavailable", meaning: "The user is reachable, but the call was refused for the moment." },
  481: { reason: "Call/Transaction Does Not Exist", meaning: "The server cannot find the transaction or the dialog of the request.", hint: "The client sent a request inside a dialog that the server does not know, often after a timeout." },
  482: { reason: "Loop Detected", meaning: "The server detected a loop of the requests." },
  483: { reason: "Too Many Hops", meaning: "The request passed through more servers than the header Max-Forwards allows.", hint: "Raise the header Max-Forwards of the request, or look for a loop in the network." },
  484: { reason: "Address Incomplete", meaning: "The address of the request does not hold all the information that the server needs." },
  485: { reason: "Ambiguous", meaning: "The address of the request matches several users; the server needs the header of the request to choose." },
  486: { reason: "Busy Here", meaning: "The user is busy; the request was rejected here." },
  487: { reason: "Request Terminated", meaning: "The request was ended before a final answer was sent.", hint: "The client sent a CANCEL, or the user hung up during the ringing." },
  488: { reason: "Not Acceptable Here", meaning: "The server cannot accept the session that the client offered.", hint: "The codecs of the session description do not match, or the server offers no media at all." },
  489: { reason: "Bad Event", meaning: "The server does not understand the event of the header Event." },
  491: { reason: "Request Pending", meaning: "The server is still processing the request; the client has to wait." },
  493: { reason: "Undecipherable", meaning: "The server cannot decrypt the body of the request." },
  494: { reason: "Security Agreement Required", meaning: "The client has to offer a security agreement." },
  500: { reason: "Server Internal Error", meaning: "The server met an unexpected condition.", hint: "The answer of the server does not carry a header Retry-After; the client has to try again later." },
  501: { reason: "Not Implemented", meaning: "The server does not implement the method of the request." },
  502: { reason: "Bad Gateway", meaning: "The server received an invalid answer of the server upstream." },
  503: { reason: "Service Unavailable", meaning: "The server cannot handle the request at the moment.", hint: "The answer usually carries a header Retry-After with the seconds to wait." },
  504: { reason: "Server Time-out", meaning: "The server did not receive an answer of the server upstream in time." },
  505: { reason: "Version Not Supported", meaning: "The version of SIP of the request is not supported by the server." },
  513: { reason: "Message Too Large", meaning: "The body of the request is too large for the server." },
  580: { reason: "Precondition Failure", meaning: "A precondition of the request was not met." },
  600: { reason: "Busy Everywhere", meaning: "No server of the network can handle the call." },
  603: { reason: "Decline", meaning: "The user refused the call." },
  604: { reason: "Does Not Exist Anywhere", meaning: "No server of the network knows the user." },
  606: { reason: "Not Acceptable", meaning: "None of the media that the client offered is acceptable.", hint: "The codecs of the session description do not match; compare the formats of the offer and of the answer." },
  607: { reason: "Unwanted", meaning: "The user does not want the call." },
  608: { reason: "Rejected", meaning: "The call was rejected." }
};

/** The static types of the payload of RTP, per the assignment of RFC 3551. */
const RTP_PAYLOAD_TYPES: Record<number, { name: string; mediaType: string; clockRate?: number; channels?: number }> = {
  0: { name: "PCMU", mediaType: "A", clockRate: 8000, channels: 1 },
  3: { name: "GSM", mediaType: "A", clockRate: 8000, channels: 1 },
  4: { name: "G723", mediaType: "A", clockRate: 8000, channels: 1 },
  5: { name: "DVI4", mediaType: "A", clockRate: 8000, channels: 1 },
  6: { name: "DVI4", mediaType: "A", clockRate: 16000, channels: 1 },
  7: { name: "LPC", mediaType: "A", clockRate: 8000, channels: 1 },
  8: { name: "PCMA", mediaType: "A", clockRate: 8000, channels: 1 },
  9: { name: "G722", mediaType: "A", clockRate: 8000, channels: 1 },
  10: { name: "L16", mediaType: "A", clockRate: 44100, channels: 2 },
  11: { name: "L16", mediaType: "A", clockRate: 44100, channels: 1 },
  12: { name: "QCELP", mediaType: "A", clockRate: 8000, channels: 1 },
  13: { name: "CN", mediaType: "A", clockRate: 8000, channels: 1 },
  14: { name: "MPA", mediaType: "A", clockRate: 90000 },
  15: { name: "G728", mediaType: "A", clockRate: 8000 },
  16: { name: "DVI4", mediaType: "A", clockRate: 11025, channels: 1 },
  17: { name: "DVI4", mediaType: "A", clockRate: 22050, channels: 1 },
  18: { name: "G729", mediaType: "A", clockRate: 8000 },
  19: { name: "reserved", mediaType: "A" },
  20: { name: "unassigned", mediaType: "A" },
  21: { name: "unassigned", mediaType: "A" },
  22: { name: "unassigned", mediaType: "A" },
  23: { name: "unassigned", mediaType: "A" },
  24: { name: "unassigned", mediaType: "A" },
  25: { name: "CelB", mediaType: "V", clockRate: 90000 },
  26: { name: "JPEG", mediaType: "V", clockRate: 90000 },
  27: { name: "unassigned", mediaType: "V" },
  28: { name: "nv", mediaType: "V", clockRate: 90000 },
  29: { name: "unassigned", mediaType: "V" },
  30: { name: "unassigned", mediaType: "V" },
  31: { name: "H261", mediaType: "V", clockRate: 90000 },
  32: { name: "MPV", mediaType: "V", clockRate: 90000 },
  33: { name: "MP2T", mediaType: "V", clockRate: 90000 },
  34: { name: "H263", mediaType: "V", clockRate: 90000 }
};

/** The types of the packets of RTCP. */
const RTCP_TYPES: Record<number, string> = {
  200: "Sender Report",
  201: "Receiver Report",
  202: "Source Description",
  203: "Goodbye",
  204: "Application Specific",
  205: "RTCP Feedback",
  206: "Transport Layer Feedback"
};

export type SipMode = "message" | "ladder" | "sdp" | "rtp";

export interface SipInput {
  mode: SipMode;
  /** The messages, the session description, or the packets as hexadecimal. */
  payload: string;
  /** The password of the account, to verify the authentication by digest. */
  password?: string;
}

export interface SipHeader {
  name: string;
  value: string;
  compact?: string;
  parameters?: Record<string, string>;
  uri?: SipUri;
  displayName?: string;
}

export interface SipUri {
  scheme?: string;
  user?: string;
  host: string;
  port?: number;
  parameters?: Record<string, string>;
  raw: string;
}

export interface SipMessage {
  kind: "request" | "response";
  method?: string;
  requestUri?: SipUri;
  statusCode?: number;
  reason?: string;
  status?: { reason: string; meaning: string; hint?: string };
  version: string;
  headers: SipHeader[];
  body: string;
  contentType?: string;
  callId?: string;
  cseq?: { number: number; method: string };
  branch?: string;
  from?: { uri: SipUri; displayName?: string; tag?: string };
  to?: { uri: SipUri; displayName?: string; tag?: string };
  contact?: Array<{ uri: SipUri; displayName?: string; parameters?: Record<string, string> }>;
  problems: string[];
}

/** Reads the input as hexadecimal or as Base64. */
function decodeInput(value: string): Uint8Array {
  const text = value.trim();
  if (!text) throw new InspectionError("The payload is empty.");
  const compact = text.replace(/\s+/gu, "");
  if (/^[0-9a-fA-F]+$/u.test(compact) && compact.length % 2 === 0) {
    const bytes = new Uint8Array(compact.length / 2);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = Number.parseInt(compact.slice(index * 2, index * 2 + 2), 16);
    }
    return bytes;
  }
  const binary = atob(compact.replace(/-/gu, "+").replace(/_/gu, "/"));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

/** Reads the hexadecimal of the input. */
function readHex(value: string): string {
  return decodeInput(value)
    .reduce((text, byte) => `${text}${byte.toString(16).padStart(2, "0")}`, "")
    .toUpperCase();
}

/**
 * Parses an address of SIP.
 */
export function parseSipUri(raw: string): SipUri {
  const text = raw.trim();
  const uri: SipUri = { host: text, raw: text };
  const match = text.match(/^(?:([a-zA-Z][a-zA-Z0-9+.-]*):)?(?:([^@;]*)@)?([^;?]*)(?:\?([^]*))?(?:;([^]*))?$/u);
  if (!match) return uri;
  const [, scheme, user, host, , parameters] = match;
  if (scheme) uri.scheme = scheme.toLowerCase();
  if (user !== undefined) uri.user = decodeURIComponent(user);
  uri.host = host.trim();
  const port = uri.host.match(/^(\[[^\]]+\]|[^:]*):(\d+)$/u);
  if (port) {
    uri.host = port[1];
    uri.port = Number.parseInt(port[2], 10);
  }
  if (parameters) {
    uri.parameters = {};
    for (const part of parameters.split(";")) {
      const [name, ...rest] = part.split("=");
      if (!name) continue;
      uri.parameters[name.trim().toLowerCase()] = rest.join("=").trim() || "";
    }
  }
  return uri;
}

/** Parses the parameters of a header of SIP. */
function parseParameters(value: string): Record<string, string> {
  const parameters: Record<string, string> = {};
  let rest = value;
  let inQuotes = false;
  const parts: string[] = [];
  let current = "";
  for (const character of rest) {
    if (character === '"') inQuotes = !inQuotes;
    if (character === ";" && !inQuotes) {
      parts.push(current);
      current = "";
      continue;
    }
    current += character;
  }
  parts.push(current);
  rest = parts.slice(1).join(";");
  for (const part of rest.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    const name = part.slice(0, index).trim().toLowerCase();
    const raw = part.slice(index + 1).trim();
    parameters[name] = raw.replace(/^"(.*)"$/u, "$1");
  }
  return parameters;
}

/** Parses a header that holds a name and an address. */
function parseNameAddr(value: string): { displayName?: string; uri: SipUri; parameters: Record<string, string> } {
  const text = value.trim();
  const angle = text.indexOf("<");
  if (angle >= 0) {
    const close = text.indexOf(">", angle);
    const displayName = text.slice(0, angle).trim().replace(/^"(.*)"$/u, "$1") || undefined;
    const raw = text.slice(angle + 1, close < 0 ? text.length : close);
    const parameters = parseParameters(text.slice(close < 0 ? text.length : close + 1));
    return { ...(displayName ? { displayName } : {}), uri: parseSipUri(raw), parameters };
  }
  const parameters = parseParameters(text);
  const first = text.split(";")[0];
  return { uri: parseSipUri(first), parameters };
}

/**
 * Parses one message of SIP.
 */
export function parseSipMessage(raw: string): SipMessage {
  const text = raw.replace(/\r\n/gu, "\n").replace(/\r/gu, "\n");
  const separator = text.indexOf("\n\n");
  const head = separator < 0 ? text : text.slice(0, separator);
  const body = separator < 0 ? "" : text.slice(separator + 2);
  const lines = head.split("\n").filter((line, index) => !(index === 0 && line === ""));
  const startLine = lines.shift() ?? "";
  const problems: string[] = [];

  const versionMatch = startLine.match(/^SIP\/(\d+\.\d+)/u);
  const message: SipMessage = {
    kind: "request",
    version: versionMatch ? versionMatch[1] : "2.0",
    headers: [],
    body,
    problems
  };

  if (versionMatch) {
    message.kind = "response";
    const statusMatch = startLine.match(/^SIP\/(\d+\.\d+)\s+(\d+)\s*(.*)$/u);
    message.statusCode = statusMatch ? Number.parseInt(statusMatch[2], 10) : undefined;
    message.reason = statusMatch ? statusMatch[3].trim() : "";
    if (message.statusCode !== undefined) {
      const known = SIP_STATUS[message.statusCode];
      message.status = {
        reason: known?.reason ?? message.reason,
        meaning: known?.meaning ?? "The code is not in the table of the specification.",
        ...(known?.hint ? { hint: known.hint } : {})
      };
      if (!known) problems.push(`The response code ${message.statusCode} is not in the table of the specification.`);
      else if (message.reason && message.reason.toLowerCase() !== known.reason.toLowerCase()) {
        problems.push(`The reason of the response is "${message.reason}", but the specification names it "${known.reason}".`);
      }
    }
  } else {
    const requestMatch = startLine.match(/^(\S+)\s+(\S+)\s+SIP\/(\d+\.\d+)$/u);
    if (!requestMatch) {
      problems.push("The first line of the message is neither a request nor a response.");
      message.method = startLine.split(/\s+/u)[0] ?? "";
    } else {
      message.method = requestMatch[1].toUpperCase();
      message.requestUri = parseSipUri(requestMatch[2]);
      message.version = requestMatch[3];
    }
  }

  for (const line of lines) {
    if (!line.trim()) continue;
    const colon = line.indexOf(":");
    if (colon < 0) {
      problems.push(`The header "${line.trim()}" holds no colon.`);
      continue;
    }
    const compact = line.slice(0, colon).trim();
    const value = line.slice(colon + 1).trim();
    const lower = compact.toLowerCase();
    const name = COMPACT_HEADERS[lower] ?? compact;
    const header: SipHeader = { name, value, ...(COMPACT_HEADERS[lower] ? { compact: compact } : {}) };
    const lowerName = name.toLowerCase();
    if (lowerName === "from" || lowerName === "to" || lowerName === "contact" || lowerName === "refer-to") {
      const parsed = parseNameAddr(value);
      header.parameters = parsed.parameters;
      header.uri = parsed.uri;
      if (parsed.displayName) header.displayName = parsed.displayName;
    } else if (lowerName === "cseq") {
      const parts = value.split(/\s+/u);
      header.parameters = { number: parts[0] ?? "", method: (parts[1] ?? "").toUpperCase() };
    } else if (lowerName === "via" || lowerName === "route" || lowerName === "record-route") {
      const parameters = parseParameters(value);
      const head = value.split(";")[0].trim();
      const parts = head.split(/\s+/u);
      const protocol = (parts[0] ?? "").split("/");
      header.parameters = {
        ...parameters,
        protocol: protocol[0] ?? "",
        version: protocol[1] ?? "",
        transport: protocol[2] ?? "",
        host: parts.slice(1).join(" ")
      };
    } else if (lowerName === "www-authenticate" || lowerName === "proxy-authenticate" || lowerName === "authorization" || lowerName === "proxy-authorization") {
      header.parameters = parseDigestParameters(value);
    } else {
      header.parameters = parseParameters(value);
    }
    message.headers.push(header);
  }

  const headerValue = (name: string): string | undefined =>
    message.headers.find((header) => header.name.toLowerCase() === name.toLowerCase())?.value;

  message.callId = headerValue("Call-ID");
  message.contentType = headerValue("Content-Type");
  const cseq = message.headers.find((header) => header.name.toLowerCase() === "cseq");
  if (cseq?.parameters?.number && cseq.parameters.method) {
    message.cseq = { number: Number.parseInt(cseq.parameters.number, 10), method: cseq.parameters.method };
    // A response carries the method of the request that it answers in the
    // header CSeq.
    if (message.kind === "response") message.method = cseq.parameters.method;
  }
  const via = message.headers.find((header) => header.name.toLowerCase() === "via");
  message.branch = via?.parameters?.branch;
  const from = message.headers.find((header) => header.name.toLowerCase() === "from");
  if (from?.uri) message.from = { uri: from.uri, ...(from.displayName ? { displayName: from.displayName } : {}), ...(from.parameters?.tag ? { tag: from.parameters.tag } : {}) };
  const to = message.headers.find((header) => header.name.toLowerCase() === "to");
  if (to?.uri) message.to = { uri: to.uri, ...(to.displayName ? { displayName: to.displayName } : {}), ...(to.parameters?.tag ? { tag: to.parameters.tag } : {}) };
  const contacts = message.headers.filter((header) => header.name.toLowerCase() === "contact");
  if (contacts.length) {
    message.contact = contacts.map((header) => ({
      uri: header.uri ?? parseSipUri(header.value),
      ...(header.displayName ? { displayName: header.displayName } : {}),
      ...(header.parameters ? { parameters: header.parameters } : {})
    }));
  }

  const required = message.kind === "request" ? REQUIRED_REQUEST_HEADERS : REQUIRED_RESPONSE_HEADERS;
  for (const name of required) {
    if (!headerValue(name)) problems.push(`The message holds no header ${name}.`);
  }
  const contentLength = headerValue("Content-Length");
  if (contentLength !== undefined) {
    const announced = Number.parseInt(contentLength, 10);
    if (Number.isFinite(announced) && announced !== body.length) {
      problems.push(`The header Content-Length announces ${announced} bytes, but the body holds ${body.length} bytes.`);
    }
  }
  if (message.kind === "response" && message.cseq && message.statusCode && message.statusCode >= 200) {
    if (message.cseq.number <= 0) problems.push("The header CSeq holds no number of the request.");
  }
  if (message.kind === "request" && message.method && !SIP_METHODS.includes(message.method)) {
    problems.push(`The method ${message.method} is not one of the methods of the specification.`);
  }
  if (message.kind === "request" && message.method && message.cseq && message.cseq.method !== message.method) {
    problems.push(`The header CSeq names the method ${message.cseq.method}, but the request uses ${message.method}.`);
  }
  return message;
}

/**
 * Splits a text into the messages of SIP.
 */
export function splitSipMessages(text: string): string[] {
  const normalized = text.replace(/\r\n/gu, "\n").replace(/\r/gu, "\n");
  const messages: string[] = [];
  let rest = normalized;
  while (rest.trim()) {
    const separator = rest.indexOf("\n\n");
    if (separator < 0) {
      messages.push(rest.trim());
      break;
    }
    const head = rest.slice(0, separator);
    const lengthMatch = head.match(/^content-length\s*:\s*(\d+)\s*$/imu);
    const length = lengthMatch ? Number.parseInt(lengthMatch[1], 10) : 0;
    const bodyStart = separator + 2;
    const body = rest.slice(bodyStart, bodyStart + length);
    messages.push(`${head}\n\n${body}`);
    rest = rest.slice(bodyStart + body.length);
    if (rest.startsWith("\n")) rest = rest.slice(1);
  }
  return messages.filter((message) => message.trim());
}

/**
 * Computes the digest of the authentication of SIP.
 */
export function computeDigest(options: {
  username: string;
  password: string;
  realm: string;
  nonce: string;
  method: string;
  uri: string;
  qop?: string;
  nc?: string;
  cnonce?: string;
  algorithm?: string;
}): { response: string; ha1: string; ha2: string } {
  const digest = (text: string): string => bytesToHex(md5.create().update(text).digest());
  const ha1 = digest(`${options.username}:${options.realm}:${options.password}`);
  const ha2 = digest(`${options.method}:${options.uri}`);
  let response: string;
  if (options.qop) {
    response = digest(`${ha1}:${options.nonce}:${options.nc ?? ""}:${options.cnonce ?? ""}:${options.qop}:${ha2}`);
  } else {
    response = digest(`${ha1}:${options.nonce}:${ha2}`);
  }
  return { response, ha1, ha2 };
}

/**
 * Inspects the input according to the mode.
 */
export function inspectSip(input: SipInput): InspectionResult {
  if (input.mode === "message") return inspectMessages(input.payload, input.password);
  if (input.mode === "ladder") return inspectLadder(input.payload);
  if (input.mode === "sdp") return inspectSdp(input.payload);
  return inspectRtp(input.payload);
}

/** Inspects the messages of SIP. */
function inspectMessages(payload: string, password?: string): InspectionResult {
  if (!payload.trim()) throw new InspectionError("The payload is empty.");
  const messages = splitSipMessages(payload);
  if (!messages.length) throw new InspectionError("The payload holds no message of SIP.");
  const parsed = messages.map((message) => parseSipMessage(message));
  const findings: Finding[] = [];

  for (const message of parsed) {
    const label = message.kind === "request" ? `${message.method}` : `${message.statusCode}`;
    for (const problem of message.problems) {
      findings.push(finding("warning", `The message ${label} holds a problem`, problem));
    }
    if (message.status) {
      const detail = message.status.hint ? `${message.status.meaning} ${message.status.hint}` : message.status.meaning;
      findings.push(
        finding(
          (message.statusCode ?? 0) >= 400 ? "warning" : "info",
          `The response ${message.statusCode} ${message.status.reason}`,
          detail
        )
      );
    }
  }

  for (const message of parsed) {
    findings.push(...inspectAuthentication(message, password).findings);
  }

  const request = parsed.find((message) => message.kind === "request");
  if (request?.requestUri) {
    findings.push(
      finding(
        "ok",
        "The request names its target",
        `The request URI is ${request.requestUri.raw} and the branch of the transaction is ${request.branch ?? "not given"}.`
      )
    );
  }
  if (parsed.some((message) => message.body.trim() && message.contentType?.includes("sdp"))) {
    findings.push(finding("ok", "The messages carry a session description", "The body of the messages holds a session description that the SDP mode reads."));
  }

  return {
    summary: {
      messages: parsed.length,
      requests: parsed.filter((message) => message.kind === "request").length,
      responses: parsed.filter((message) => message.kind === "response").length,
      callId: parsed.find((message) => message.callId)?.callId
    },
    findings,
    data: { messages: parsed }
  };
}

/** Reads the authentication of a message and verifies the digest when a password is given. */
function inspectAuthentication(message: SipMessage, password?: string): { findings: Finding[] } {
  const findings: Finding[] = [];
  const challenges = message.headers.filter((header) => ["www-authenticate", "proxy-authenticate"].includes(header.name.toLowerCase()));
  const credentials = message.headers.filter((header) => ["authorization", "proxy-authorization"].includes(header.name.toLowerCase()));

  for (const challenge of challenges) {
    const scheme = challenge.value.split(/\s+/u)[0];
    const parameters = challenge.parameters ?? {};
    findings.push(
      finding(
        "info",
        `The server asks for the credentials with ${challenge.name}`,
        `The scheme is ${scheme}, the realm is ${parameters.realm ?? "not given"}, the nonce is ${parameters.nonce ?? "not given"}${
          parameters.qop ? `, and the quality of protection is ${parameters.qop}` : ""
        }.`
      )
    );
  }

  for (const credential of credentials) {
    const scheme = credential.value.split(/\s+/u)[0];
    const parameters = credential.parameters ?? {};
    if (!password) {
      findings.push(
        finding(
          "info",
          "The message carries the credentials of the client",
          `The scheme is ${scheme}, the user is ${parameters.username ?? "not given"}, and the nonce is ${parameters.nonce ?? "not given"}.`
        )
      );
      continue;
    }
    if (!parameters.response || !parameters.nonce || !parameters.username) {
      findings.push(finding("warning", "The credentials hold no digest", "The header lacks the values that the digest needs."));
      continue;
    }
    const expected = computeDigest({
      username: parameters.username,
      password,
      realm: parameters.realm ?? "",
      nonce: parameters.nonce,
      method: parameters.method ?? message.method ?? "",
      uri: parameters.uri ?? "",
      ...(parameters.qop ? { qop: parameters.qop } : {}),
      ...(parameters.nc ? { nc: parameters.nc } : {}),
      ...(parameters.cnonce ? { cnonce: parameters.cnonce } : {})
    });
    if (expected.response.toLowerCase() === parameters.response.toLowerCase()) {
      findings.push(
        finding(
          "ok",
          "The digest of the credentials matches the password",
          `The digest of the user ${parameters.username} is correct: the client answered with ${parameters.response}.`
        )
      );
    } else {
      findings.push(
        finding(
          "error",
          "The digest of the credentials does not match the password",
          `The client answered with ${parameters.response}, but the digest of the password is ${expected.response}.`
        )
      );
    }
  }
  return { findings };
}

/** Inspects a capture and builds the ladder of the transactions. */
function inspectLadder(payload: string): InspectionResult {
  const messages = splitSipMessages(payload);
  if (!messages.length) throw new InspectionError("The payload holds no message of SIP.");
  const parsed = messages.map((message) => parseSipMessage(message));
  const findings: Finding[] = [];

  interface Transaction {
    key: string;
    branch?: string;
    method?: string;
    callId?: string;
    messages: Array<{ index: number; message: SipMessage }>;
  }
  const transactions = new Map<string, Transaction>();
  const dialogs = new Map<string, { callId?: string; messages: number[] }>();

  parsed.forEach((message, index) => {
    const key = message.branch
      ? `${message.branch}|${message.cseq?.method ?? ""}`
      : `${message.callId ?? "unknown"}|${message.cseq?.method ?? ""}|${message.cseq?.number ?? ""}`;
    const transaction = transactions.get(key) ?? { key, ...(message.branch ? { branch: message.branch } : {}), ...(message.method ? { method: message.method } : {}), ...(message.callId ? { callId: message.callId } : {}), messages: [] };
    transaction.messages.push({ index, message });
    transactions.set(key, transaction);
    const dialogKey = `${message.callId ?? "unknown"}|${message.from?.tag ?? ""}|${message.to?.tag ?? ""}`;
    const dialog = dialogs.get(dialogKey) ?? { ...(message.callId ? { callId: message.callId } : {}), messages: [] };
    dialog.messages.push(index);
    dialogs.set(dialogKey, dialog);
  });

  for (const transaction of transactions.values()) {
    const requests = transaction.messages.filter((entry) => entry.message.kind === "request");
    const responses = transaction.messages.filter((entry) => entry.message.kind === "response");
    const final = responses.find((entry) => (entry.message.statusCode ?? 0) >= 200);
    if (requests.length > 1) {
      findings.push(finding("warning", "The transaction holds more than one request", `The branch ${transaction.branch ?? "without a branch"} belongs to ${requests.length} requests.`));
    }
    if (final && final.message.statusCode && final.message.statusCode >= 300) {
      findings.push(
        finding(
          "warning",
          `The transaction ended with ${final.message.statusCode} ${final.message.status?.reason ?? ""}`,
          final.message.status?.hint ?? "The request was refused; the ladder shows the path of the messages."
        )
      );
    }
    if (requests.length === 1 && responses.length === 0) {
      findings.push(finding("info", "The transaction holds no answer", `The request ${requests[0].message.method} has no answer in the capture.`));
    }
  }

  const participants = new Map<string, string>();
  for (const message of parsed) {
    const from = message.from?.uri.user ?? message.from?.uri.host;
    const to = message.to?.uri.user ?? message.to?.uri.host;
    if (from) participants.set(from, message.from?.displayName ?? from);
    if (to) participants.set(to, message.to?.displayName ?? to);
  }
  const names = [...participants.keys()];
  const diagram = buildDiagram(parsed, names);

  return {
    summary: {
      messages: parsed.length,
      transactions: transactions.size,
      dialogs: dialogs.size,
      participants: names.length
    },
    findings,
    data: {
      transactions: [...transactions.values()].map((transaction) => ({
        branch: transaction.branch,
        method: transaction.method,
        callId: transaction.callId,
        messages: transaction.messages.map((entry) => ({
          index: entry.index,
          kind: entry.message.kind,
          method: entry.message.method,
          statusCode: entry.message.statusCode,
          reason: entry.message.reason,
          from: entry.message.from?.uri.raw,
          to: entry.message.to?.uri.raw,
          cseq: entry.message.cseq
        }))
      })),
      dialogs: [...dialogs.entries()].map(([key, dialog]) => ({ key, ...dialog })),
      diagram
    }
  };
}

/** Builds the ladder diagram of a capture in the syntax of Mermaid. */
function buildDiagram(messages: SipMessage[], participants: string[]): string {
  const lines = ["sequenceDiagram"];
  const alias = (name: string): string => `P${participants.indexOf(name)}`;
  for (const participant of participants) lines.push(`    participant ${alias(participant)} as ${participant}`);
  for (const message of messages) {
    const sender = message.kind === "request" ? message.from : message.to;
    const receiver = message.kind === "request" ? message.to : message.from;
    const from = sender?.uri.user ?? sender?.uri.host ?? "?";
    const to = receiver?.uri.user ?? receiver?.uri.host ?? "?";
    const label =
      message.kind === "request"
        ? `${message.method} ${message.requestUri?.raw ?? ""}`
        : `${message.statusCode} ${message.reason ?? ""}`;
    const arrow = message.kind === "request" ? "->>" : "-->>";
    lines.push(`    ${alias(from)}${arrow}${alias(to)}: ${label}`);
  }
  return lines.join("\n");
}

/**
 * Parses a session description.
 */
export function parseSdp(text: string): Record<string, unknown> {
  const session: Record<string, unknown> = { media: [] };
  const media: Array<Record<string, unknown>> = [];
  let current: Record<string, unknown> | undefined;
  const lines = text.split(/\r\n|\r|\n/u).filter((line) => line.trim().length >= 2 && line[1] === "=");
  for (const line of lines) {
    const type = line[0];
    const value = line.slice(2);
    const target = current ?? session;
    switch (type) {
      case "v":
        session.version = value;
        break;
      case "o": {
        const parts = value.split(" ");
        session.origin = {
          username: parts[0],
          sessionId: parts[1],
          sessionVersion: parts[2],
          networkType: parts[3],
          addressType: parts[4],
          address: parts[5]
        };
        break;
      }
      case "s":
        session.name = value;
        break;
      case "i":
        target.information = value;
        break;
      case "u":
        target.uri = value;
        break;
      case "c": {
        const parts = value.split(" ");
        target.connection = { networkType: parts[0], addressType: parts[1], address: parts[2] };
        break;
      }
      case "b":
        target.bandwidth = value;
        break;
      case "t":
        target.timing = value;
        break;
      case "m": {
        const parts = value.split(" ");
        const formats = parts.slice(3).map((format) => Number.parseInt(format, 10));
        current = {
          media: parts[0],
          port: Number.parseInt(parts[1], 10),
          portCount: parts[1].split("/").length > 1 ? Number.parseInt(parts[1].split("/")[1], 10) : 1,
          protocol: parts[2],
          formats: formats.filter((format) => Number.isFinite(format)),
          payloadTypes: formats.filter((format) => Number.isFinite(format)).map((format) => formatName(format)),
          rtpmap: {} as Record<number, string>,
          fmtp: {} as Record<number, string>,
          rtcpFb: [] as string[],
          extmap: [] as string[],
          candidates: [] as Array<Record<string, unknown>>,
          direction: undefined as string | undefined,
          attributes: [] as string[]
        };
        media.push(current);
        break;
      }
      case "a": {
        const [name, ...rest] = value.split(":");
        const argument = rest.join(":");
        if (name === "rtpmap") {
          const [payload, encoding] = argument.split(/\s+/u);
          (target.rtpmap as Record<number, string>)[Number.parseInt(payload, 10)] = encoding;
        } else if (name === "fmtp") {
          const [payload, parameters] = argument.split(/\s+/u);
          (target.fmtp as Record<number, string>)[Number.parseInt(payload, 10)] = parameters;
        } else if (name === "rtcp-fb") {
          (target.rtcpFb as string[]).push(argument);
        } else if (name === "extmap") {
          (target.extmap as string[]).push(argument);
        } else if (name === "candidate") {
          const parts = argument.split(" ").filter(Boolean);
          const typeIndex = parts.indexOf("typ");
          const relatedAddressIndex = parts.indexOf("raddr");
          const relatedPortIndex = parts.indexOf("rport");
          (target.candidates as Array<Record<string, unknown>>).push({
            foundation: parts[0],
            component: parts[1],
            transport: parts[2],
            priority: parts[3],
            address: parts[4],
            port: Number.parseInt(parts[5], 10),
            type: typeIndex >= 0 ? parts[typeIndex + 1] : undefined,
            ...(relatedAddressIndex >= 0 ? { relatedAddress: parts[relatedAddressIndex + 1] } : {}),
            ...(relatedPortIndex >= 0 ? { relatedPort: Number.parseInt(parts[relatedPortIndex + 1], 10) } : {}),
            extensions: parts.slice((relatedPortIndex >= 0 ? relatedPortIndex + 2 : typeIndex >= 0 ? typeIndex + 2 : 6)).join(" ")
          });
        } else if (["sendrecv", "sendonly", "recvonly", "inactive"].includes(name)) {
          target.direction = name;
        } else {
          (target.attributes as string[]).push(value);
        }
        break;
      }
      default:
        break;
    }
  }
  session.media = media;
  return session;
}

/** The name of a type of the payload of RTP. */
function formatName(payload: number): string {
  const known = RTP_PAYLOAD_TYPES[payload];
  return known ? known.name : `dynamic (${payload})`;
}

/** Inspects a session description. */
function inspectSdp(payload: string): InspectionResult {
  const session = parseSdp(payload) as {
    version?: string;
    origin?: { username: string; sessionId: string; address: string };
    name?: string;
    timing?: string;
    media: Array<{
      media: string;
      port: number;
      portCount: number;
      protocol: string;
      formats: number[];
      payloadTypes: string[];
      rtpmap: Record<number, string>;
      direction?: string;
      candidates: Array<Record<string, unknown>>;
      attributes: string[];
    }>;
  };
  const findings: Finding[] = [];
  if (!session.media.length) {
    findings.push(finding("warning", "The session description holds no media", "The description names no stream of media."));
  }
  for (const media of session.media) {
    if (media.port === 0) {
      findings.push(finding("info", `The media ${media.media} is refused`, "The port is zero, so the description refuses the stream."));
    }
    const dynamic = media.formats.filter((format) => format >= 96);
    if (dynamic.length && !Object.keys(media.rtpmap).length) {
      findings.push(finding("warning", `The media ${media.media} names no encoding`, "The description uses the dynamic types of the payload without an attribute rtpmap."));
    }
    for (const [payload, encoding] of Object.entries(media.rtpmap)) {
      const parts = encoding.split("/");
      const staticType = RTP_PAYLOAD_TYPES[Number.parseInt(payload, 10)];
      if (staticType && staticType.clockRate && parts[1] && Number.parseInt(parts[1], 10) !== staticType.clockRate) {
        findings.push(
          finding(
            "warning",
            `The type of the payload ${payload} holds another rate of the clock`,
            `The description names ${parts[1]} Hz, but the assignment of the type names ${staticType.clockRate} Hz.`
          )
        );
      }
    }
    if (!media.direction) {
      findings.push(finding("info", `The media ${media.media} holds no direction`, "Without an attribute of the direction the stream sends and receives."));
    }
  }
  findings.push(
    finding(
      "ok",
      "The session description was read",
      `The description offers ${session.media.length} stream of media: ${session.media.map((media) => `${media.media} with ${media.payloadTypes.join(", ")}`).join("; ")}.`
    )
  );
  return {
    summary: {
      media: session.media.length,
      codecs: session.media.flatMap((media) => media.formats).length,
      candidates: session.media.reduce((total, media) => total + media.candidates.length, 0)
    },
    findings,
    data: session
  };
}

/**
 * Parses a packet of RTP.
 */
export function parseRtpPacket(data: Uint8Array): Record<string, unknown> {
  if (data.length < 12) throw new InspectionError("The packet holds fewer bytes than the fixed header of RTP needs.");
  const first = data[0];
  const second = data[1];
  const csrcCount = first & 0x0f;
  const extension = (first >> 4) & 0x01;
  const padding = (first >> 5) & 0x01;
  let offset = 12 + csrcCount * 4;
  const csrc: number[] = [];
  for (let index = 0; index < csrcCount; index += 1) {
    csrc.push(readUint32(data, 12 + index * 4));
  }
  let headerExtension: { profile: number; length: number } | undefined;
  if (extension && offset + 4 <= data.length) {
    headerExtension = { profile: readUint16(data, offset), length: readUint16(data, offset + 2) };
    offset += 4 + headerExtension.length * 4;
  }
  const payloadType = second & 0x7f;
  const known = RTP_PAYLOAD_TYPES[payloadType];
  let payloadEnd = data.length;
  if (padding && data.length > 0) payloadEnd -= data[data.length - 1];
  return {
    version: first >> 6,
    padding,
    extension,
    csrcCount,
    marker: second >> 7,
    payloadType,
    payloadTypeName: known?.name ?? "dynamic",
    clockRate: known?.clockRate,
    sequenceNumber: readUint16(data, 2),
    timestamp: readUint32(data, 4),
    ssrc: readUint32(data, 8),
    csrc,
    ...(headerExtension ? { headerExtension } : {}),
    payloadLength: Math.max(0, payloadEnd - offset),
    payload: data.slice(offset, payloadEnd)
  };
}

/**
 * Parses a compound packet of RTCP.
 */
export function parseRtcpPacket(data: Uint8Array): Record<string, unknown> {
  const packets: Array<Record<string, unknown>> = [];
  let offset = 0;
  while (offset + 4 <= data.length) {
    const first = data[offset];
    const count = first & 0x1f;
    // The second byte holds the type of the packet of RTCP, the first byte
    // holds the version, the bit of the padding, and the count.
    const type = data[offset + 1] ?? 0;
    const length = readUint16(data, offset + 2);
    const size = (length + 1) * 4;
    const body = data.slice(offset + 4, offset + size);
    const packet: Record<string, unknown> = {
      version: first >> 6,
      padding: (first >> 5) & 0x01,
      type,
      typeName: RTCP_TYPES[type] ?? `Unknown type ${type}`,
      count,
      length: size,
      ssrc: body.length >= 4 ? readUint32(body, 0) : undefined
    };
    if (type === 200 && body.length >= 24) {
      packet.senderInfo = {
        ntpTimestamp: readUint64(body, 4),
        rtpTimestamp: readUint32(body, 12),
        packetCount: readUint32(body, 16),
        octetCount: readUint32(body, 20)
      };
      const reports: Array<Record<string, unknown>> = [];
      packet.reports = reports;
      for (let index = 24; index + 24 <= body.length; index += 24) {
        reports.push({
          ssrc: readUint32(body, index),
          fractionLost: body[index + 4] / 256,
          packetsLost: ((body[index + 5] << 16) | (body[index + 6] << 8) | body[index + 7]) >> 0,
          highestSequence: readUint32(body, index + 8),
          jitter: readUint32(body, index + 12),
          lastSenderReport: readUint32(body, index + 16),
          delaySinceLastSenderReport: readUint32(body, index + 20)
        });
      }
    }
    if (type === 201 && body.length >= 8) {
      const reports: Array<Record<string, unknown>> = [];
      packet.reports = reports;
      for (let index = 4; index + 24 <= body.length; index += 24) {
        reports.push({
          ssrc: readUint32(body, index),
          fractionLost: body[index + 4] / 256,
          packetsLost: ((body[index + 5] << 16) | (body[index + 6] << 8) | body[index + 7]) >> 0,
          highestSequence: readUint32(body, index + 8),
          jitter: readUint32(body, index + 12)
        });
      }
    }
    if (type === 202) {
      const chunks: Array<Record<string, unknown>> = [];
      let cursor = 4;
      while (cursor + 4 <= body.length) {
        const ssrc = readUint32(body, cursor);
        const items: string[] = [];
        cursor += 4;
        while (cursor < body.length && body[cursor] !== 0) {
          const length = body[cursor];
          items.push(new TextDecoder().decode(body.slice(cursor + 1, cursor + 1 + length)));
          cursor += 1 + length;
        }
        cursor += 1;
        chunks.push({ ssrc, items });
      }
      packet.sources = chunks;
    }
    packets.push(packet);
    offset += size;
  }
  return { packets };
}

/** Reads a big endian number of 16 bits. */
function readUint16(data: Uint8Array, offset: number): number {
  return ((data[offset] ?? 0) << 8) | (data[offset + 1] ?? 0);
}

/** Reads a big endian number of 32 bits. */
function readUint32(data: Uint8Array, offset: number): number {
  return (
    (data[offset] ?? 0) * 0x1000000 +
    ((data[offset + 1] ?? 0) << 16) +
    ((data[offset + 2] ?? 0) << 8) +
    (data[offset + 3] ?? 0)
  );
}

/** Reads a big endian number of 64 bits. */
function readUint64(data: Uint8Array, offset: number): number {
  return readUint32(data, offset) * 2 ** 32 + readUint32(data, offset + 4);
}

/** Inspects the packets of RTP and of RTCP. */
function inspectRtp(payload: string): InspectionResult {
  const findings: Finding[] = [];
  const packets: Array<Record<string, unknown>> = [];
  const rtcp: Array<Record<string, unknown>> = [];
  for (const part of payload.split(/[\s,;]+/u).filter(Boolean)) {
    const data = decodeInput(part);
    const second = data[1] ?? 0;
    // The second byte of a packet of RTCP holds the type of the packet, and
    // the second byte of a packet of RTP holds the marker and the type of the
    // payload, which never reaches the range of the types of RTCP.
    if (second >= 192 && second <= 223) rtcp.push(parseRtcpPacket(data));
    else if ((data[0] ?? 0) >> 6 === 2) packets.push(parseRtpPacket(data));
    else throw new InspectionError("The payload holds a packet that is neither RTP nor RTCP.");
  }
  if (!packets.length && !rtcp.length) throw new InspectionError("The payload holds no packet of RTP or of RTCP.");

  if (packets.length) {
    const first = packets[0];
    const last = packets[packets.length - 1];
    const expected = packets.length - 1;
    const difference = (last.sequenceNumber as number) - (first.sequenceNumber as number);
    const lost = difference - expected;
    findings.push(
      finding(
        lost > 0 ? "warning" : "ok",
        "The reception of the packets was measured",
        `The capture holds ${packets.length} packets of the source ${first.ssrc}, the numbers run from ${first.sequenceNumber} to ${last.sequenceNumber}, and ${lost > 0 ? `${lost} packets are missing` : "no packet is missing"}.`
      )
    );
    const jitter = measureJitter(packets);
    if (jitter !== undefined) {
      findings.push(finding("ok", "The jitter of the reception was measured", `The jitter is ${jitter} units of the clock of the media.`));
    }
  }
  for (const report of rtcp) {
    for (const packet of report.packets as Array<Record<string, unknown>>) {
      const senderInfo = packet.senderInfo as Record<string, number> | undefined;
      if (senderInfo) {
        const reports = (packet.reports as unknown[]) ?? [];
        findings.push(
          finding(
            "ok",
            `The report of the sender ${packet.typeName}`,
            `The source ${packet.ssrc} sent ${senderInfo.packetCount} packets with ${senderInfo.octetCount} octets, and the report holds ${reports.length} reception reports.`
          )
        );
      }
    }
  }

  return {
    summary: {
      packets: packets.length,
      reports: rtcp.reduce((total, report) => total + (report.packets as unknown[]).length, 0)
    },
    findings,
    data: { packets, rtcp }
  };
}

/** Measures the jitter of the reception, per the algorithm of RFC 3550. */
function measureJitter(packets: Array<Record<string, unknown>>): number | undefined {
  if (packets.length < 2) return undefined;
  let jitter = 0;
  let previousTransit: number | undefined;
  for (const packet of packets) {
    const timestamp = packet.timestamp as number;
    const arrival = (packet.sequenceNumber as number) * (1 / 8000);
    const transit = timestamp / 8000 - arrival;
    if (previousTransit !== undefined) {
      const difference = Math.abs(transit - previousTransit);
      jitter += (difference - jitter) / 16;
    }
    previousTransit = transit;
  }
  return Math.round(jitter * 1000) / 1000;
}
