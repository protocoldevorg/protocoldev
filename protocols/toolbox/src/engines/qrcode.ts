/**
 * Decoder for the structured payloads that QR codes and barcodes carry.
 *
 * The engine recognises the payload formats that appear in the wild: the
 * Wi-Fi credentials of the ZXing format, vCards and vCalendars, the EMV
 * merchant QR codes, the EPC and SEPA payment codes, the GS1 element strings,
 * and the URI schemes that mobile applications and authenticator apps use.
 */

import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

const MAX_INPUT = 1024 * 1024;

export interface QrPayloadInput {
  /** The decoded content of the barcode. */
  payload: string;
}

interface ParsedPayload {
  format: string;
  summary: Record<string, unknown>;
  fields: Array<{ name: string; value: string; note?: string }>;
  findings: Finding[];
}

/** Unescapes the values of a ZXing Wi-Fi payload. */
function unescapeWifi(value: string): string {
  let result = "";
  for (let index = 0; index < value.length; index += 1) {
    const character = value[index];
    if (character !== "\\") {
      result += character;
      continue;
    }
    const next = value[index + 1];
    index += 1;
    if (next === "n") result += "\n";
    else if (next === "r") result += "\r";
    else if (next === "t") result += "\t";
    else if (next === "\\" || next === ";" || next === "," || next === ":" || next === '"') result += next;
    else result += next ?? "";
  }
  return result;
}

function parseWifi(payload: string): ParsedPayload {
  const body = payload.slice("WIFI:".length).replace(/;;+$/u, "");
  const values = new Map<string, string>();
  let current = "";
  let escaped = false;
  for (const character of body) {
    if (escaped) {
      current += `\\${character}`;
      escaped = false;
      continue;
    }
    if (character === "\\") {
      escaped = true;
      continue;
    }
    if (character === ";") {
      const separator = current.indexOf(":");
      if (separator > 0) values.set(current.slice(0, separator).toUpperCase(), current.slice(separator + 1));
      current = "";
      continue;
    }
    current += character;
  }
  const separator = current.indexOf(":");
  if (separator > 0) values.set(current.slice(0, separator).toUpperCase(), current.slice(separator + 1));

  const ssid = values.get("S") ?? "";
  const type = (values.get("T") ?? "").toUpperCase();
  const password = values.get("P") ?? "";
  const hidden = (values.get("H") ?? "").toLowerCase() === "true";
  const fields: Array<{ name: string; value: string; note?: string }> = [
    { name: "SSID", value: ssid },
    { name: "Authentication", value: type || "unknown" },
    { name: "Password", value: password ? "present" : "not set", ...(password ? { note: `${password.length} characters` } : {}) },
    { name: "Hidden network", value: hidden ? "yes" : "no" }
  ];
  if (values.has("E")) fields.push({ name: "Enterprise", value: values.get("E") ?? "" });
  if (values.has("I")) fields.push({ name: "IP address", value: values.get("I") ?? "" });
  const findings: Finding[] = [];
  if (password) {
    findings.push(
      finding(
        "warning",
        "The Wi-Fi password travels in clear text",
        "Everyone who scans the code receives the password of the network. Share the image only with people who may join the network.",
        "wifi"
      )
    );
  }
  if (type && !["WPA", "WPA2", "WPA3", "WEP", "nopass", "SAE"].includes(type)) {
    findings.push(
      finding("warning", `The authentication type ${type} is unusual`, "The common values are WPA, WEP, and nopass.", "wifi")
    );
  }
  if (!ssid) {
    findings.push(finding("warning", "The Wi-Fi payload has no SSID", "The S field is required.", "wifi"));
  }
  return {
    format: "Wi-Fi network credentials",
    summary: { ssid, authentication: type, hidden, hasPassword: Boolean(password) },
    fields,
    findings
  };
}

interface VCardProperty {
  name: string;
  parameters: Record<string, string[]>;
  value: string;
}

function unfoldLines(payload: string): string[] {
  const raw = payload.replace(/\r\n/gu, "\n").replace(/\r/gu, "\n").split("\n");
  const lines: string[] = [];
  for (const line of raw) {
    if ((line.startsWith(" ") || line.startsWith("\t")) && lines.length > 0) {
      lines[lines.length - 1] += line.slice(1);
      continue;
    }
    lines.push(line);
  }
  return lines.filter((line) => line.trim().length > 0);
}

function parseVCardProperties(payload: string): VCardProperty[] {
  const properties: VCardProperty[] = [];
  for (const line of unfoldLines(payload)) {
    const colon = line.indexOf(":");
    if (colon < 0) continue;
    const head = line.slice(0, colon);
    const value = line.slice(colon + 1);
    const parts = head.split(";");
    const name = (parts.shift() ?? "").toUpperCase();
    const parameters: Record<string, string[]> = {};
    for (const part of parts) {
      const [key, ...values2] = part.split("=");
      if (!key) continue;
      parameters[key.toUpperCase()] = values2.join("=").split(",").map((item) => item.replace(/^"|"$/gu, ""));
    }
    properties.push({ name, parameters, value });
  }
  return properties;
}

function parseVCard(payload: string): ParsedPayload {
  const properties = parseVCardProperties(payload).filter((property) => !["BEGIN", "END"].includes(property.name));
  const first = (name: string) => properties.find((property) => property.name === name)?.value ?? "";
  const all = (name: string) => properties.filter((property) => property.name === name).map((property) => property.value);
  const fields: Array<{ name: string; value: string; note?: string }> = [];
  const version = first("VERSION");
  if (version) fields.push({ name: "Version", value: version });
  const formattedName = first("FN");
  if (formattedName) fields.push({ name: "Name", value: formattedName });
  const structuredName = first("N");
  if (structuredName) {
    const [family, given, additional, prefix, suffix] = structuredName.split(";");
    const name = [prefix, given, additional, family, suffix].filter(Boolean).join(" ").trim();
    if (name && name !== formattedName) fields.push({ name: "Structured name", value: name });
  }
  const organization = first("ORG");
  if (organization) fields.push({ name: "Organization", value: organization.split(";").filter(Boolean).join(", ") });
  const title = first("TITLE");
  if (title) fields.push({ name: "Title", value: title });
  const birthday = first("BDAY");
  if (birthday) fields.push({ name: "Birthday", value: birthday });
  for (const [index, email] of all("EMAIL").entries()) {
    const property = properties.find((item) => item.name === "EMAIL" && item.value === email);
    const type = property?.parameters["TYPE"]?.join(", ") ?? "";
    fields.push({ name: `Email${index + 1}`, value: email, ...(type ? { note: type } : {}) });
  }
  for (const [index, phone] of all("TEL").entries()) {
    const property = properties.find((item) => item.name === "TEL" && item.value === phone);
    const type = property?.parameters["TYPE"]?.join(", ") ?? "";
    fields.push({ name: `Phone${index + 1}`, value: phone, ...(type ? { note: type } : {}) });
  }
  for (const [index, address] of all("ADR").entries()) {
    const parts = address.split(";").filter(Boolean);
    if (parts.length > 0) fields.push({ name: `Address${index + 1}`, value: parts.join(", ") });
  }
  for (const [index, url] of all("URL").entries()) {
    fields.push({ name: `Website${index + 1}`, value: url });
  }
  const note = first("NOTE");
  if (note) fields.push({ name: "Note", value: note });
  const findings: Finding[] = [];
  if (!formattedName && !structuredName) {
    findings.push(finding("warning", "The vCard has no name", "A vCard should contain an FN or an N property.", "vcard"));
  }
  if (!version) {
    findings.push(finding("info", "The vCard has no VERSION", "The version property tells the reader which properties are allowed.", "vcard"));
  }
  return {
    format: "vCard",
    summary: {
      name: formattedName,
      organization: organization.split(";").filter(Boolean).join(", "),
      emails: all("EMAIL"),
      phones: all("TEL")
    },
    fields,
    findings
  };
}

function parseVCalendar(payload: string): ParsedPayload {
  const properties = parseVCardProperties(payload);
  const fields: Array<{ name: string; value: string; note?: string }> = [];
  const events: Array<Record<string, string>> = [];
  let current: Record<string, string> | undefined;
  for (const property of properties) {
    if (property.name === "BEGIN" && property.value.toUpperCase() === "VEVENT") {
      current = {};
      continue;
    }
    if (property.name === "END" && property.value.toUpperCase() === "VEVENT") {
      if (current) events.push(current);
      current = undefined;
      continue;
    }
    if (!current) continue;
    current[property.name] = property.value;
  }
  for (const [index, event] of events.entries()) {
    fields.push({ name: `Event${index + 1}`, value: event.SUMMARY ?? "without a title" });
    if (event.DTSTART) fields.push({ name: `Start${index + 1}`, value: event.DTSTART });
    if (event.DTEND) fields.push({ name: `End${index + 1}`, value: event.DTEND });
    if (event.LOCATION) fields.push({ name: `Location${index + 1}`, value: event.LOCATION });
  }
  const findings: Finding[] = [];
  if (events.length === 0) {
    findings.push(finding("warning", "The calendar has no event", "The payload contains no VEVENT component.", "vcalendar"));
  }
  return {
    format: "vCalendar",
    summary: { events: events.length, summary: events[0]?.SUMMARY ?? "" },
    fields,
    findings
  };
}

const EMV_TAGS: Record<string, string> = {
  "00": "Payload format indicator",
  "01": "Point of initiation",
  "04": "Additional merchant account information",
  "25": "Acquirer account information",
  "26": "Merchant name",
  "27": "Merchant postal code",
  "28": "Merchant additional data",
  "29": "Merchant city",
  "30": "Merchant country code",
  "31": "Merchant category code",
  "32": "Merchant name (alternative)",
  "33": "Merchant language",
  "34": "Merchant latitude",
  "35": "Merchant longitude",
  "36": "Merchant phone number",
  "37": "Transaction currency",
  "38": "Transaction amount",
  "39": "Transaction reference number",
  "51": "Merchant tax identifier",
  "52": "Merchant channel",
  "53": "Merchant label",
  "54": "Merchant URL",
  "58": "Additional data",
  "59": "Merchant tax identifier (alternative)",
  "62": "Additional data (alternative)",
  "64": "Merchant language (alternative)",
  "65": "Merchant postal code (alternative)",
  "66": "Merchant city (alternative)",
  "67": "Merchant country code (alternative)",
  "68": "Merchant category code (alternative)",
  "69": "Unreserved",
  "70": "Payee name",
  "71": "Payee city",
  "72": "Payee postal code",
  "73": "Payee country code",
  "74": "Payee merchant category code",
  "75": "Payee name (alternative)",
  "76": "Payee identifier",
  "77": "Payee URL",
  "78": "Additional data",
  "79": "Payee merchant category code (alternative)",
  "80": "Additional payment data"
};

function parseEmv(payload: string): ParsedPayload {
  const fields: Array<{ name: string; value: string; note?: string }> = [];
  const findings: Finding[] = [];
  let offset = 0;
  let format = "EMV merchant QR code";
  while (offset + 4 <= payload.length) {
    const id = payload.slice(offset, offset + 2);
    const lengthText = payload.slice(offset + 2, offset + 4);
    if (!/^\d{4}$/u.test(id + lengthText)) {
      findings.push(
        finding("warning", "The merchant QR code is malformed", `The tag ${id}${lengthText} at offset ${offset} is not valid.`, "emv")
      );
      break;
    }
    const length = Number(lengthText);
    const value = payload.slice(offset + 4, offset + 4 + length);
    if (value.length < length) {
      findings.push(
        finding("warning", "The merchant QR code is truncated", `The tag ${id} announces ${length} characters but only ${value.length} are present.`, "emv")
      );
      break;
    }
    const name = EMV_TAGS[id] ?? `Template ${id}`;
    fields.push({ name: `${name} (${id})`, value });
    if (id === "58" || id === "62" || id === "80") format = "EMV merchant QR code with additional data";
    offset += 4 + length;
  }
  const merchant = fields.find((field) => field.name.startsWith("Merchant name"))?.value ?? "";
  const amount = fields.find((field) => field.name.startsWith("Transaction amount"))?.value ?? "";
  if (!merchant) {
    findings.push(finding("warning", "The merchant QR code has no merchant name", "The tag 26 or 32 is required.", "emv"));
  }
  if (!amount) {
    findings.push(finding("info", "The merchant QR code has no amount", "The customer enters the amount at the terminal.", "emv"));
  }
  return {
    format,
    summary: { merchant, amount, currency: fields.find((field) => field.name.startsWith("Transaction currency"))?.value ?? "" },
    fields,
    findings
  };
}

/** Computes the CRC-16-CCITT checksum of the EPC QR code (EPC QR Code v1.0). */
export function crc16Ccitt(value: string): number {
  let crc = 0;
  for (const character of value) {
    crc ^= character.charCodeAt(0) << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc & 0xffff;
}

function parseEpc(payload: string): ParsedPayload {
  const fields: Array<{ name: string; value: string; note?: string }> = [];
  const findings: Finding[] = [];
  const version = payload.slice(0, 2);
  const mode = payload.slice(2, 3);
  fields.push({ name: "Version", value: version });
  fields.push({ name: "Encoding mode", value: mode === "D" ? "dynamic" : mode === "S" ? "static" : mode });
  if (version !== "01") {
    findings.push(finding("warning", `The EPC QR code uses the unknown version ${version}`, "The supported version is 01.", "epc"));
  }
  if (mode !== "D" && mode !== "S") {
    findings.push(finding("warning", "The EPC QR code has no valid encoding mode", "The mode is D for dynamic and S for static.", "epc"));
  }

  // The fixed fields are read from the end of the payload, because the
  // merchant name, the postal code, and the city have a variable length.
  let rest = payload.slice(3);
  let checksum: string | undefined;
  if (/^[0-9A-F]{4}$/u.test(rest.slice(-4))) {
    checksum = rest.slice(-4);
    rest = rest.slice(0, -4);
  }
  const amountMatch = rest.match(/(\d{1,14})$/u);
  const digits = amountMatch?.[1] ?? "";
  // The amount exponent stands in front of the amount digits.
  const exponent = digits.slice(0, 1);
  const amount = digits.slice(1);
  if (amountMatch) rest = rest.slice(0, amountMatch.index);
  const currency = rest.slice(-3);
  if (/^[A-Z]{3}$/u.test(currency)) rest = rest.slice(0, -3);
  const country = rest.slice(-2);
  if (/^[A-Z]{2}$/u.test(country)) rest = rest.slice(0, -2);

  const cityMatch = rest.match(/([A-Za-z][A-Za-z ]{1,14})$/u);
  const city = (cityMatch?.[1] ?? "").trim();
  if (cityMatch) rest = rest.slice(0, cityMatch.index);
  const postalMatch = rest.match(/([0-9]{1,8})$/u);
  const postalCode = postalMatch?.[1] ?? "";
  if (postalMatch) rest = rest.slice(0, postalMatch.index);
  const nameMatch = rest.match(/([A-Za-z][A-Za-z ]{1,24})$/u);
  const merchantName = (nameMatch?.[1] ?? "").trim();
  if (nameMatch) rest = rest.slice(0, nameMatch.index);
  const merchantId = rest.trim();

  fields.push({ name: "Merchant identifier", value: merchantId });
  fields.push({ name: "Merchant name", value: merchantName });
  fields.push({ name: "Postal code", value: postalCode });
  fields.push({ name: "Merchant city", value: city });
  fields.push({ name: "Merchant country", value: country });
  fields.push({ name: "Currency", value: currency });
  const amountValue = amount ? (Number(amount) / 10 ** Number(exponent || 0)).toFixed(2) : "";
  fields.push({ name: "Amount", value: amountValue, note: exponent ? `exponent ${exponent}` : undefined });
  if (checksum) fields.push({ name: "Checksum", value: checksum });

  if (checksum) {
    const expected = Number.parseInt(checksum, 16);
    const computed = crc16Ccitt(payload.slice(0, payload.length - 4));
    if (expected !== computed) {
      findings.push(
        finding(
          "warning",
          "The checksum of the EPC QR code is wrong",
          `The payload ends with ${expected.toString(16).toUpperCase()} but the checksum over the payload is ${computed.toString(16).toUpperCase()}.`,
          "epc"
        )
      );
    } else {
      findings.push(finding("info", "The checksum of the EPC QR code is valid", "The CRC-16-CCITT checksum matches the payload.", "epc"));
    }
  } else {
    findings.push(finding("info", "The EPC QR code has no checksum", "The optional validation field is missing.", "epc"));
  }
  return {
    format: "EPC and SEPA payment QR code",
    summary: { merchant: merchantName, amount: amountValue, currency, country },
    fields,
    findings
  };
}

interface Gs1ApplicationIdentifier {
  title: string;
  /** Fixed length in characters, when the AI uses a fixed length. */
  length?: number;
  /** Numeric or alphanumeric content. */
  numeric?: boolean;
  variable?: boolean;
}

const GS1_APPLICATION_IDENTIFIERS: Record<string, Gs1ApplicationIdentifier> = {
  "00": { title: "SSCC", length: 18, numeric: true },
  "01": { title: "GTIN-14", length: 14, numeric: true },
  "10": { title: "Batch or lot number", length: 20 },
  "11": { title: "Production date", length: 6, numeric: true },
  "12": { title: "Packaging date", length: 6, numeric: true },
  "13": { title: "Packaging date and time", length: 10 },
  "15": { title: "Best before date", length: 6, numeric: true },
  "17": { title: "Use by date", length: 6, numeric: true },
  "20": { title: "Product variant", length: 2, numeric: true },
  "21": { title: "Serial number", length: 20 },
  "22": { title: "Consumer product variant", length: 29 },
  "30": { title: "Variable count", length: 8, numeric: true },
  "235": { title: "TPX", length: 28 },
  "240": { title: "Additional product identifier", length: 30 },
  "241": { title: "Customer part number", length: 30 },
  "250": { title: "Secondary serial number", length: 30 },
  "37": { title: "Count of trade items", variable: true, numeric: true },
  "39": { title: "Price", variable: true, numeric: true },
  "400": { title: "Order number", length: 30 },
  "401": { title: "Global Item Identification Number", length: 30 },
  "403": { title: "Routing code", length: 30 },
  "410": { title: "Ship to Global Location Number", length: 13, numeric: true },
  "411": { title: "Bill to Global Location Number", length: 13, numeric: true },
  "414": { title: "Location identifier", length: 20 },
  "420": { title: "Ship to Global Trade Item Number", length: 14, numeric: true },
  "421": { title: "Bill to Global Trade Item Number", length: 14, numeric: true },
  "422": { title: "Customer part number", length: 20 },
  "423": { title: "Customer product variant", length: 30 },
  "424": { title: "Uniform Resource Identifier", variable: true },
  "425": { title: "Uniform Resource Identifier", variable: true },
  "426": { title: "Uniform Resource Identifier", variable: true },
  "7000": { title: "Expiry date and time", variable: true },
  "7001": { title: "Expiry date and time", variable: true },
  "7002": { title: "Expiry date and time", variable: true },
  "7003": { title: "Expiry date and time", variable: true },
  "7010": { title: "Production date and time", variable: true },
  "710": { title: "Net weight", variable: true },
  "711": { title: "Net weight", variable: true },
  "712": { title: "Net volume", variable: true },
  "713": { title: "Net volume", variable: true },
  "714": { title: "Net weight", variable: true },
  "715": { title: "Net weight", variable: true },
  "716": { title: "Net weight", variable: true },
  "8005": { title: "Price per unit", variable: true, numeric: true },
  "8006": { title: "Price", variable: true, numeric: true },
  "8008": { title: "Production date and time", variable: true },
  "8017": { title: "Service provider", variable: true },
  "8018": { title: "Service provider", variable: true },
  "8100": { title: "Coupon code", variable: true },
  "8200": { title: "Product URL", variable: true },
  "90": { title: "Internal use", variable: true },
  "91": { title: "Company internal", variable: true },
  "92": { title: "Company internal", variable: true },
  "95": { title: "Company internal", variable: true },
  "96": { title: "Company internal", variable: true },
  "97": { title: "Company internal", variable: true },
  "98": { title: "Company internal", variable: true },
  "99": { title: "Company internal", variable: true }
};

function parseGs1(payload: string): ParsedPayload {
  const fields: Array<{ name: string; value: string; note?: string }> = [];
  const findings: Finding[] = [];
  const bracketed = /^\(\d{2,4}\)/u.test(payload);
  if (bracketed) {
    // The parenthesised notation separates the application identifiers from
    // their values, so the variable length identifiers can be read.
    const pattern = /\((\d{2,4})\)([^(]*)/gu;
    let match = pattern.exec(payload);
    while (match) {
      const ai = match[1];
      const value = match[2];
      const definition = GS1_APPLICATION_IDENTIFIERS[ai];
      if (!definition) {
        findings.push(
          finding("warning", `The application identifier ${ai} is unknown`, "The element string cannot be decoded completely.", "gs1")
        );
      } else {
        if (definition.length !== undefined && value.length !== definition.length) {
          findings.push(
            finding(
              "warning",
              `The value of ${ai} has the wrong length`,
              `The application identifier expects ${definition.length} characters but the value has ${value.length}.`,
              "gs1"
            )
          );
        }
        fields.push({
          name: `${definition.title} (${ai})`,
          value,
          note: definition.length ? `${definition.length} characters` : "variable length"
        });
      }
      match = pattern.exec(payload);
    }
    const gtin = fields.find((field) => field.name.startsWith("GTIN"));
    return {
      format: "GS1 element string",
      summary: { identifiers: fields.length, gtin: gtin?.value ?? "" },
      fields,
      findings
    };
  }

  // The compact notation only works for the identifiers with a fixed length.
  const normalized = payload;
  let offset = 0;
  while (offset < normalized.length) {
    if (!/\d/u.test(normalized[offset] ?? "")) {
      findings.push(
        finding("warning", "The GS1 element string is malformed", `A digit was expected at position ${offset}.`, "gs1")
      );
      break;
    }
    const two = normalized.slice(offset, offset + 2);
    const three = normalized.slice(offset, offset + 3);
    const four = normalized.slice(offset, offset + 4);
    let ai = two;
    let length = 2;
    if (GS1_APPLICATION_IDENTIFIERS[four]) {
      ai = four;
      length = 4;
    } else if (GS1_APPLICATION_IDENTIFIERS[three]) {
      ai = three;
      length = 3;
    }
    const definition = GS1_APPLICATION_IDENTIFIERS[ai];
    if (!definition) {
      findings.push(
        finding("warning", `The application identifier ${ai} is unknown`, "The element string cannot be decoded completely.", "gs1")
      );
      break;
    }
    offset += length;
    let value = "";
    if (definition.length !== undefined) {
      value = normalized.slice(offset, offset + definition.length);
      offset += value.length;
    } else {
      const variable = normalized.slice(offset);
      const match = definition.numeric ? variable.match(/^\d{1,8}/u) : variable.match(/^[\x21-\x7e]{1,30}/u);
      value = match?.[0] ?? "";
      offset += value.length;
      findings.push(
        finding(
          "info",
          `The identifier ${ai} has a variable length`,
          "Without the parenthesised notation the end of the value cannot be recognised reliably.",
          "gs1"
        )
      );
    }
    if (value.length < (definition.length ?? 0)) {
      findings.push(
        finding("warning", `The value of ${ai} is too short`, `The application identifier expects ${definition.length} characters but only ${value.length} are present.`, "gs1")
      );
    }
    fields.push({
      name: `${definition.title} (${ai})`,
      value,
      note: definition.length ? `${definition.length} characters` : "variable length"
    });
  }
  const gtin = fields.find((field) => field.name.startsWith("GTIN"));
  return {
    format: "GS1 element string",
    summary: { identifiers: fields.length, gtin: gtin?.value ?? "" },
    fields,
    findings
  };
}

function parseUri(payload: string): ParsedPayload {
  const fields: Array<{ name: string; value: string; note?: string }> = [];
  const findings: Finding[] = [];
  const scheme = payload.slice(0, payload.indexOf(":")).toLowerCase();
  if (scheme === "mailto") {
    const address = payload.slice("mailto:".length);
    const [recipient, query = ""] = address.split("?");
    const parameters = new URLSearchParams(query);
    fields.push({ name: "Recipient", value: recipient });
    for (const [key, value] of parameters) fields.push({ name: key, value });
  } else if (scheme === "tel") {
    fields.push({ name: "Phone number", value: payload.slice("tel:".length) });
  } else if (scheme === "sms" || scheme === "smsto") {
    const body = payload.slice(payload.indexOf(":") + 1);
    const [number, message = ""] = body.split(":");
    fields.push({ name: "Phone number", value: number });
    if (message) fields.push({ name: "Message", value: message });
  } else if (scheme === "geo") {
    const [coordinates, parameters = ""] = payload.slice("geo:".length).split("?");
    const [latitude, longitude] = coordinates.split(",");
    fields.push({ name: "Latitude", value: latitude ?? "" });
    fields.push({ name: "Longitude", value: longitude ?? "" });
    for (const [key, value] of new URLSearchParams(parameters)) fields.push({ name: key, value });
  } else if (scheme === "otpauth") {
    const url = new URL(payload);
    const secret = url.searchParams.get("secret") ?? "";
    const issuer = url.searchParams.get("issuer") ?? "";
    const label = decodeURIComponent(url.pathname.replace(/^\//u, ""));
    fields.push({ name: "Type", value: url.host.toLowerCase() });
    fields.push({ name: "Label", value: label });
    if (issuer) fields.push({ name: "Issuer", value: issuer });
    if (secret) fields.push({ name: "Secret", value: secret, note: `${secret.length} characters` });
    const digits = url.searchParams.get("digits");
    if (digits) fields.push({ name: "Digits", value: digits });
    const period = url.searchParams.get("period");
    if (period) fields.push({ name: "Period", value: period });
    const algorithm = url.searchParams.get("algorithm");
    if (algorithm) fields.push({ name: "Algorithm", value: algorithm });
    if (!secret) {
      findings.push(finding("warning", "The one time password code has no secret", "The secret parameter is required.", "otpauth"));
    }
  } else if (scheme === "magnet") {
    const url = new URL(payload);
    const trackers = url.searchParams.getAll("xt");
    const infoHash = trackers.find((tracker) => tracker.startsWith("urn:btih:"))?.slice("urn:btih:".length) ?? "";
    fields.push({ name: "Type", value: url.protocol.replace(":", "") });
    fields.push({ name: "Display name", value: url.searchParams.get("dn") ?? "" });
    if (infoHash) {
      const hex = /^[0-9a-f]{40}$/iu.test(infoHash) ? "" : base32ToHex(infoHash);
      fields.push({ name: "Info hash", value: infoHash, ...(hex ? { note: `hexadecimal: ${hex}` } : {}) });
    }
    for (const tracker of trackers) {
      if (!tracker.startsWith("urn:btih:")) fields.push({ name: "Tracker", value: tracker });
    }
  } else if (scheme === "bitcoin" || scheme === "ethereum") {
    const [address, query = ""] = payload.slice(payload.indexOf(":") + 1).split("?");
    fields.push({ name: "Address", value: address });
    for (const [key, value] of new URLSearchParams(query)) fields.push({ name: key, value });
  } else if (scheme === "intent") {
    const url = new URL(payload);
    fields.push({ name: "Intent", value: decodeURIComponent(url.searchParams.get("s") ?? url.pathname.replace(/^\//u, "")) });
    if (url.searchParams.get("package")) fields.push({ name: "Package", value: url.searchParams.get("package") ?? "" });
  } else {
    let url: URL | undefined;
    try {
      url = new URL(payload);
    } catch {
      url = undefined;
    }
    if (!url) {
      findings.push(finding("warning", "The payload is not a valid URI", "The scheme and the host could not be read.", "uri"));
      return { format: "Unknown", summary: { scheme }, fields, findings };
    }
    fields.push({ name: "Scheme", value: url.protocol.replace(":", "") });
    fields.push({ name: "Host", value: url.hostname });
    if (url.port) fields.push({ name: "Port", value: url.port });
    fields.push({ name: "Path", value: url.pathname });
    if (url.search) fields.push({ name: "Query", value: url.search.slice(1) });
    if (url.hash) fields.push({ name: "Fragment", value: url.hash.slice(1) });
    if (url.protocol === "http:") {
      findings.push(finding("warning", "The link uses plain HTTP", "The content is not protected against changes on the way.", "uri"));
    }
    if (url.username || url.password) {
      findings.push(finding("warning", "The link contains credentials", "The user name or the password is part of the URL.", "uri"));
    }
  }
  return {
    format: scheme === "otpauth" ? "One time password URI" : `${scheme} URI`,
    summary: { scheme },
    fields,
    findings
  };
}

function base32ToHex(value: string): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const character of value.replace(/=+$/u, "").toUpperCase()) {
    const index = alphabet.indexOf(character);
    if (index < 0) return "";
    bits += index.toString(2).padStart(5, "0");
  }
  const bytes: string[] = [];
  for (let offset = 0; offset + 8 <= bits.length; offset += 8) {
    bytes.push(Number.parseInt(bits.slice(offset, offset + 8), 2).toString(16).padStart(2, "0"));
  }
  return bytes.join("");
}

/** Detects the format of a payload and decodes it. */
export function decodeQrPayload(payload: string): ParsedPayload {
  const trimmed = payload.trim();
  const upper = trimmed.toUpperCase();
  if (upper.startsWith("WIFI:")) return parseWifi(trimmed);
  if (upper.startsWith("BEGIN:VCARD")) return parseVCard(trimmed);
  if (upper.startsWith("BEGIN:VCALENDAR")) return parseVCalendar(trimmed);
  // A GS1 element string starts with an application identifier in brackets.
  if (/^\(\d{2,4}\)/u.test(trimmed)) return parseGs1(trimmed);
  // The EPC and SEPA payment codes start with the version and the mode.
  if (/^\d{2}[SD]/u.test(trimmed)) return parseEpc(trimmed);
  // The compact GS1 notation starts with the GTIN application identifier.
  if (/^01\d{14}/u.test(trimmed)) return parseGs1(trimmed);
  // The EMV merchant codes are a sequence of tag, length, and value fields.
  if (/^\d{4}/u.test(trimmed) && trimmed.length >= 8) return parseEmv(trimmed);
  if (/^[a-z][a-z0-9+.-]*:/iu.test(trimmed)) return parseUri(trimmed);
  return {
    format: "Plain text",
    summary: { length: trimmed.length },
    fields: [{ name: "Content", value: trimmed }],
    findings: [
      finding(
        "info",
        "The payload has no known structure",
        "The content is shown as plain text. Only the structured formats of the QR codes can be decoded.",
        "text"
      )
    ]
  };
}

export function inspectQrPayload(input: QrPayloadInput): InspectionResult {
  const payload = (input.payload ?? "").trim();
  if (!payload) throw new InspectionError("Paste the decoded content of a QR code or barcode.");
  if (payload.length > MAX_INPUT) throw new InspectionError("The payload is larger than the 1 MiB safety limit.");
  const parsed = decodeQrPayload(payload);
  return {
    summary: { format: parsed.format, ...parsed.summary },
    findings: parsed.findings,
    data: { format: parsed.format, fields: parsed.fields }
  };
}
