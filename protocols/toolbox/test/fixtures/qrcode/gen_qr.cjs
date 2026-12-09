"use strict";

/**
 * Generates the QR payload fixtures of the toolbox.
 *
 * Every payload is encoded into a real QR code with the `qrcode` package
 * (MIT) and decoded again with `zxing-wasm` (MIT), so the fixtures are the
 * payloads that a real scanner returns. The vCard and the GS1 element string
 * are additionally cross checked with the `vcf` and `gs1-parser` packages.
 *
 *     npm install qrcode@1.5.4 zxing-wasm@3.1.8 vcf@2.1.2 gs1-parser@1.1.0
 *     node gen_qr.cjs
 */

const fs = require("node:fs");
const path = require("node:path");
const QRCode = require("qrcode");
const { readBarcodesFromImageFile } = require("zxing-wasm/reader");
const { parse: parseVCard } = require("vcf");

const target = __dirname;

/** Computes the CRC-16-CCITT checksum of an EPC QR code. */
function crc16Ccitt(value) {
  let crc = 0;
  for (const character of value) {
    crc ^= character.charCodeAt(0) << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc & 0xffff;
}

/** Builds an EMV merchant QR code from its tag and length value pairs. */
function emv(pairs) {
  return pairs
    .map(([id, value]) => {
      const length = String(value.length).padStart(2, "0");
      return `${id}${length}${value}`;
    })
    .join("");
}

/** Builds an EPC and SEPA payment QR code with its checksum. */
function epc({ mode = "S", merchantId, name, postalCode, city, country, currency, amount, exponent = 2 }) {
  const body =
    "01" +
    mode +
    merchantId +
    name +
    postalCode +
    city +
    country +
    currency +
    exponent +
    String(amount);
  const checksum = crc16Ccitt(body).toString(16).toUpperCase().padStart(4, "0");
  return body + checksum;
}

const payloads = {
  "wifi.txt": "WIFI:T:WPA;S:ProtocolDev Office;P:correct horse battery staple;H:false;;",
  "vcard.txt": [
    "BEGIN:VCARD",
    "VERSION:3.0",
    "N:Mustermann;Erika;;;",
    "FN:Erika Mustermann",
    "ORG:ProtocolDev GmbH;Engineering",
    "TITLE:Lead Engineer",
    "TEL;TYPE=CELL,VOICE:+49 30 901820",
    "TEL;TYPE=WORK,VOICE:+49 30 9018200",
    "EMAIL;TYPE=INTERNET,WORK:erika.mustermann@example.com",
    "ADR;TYPE=WORK:;;Hauptstrasse 1;Berlin;;10115;Germany",
    "URL:https://example.com/erika",
    "BDAY:1989-04-12",
    "NOTE:Conference badge",
    "END:VCARD"
  ].join("\r\n"),
  "vcalendar.txt": [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    "PRODID:-//ProtocolDev//Toolbox//EN",
    "BEGIN:VEVENT",
    "UID:toolbox-2026-05-12@example.com",
    "DTSTAMP:20260511T090000Z",
    "DTSTART:20260512T100000Z",
    "DTEND:20260512T110000Z",
    "SUMMARY:Protocol Toolbox review",
    "LOCATION:Room 2.14, Hauptstrasse 1, Berlin",
    "DESCRIPTION:Review of the protocol tools",
    "END:VEVENT",
    "END:VCALENDAR"
  ].join("\r\n"),
  "emv-merchant.txt": emv([
    ["00", "01"],
    ["26", "PROTOCOLDEV CAFE"],
    ["29", "BERLIN"],
    ["30", "DE"],
    ["31", "5812"],
    ["37", "978"],
    ["54", "https://example.com/pay"]
  ]),
  "epc-sepa.txt": epc({
    mode: "S",
    merchantId: "DE33100205000001194700",
    name: "PROTOCOLDEV BERLIN",
    postalCode: "10115",
    city: "BERLIN",
    country: "DE",
    currency: "EUR",
    amount: 1234
  }),
  "gs1.txt": "(01)09521234543213(10)LOT4711(17)270630(3103)001234(15)260630",
  "otpauth.txt": "otpauth://totp/ProtocolDev:erika@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ProtocolDev&algorithm=SHA1&digits=6&period=30",
  "magnet.txt": "magnet:?xt=urn:btih:9b7c1e6f2a3b4c5d6e7f8091a2b3c4d5e6f708192&dn=ProtocolDev+Release+ISO",
  "geo.txt": "geo:52.520008,13.404954?z=17",
  "url.txt": "https://example.com/protocols/dns?tab=records&server=1.1.1.1"
};

async function main() {
  const qrDirectory = path.join(target, "qr");
  fs.mkdirSync(qrDirectory, { recursive: true });

  for (const [name, payload] of Object.entries(payloads)) {
    fs.writeFileSync(path.join(target, name), `${payload}\n`);
    const file = path.join(qrDirectory, name.replace(/\.txt$/u, ".png"));
    await QRCode.toFile(file, payload, { errorCorrectionLevel: "M", margin: 2, width: 360 });
    const results = await readBarcodesFromImageFile(file);
    const decoded = results[0] && results[0].text;
    if (decoded !== payload) {
      throw new Error(`The round trip of ${name} failed: ${JSON.stringify(decoded)}`);
    }
    console.log(`${name}: ${payload.length} characters, QR code decoded again`);
  }

  // Cross check the vCard with the vcf package.
  const card = parseVCard(payloads["vcard.txt"]);
  if (card.get("fn") !== "Erika Mustermann") {
    throw new Error(`The vCard cross check failed: ${card.get("fn")}`);
  }
  console.log("vcard.txt: the vcf package reports the same name");

  // Cross check the GS1 element string with the gs1-parser package.
  const gs1 = require("gs1-parser");
  const parsedGs1 = gs1.parseGs1(payloads["gs1.txt"]);
  const gtin = parsedGs1.filter((element) => element.parsedElement === "gtin").map((element) => element.element);
  if (!gtin.includes("09521234543213")) {
    throw new Error(`The GS1 cross check failed: ${JSON.stringify(parsedGs1)}`);
  }
  console.log("gs1.txt: the gs1-parser package reports the same GTIN");
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
