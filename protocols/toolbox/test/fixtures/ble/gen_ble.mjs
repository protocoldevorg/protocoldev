// Builds the fixture of the inspector of the Bluetooth Low Energy.
//
// The fixture holds three kinds of data:
//
// - The capture in the format `btsnoop` of the project `btsnoop-decoder`
//   (MIT), which holds a real session of a controller of Bluetooth Low
//   Energy with the reports of the advertising of several devices.
// - The interpretation of every advertising payload of the capture by the
//   package `ble-central-advertisements` (Apache-2.0), an independent
//   implementation of the parser of the structures of the advertising data.
// - The trace of the protocol of the attribute that the server of the
//   attributes of BTstack (BSD-3-Clause) answered, which the program
//   `gen_gatt.c` builds.
//
// Run the script in the repository:
//
//   node protocols/toolbox/test/fixtures/ble/gen_ble.mjs

import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const directory = resolve(fileURLToPath(new URL(".", import.meta.url)));
const output = resolve(directory, "fixtures.json");

const { parseGapAttributesDictionary, parseAdvertisementManufacturerMetadata, Convert } = require("ble-central-advertisements");

const capture = await readFile(resolve(directory, "btsnoop_hci.log"));

/** Reads a big endian number. */
function readBigEndian(data, offset, size) {
  let value = 0;
  for (let index = 0; index < size; index += 1) value = value * 256 + (data[offset + index] ?? 0);
  return value;
}

/** Reads the records of the capture and returns the advertising payloads. */
function readCapture(data) {
  const packets = [];
  const advertisements = [];
  let offset = 16;
  let index = 0;
  while (offset + 24 <= data.length) {
    const originalLength = readBigEndian(data, offset, 4);
    const includedLength = readBigEndian(data, offset + 4, 4);
    const flags = readBigEndian(data, offset + 8, 4);
    const drops = readBigEndian(data, offset + 12, 4);
    const timestamp = readBigEndian(data, offset + 16, 8);
    const packet = data.subarray(offset + 24, offset + 24 + includedLength);
    offset += 24 + includedLength;
    index += 1;
    const record = {
      index,
      originalLength,
      includedLength,
      flags,
      drops,
      timestamp,
      type: packet[0],
      hex: packet.toString("hex")
    };
    packets.push(record);
    // The event of the meta event of the low energy that reports the advertising.
    if (packet[0] === 0x04 && packet[1] === 0x3e && packet[3] === 0x02) {
      const parameters = packet.subarray(3, 3 + packet[2]);
      const count = parameters[1];
      let cursor = 2;
      for (let report = 0; report < count; report += 1) {
        const eventType = parameters[cursor];
        const addressType = parameters[cursor + 1];
        const address = parameters.subarray(cursor + 2, cursor + 8);
        const dataLength = parameters[cursor + 8];
        const advertising = parameters.subarray(cursor + 9, cursor + 9 + dataLength);
        const rssi = (parameters[cursor + 9 + dataLength] << 24) >> 24;
        advertisements.push({
          eventType,
          addressType,
          address: Buffer.from(address).reverse().toString("hex"),
          rssi,
          payload: advertising.toString("hex")
        });
        cursor += 10 + dataLength;
      }
    }
  }
  return { packets, advertisements };
}

/** Runs the reference parser of the advertising data over a payload. */
function reference(payload) {
  const bytes = new Uint8Array(Buffer.from(payload, "hex"));
  const dictionary = parseGapAttributesDictionary(bytes);
  const types = Object.keys(dictionary)
    .map(Number)
    .sort((left, right) => left - right);
  const result = { types };
  if (dictionary[0x01]) result.flags = dictionary[0x01][0];
  if (dictionary[0x03]) result.completeListOfServiceUuids16Bit = Convert.uint8ArrayTo16BitServiceUuids(dictionary[0x03]);
  if (dictionary[0x02]) result.incompleteListOfServiceUuids16Bit = Convert.uint8ArrayTo16BitServiceUuids(dictionary[0x02]);
  if (dictionary[0x07]) result.completeListOfServiceUuids128Bit = dictionary[0x07].length;
  if (dictionary[0x06]) result.incompleteListOfServiceUuids128Bit = dictionary[0x06].length;
  if (dictionary[0x08]) result.shortenedLocalName = Buffer.from(dictionary[0x08]).toString("utf8");
  if (dictionary[0x09]) result.completeLocalName = Buffer.from(dictionary[0x09]).toString("utf8");
  if (dictionary[0x0a]) result.txPowerLevel = (dictionary[0x0a][0] << 24) >> 24;
  if (dictionary[0x16]) result.serviceDataUuid16Bit = dictionary[0x16].subarray(0, 2).toString("hex");
  if (dictionary[0xff]) {
    // The identifier of the company holds two bytes. A shorter value is
    // malformed, and the reference parser cannot report the company.
    if (dictionary[0xff].length >= 2) {
      const manufacturer = parseAdvertisementManufacturerMetadata(dictionary[0xff]);
      result.manufacturerId = manufacturer.manufacturerId;
      result.manufacturerData = Buffer.from(manufacturer.manufacturerData).toString("hex");
    } else {
      result.manufacturerDataTruncated = true;
    }
  }
  return result;
}

const { packets, advertisements } = readCapture(capture);

/** The trace that the server of the attributes of BTstack answered. */
const gattTrace = [
  { request: "02b900", response: "031700" },
  { request: "100100ffff0028", response: "110601000500001806000b000d180c000f000f18" },
  { request: "080100ffff0328", response: "09070200020300002a0400020500012a0700100800372a" },
  { request: "080900ffff0328", response: "09070a00020b00382a0d00120e00192a" },
  { request: "0a0b00", response: "0b" },
  { request: "0aff00", response: "010aff0001" }
];

const fixture = {
  source: {
    capture: "btsnoop-decoder (MIT), the file snoop-files/btsnoop_hci.log",
    reference: "ble-central-advertisements (Apache-2.0)",
    gatt: "BTstack (BSD-3-Clause), the server of the protocol of the attribute"
  },
  capture: capture.toString("base64"),
  packets: packets.map((packet) => ({
    index: packet.index,
    originalLength: packet.originalLength,
    includedLength: packet.includedLength,
    flags: packet.flags,
    drops: packet.drops,
    timestamp: packet.timestamp,
    type: packet.type,
    hex: packet.hex
  })),
  advertisements: advertisements.map((advertisement) => ({
    ...advertisement,
    reference: reference(advertisement.payload)
  })),
  gatt: {
    database: {
      services: ["0x1800", "0x180d", "0x180f"],
      characteristics: ["0x2a00", "0x2a01", "0x2a37", "0x2a38", "0x2a19"]
    },
    trace: gattTrace
  },
  expectations: {
    records: packets.length,
    datalink: 1002,
    advertisements: advertisements.length,
    distinctPayloads: new Set(advertisements.map((advertisement) => advertisement.payload)).size,
    firstRecord: {
      originalLength: packets[0].originalLength,
      includedLength: packets[0].includedLength,
      flags: packets[0].flags,
      drops: packets[0].drops
    }
  }
};

await writeFile(output, `${JSON.stringify(fixture, null, 2)}\n`);
console.log(
  `fixtures.json written with ${packets.length} records, ${advertisements.length} advertisements, and ${fixture.expectations.distinctPayloads} distinct payloads`
);
