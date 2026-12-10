#!/usr/bin/env node
/**
 * Generates the fixtures of the inspector of Modbus.
 *
 * The frames come from two implementations that are independent from each
 * other. The package modbus-serial (ISC) builds the frames of the serial
 * line, and its test port answers them as a slave does, with the good
 * answers, with the answers that carry an exception, with the short answers,
 * and with the answers whose checksum is wrong. The package jsmodbus (MIT)
 * builds the frames of the serial line and the frames of TCP, so that every
 * frame of the fixture is built twice.
 *
 * The checksums of the fixtures are computed with the functions of the
 * packages, and the floating point values are read with the library of
 * buffers of Node, so that the engine of the inspector is checked against
 * implementations that it does not share any code with.
 *
 * The script writes the files fixtures.json and expectations.json into the
 * folder of the fixtures.
 */

import { writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));

const ModbusRTU = require("modbus-serial");
const crc16 = require("modbus-serial/utils/crc16");
const lrc = require("modbus-serial/utils/lrc");
const {
  ModbusRTURequest,
  ModbusTCPRequest,
  requests
} = require("jsmodbus");

/** The requests that the fixture holds, per function code. */
const REQUESTS = [
  { name: "read-coils", run: (client, done) => client.writeFC1(1, 8, 8, done) },
  { name: "read-discrete-inputs", run: (client, done) => client.writeFC2(1, 8, 8, done) },
  { name: "read-holding-registers", run: (client, done) => client.writeFC3(1, 8, 3, done) },
  { name: "read-input-registers", run: (client, done) => client.writeFC4(1, 0, 5, done) },
  { name: "write-single-coil", run: (client, done) => client.writeFC5(1, 8, 1, done) },
  { name: "write-single-register", run: (client, done) => client.writeFC6(1, 8, 0xa12b, done) },
  { name: "write-multiple-coils", run: (client, done) => client.writeFC15(1, 8, [true, false, true], done) },
  { name: "write-multiple-registers", run: (client, done) => client.writeFC16(1, 8, [0xa12b, 0xffff, 0xb21a], done) },
  { name: "mask-write-register", run: (client, done) => client.writeFC22(1, 8, 0x00f2, 0x0025, done) },
  { name: "read-device-identification", run: (client, done) => client.writeFC43(1, 1, 0, done) }
];

/** The slaves whose answers are wrong, and why. */
const BROKEN = [
  { name: "exception", unit: 5, why: "the slave answers with the exception code 4" },
  { name: "bad-checksum", unit: 3, why: "the slave answers with a checksum that does not match" },
  { name: "short-answer", unit: 2, why: "the slave answers with fewer bytes than it announced" },
  { name: "wrong-unit", unit: 4, why: "the slave answers with the number of another unit" }
];

/**
 * The values of the floating point fixtures, with their byte orders.
 *
 * The same value is written in the four orders of the bytes that the
 * manufacturers of the instruments use, so that the inspector shows that the
 * order of the words decides what the device meant.
 */
const FLOATS = [
  { name: "float32-abcd", type: "float32", order: "ABCD", value: 1234.5678 },
  { name: "float32-cdab", type: "float32", order: "CDAB", value: 1234.5678 },
  { name: "float32-badc", type: "float32", order: "BADC", value: 1234.5678 },
  { name: "float32-dcba", type: "float32", order: "DCBA", value: 1234.5678 },
  { name: "float64-abcdefgh", type: "float64", order: "ABCDEFGH", value: 1234.5678 },
  { name: "float64-ghefcdab", type: "float64", order: "GHEFCDAB", value: 1234.5678 },
  { name: "int32-cdab", type: "int32", order: "CDAB", value: 123456 },
  { name: "uint16-ab", type: "uint16", order: "AB", value: 4660 }
];

/** The order of the bytes, for the reading of a floating point value. */
const ORDERS = {
  ABCD: [0, 1, 2, 3],
  CDAB: [2, 3, 0, 1],
  BADC: [1, 0, 3, 2],
  DCBA: [3, 2, 1, 0],
  ABCDEFGH: [0, 1, 2, 3, 4, 5, 6, 7],
  GHEFCDAB: [6, 7, 4, 5, 2, 3, 0, 1],
  BADCFEHG: [1, 0, 3, 2, 5, 4, 7, 6],
  HGFEDCBA: [7, 6, 5, 4, 3, 2, 1, 0],
  AB: [0, 1],
  BA: [1, 0]
};

/** The orders of the bytes that a reader may have to choose between. */
const ORDERS_BY_SIZE = {
  2: ["AB", "BA"],
  4: ["ABCD", "CDAB", "BADC", "DCBA"],
  8: ["ABCDEFGH", "GHEFCDAB", "BADCFEHG", "HGFEDCBA"]
};

/** The size, in bytes, of every type of value. */
const SIZES = { float32: 4, float64: 8, int32: 4, uint32: 4, int16: 2, uint16: 2 };

/** Writes a value in the bytes of the big endian order. */
function writeValue(value, type) {
  const buffer = Buffer.alloc(SIZES[type]);
  switch (type) {
    case "float32":
      buffer.writeFloatBE(value, 0);
      break;
    case "float64":
      buffer.writeDoubleBE(value, 0);
      break;
    case "int32":
      buffer.writeInt32BE(value, 0);
      break;
    case "uint32":
      buffer.writeUInt32BE(value, 0);
      break;
    case "int16":
      buffer.writeInt16BE(value, 0);
      break;
    case "uint16":
      buffer.writeUInt16BE(value, 0);
      break;
    default:
      throw new Error(`The type ${type} is not known.`);
  }
  return buffer;
}

/** Reads a value of the registers, with the order of the bytes. */
function readValue(registers, type, order) {
  const bytes = Buffer.from(registers, "hex");
  const permutation = ORDERS[order] ?? ORDERS.ABCD;
  const ordered = Buffer.from(permutation.map((index) => bytes[index]));
  switch (type) {
    case "float32":
      return ordered.readFloatBE(0);
    case "float64":
      return ordered.readDoubleBE(0);
    case "int32":
      return ordered.readInt32BE(0);
    case "uint32":
      return ordered.readUInt32BE(0);
    case "int16":
      return ordered.readInt16BE(0);
    case "uint16":
      return ordered.readUInt16BE(0);
    default:
      throw new Error(`The type ${type} is not known.`);
  }
}

/** Runs the requests against the test port of the package and keeps the frames. */
async function readSerialFrames() {
  const port = new ModbusRTU.TestPort();
  const writes = [];
  const responses = [];
  const write = port.write.bind(port);
  port.write = (data) => {
    writes.push(Buffer.from(data));
    write(data);
  };
  port.on("data", (data) => responses.push(Buffer.from(data)));

  const client = new ModbusRTU(port);
  await new Promise((resolveOpen) => client.open(() => resolveOpen()));

  const frames = [];
  for (const entry of REQUESTS) {
    writes.length = 0;
    responses.length = 0;
    await new Promise((resolveCall) => {
      entry.run(client, () => resolveCall());
    });
    frames.push({
      name: entry.name,
      request: writes[0]?.toString("hex") ?? "",
      response: responses[0]?.toString("hex") ?? ""
    });
  }

  const broken = [];
  for (const entry of BROKEN) {
    writes.length = 0;
    responses.length = 0;
    await new Promise((resolveCall) => {
      client.writeFC3(entry.unit, 8, 3, () => resolveCall());
    });
    broken.push({
      name: entry.name,
      why: entry.why,
      request: writes[0]?.toString("hex") ?? "",
      response: responses[0]?.toString("hex") ?? ""
    });
  }

  await new Promise((resolveClose) => client.close(() => resolveClose()));
  return { frames, broken };
}

/** Builds the frames of the serial line and of TCP with the second package. */
function readNetworkFrames() {
  const bodies = [
    { name: "read-holding-registers", body: new requests.ReadHoldingRegistersRequestBody(8, 3) },
    { name: "read-input-registers", body: new requests.ReadInputRegistersRequestBody(0, 5) },
    { name: "read-coils", body: new requests.ReadCoilsRequestBody(8, 8) },
    { name: "write-single-register", body: new requests.WriteSingleRegisterRequestBody(8, 0xa12b) },
    { name: "write-single-coil", body: new requests.WriteSingleCoilRequestBody(8, true) },
    {
      name: "write-multiple-registers",
      body: new requests.WriteMultipleRegistersRequestBody(8, [0xa12b, 0xffff, 0xb21a])
    },
    {
      name: "write-multiple-coils",
      body: new requests.WriteMultipleCoilsRequestBody(8, [true, false, true])
    }
  ];

  const rtu = [];
  const tcp = [];
  bodies.forEach((entry, index) => {
    const rtuRequest = new ModbusRTURequest(1, entry.body);
    rtu.push({ name: entry.name, frame: rtuRequest.createPayload().toString("hex") });
    const tcpRequest = new ModbusTCPRequest(index + 1, 0, 0, 1, entry.body);
    tcp.push({ name: entry.name, frame: tcpRequest.createPayload().toString("hex") });
  });
  return { rtu, tcp };
}

/**
 * Builds the frame of the serial line in ASCII.
 *
 * The package writes the frame of the serial line in ASCII with the start
 * character, the hexadecimal text, the checksum of the line, and the two end
 * characters. The vector of the tests of the package holds the frame of the
 * request that reads three registers.
 */
function readAsciiFrames() {
  const frames = [];
  const request = Buffer.from("1103006B0003", "hex");
  const checksum = lrc(request);
  frames.push({
    name: "read-holding-registers",
    frame: `:${request.toString("hex").toUpperCase()}${checksum.toString(16).toUpperCase().padStart(2, "0")}\r\n`,
    checksum: checksum
  });
  // The vector of the tests of the package: the request 1103006B0003 in ASCII.
  frames.push({
    name: "read-holding-registers-published-vector",
    frame: ":1103006B00037E\r\n",
    checksum: 0x7e,
    published: true
  });
  return frames;
}

async function main() {
  const serial = await readSerialFrames();
  const network = readNetworkFrames();
  const ascii = readAsciiFrames();

  // The checksums of every frame of the serial line, computed by the package.
  const rtuFrames = serial.frames.map((frame) => {
    const bytes = Buffer.from(frame.request, "hex");
    const response = Buffer.from(frame.response, "hex");
    return {
      ...frame,
      reference: {
        functionCode: bytes[1],
        expectedChecksum: crc16(bytes.subarray(0, -2)),
        responseFunctionCode: response[1],
        responseChecksum: crc16(response.subarray(0, -2))
      }
    };
  });

  const brokenFrames = serial.broken.map((frame) => {
    const response = Buffer.from(frame.response, "hex");
    return {
      ...frame,
      reference: {
        functionCode: response[1],
        exceptionCode: response[1] > 0x80 ? response[2] : undefined,
        expectedChecksum: crc16(response.subarray(0, -2)),
        announcedChecksum: response.readUInt16LE(response.length - 2)
      }
    };
  });

  const floats = FLOATS.map((entry) => {
    const bytes = writeValue(entry.value, entry.type);
    const permutation = ORDERS[entry.order] ?? ORDERS.ABCD;
    const registers = Buffer.from(permutation.map((index) => bytes[index])).toString("hex");
    // The values that the same registers hold when a reader chooses another
    // order of the bytes: the mistake that every integration meets.
    const alternatives = ORDERS_BY_SIZE[SIZES[entry.type]].map((order) => ({
      order,
      value: readValue(registers, entry.type, order)
    }));
    return {
      ...entry,
      registers,
      value: readValue(registers, entry.type, entry.order),
      alternatives
    };
  });

  const fixtures = {
    rtu: rtuFrames,
    broken: brokenFrames,
    tcp: network.tcp,
    rtuReference: network.rtu,
    ascii,
    floats
  };

  const expectations = {
    serialFrames: rtuFrames.length,
    brokenFrames: brokenFrames.length,
    tcpFrames: network.tcp.length,
    rtuReferenceFrames: network.rtu.length,
    asciiFrames: ascii.length,
    floats: floats.length,
    publishedVector: ascii.find((frame) => frame.published)?.frame
  };

  await writeFile(resolve(here, "fixtures.json"), `${JSON.stringify(fixtures, null, 2)}\n`, "utf8");
  await writeFile(resolve(here, "expectations.json"), `${JSON.stringify(expectations, null, 2)}\n`, "utf8");
  process.stdout.write(
    `Wrote ${rtuFrames.length} frames of the serial line, ${brokenFrames.length} broken answers, ${network.tcp.length} frames of TCP, ${ascii.length} frames in ASCII, and ${floats.length} values of floating point.\n`
  );
}

main().catch((error) => {
  process.stderr.write(`${error?.stack ?? error}\n`);
  process.exitCode = 1;
});
