/**
 * Inspector of the frames of Modbus.
 *
 * Modbus carries no header of its own: the frame of the serial line is the
 * number of the unit, the number of the function, the data, and a checksum
 * of two bytes, and the frame of TCP wraps that in a header of six bytes
 * that carries the number of the transaction, the protocol, the length, and
 * the number of the unit. A frame that arrives alone tells very little: the
 * checksums of two implementations do not agree, the unit of the answer does
 * not always match the unit of the request, and the bytes of a float travel
 * in four orders that the receiver has to guess.
 *
 * The engine reads a frame, or a request and its answer, tells what the
 * function code means, reads the data of the function, verifies the checksum,
 * explains the exceptions, and compares the answer with the request. It also
 * builds a frame, and it reads the registers of a float under the four
 * orders of the bytes, so that the developer sees the values that the order
 * of the words produces.
 */

import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

export type ModbusMode = "frame" | "build" | "float";
export type ModbusTransport = "auto" | "rtu" | "tcp" | "ascii";

export interface ModbusInput {
  mode: ModbusMode;
  /** The frame, or the registers, as hexadecimal or as ASCII. */
  payload: string;
  /** The transport of the frame. */
  transport?: ModbusTransport;
  /** The number of the unit of the frame that the builder writes. */
  unit?: number;
  /** The number of the function of the frame that the builder writes. */
  functionCode?: number;
  /** The number of the register or of the coil. */
  address?: number;
  /** The number of the registers or of the coils. */
  quantity?: number;
  /** The values of the frame that the builder writes, as hexadecimal. */
  values?: string;
  /** The type of the value that the reader of the registers reads. */
  dataType?: string;
  /** The order of the bytes that the reader of the registers chooses. */
  order?: string;
}

/** The functions of the standard, with what they do. */
const FUNCTIONS: Record<number, { name: string; detail: string }> = {
  1: { name: "Read Coils", detail: "reads the state of a group of coils" },
  2: { name: "Read Discrete Inputs", detail: "reads the state of a group of discrete inputs" },
  3: { name: "Read Holding Registers", detail: "reads a group of holding registers" },
  4: { name: "Read Input Registers", detail: "reads a group of input registers" },
  5: { name: "Write Single Coil", detail: "writes the state of one coil" },
  6: { name: "Write Single Register", detail: "writes the value of one holding register" },
  7: { name: "Read Exception Status", detail: "reads the status of the exception of the unit" },
  8: { name: "Diagnostics", detail: "runs a diagnostic of the unit" },
  9: { name: "Get Comm Event Counter", detail: "reads the counter of the events of the line" },
  10: { name: "Get Comm Event Log", detail: "reads the log of the events of the line" },
  11: { name: "Get Slave ID", detail: "reads the identification of the unit" },
  15: { name: "Write Multiple Coils", detail: "writes the state of a group of coils" },
  16: { name: "Write Multiple Registers", detail: "writes a group of holding registers" },
  17: { name: "Report Server ID", detail: "reads the identification of the server" },
  18: { name: "Read File Record", detail: "reads a group of records of a file" },
  19: { name: "Read/Write Record(s)", detail: "reads and writes records of a file" },
  20: { name: "Read File Number", detail: "reads the numbers of the files" },
  21: { name: "Write File Number", detail: "writes the numbers of the files" },
  22: { name: "Mask Write Register", detail: "writes the bits of a register under a mask" },
  23: { name: "Read/Write Multiple Registers", detail: "reads a group of registers and writes another one" },
  24: { name: "Read FIFO Queue", detail: "reads the queue of the events of the unit" },
  43: { name: "Encapsulated Interface Transport", detail: "carries a request of another protocol" }
};

/** The exceptions of the standard, with what they mean. */
const EXCEPTIONS: Record<number, { name: string; detail: string }> = {
  1: { name: "Illegal Function", detail: "the unit does not know the function code" },
  2: { name: "Illegal Data Address", detail: "the register or the coil does not exist in the unit" },
  3: { name: "Illegal Data Value", detail: "the value of the request is not allowed for that register" },
  4: { name: "Slave Device Failure", detail: "the unit met an error that it could not recover from" },
  5: { name: "Acknowledge", detail: "the unit accepted the request and will answer later" },
  6: { name: "Slave Device Busy", detail: "the unit is busy with another long request" },
  7: { name: "Negative Acknowledge", detail: "the unit cannot run the function of the request" },
  8: { name: "Memory Parity Error", detail: "the unit found a parity error in its memory" },
  10: { name: "Gateway Path Unavailable", detail: "the gateway does not know the path to the unit" },
  11: { name: "Gateway Target Device Failed to Respond", detail: "the unit behind the gateway did not answer" }
};

/** The orders of the bytes that a receiver of floats has to choose between. */
const ORDERS: Record<string, number[]> = {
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

/** The types of the values that the reader of the registers reads. */
const DATA_TYPES: Record<string, { size: number; read: (bytes: DataView) => number; orders: string[] }> = {
  float32: { size: 4, read: (bytes) => bytes.getFloat32(0, false), orders: ["ABCD", "CDAB", "BADC", "DCBA"] },
  float64: {
    size: 8,
    read: (bytes) => bytes.getFloat64(0, false),
    orders: ["ABCDEFGH", "GHEFCDAB", "BADCFEHG", "HGFEDCBA"]
  },
  int32: { size: 4, read: (bytes) => bytes.getInt32(0, false), orders: ["ABCD", "CDAB", "BADC", "DCBA"] },
  uint32: { size: 4, read: (bytes) => bytes.getUint32(0, false), orders: ["ABCD", "CDAB", "BADC", "DCBA"] },
  int16: { size: 2, read: (bytes) => bytes.getInt16(0, false), orders: ["AB", "BA"] },
  uint16: { size: 2, read: (bytes) => bytes.getUint16(0, false), orders: ["AB", "BA"] }
};

/** The checksum of the serial line, the CRC-16 of the polynomial 0xA001. */
export function modbusCrc16(bytes: Uint8Array): number {
  let crc = 0xffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) {
      const odd = crc & 1;
      crc >>= 1;
      if (odd) crc ^= 0xa001;
    }
  }
  return crc & 0xffff;
}

/** The checksum of the serial line in ASCII, the complement of the sum. */
export function modbusLrc(bytes: Uint8Array): number {
  let sum = 0;
  for (const byte of bytes) sum += byte;
  return ((sum ^ 0xff) + 1) & 0xff;
}

/** Reads the hexadecimal text, whatever the separators that it holds. */
function readHex(text: string): Uint8Array {
  const cleaned = text.replace(/0x/giu, "").replace(/[\s:_-]/gu, "");
  if (!cleaned) return new Uint8Array(0);
  if (!/^[0-9A-Fa-f]+$/u.test(cleaned)) throw new InspectionError("The payload holds characters that are not hexadecimal.");
  if (cleaned.length % 2 !== 0) throw new InspectionError("The payload holds an odd number of hexadecimal digits.");
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(cleaned.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

/** The bytes of a hexadecimal text, without throwing. */
function readHexOrEmpty(text: string): Uint8Array {
  try {
    return readHex(text);
  } catch {
    return new Uint8Array(0);
  }
}

/** The bits of the coils, in the order that the standard uses. */
function readBits(bytes: Uint8Array, count: number): boolean[] {
  const bits: boolean[] = [];
  for (let index = 0; index < bytes.length && bits.length < count; index += 1) {
    for (let bit = 0; bit < 8 && bits.length < count; bit += 1) {
      bits.push((bytes[index] & (1 << bit)) !== 0);
    }
  }
  return bits;
}

interface FrameData {
  /** What the data of the function holds. */
  kind: string;
  /** The fields of the data, named. */
  fields: Record<string, unknown>;
  /** The values of the registers, when the function carries them. */
  registers?: number[];
  /** The states of the coils, when the function carries them. */
  coils?: boolean[];
}

/** Reads the data of a function, with the fields that it holds. */
function readFunctionData(code: number, data: Uint8Array, isResponse: boolean): FrameData {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const u16 = (offset: number): number => (offset + 2 <= data.length ? view.getUint16(offset, false) : undefined as never);
  const u8 = (offset: number): number => (offset < data.length ? view.getUint8(offset) : undefined as never);

  switch (code) {
    case 1:
    case 2: {
      if (isResponse) {
        const byteCount = u8(0);
        const coils = readBits(data.slice(1), byteCount * 8);
        return { kind: "coils", fields: { byteCount, coils: coils.slice(0, Math.min(coils.length, 64)) }, coils };
      }
      return { kind: "request", fields: { startAddress: u16(0), quantity: u16(2) } };
    }
    case 3:
    case 4: {
      if (isResponse) {
        const byteCount = u8(0);
        const registers: number[] = [];
        for (let offset = 1; offset + 1 < data.length; offset += 2) registers.push(view.getUint16(offset, false));
        return {
          kind: "registers",
          fields: { byteCount, registers },
          registers
        };
      }
      return { kind: "request", fields: { startAddress: u16(0), quantity: u16(2) } };
    }
    case 5: {
      const value = u16(2);
      return { kind: "request", fields: { address: u16(0), value, state: value === 0xff00 ? "on" : value === 0x0000 ? "off" : "unknown" } };
    }
    case 6:
      return { kind: "request", fields: { address: u16(0), value: u16(2) } };
    case 7:
      return { kind: "status", fields: { status: u8(0) } };
    case 8:
      return { kind: "diagnostic", fields: { subFunction: u16(0), data: u16(2) } };
    case 9:
      return { kind: "counter", fields: { status: u16(0), count: u16(2) } };
    case 10:
      return { kind: "log", fields: { status: u16(0), eventCount: u16(2), messageCount: u16(4), events: [...data.slice(6)] } };
    case 11:
    case 17: {
      const byteCount = u8(0);
      return { kind: "identification", fields: { byteCount, identification: [...data.slice(1, 1 + byteCount)] } };
    }
    case 15: {
      if (isResponse) return { kind: "request", fields: { startAddress: u16(0), quantity: u16(2) } };
      const byteCount = u8(4);
      const coils = readBits(data.slice(5), byteCount * 8);
      return {
        kind: "coils",
        fields: { startAddress: u16(0), quantity: u16(2), byteCount, coils: coils.slice(0, Math.min(coils.length, 64)) },
        coils
      };
    }
    case 16: {
      if (isResponse) return { kind: "request", fields: { startAddress: u16(0), quantity: u16(2) } };
      const byteCount = u8(4);
      const registers: number[] = [];
      for (let offset = 5; offset + 1 < data.length; offset += 2) registers.push(view.getUint16(offset, false));
      return { kind: "registers", fields: { startAddress: u16(0), quantity: u16(2), byteCount, registers }, registers };
    }
    case 20:
      return { kind: "file", fields: { fileNumber: u8(0), recordNumber: u16(1), recordLength: u16(3) } };
    case 21:
      return { kind: "file", fields: { fileNumber: u8(0), recordNumber: u16(1), recordLength: u16(3), data: [...data.slice(5)] } };
    case 22:
      return { kind: "request", fields: { address: u16(0), andMask: u16(2), orMask: u16(4) } };
    case 23: {
      const readAddress = u16(0);
      const readQuantity = u16(2);
      const writeAddress = u16(4);
      const writeQuantity = u16(6);
      const byteCount = u8(8);
      const registers: number[] = [];
      for (let offset = 9; offset + 1 < data.length; offset += 2) registers.push(view.getUint16(offset, false));
      return {
        kind: "registers",
        fields: { readAddress, readQuantity, writeAddress, writeQuantity, byteCount, registers },
        registers
      };
    }
    case 24:
      return { kind: "fifo", fields: { fifoCount: view.getUint32(0, false) } };
    case 43: {
      const meiType = u8(0);
      if (meiType === 0x0e) {
        return {
          kind: "device-identification",
          fields: {
            meiType,
            readDeviceIdCode: u8(1),
            conformityLevel: u8(2),
            moreFollows: u8(3),
            nextObjectId: u8(4),
            numberOfObjects: u8(5),
            objects: [...data.slice(6)]
          }
        };
      }
      return { kind: "encapsulated", fields: { meiType, payload: [...data.slice(1)] } };
    }
    default:
      return { kind: "data", fields: { bytes: [...data] } };
  }
}

interface DecodedFrame {
  transport: "rtu" | "tcp" | "ascii";
  hex: string;
  unit?: number;
  transactionId?: number;
  protocolId?: number;
  announcedLength?: number;
  functionCode?: number;
  functionName?: string;
  exception?: { code: number; name?: string; detail?: string };
  data: FrameData;
  checksum?: { name: string; expected: string; announced: string; valid: boolean };
  /** The message of the length that the answer announced and that it did not hold. */
  lengthMismatch?: { announced: number; actual: number };
  raw: Uint8Array;
}

/** Reads a frame of the serial line. */
function decodeRtu(bytes: Uint8Array): DecodedFrame {
  const frame: DecodedFrame = {
    transport: "rtu",
    hex: [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join(""),
    data: { kind: "data", fields: {} },
    raw: bytes
  };
  if (bytes.length < 4) {
    frame.data = { kind: "short", fields: { bytes: [...bytes] } };
    return frame;
  }
  frame.unit = bytes[0];
  const code = bytes[1];
  const isException = code > 0x80;
  frame.functionCode = isException ? code - 0x80 : code;
  frame.functionName = FUNCTIONS[frame.functionCode]?.name ?? `Function ${frame.functionCode}`;
  const body = bytes.subarray(2, bytes.length - 2);
  if (isException) {
    const exceptionCode = body[0];
    frame.exception = {
      code: exceptionCode ?? 0,
      name: EXCEPTIONS[exceptionCode ?? 0]?.name,
      detail: EXCEPTIONS[exceptionCode ?? 0]?.detail
    };
    frame.data = { kind: "exception", fields: { exceptionCode } };
  } else {
    frame.data = readFunctionData(frame.functionCode, body, true);
  }
  const expected = modbusCrc16(bytes.subarray(0, bytes.length - 2));
  const announced = (bytes[bytes.length - 2] ?? 0) | ((bytes[bytes.length - 1] ?? 0) << 8);
  frame.checksum = {
    name: "CRC-16",
    expected: expected.toString(16).padStart(4, "0"),
    announced: announced.toString(16).padStart(4, "0"),
    valid: expected === announced
  };
  const byteCount = frame.data.fields.byteCount;
  if (typeof byteCount === "number" && byteCount + 3 !== bytes.length) {
    frame.lengthMismatch = { announced: byteCount, actual: bytes.length - 3 };
  }
  return frame;
}

/** Reads a frame of TCP, with its header. */
function decodeTcp(bytes: Uint8Array): DecodedFrame {
  const frame: DecodedFrame = {
    transport: "tcp",
    hex: [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join(""),
    data: { kind: "data", fields: {} },
    raw: bytes
  };
  if (bytes.length < 8) {
    frame.data = { kind: "short", fields: { bytes: [...bytes] } };
    return frame;
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  frame.transactionId = view.getUint16(0, false);
  frame.protocolId = view.getUint16(2, false);
  frame.announcedLength = view.getUint16(4, false);
  frame.unit = bytes[6];
  const code = bytes[7];
  const isException = code > 0x80;
  frame.functionCode = isException ? code - 0x80 : code;
  frame.functionName = FUNCTIONS[frame.functionCode]?.name ?? `Function ${frame.functionCode}`;
  const body = bytes.subarray(8);
  if (isException) {
    const exceptionCode = body[0];
    frame.exception = {
      code: exceptionCode ?? 0,
      name: EXCEPTIONS[exceptionCode ?? 0]?.name,
      detail: EXCEPTIONS[exceptionCode ?? 0]?.detail
    };
    frame.data = { kind: "exception", fields: { exceptionCode } };
  } else {
    frame.data = readFunctionData(frame.functionCode, body, true);
  }
  const byteCount = frame.data.fields.byteCount;
  if (typeof byteCount === "number" && byteCount + 3 !== body.length) {
    frame.lengthMismatch = { announced: byteCount, actual: body.length };
  }
  return frame;
}

/** Reads a frame of the serial line in ASCII. */
function decodeAscii(text: string): DecodedFrame {
  const trimmed = text.trim();
  if (!trimmed.startsWith(":")) throw new InspectionError("A frame in ASCII starts with the character \":\".");
  const end = trimmed.indexOf("\r\n");
  const body = end >= 0 ? trimmed.slice(1, end) : trimmed.slice(1).replace(/\r?\n$/u, "");
  const frame: DecodedFrame = {
    transport: "ascii",
    hex: body.toLowerCase(),
    data: { kind: "data", fields: {} },
    raw: new Uint8Array(0)
  };
  if (!/^[0-9A-Fa-f]+$/u.test(body) || body.length % 2 !== 0) {
    frame.data = { kind: "short", fields: { bytes: [] } };
    return frame;
  }
  const bytes = readHex(body);
  if (bytes.length < 4) {
    frame.data = { kind: "short", fields: { bytes: [...bytes] } };
    return frame;
  }
  frame.unit = bytes[0];
  const code = bytes[1];
  const isException = code > 0x80;
  frame.functionCode = isException ? code - 0x80 : code;
  frame.functionName = FUNCTIONS[frame.functionCode]?.name ?? `Function ${frame.functionCode}`;
  const payload = bytes.subarray(2, bytes.length - 1);
  if (isException) {
    const exceptionCode = payload[0];
    frame.exception = {
      code: exceptionCode ?? 0,
      name: EXCEPTIONS[exceptionCode ?? 0]?.name,
      detail: EXCEPTIONS[exceptionCode ?? 0]?.detail
    };
    frame.data = { kind: "exception", fields: { exceptionCode } };
  } else {
    frame.data = readFunctionData(frame.functionCode, payload, true);
  }
  const expected = modbusLrc(bytes.subarray(0, bytes.length - 1));
  const announced = bytes[bytes.length - 1] ?? 0;
  frame.checksum = {
    name: "LRC",
    expected: expected.toString(16).padStart(2, "0"),
    announced: announced.toString(16).padStart(2, "0"),
    valid: expected === announced
  };
  return frame;
}

/** Tells the transport of a frame. */
function detectTransport(text: string): "rtu" | "tcp" | "ascii" {
  const trimmed = text.trim();
  if (trimmed.startsWith(":")) return "ascii";
  const bytes = readHexOrEmpty(trimmed);
  if (bytes.length >= 8) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const protocolId = view.getUint16(2, false);
    const length = view.getUint16(4, false);
    if (protocolId === 0 && length + 6 === bytes.length) return "tcp";
  }
  return "rtu";
}

/** Reads a frame of any transport. */
function decodeFrame(text: string, transport: ModbusTransport): DecodedFrame {
  if (transport === "ascii") return decodeAscii(text);
  const bytes = readHex(text);
  if (!bytes.length) throw new InspectionError("The payload holds no frame.");
  const kind = transport === "auto" ? detectTransport(text) : transport;
  if (kind === "ascii") return decodeAscii(text);
  return kind === "tcp" ? decodeTcp(bytes) : decodeRtu(bytes);
}

/** Reads a frame, or a request and its answer. */
function inspectFrame(payload: string, transport: ModbusTransport): InspectionResult {
  const findings: Finding[] = [];
  const lines = payload
    .split(/\r\n|\r|\n/u)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (!lines.length) throw new InspectionError("The payload holds no frame.");

  const frames = lines.map((line) => decodeFrame(line, transport));

  for (const frame of frames) {
    const where = `${frame.transport.toUpperCase()}${frame.unit === undefined ? "" : `, unit ${frame.unit}`}`;
    if (frame.checksum && !frame.checksum.valid) {
      findings.push(
        finding(
          "error",
          `The ${frame.checksum.name} of the frame does not match`,
          `The frame announces the ${frame.checksum.name} ${frame.checksum.announced}, and the bytes of the frame give ${frame.checksum.expected}. The receiver will drop the frame.`
        )
      );
    }
    if (frame.exception) {
      findings.push(
        finding(
          "error",
          `The unit answers with the exception ${frame.exception.code}${frame.exception.name ? ` (${frame.exception.name})` : ""}`,
          `${frame.exception.detail ?? "The standard does not name this exception."} The request that the unit refused is the function ${frame.functionCode}${frame.functionName ? ` (${frame.functionName})` : ""}.`
        )
      );
    }
    if (frame.lengthMismatch) {
      findings.push(
        finding(
          "warning",
          "The answer holds fewer bytes than it announces",
          `The answer announces ${frame.lengthMismatch.announced} bytes of data, and it holds ${frame.lengthMismatch.actual}. The unit that answers may have cut the answer short, or the line may have lost bytes.`
        )
      );
    }
    if (frame.transport === "tcp" && frame.protocolId !== 0) {
      findings.push(
        finding(
          "warning",
          `The header of the frame announces the protocol ${frame.protocolId}`,
          "The header of a frame of TCP announces the protocol 0, which is Modbus."
        )
      );
    }
    if (frame.functionCode !== undefined && !FUNCTIONS[frame.functionCode]) {
      findings.push(
        finding(
          "warning",
          `The function ${frame.functionCode} is not in the standard`,
          `The standard defines the functions 1 to 24, and the function 43. The unit may use a function of its own.`
        )
      );
    }
    if (frame.functionCode !== undefined) {
      const functionInfo = FUNCTIONS[frame.functionCode];
      findings.push(
        finding(
          "ok",
          `The frame carries the function ${frame.functionCode}${functionInfo ? ` (${functionInfo.name})` : ""}`,
          `${functionInfo?.detail ?? "The standard does not name this function."}${where ? ` The frame is the ${where}.` : ""}`
        )
      );
    }
  }

  // The comparison of a request with its answer.
  if (frames.length >= 2) {
    const request = frames[0];
    const response = frames[1];
    if (request.unit !== undefined && response.unit !== undefined && request.unit !== response.unit) {
      findings.push(
        finding(
          "warning",
          "The answer does not carry the number of the unit of the request",
          `The request names the unit ${request.unit}, and the answer names the unit ${response.unit}. The answer belongs to another unit, or the line mixed two conversations.`
        )
      );
    }
    if (request.functionCode !== undefined && response.functionCode !== undefined && request.functionCode !== response.functionCode) {
      findings.push(
        finding(
          "warning",
          "The answer does not carry the function of the request",
          `The request carries the function ${request.functionCode}, and the answer carries the function ${response.functionCode}.`
        )
      );
    }
    if (request.transactionId !== undefined && response.transactionId !== undefined && request.transactionId !== response.transactionId) {
      findings.push(
        finding(
          "warning",
          "The answer does not carry the number of the transaction of the request",
          `The request carries the transaction ${request.transactionId}, and the answer carries the transaction ${response.transactionId}.`
        )
      );
    }
  }

  const first = frames[0];
  return {
    summary: {
      frames: frames.length,
      transport: first?.transport ?? "unknown",
      unit: first?.unit ?? "unknown",
      functionCode: first?.functionCode ?? "unknown",
      functionName: first?.functionName ?? "unknown",
      exception: first?.exception?.code ?? "none",
      checksumValid: first?.checksum ? first.checksum.valid : true
    },
    findings,
    data: {
      frames: frames.map((frame) => ({
        transport: frame.transport,
        hex: frame.hex,
        unit: frame.unit,
        transactionId: frame.transactionId,
        protocolId: frame.protocolId,
        announcedLength: frame.announcedLength,
        functionCode: frame.functionCode,
        functionName: frame.functionName,
        exception: frame.exception,
        checksum: frame.checksum,
        lengthMismatch: frame.lengthMismatch,
        data: frame.data
      }))
    }
  };
}

/** Builds the data of a function. */
function buildFunctionData(code: number, address: number, quantity: number, values: Uint8Array): Uint8Array {
  const write16 = (target: Uint8Array, offset: number, value: number): void => {
    target[offset] = (value >> 8) & 0xff;
    target[offset + 1] = value & 0xff;
  };
  switch (code) {
    case 1:
    case 2:
    case 3:
    case 4: {
      const data = new Uint8Array(4);
      write16(data, 0, address);
      write16(data, 2, quantity);
      return data;
    }
    case 5:
    case 6: {
      const data = new Uint8Array(4);
      write16(data, 0, address);
      write16(data, 2, quantity);
      return data;
    }
    case 15: {
      const byteCount = Math.ceil(quantity / 8);
      const data = new Uint8Array(5 + byteCount);
      write16(data, 0, address);
      write16(data, 2, quantity);
      data[4] = byteCount;
      for (let index = 0; index < values.length && index < byteCount; index += 1) data[5 + index] = values[index];
      return data;
    }
    case 16: {
      const byteCount = values.length * 2;
      const data = new Uint8Array(5 + byteCount);
      write16(data, 0, address);
      write16(data, 2, values.length);
      data[4] = byteCount;
      values.forEach((value, index) => write16(data, 5 + index * 2, value));
      return data;
    }
    case 22: {
      const data = new Uint8Array(6);
      write16(data, 0, address);
      write16(data, 2, quantity);
      write16(data, 4, values.length ? values[0] : 0);
      return data;
    }
    case 43: {
      const data = new Uint8Array(2);
      data[0] = 0x0e;
      data[1] = values.length ? values[0] : 1;
      return data;
    }
    default:
      return values;
  }
}

/** Builds a frame. */
function inspectBuild(input: ModbusInput): InspectionResult {
  const transport = input.transport && input.transport !== "auto" ? input.transport : "rtu";
  const code = input.functionCode ?? 3;
  const unit = input.unit ?? 1;
  const address = input.address ?? 0;
  const quantity = input.quantity ?? 1;
  const values = readHexOrEmpty(input.values ?? "");

  const functionInfo = FUNCTIONS[code];
  if (!functionInfo) {
    throw new InspectionError(`The function ${code} is not in the standard.`);
  }

  let data: Uint8Array;
  if (code === 5) {
    data = new Uint8Array(4);
    data[0] = (address >> 8) & 0xff;
    data[1] = address & 0xff;
    const value = quantity ? 0xff00 : 0x0000;
    data[2] = (value >> 8) & 0xff;
    data[3] = value & 0xff;
  } else if (code === 16) {
    const registers = new Uint8Array(values.length);
    for (let index = 0; index + 1 < values.length; index += 2) {
      registers[index / 2] = (values[index] << 8) | values[index + 1];
    }
    data = buildFunctionData(code, address, registers.length, registers);
  } else if (code === 15) {
    data = buildFunctionData(code, address, quantity, values);
  } else if (code === 22) {
    data = buildFunctionData(code, address, quantity, values);
  } else {
    data = buildFunctionData(code, address, quantity, values);
  }

  const findings: Finding[] = [];
  let frame: Uint8Array;
  let checksum: { name: string; value: string } | undefined;

  if (transport === "tcp") {
    // The header of six bytes, the unit, the function, and the data.
    frame = new Uint8Array(8 + data.length);
    frame[0] = 0;
    frame[1] = 1;
    frame[2] = 0;
    frame[3] = 0;
    frame[4] = ((data.length + 2) >> 8) & 0xff;
    frame[5] = (data.length + 2) & 0xff;
    frame[6] = unit;
    frame[7] = code;
    frame.set(data, 8);
  } else if (transport === "ascii") {
    const body = new Uint8Array(2 + data.length + 1);
    body[0] = unit;
    body[1] = code;
    body.set(data, 2);
    const lrc = modbusLrc(body.subarray(0, body.length - 1));
    body[body.length - 1] = lrc;
    const hex = [...body].map((byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
    frame = new Uint8Array(0);
    checksum = { name: "LRC", value: lrc.toString(16).padStart(2, "0") };
    findings.push(
      finding(
        "ok",
        "The frame was built",
        `The frame in ASCII carries the function ${code} (${functionInfo.name}) for the unit ${unit}.`
      )
    );
    return {
      summary: { transport, unit, functionCode: code, functionName: functionInfo.name, bytes: body.length },
      findings,
      data: {
        transport,
        unit,
        functionCode: code,
        functionName: functionInfo.name,
        hex: `:${hex}\r\n`,
        bytes: [...body],
        checksum
      }
    };
  } else {
    // The unit, the function, the data, and the checksum of two bytes.
    frame = new Uint8Array(4 + data.length);
    frame[0] = unit;
    frame[1] = code;
    frame.set(data, 2);
    const crc = modbusCrc16(frame.subarray(0, frame.length - 2));
    frame[frame.length - 2] = crc & 0xff;
    frame[frame.length - 1] = (crc >> 8) & 0xff;
    checksum = { name: "CRC-16", value: crc.toString(16).padStart(4, "0") };
  }

  findings.push(
    finding(
      "ok",
      "The frame was built",
      `The frame carries the function ${code} (${functionInfo.name}) for the unit ${unit}, and it holds ${frame.length} bytes.`
    )
  );

  return {
    summary: {
      transport,
      unit,
      functionCode: code,
      functionName: functionInfo.name,
      bytes: frame.length
    },
    findings,
    data: {
      transport,
      unit,
      functionCode: code,
      functionName: functionInfo.name,
      hex: [...frame].map((byte) => byte.toString(16).padStart(2, "0")).join(""),
      bytes: [...frame],
      data: [...data],
      checksum
    }
  };
}

/** Reads the registers of a value, under the orders of the bytes. */
function inspectFloat(input: ModbusInput): InspectionResult {
  const bytes = readHex(input.payload ?? "");
  if (!bytes.length) throw new InspectionError("The payload holds no register.");
  const type = input.dataType && DATA_TYPES[input.dataType] ? input.dataType : "float32";
  const definition = DATA_TYPES[type];
  if (type === "float32" || type === "float64") {
    if (bytes.length % definition.size !== 0) {
      throw new InspectionError(`The registers do not hold a whole number of values of ${definition.size} bytes.`);
    }
  }
  const order = input.order && ORDERS[input.order] ? input.order : definition.orders[0];

  const readings = definition.orders.map((candidate) => {
    const permutation = ORDERS[candidate];
    const ordered = new Uint8Array(definition.size);
    for (let index = 0; index < definition.size; index += 1) ordered[index] = bytes[permutation[index]] ?? 0;
    const view = new DataView(ordered.buffer);
    return { order: candidate, value: definition.read(view) };
  });

  const selected = readings.find((reading) => reading.order === order) ?? readings[0];
  const others = readings.filter((reading) => reading.order !== selected.order);

  const findings: Finding[] = [];
  findings.push(
    finding(
      "ok",
      `The registers hold a value of ${type} under the order ${selected.order}`,
      `The value is ${selected.value}. The same registers hold other values under the other orders of the bytes, which is the mistake that the order of the words produces.`
    )
  );
  if (others.length) {
    findings.push(
      finding(
        "info",
        "The same registers hold other values under the other orders",
        others.map((reading) => `${reading.order}: ${reading.value}`).join(", ")
      )
    );
  }
  if (Math.abs(selected.value) > 1e12 && (selected.value === 0 || !Number.isFinite(selected.value))) {
    findings.push(
      finding(
        "warning",
        "The value that the order gives looks wrong",
        "A float of this size rarely comes from an instrument. The order of the bytes is probably wrong."
      )
    );
  }

  return {
    summary: {
      registers: bytes.length / 2,
      type,
      order: selected.order,
      value: selected.value
    },
    findings,
    data: {
      registers: [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join(""),
      type,
      order: selected.order,
      value: selected.value,
      readings
    }
  };
}

/** Reads a frame of Modbus, builds one, or reads the registers of a float. */
export function inspectModbus(input: ModbusInput): InspectionResult {
  if (input.mode === "build") return inspectBuild(input);
  if (input.mode === "float") return inspectFloat(input);
  return inspectFrame(input.payload ?? "", input.transport ?? "auto");
}
