/**
 * Inspector of CAN frames, of the DBC databases, of OBD-II, and of UDS.
 *
 * A CAN frame carries almost nothing: an identifier and eight bytes. The
 * meaning of the bytes lives in the database of the network (the DBC file),
 * the identifier of a J1939 network carries the priority, the group, and the
 * addresses of the nodes, and the diagnostics of the car travel in the same
 * frames under ISO 15765-2, SAE J1979, and ISO 14229.
 *
 * The engine reads the DBC databases the way the tools of the trade read
 * them: the bits of a signal travel in the order that the file gives, the
 * scaling and the offset of the file apply, and a multiplexed signal only
 * counts when the selector of the message agrees. It reads the frames of a
 * trace, names the J1939 group, tells the frames of the transport of
 * ISO 15765-2 apart, reads the readings of OBD-II, and reads the requests
 * and the answers of UDS.
 */

import { bytesToHex, finding, InspectionError, type Finding, type InspectionResult } from "./common";
import { J1939_PGNS, J1939_SIGNALS, type J1939Signal } from "./can-j1939";

export type CanMode = "frame" | "dbc" | "obd" | "uds";

export interface CanInput {
  mode: CanMode;
  /** The frames of the trace, one per line. */
  frames?: string;
  /** The database of the network, as the text of a DBC file or as its Base64. */
  dbc?: string;
  /** The messages of OBD-II or of UDS, as hexadecimal, one per line. */
  payload?: string;
}

// ---------------------------------------------------------------------------
// The database of a network (DBC)
// ---------------------------------------------------------------------------

export interface DbcSignal {
  name: string;
  /** The bit at which the signal starts, in the numbering of the DBC file. */
  start: number;
  length: number;
  byteOrder: "little_endian" | "big_endian";
  signed: boolean;
  factor: number;
  offset: number;
  minimum: number;
  maximum: number;
  unit: string;
  /** The value of the selector that the signal waits for, when it is multiplexed. */
  multiplexer?: number;
  /** The name of the selector that the signal waits for. */
  multiplexerSignal?: string;
  /** The ranges of the value of the selector that the signal waits for. */
  multiplexerRanges?: Array<[number, number]>;
  /** The signal is the selector itself. */
  isMultiplexer: boolean;
  /** The texts of the values of the signal, when the file holds them. */
  values?: Record<string, string>;
  /** The SPN of J1939, when the file holds it. */
  spn?: number;
  comment?: string;
}

export interface DbcMessage {
  /** The identifier of the frame, on the 29 bits that CAN carries. */
  id: number;
  /** The identifier as the file writes it. */
  rawId: number;
  extended: boolean;
  name: string;
  length: number;
  transmitter: string;
  signals: DbcSignal[];
  comment?: string;
}

export interface DbcDatabase {
  version?: string;
  messages: DbcMessage[];
  nodes: string[];
  protocols: string[];
}

const BO_PATTERN = /^BO_\s+(\d+)\s+(\S+)\s*:\s*(\d+)\s+(\S+)\s*$/u;
const SG_PATTERN =
  /^\s*SG_\s+(\S+)(?:\s+(M|m\d+M?))?\s*:\s*(\d+)\|(\d+)@([01])([+-])\s*\(([^,]+),([^)]+)\)\s*\[([^|]*)\|([^\]]*)\]\s*"([^"]*)"\s*(.*)$/u;
const CM_BO_PATTERN = /^CM_\s+BO_\s+(\d+)\s+"(.*)"\s*;\s*$/u;
const CM_SG_PATTERN = /^CM_\s+SG_\s+(\d+)\s+(\S+)\s+"(.*)"\s*;\s*$/u;
const VAL_PATTERN = /^VAL_\s+(\d+)\s+(\S+)\s+(.*);\s*$/u;
const BA_SPN_PATTERN = /^BA_\s+"SPN"\s+SG_\s+(\d+)\s+(\S+)\s+(\d+)\s*;\s*$/u;
const MUL_VAL_PATTERN = /^SG_MUL_VAL_\s+(\d+)\s+(\S+)\s+(\S+)\s+(.*);\s*$/u;
const RANGE_PATTERN = /(\d+)\s*-\s*(\d+)|(\d+)/gu;

function toNumber(raw: string, fallback = 0): number {
  const value = Number.parseFloat(raw.trim());
  return Number.isFinite(value) ? value : fallback;
}

/** Reads the ranges of a `SG_MUL_VAL_` line, such as `0-0, 2-2`. */
function parseRanges(raw: string): Array<[number, number]> {
  const ranges: Array<[number, number]> = [];
  for (const match of raw.matchAll(RANGE_PATTERN)) {
    if (match[3] !== undefined) ranges.push([Number.parseInt(match[3], 10), Number.parseInt(match[3], 10)]);
    else ranges.push([Number.parseInt(match[1], 10), Number.parseInt(match[2], 10)]);
  }
  return ranges;
}

/**
 * Reads a database of a network in the format of Vector (the DBC file).
 *
 * The identifier of a frame keeps the bit 31 that the file sets for the
 * frames that use the 29 bits of CAN, and the signals keep the order of the
 * bits that the file gives: the Intel signals count the bits from the least
 * significant one, the Motorola signals count them from the most significant
 * one of the byte that holds them.
 */
export function parseDbc(text: string): DbcDatabase {
  const messages: DbcMessage[] = [];
  const byRawId = new Map<number, DbcMessage>();
  const nodes = new Set<string>();
  const protocols = new Set<string>();
  const multiplexers = new Map<string, { multiplexer: string; ranges: Array<[number, number]> }[]>();
  let version: string | undefined;
  let current: DbcMessage | null = null;

  const messageFor = (rawId: number): DbcMessage => {
    const known = byRawId.get(rawId);
    if (known) return known;
    const message: DbcMessage = {
      id: rawId & 0x1fffffff,
      rawId,
      extended: (rawId & 0x80000000) !== 0,
      name: "",
      length: 0,
      transmitter: "",
      signals: []
    };
    byRawId.set(rawId, message);
    messages.push(message);
    return message;
  };

  for (const rawLine of text.split(/\r?\n/u)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("//")) continue;

    const versionMatch = /^VERSION\s+"(.*)"\s*$/u.exec(line);
    if (versionMatch) {
      version = versionMatch[1];
      continue;
    }

    const nodesMatch = /^BU_\s+(.*)$/u.exec(line);
    if (nodesMatch) {
      for (const node of nodesMatch[1].split(/\s+/u)) if (node) nodes.add(node);
      continue;
    }

    const protocolMatch = /^BA_\s+"(?:BusType|ProtocolType)"\s+"(.*)"\s*;\s*$/u.exec(line);
    if (protocolMatch) {
      protocols.add(protocolMatch[1]);
      continue;
    }

    const boMatch = BO_PATTERN.exec(line);
    if (boMatch) {
      const rawId = Number.parseInt(boMatch[1], 10);
      current = messageFor(rawId);
      current.name = boMatch[2];
      current.length = Number.parseInt(boMatch[3], 10);
      current.transmitter = boMatch[4];
      continue;
    }

    const sgMatch = SG_PATTERN.exec(line);
    if (sgMatch && current) {
      const token = sgMatch[2];
      const signal: DbcSignal = {
        name: sgMatch[1],
        start: Number.parseInt(sgMatch[3], 10),
        length: Number.parseInt(sgMatch[4], 10),
        byteOrder: sgMatch[5] === "1" ? "little_endian" : "big_endian",
        signed: sgMatch[6] === "-",
        factor: toNumber(sgMatch[7], 1),
        offset: toNumber(sgMatch[8], 0),
        minimum: toNumber(sgMatch[9]),
        maximum: toNumber(sgMatch[10]),
        unit: sgMatch[11],
        isMultiplexer: token === "M"
      };
      if (token && token !== "M") {
        const value = Number.parseInt(token.replace(/^m/u, "").replace(/M$/u, ""), 10);
        if (Number.isFinite(value)) signal.multiplexer = value;
      }
      current.signals.push(signal);
      continue;
    }

    const cmBoMatch = CM_BO_PATTERN.exec(line);
    if (cmBoMatch) {
      const message = byRawId.get(Number.parseInt(cmBoMatch[1], 10));
      if (message) message.comment = cmBoMatch[2];
      continue;
    }

    const cmSgMatch = CM_SG_PATTERN.exec(line);
    if (cmSgMatch) {
      const message = byRawId.get(Number.parseInt(cmSgMatch[1], 10));
      const signal = message?.signals.find((item) => item.name === cmSgMatch[2]);
      if (signal) signal.comment = cmSgMatch[3];
      continue;
    }

    const valMatch = VAL_PATTERN.exec(line);
    if (valMatch) {
      const message = byRawId.get(Number.parseInt(valMatch[1], 10));
      const signal = message?.signals.find((item) => item.name === valMatch[2]);
      if (signal) {
        const values: Record<string, string> = {};
        const entry = /(-?\d+)\s+"([^"]*)"/gu;
        for (const pair of valMatch[3].matchAll(entry)) values[pair[1]] = pair[2];
        if (Object.keys(values).length) signal.values = values;
      }
      continue;
    }

    const spnMatch = BA_SPN_PATTERN.exec(line);
    if (spnMatch) {
      const message = byRawId.get(Number.parseInt(spnMatch[1], 10));
      const signal = message?.signals.find((item) => item.name === spnMatch[2]);
      if (signal) signal.spn = Number.parseInt(spnMatch[3], 10);
      continue;
    }

    const mulMatch = MUL_VAL_PATTERN.exec(line);
    if (mulMatch) {
      const key = `${Number.parseInt(mulMatch[1], 10)}:${mulMatch[2]}`;
      const list = multiplexers.get(key) ?? [];
      list.push({ multiplexer: mulMatch[3], ranges: parseRanges(mulMatch[4]) });
      multiplexers.set(key, list);
    }
  }

  // The `SG_MUL_VAL_` lines name the selector of the extended multiplexing.
  for (const [key, list] of multiplexers) {
    const [rawIdText, name] = key.split(":");
    const message = byRawId.get(Number.parseInt(rawIdText, 10));
    const signal = message?.signals.find((item) => item.name === name);
    if (!signal) continue;
    const first = list[0];
    signal.multiplexerSignal = first.multiplexer;
    signal.multiplexerRanges = first.ranges;
  }

  // A signal that waits for a selector waits for the multiplexer of the
  // message when the file does not name it.
  for (const message of messages) {
    const selector = message.signals.find((signal) => signal.isMultiplexer);
    if (!selector) continue;
    for (const signal of message.signals) {
      if (signal === selector || signal.multiplexerSignal) continue;
      if (signal.multiplexer === undefined) continue;
      signal.multiplexerSignal = selector.name;
      signal.multiplexerRanges = [[signal.multiplexer, signal.multiplexer]];
    }
  }

  return { version, messages, nodes: [...nodes], protocols: [...protocols] };
}

// ---------------------------------------------------------------------------
// The signals of a frame
// ---------------------------------------------------------------------------

export interface DecodedSignal {
  name: string;
  raw: number;
  value: number | string;
  unit: string;
  factor: number;
  offset: number;
  spn?: number;
  comment?: string;
}

export interface DecodedMessage {
  signals: DecodedSignal[];
  notes: string[];
}

/** Reads the bits of a signal out of the bytes of a frame. */
export function extractRawValue(data: Uint8Array, signal: DbcSignal): number {
  let value = 0;
  if (signal.byteOrder === "little_endian") {
    for (let index = 0; index < signal.length; index += 1) {
      const bit = signal.start + index;
      const byte = data[bit >> 3];
      if (byte === undefined) return value;
      value += ((byte >> (bit & 7)) & 1) * 2 ** index;
    }
    return value;
  }
  // The Motorola signals start at the most significant bit of their byte and
  // walk towards the end of the frame, the way the network sends them.
  const start = 8 * Math.floor(signal.start / 8) + (7 - (signal.start % 8));
  for (let index = 0; index < signal.length; index += 1) {
    const bit = start + index;
    const byte = data[bit >> 3];
    if (byte === undefined) return value;
    value = value * 2 + ((byte >> (7 - (bit & 7))) & 1);
  }
  return value;
}

function inRanges(value: number, ranges: Array<[number, number]>): boolean {
  return ranges.some(([low, high]) => value >= low && value <= high);
}

/**
 * Reads the signals of a message out of the bytes of a frame.
 *
 * A multiplexed signal only counts when the selector that it waits for
 * carries the value that the file gives, and the selector of a message is
 * read before the signals that wait for it.
 */
export function decodeMessage(message: DbcMessage, data: Uint8Array): DecodedMessage {
  const notes: string[] = [];
  if (data.length < message.length) {
    notes.push(`The frame carries ${data.length} byte(s) and the message expects ${message.length}.`);
  } else if (data.length > message.length) {
    notes.push(`The frame carries ${data.length} byte(s) and the message expects ${message.length}; the extra bytes are ignored.`);
  }

  const byName = new Map(message.signals.map((signal) => [signal.name, signal]));
  const raws = new Map<string, number>();
  const included = new Set<string>();

  const conditionOf = (signal: DbcSignal): { parent: string; ranges: Array<[number, number]> } | null => {
    if (!signal.multiplexerSignal) return null;
    const ranges = signal.multiplexerRanges ?? [];
    return { parent: signal.multiplexerSignal, ranges };
  };

  const read = (signal: DbcSignal, seen: Set<string>): boolean => {
    if (included.has(signal.name)) return true;
    const condition = conditionOf(signal);
    if (condition) {
      if (seen.has(condition.parent)) return false;
      const parent = byName.get(condition.parent);
      if (!parent) return false;
      const next = new Set(seen);
      next.add(signal.name);
      if (!read(parent, next)) return false;
      const value = raws.get(parent.name);
      if (value === undefined || !inRanges(value, condition.ranges)) return false;
    }
    raws.set(signal.name, extractRawValue(data, signal));
    included.add(signal.name);
    return true;
  };

  for (const signal of message.signals) read(signal, new Set());

  const signals: DecodedSignal[] = [];
  for (const signal of message.signals) {
    if (!included.has(signal.name)) continue;
    let raw = raws.get(signal.name) ?? 0;
    if (signal.signed && signal.length < 53 && raw >= 2 ** (signal.length - 1)) raw -= 2 ** signal.length;
    const physical = raw * signal.factor + signal.offset;
    const text = signal.values?.[String(raw)];
    signals.push({
      name: signal.name,
      raw,
      value: text ?? physical,
      unit: signal.unit,
      factor: signal.factor,
      offset: signal.offset,
      ...(signal.spn !== undefined ? { spn: signal.spn } : {}),
      ...(signal.comment ? { comment: signal.comment } : {})
    });
  }

  return { signals, notes };
}

// ---------------------------------------------------------------------------
// The frames of a trace
// ---------------------------------------------------------------------------

export interface CanFrame {
  id: number;
  extended: boolean;
  remote: boolean;
  data: Uint8Array;
}

export interface J1939Identifier {
  priority: number;
  extendedDataPage: boolean;
  dataPage: boolean;
  pduFormat: number;
  pduSpecific: number;
  pgn: number;
  sourceAddress: number;
  destination: number | null;
  pdu1: boolean;
  name?: string;
  description?: string;
}

/** Reads the fields of the identifier of a frame of a J1939 network. */
export function decodeJ1939Identifier(id: number): J1939Identifier {
  const priority = (id >>> 26) & 0x7;
  const extendedDataPage = ((id >>> 25) & 0x1) === 1;
  const dataPage = ((id >>> 24) & 0x1) === 1;
  const pduFormat = (id >>> 16) & 0xff;
  const pduSpecific = (id >>> 8) & 0xff;
  const sourceAddress = id & 0xff;
  const pdu1 = pduFormat < 240;
  const pgn =
    ((extendedDataPage ? 1 : 0) << 17) |
    ((dataPage ? 1 : 0) << 16) |
    (pduFormat << 8) |
    (pdu1 ? 0 : pduSpecific);
  const entry = J1939_PGNS[pgn];
  return {
    priority,
    extendedDataPage,
    dataPage,
    pduFormat,
    pduSpecific,
    pgn,
    sourceAddress,
    destination: pdu1 ? pduSpecific : null,
    pdu1,
    ...(entry ? { name: entry.name, ...(entry.description ? { description: entry.description } : {}) } : {})
  };
}

export interface IsoTpFrame {
  kind: string;
  detail: string;
  length?: number;
  sequence?: number;
}

/** Tells the frames of the transport of ISO 15765-2 apart. */
export function classifyIsoTp(data: Uint8Array): IsoTpFrame | null {
  if (!data.length) return null;
  const first = data[0];
  const kind = first >> 4;
  if (kind === 0) {
    return {
      kind: "Single frame",
      detail: `The frame carries ${first & 0x0f} byte(s) of the message.`,
      length: first & 0x0f
    };
  }
  if (kind === 1) {
    if (data.length < 2) return { kind: "First frame", detail: "The frame opens a message but does not hold its length." };
    const length = ((first & 0x0f) << 8) | data[1];
    return {
      kind: "First frame",
      detail: `The frame opens a message of ${length} bytes and carries the first ${data.length - 2} of them.`,
      length
    };
  }
  if (kind === 2) {
    return {
      kind: "Consecutive frame",
      detail: `The frame carries the block ${first & 0x0f} of the message.`,
      sequence: first & 0x0f
    };
  }
  if (kind === 3) {
    const status = (first & 0x0f) === 0 ? "continue to send" : (first & 0x0f) === 1 ? "wait" : (first & 0x0f) === 2 ? "overflow" : "reserved";
    return { kind: "Flow control", detail: `The receiver asks the sender to ${status}.` };
  }
  return null;
}

/** Reads the bytes of a hexadecimal text. */
export function parseHexBytes(raw: string, label = "The frame"): Uint8Array {
  const cleaned = raw.replace(/0[xX]/gu, "").replace(/[\s,;:_-]/gu, "");
  if (!cleaned) return new Uint8Array(0);
  if (!/^[0-9a-fA-F]+$/u.test(cleaned)) throw new InspectionError(`${label} holds characters that are not hexadecimal.`);
  if (cleaned.length % 2) throw new InspectionError(`${label} holds an odd number of hexadecimal digits.`);
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(cleaned.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function parseCanFrame(line: string, lineNumber: number): CanFrame {
  let work = line.replace(/^\(\s*[\d.]+\s*\)\s*/u, "").trim();
  work = work.replace(/\[[^\]]*\]/gu, " ");
  const hash = work.indexOf("#");
  let idText: string;
  let dataText: string;
  if (hash >= 0) {
    idText = work.slice(0, hash);
    dataText = work.slice(hash + 1);
  } else {
    const tokens = work.split(/\s+/u);
    const index = tokens.findIndex((token) => /^(?:0x)?[0-9a-f]{3,8}$/iu.test(token));
    if (index < 0) throw new InspectionError(`Line ${lineNumber} holds no CAN identifier: "${line}".`);
    idText = tokens[index];
    dataText = tokens.slice(index + 1).join(" ");
  }
  const idTokens = idText.split(/\s+/u).filter((token) => /^(?:0x)?[0-9a-f]{1,8}$/iu.test(token));
  if (!idTokens.length) throw new InspectionError(`Line ${lineNumber} holds no CAN identifier: "${line}".`);
  const id = Number.parseInt(idTokens[idTokens.length - 1].replace(/^0x/iu, ""), 16);
  if (id > 0x1fffffff) {
    throw new InspectionError(`Line ${lineNumber} holds the identifier ${idTokens[idTokens.length - 1]}, which is larger than the 29 bits of CAN.`);
  }
  const remote = /^\s*r(?:\d+)?\s*$/iu.test(dataText);
  const data = remote ? new Uint8Array(0) : parseHexBytes(dataText, `Line ${lineNumber}`);
  if (data.length > 8) {
    throw new InspectionError(`Line ${lineNumber} holds ${data.length} bytes; a CAN frame carries at most 8.`);
  }
  return { id, extended: id > 0x7ff, remote, data };
}

/** Reads the frames of a trace, one per line. */
export function parseCanFrames(text: string): CanFrame[] {
  const frames: CanFrame[] = [];
  const lines = text.split(/\r?\n/u);
  for (const [index, line] of lines.entries()) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("//")) continue;
    frames.push(parseCanFrame(trimmed, index + 1));
  }
  return frames;
}

// ---------------------------------------------------------------------------
// The readings of OBD-II
// ---------------------------------------------------------------------------

interface ObdPidDefinition {
  name: string;
  unit: string;
  bytes: number;
  decode?: (bytes: number[]) => number;
  text?: (bytes: number[]) => string;
}

const OBD_MODE_NAMES: Record<number, string> = {
  0x01: "Mode 1 — the current data of the engine",
  0x02: "Mode 2 — the freeze frame of the failure",
  0x03: "Mode 3 — the diagnostic trouble codes",
  0x04: "Mode 4 — the lamp of the failure and the state of the monitoring",
  0x05: "Mode 5 — the oxygen sensors",
  0x06: "Mode 6 — the results of the monitors",
  0x07: "Mode 7 — the trouble codes that wait",
  0x08: "Mode 8 — the state of the monitors",
  0x09: "Mode 9 — the information of the vehicle",
  0x0a: "Mode 0x0A — the trouble codes that wait"
};

const FUEL_SYSTEM_STATES = ["closed loop", "open loop", "not available", "not available"];

const OBD_PIDS: Record<number, ObdPidDefinition> = {
  0x00: {
    name: "The PIDs that the car answers",
    unit: "",
    bytes: 4,
    text: (bytes) => {
      const supported: number[] = [];
      for (let bit = 0; bit < 32; bit += 1) {
        if ((bytes[bit >> 3] >> (7 - (bit & 7))) & 1) supported.push(bit);
      }
      return `The car answers the PIDs ${supported.map((pid) => `0x${pid.toString(16).toUpperCase().padStart(2, "0")}`).join(", ")}.`;
    }
  },
  0x01: {
    name: "The state of the monitoring of the emissions",
    unit: "",
    bytes: 4,
    text: (bytes) => {
      const parts: string[] = [];
      if ((bytes[0] >> 7) & 1) parts.push("the lamp of the failure is lit");
      if ((bytes[1] >> 7) & 1) parts.push("the spark of the ignition is faulty");
      if ((bytes[1] >> 6) & 1) parts.push("the compression of the engine is faulty");
      if ((bytes[2] >> 7) & 1) parts.push("the indicator of the failure of the exhaust is lit");
      return parts.length ? parts.join(", ") : "nothing is faulty";
    }
  },
  0x03: {
    name: "The state of the fuel system",
    unit: "",
    bytes: 2,
    text: (bytes) =>
      `The first system is ${FUEL_SYSTEM_STATES[(bytes[0] >> 0) & 0x3]}, the second ${FUEL_SYSTEM_STATES[(bytes[0] >> 2) & 0x3]}, and the third ${
        FUEL_SYSTEM_STATES[(bytes[0] >> 4) & 0x3]
      }.`
  },
  0x04: { name: "The load of the engine that the car computes", unit: "%", bytes: 1, decode: (bytes) => (bytes[0] * 100) / 255 },
  0x05: { name: "The temperature of the coolant of the engine", unit: "°C", bytes: 1, decode: (bytes) => bytes[0] - 40 },
  0x06: { name: "The short-term fuel trim of the bank 1", unit: "%", bytes: 1, decode: (bytes) => ((bytes[0] - 128) * 100) / 128 },
  0x07: { name: "The long-term fuel trim of the bank 1", unit: "%", bytes: 1, decode: (bytes) => ((bytes[0] - 128) * 100) / 128 },
  0x08: { name: "The short-term fuel trim of the bank 2", unit: "%", bytes: 1, decode: (bytes) => ((bytes[0] - 128) * 100) / 128 },
  0x09: { name: "The long-term fuel trim of the bank 2", unit: "%", bytes: 1, decode: (bytes) => ((bytes[0] - 128) * 100) / 128 },
  0x0a: { name: "The pressure of the fuel", unit: "kPa", bytes: 1, decode: (bytes) => bytes[0] * 3 },
  0x0b: { name: "The absolute pressure of the intake manifold", unit: "kPa", bytes: 1, decode: (bytes) => bytes[0] },
  0x0c: { name: "The speed of the engine", unit: "rpm", bytes: 2, decode: (bytes) => (bytes[0] * 256 + bytes[1]) / 4 },
  0x0d: { name: "The speed of the vehicle", unit: "km/h", bytes: 1, decode: (bytes) => bytes[0] },
  0x0e: { name: "The advance of the timing", unit: "°", bytes: 1, decode: (bytes) => bytes[0] - 64 },
  0x0f: { name: "The temperature of the intake air", unit: "°C", bytes: 1, decode: (bytes) => bytes[0] - 40 },
  0x10: { name: "The mass of the air that flows", unit: "g/s", bytes: 2, decode: (bytes) => (bytes[0] * 256 + bytes[1]) / 100 },
  0x11: { name: "The position of the throttle", unit: "%", bytes: 1, decode: (bytes) => (bytes[0] * 100) / 255 },
  0x1c: {
    name: "The standard of the emissions that the car follows",
    unit: "",
    bytes: 1,
    text: (bytes) => {
      const standards = ["OBD-II", "OBD", "OBD-I", "OBD and OBD-II", "OBD-I", "OBD and OBD-I", "OBD-II and OBD", "OBD-I and OBD-II"];
      return standards[bytes[0]] ?? `the value ${bytes[0]} is not a standard that the protocol knows`;
    }
  },
  0x1f: { name: "The time since the codes were cleared", unit: "s", bytes: 2, decode: (bytes) => bytes[0] * 256 + bytes[1] },
  0x21: { name: "The distance travelled with the lamp of the failure lit", unit: "km", bytes: 2, decode: (bytes) => bytes[0] * 256 + bytes[1] },
  0x2f: { name: "The level of the fuel in the tank", unit: "%", bytes: 1, decode: (bytes) => (bytes[0] * 100) / 255 },
  0x31: { name: "The distance since the codes were cleared", unit: "km", bytes: 2, decode: (bytes) => bytes[0] * 256 + bytes[1] },
  0x33: { name: "The atmospheric pressure", unit: "kPa", bytes: 1, decode: (bytes) => bytes[0] },
  0x42: { name: "The voltage of the control module", unit: "V", bytes: 2, decode: (bytes) => (bytes[0] * 256 + bytes[1]) / 1000 },
  0x43: { name: "The absolute load of the engine", unit: "%", bytes: 2, decode: (bytes) => ((bytes[0] * 256 + bytes[1]) * 100) / 255 },
  0x44: { name: "The commanded lambda", unit: "", bytes: 1, decode: (bytes) => bytes[0] / 255 },
  0x45: { name: "The relative position of the throttle", unit: "%", bytes: 1, decode: (bytes) => (bytes[0] * 100) / 255 },
  0x46: { name: "The temperature of the ambient air", unit: "°C", bytes: 1, decode: (bytes) => bytes[0] - 40 },
  0x47: { name: "The position of the throttle of the bank B", unit: "%", bytes: 1, decode: (bytes) => (bytes[0] * 100) / 255 },
  0x49: { name: "The position of the pedal D", unit: "%", bytes: 1, decode: (bytes) => (bytes[0] * 100) / 255 },
  0x4a: { name: "The position of the pedal E", unit: "%", bytes: 1, decode: (bytes) => (bytes[0] * 100) / 255 },
  0x4c: { name: "The time with the lamp of the failure lit", unit: "s", bytes: 1, decode: (bytes) => bytes[0] },
  0x4d: { name: "The time since the codes were cleared, in minutes", unit: "min", bytes: 1, decode: (bytes) => bytes[0] },
  0x51: {
    name: "The type of the fuel",
    unit: "",
    bytes: 1,
    text: (bytes) => {
      const fuels = ["", "gasoline", "diesel", "electric", "ethanol", "hydrogen", "biodiesel", "natural gas", "hydrogen fuel cell"];
      return fuels[bytes[0]] ?? `the value ${bytes[0]} is not a fuel that the protocol knows`;
    }
  },
  0x52: { name: "The share of ethanol in the fuel", unit: "%", bytes: 1, decode: (bytes) => (bytes[0] * 100) / 255 },
  0x55: { name: "The voltage of the oxygen sensor", unit: "V", bytes: 1, decode: (bytes) => bytes[0] / 50 },
  0x5a: { name: "The relative position of the pedal", unit: "%", bytes: 1, decode: (bytes) => (bytes[0] * 100) / 255 },
  0x5c: { name: "The temperature of the oil of the engine", unit: "°C", bytes: 1, decode: (bytes) => bytes[0] - 40 },
  0x5e: { name: "The temperature of the oil of the engine, in per cent", unit: "%", bytes: 1, decode: (bytes) => (bytes[0] * 100) / 255 }
};

export interface ObdReading {
  kind: "request" | "response";
  modeId: number;
  mode: string;
  pid?: number;
  name?: string;
  value?: number | string;
  unit?: string;
  detail?: string;
  bytes: string;
}

const DTC_CHARACTERS = ["P", "C", "B", "U"];

/** Reads the code of a diagnostic trouble code out of its two bytes. */
export function decodeDtc(bytes: Uint8Array): string {
  const first = bytes[0];
  const second = bytes[1];
  const character = DTC_CHARACTERS[(first >> 6) & 0x3];
  const firstDigit = first & 0x0f;
  const secondDigit = (first >> 4) & 0x0f;
  const thirdDigit = (second >> 4) & 0x0f;
  const fourthDigit = second & 0x0f;
  return `${character}${firstDigit}${secondDigit}${thirdDigit}${fourthDigit}`;
}

/** Reads a message of OBD-II, either a request or an answer. */
export function decodeObdMessage(bytes: Uint8Array): ObdReading {
  if (!bytes.length) throw new InspectionError("The message holds no byte.");
  const first = bytes[0];
  const isResponse = first >= 0x40;
  const modeId = isResponse ? first - 0x40 : first;
  const mode = OBD_MODE_NAMES[modeId] ?? `Mode ${modeId} — the protocol does not name this mode`;
  const base: ObdReading = { kind: isResponse ? "response" : "request", modeId, mode, bytes: bytesToHex(bytes) };
  if (!isResponse) {
    if (bytes.length < 2) return { ...base, detail: "The request holds no PID." };
    const pid = bytes[1];
    const definition = OBD_PIDS[pid];
    return {
      ...base,
      pid,
      ...(definition ? { name: definition.name } : {}),
      detail: definition ? `The request asks for "${definition.name}".` : `The request asks for the PID 0x${pid.toString(16).toUpperCase().padStart(2, "0")}, which the protocol does not name.`
    };
  }
  if (bytes.length < 2) return { ...base, detail: "The answer holds no PID." };
  const pid = bytes[1];
  const definition = OBD_PIDS[pid];
  const payload = bytes.subarray(2);

  if (modeId === 0x03 || modeId === 0x07 || modeId === 0x0a) {
    const codes: string[] = [];
    for (let index = 0; index + 1 < payload.length; index += 2) codes.push(decodeDtc(payload.subarray(index, index + 2)));
    return {
      ...base,
      pid,
      name: "The diagnostic trouble codes",
      value: codes.length ? codes.join(", ") : "none",
      detail: codes.length
        ? `The answer holds ${codes.length} trouble code(s).`
        : "The answer holds no trouble code."
    };
  }

  if (modeId === 0x04) {
    const dtcCount = payload[0] ?? 0;
    const mil = ((payload[1] ?? 0) >> 7) & 1;
    const codes: string[] = [];
    if (payload.length >= 4) codes.push(decodeDtc(payload.subarray(2, 4)));
    return {
      ...base,
      pid,
      name: "The lamp of the failure and the state of the monitoring",
      value: mil ? "the lamp is lit" : "the lamp is dark",
      detail: `The car counts ${dtcCount} trouble code(s)${codes.length ? `, and the lamp was lit by ${codes[0]}` : ""}.`
    };
  }

  if (!definition) {
    return {
      ...base,
      pid,
      name: `The PID 0x${pid.toString(16).toUpperCase().padStart(2, "0")}`,
      value: bytesToHex(payload),
      detail: "The protocol does not name this PID; the bytes are shown as they arrived."
    };
  }

  if (payload.length < definition.bytes) {
    return {
      ...base,
      pid,
      name: definition.name,
      value: bytesToHex(payload),
      detail: `The answer holds ${payload.length} byte(s) and the PID needs ${definition.bytes}.`
    };
  }

  const value = definition.decode
    ? definition.decode([...payload.subarray(0, definition.bytes)])
    : definition.text
      ? definition.text([...payload.subarray(0, definition.bytes)])
      : bytesToHex(payload.subarray(0, definition.bytes));
  return {
    ...base,
    pid,
    name: definition.name,
    value,
    unit: definition.unit,
    detail: definition.decode
      ? `The answer carries ${definition.bytes} byte(s) for "${definition.name}".`
      : `The answer carries ${definition.bytes} byte(s) for "${definition.name}".`
  };
}

// ---------------------------------------------------------------------------
// The diagnostics of UDS (ISO 14229)
// ---------------------------------------------------------------------------

const UDS_SERVICES: Record<number, string> = {
  0x10: "DiagnosticSessionControl",
  0x11: "ECUReset",
  0x14: "ClearDiagnosticInformation",
  0x19: "ReadDTCInformation",
  0x22: "ReadDataByIdentifier",
  0x23: "ReadMemoryByAddress",
  0x24: "ReadScalingDataByIdentifier",
  0x27: "SecurityAccess",
  0x28: "CommunicationControl",
  0x29: "Authentication",
  0x2a: "ReadDataByPeriodicIdentifier",
  0x2c: "DynamicallyDefineDataIdentifier",
  0x2e: "WriteDataByIdentifier",
  0x2f: "InputOutputControlByIdentifier",
  0x31: "RoutineControl",
  0x34: "RequestDownload",
  0x35: "RequestUpload",
  0x36: "TransferData",
  0x37: "RequestTransferExit",
  0x38: "RequestFileTransfer",
  0x3d: "WriteMemoryByAddress",
  0x3e: "TesterPresent",
  0x83: "AccessTimingParameter",
  0x84: "SecuredDataTransmission",
  0x85: "ControlDTCSetting",
  0x86: "ResponseOnEvent",
  0x87: "LinkControl"
};

const UDS_SUBFUNCTIONS: Record<number, Record<number, string>> = {
  0x10: {
    0x01: "the default session",
    0x02: "the programming session",
    0x03: "the extended diagnostic session",
    0x04: "the safety system diagnostic session"
  },
  0x11: {
    0x01: "a hard reset",
    0x02: "a reset of the ignition",
    0x03: "a soft reset",
    0x04: "the enabling of the fast shutdown",
    0x05: "the disabling of the fast shutdown"
  },
  0x19: {
    0x01: "the number of the trouble codes that the mask holds",
    0x02: "the trouble codes that the mask holds",
    0x03: "the identification of the freeze frames",
    0x04: "a freeze frame of a trouble code",
    0x05: "the stored data of a record",
    0x06: "the extended data of a trouble code",
    0x07: "the number of the trouble codes that the severity mask holds",
    0x08: "the trouble codes that the severity mask holds",
    0x09: "the severity of a trouble code",
    0x0a: "the trouble codes that the car supports",
    0x0b: "the trouble code that failed the first test",
    0x0c: "the trouble code that was confirmed the first time",
    0x0d: "the trouble code that failed the last test",
    0x0e: "the trouble code that was confirmed the last time",
    0x0f: "the trouble codes of the mirror memory that the mask holds",
    0x10: "the extended data of a trouble code of the mirror memory",
    0x11: "the number of the trouble codes of the mirror memory that the mask holds",
    0x12: "the number of the trouble codes of the emissions that the mask holds",
    0x13: "the trouble codes of the emissions that the mask holds",
    0x14: "the counter of the detection of the trouble codes"
  },
  0x27: {
    0x01: "the request of the seed of the level 1",
    0x02: "the sending of the key of the level 1",
    0x03: "the request of the seed of the level 2",
    0x04: "the sending of the key of the level 2",
    0x05: "the request of the seed of the level 3",
    0x06: "the sending of the key of the level 3"
  },
  0x31: {
    0x01: "the start of the routine",
    0x02: "the stop of the routine",
    0x03: "the results of the routine"
  },
  0x3e: { 0x00: "the presence of the tester" },
  0x85: {
    0x01: "the lighting of the trouble codes",
    0x02: "the extinction of the trouble codes",
    0x03: "the setting of the maker of the car",
    0x04: "the setting of the supplier of the system",
    0x05: "the setting of the maker of the car with a reset"
  },
  0x86: {
    0x00: "the stop of the answer on an event",
    0x01: "the answer when the state of a trouble code changes",
    0x02: "the answer when a timer ends",
    0x03: "the answer when a data identifier changes",
    0x04: "the report of the events that are active",
    0x05: "the start of the answer on an event"
  },
  0x87: {
    0x01: "the verification of a change of speed with a fixed speed",
    0x02: "the verification of a change of speed with a given speed",
    0x03: "the change of speed"
  }
};

const UDS_DIDS: Record<number, string> = {
  0xf186: "the diagnostic session that is active",
  0xf187: "the spare part number of the maker of the car",
  0xf188: "the number of the software of the maker of the car",
  0xf189: "the version of the software of the maker of the car",
  0xf18a: "the identifier of the supplier of the system",
  0xf18b: "the date of the making of the control module",
  0xf18c: "the serial number of the control module",
  0xf18d: "the functional units that the car supports",
  0xf18e: "the number of the kit of assembly of the maker of the car",
  0xf190: "the number of identification of the vehicle (the VIN)"
};

interface UdsNrc {
  name: string;
  detail: string;
}

const UDS_NRC: Record<number, UdsNrc> = {
  0x00: { name: "PositiveResponse", detail: "The ECU answers without a fault." },
  0x10: { name: "GeneralReject", detail: "The ECU refuses the request for a reason that it does not name." },
  0x11: { name: "ServiceNotSupported", detail: "The ECU does not implement this service." },
  0x12: { name: "SubFunctionNotSupported", detail: "The ECU implements the service, but not this sub-function." },
  0x13: {
    name: "IncorrectMessageLengthOrInvalidFormat",
    detail: "The length of the request or the format of its bytes is wrong: check the number of bytes and the order of the identifiers."
  },
  0x14: { name: "ResponseTooLong", detail: "The answer does not fit in one frame; the ECU asks for a bigger buffer." },
  0x21: { name: "BusyRepeatRequest", detail: "The ECU is busy: send the same request again." },
  0x22: {
    name: "ConditionsNotCorrect",
    detail: "The ECU cannot do it now: the session, the state of the vehicle, or the speed forbid it."
  },
  0x24: { name: "RequestSequenceError", detail: "The request comes out of order; the ECU waits for another request first." },
  0x25: { name: "NoResponseFromSubnetComponent", detail: "A component of the network does not answer." },
  0x26: { name: "FailurePreventsExecutionOfRequestedAction", detail: "A failure of the ECU forbids the action." },
  0x31: { name: "RequestOutOfRange", detail: "The identifier or the address is outside the range that the ECU knows." },
  0x33: {
    name: "SecurityAccessDenied",
    detail: "The security access is refused: the seed and the key do not agree, or the level is locked."
  },
  0x34: { name: "AuthenticationRequired", detail: "The ECU wants the client to authenticate itself first." },
  0x35: { name: "InvalidKey", detail: "The key of the security access is wrong." },
  0x36: { name: "ExceedNumberOfAttempts", detail: "The ECU has blocked the client after too many attempts." },
  0x37: { name: "RequiredTimeDelayNotExpired", detail: "The delay between two attempts of the security access has not passed yet." },
  0x38: { name: "SecureDataTransmissionRequired", detail: "The request must travel in a secured link." },
  0x39: { name: "SecureDataTransmissionNotAllowed", detail: "The ECU refuses to open a secured link." },
  0x3a: { name: "SecureDataVerificationFailed", detail: "The verification of the secured data failed." },
  0x3b: { name: "TerminationWithSignatureRequested", detail: "The ECU asks the client to sign the data with its certificate." },
  0x3c: { name: "AccessDenied", detail: "The ECU refuses the access to the resource that the request names." },
  0x3d: { name: "VersionNotSupported", detail: "The version of the protocol that the client speaks is not the one of the ECU." },
  0x3e: { name: "SecuredLinkNotSupported", detail: "The ECU does not support the secured links." },
  0x3f: { name: "CertificateNotAvailable", detail: "The ECU cannot show the certificate that the request names." },
  0x40: { name: "AuditTrailInformationNotAvailable", detail: "The ECU cannot show the trace of the accesses." },
  0x50: { name: "CertificateVerificationFailedInvalidTimePeriod", detail: "The certificate of the client is outside its period of validity." },
  0x51: { name: "CertificateVerificationFailedInvalidSignature", detail: "The signature of the certificate of the client is wrong." },
  0x52: { name: "CertificateVerificationFailedInvalidChainOfTrust", detail: "The chain of the certificates does not lead to a root that the ECU trusts." },
  0x53: { name: "CertificateVerificationFailedInvalidType", detail: "The certificate is not of the type that the ECU expects." },
  0x54: { name: "CertificateVerificationFailedInvalidFormat", detail: "The format of the certificate is wrong." },
  0x55: { name: "CertificateVerificationFailedInvalidContent", detail: "The content of the certificate is wrong." },
  0x56: { name: "CertificateVerificationFailedInvalidScope", detail: "The certificate does not cover this service." },
  0x57: { name: "CertificateVerificationFailedInvalidCertificate", detail: "The certificate of the client is not valid." },
  0x58: { name: "OwnershipVerificationFailed", detail: "The ECU cannot check that the client owns the key." },
  0x59: { name: "ChallengeCalculationFailed", detail: "The challenge of the authentication could not be computed." },
  0x5a: { name: "SettingAccessRightsFailed", detail: "The ECU cannot grant the rights of the session." },
  0x5b: { name: "SessionKeyCreationDerivationFailed", detail: "The key of the session could not be computed." },
  0x5c: { name: "ConfigurationDataUsageFailed", detail: "The configuration of the ECU refuses the data." },
  0x5d: { name: "DeAuthenticationFailed", detail: "The ECU could not end the authentication of the client." },
  0x70: { name: "UploadDownloadNotAccepted", detail: "The ECU refuses the transfer of the data." },
  0x71: { name: "TransferDataSuspended", detail: "The transfer was suspended: the ECU stopped it." },
  0x72: { name: "GeneralProgrammingFailure", detail: "The programming of the memory failed." },
  0x73: { name: "WrongBlockSequenceCounter", detail: "The counter of the blocks of the transfer is wrong." },
  0x78: { name: "RequestCorrectlyReceivedResponsePending", detail: "The request is good, and the ECU is still working on it." },
  0x7e: { name: "SubFunctionNotSupportedInActiveSession", detail: "The ECU implements this sub-function, but not in the session that is active." },
  0x7f: { name: "ServiceNotSupportedInActiveSession", detail: "The ECU implements this service, but not in the session that is active." },
  0x81: { name: "RpmTooHigh", detail: "The speed of the engine is too high for this request." },
  0x82: { name: "RpmTooLow", detail: "The speed of the engine is too low for this request." },
  0x83: { name: "EngineIsRunning", detail: "The engine must be stopped for this request." },
  0x84: { name: "EngineIsNotRunning", detail: "The engine must run for this request." },
  0x85: { name: "EngineRunTimeTooLow", detail: "The engine has not run long enough for this request." },
  0x86: { name: "TemperatureTooHigh", detail: "The temperature is too high for this request." },
  0x87: { name: "TemperatureTooLow", detail: "The temperature is too low for this request." },
  0x88: { name: "VehicleSpeedTooHigh", detail: "The speed of the vehicle is too high for this request." },
  0x89: { name: "VehicleSpeedTooLow", detail: "The speed of the vehicle is too low for this request." },
  0x8a: { name: "ThrottlePedalTooHigh", detail: "The pedal of the throttle is too pressed for this request." },
  0x8b: { name: "ThrottlePedalTooLow", detail: "The pedal of the throttle is too loose for this request." },
  0x8c: { name: "TransmissionRangeNotInNeutral", detail: "The gear lever is not in the neutral." },
  0x8d: { name: "TransmissionRangeNotInGear", detail: "The gear lever is not in a gear." },
  0x8f: { name: "BrakeSwitchNotClosed", detail: "The pedal of the brake is not pressed." },
  0x90: { name: "ShifterLeverNotInPark", detail: "The gear lever is not in the park." },
  0x91: { name: "TorqueConverterClutchLocked", detail: "The clutch of the converter of the torque is locked." },
  0x92: { name: "VoltageTooHigh", detail: "The voltage of the battery is too high for this request." },
  0x93: { name: "VoltageTooLow", detail: "The voltage of the battery is too low for this request." },
  0x94: { name: "ResourceTemporarilyNotAvailable", detail: "The resource that the request needs is busy; try again later." }
};

/** The codes of the negative answers of UDS, with the reason of every code. */
export const UDS_NEGATIVE_RESPONSE_CODES: Record<number, { name: string; detail: string }> = UDS_NRC;

export interface UdsReading {
  kind: "request" | "positiveResponse" | "negativeResponse";
  serviceId: number;
  service: string;
  subFunction?: number;
  subFunctionName?: string;
  nrc?: number;
  nrcName?: string;
  did?: number;
  didName?: string;
  bytes: string;
  detail: string;
}

/** Reads a request or an answer of UDS. */
export function decodeUdsMessage(bytes: Uint8Array): UdsReading {
  if (!bytes.length) throw new InspectionError("The message holds no byte.");
  const first = bytes[0];
  if (first === 0x7f) {
    const serviceId = bytes[1] ?? 0;
    const nrc = bytes[2] ?? 0;
    const code = UDS_NRC[nrc];
    return {
      kind: "negativeResponse",
      serviceId,
      service: UDS_SERVICES[serviceId] ?? `the service 0x${serviceId.toString(16).toUpperCase().padStart(2, "0")}`,
      nrc,
      nrcName: code?.name ?? `the negative response code 0x${nrc.toString(16).toUpperCase().padStart(2, "0")}`,
      bytes: bytesToHex(bytes),
      detail: code
        ? `The ECU refuses the request "${UDS_SERVICES[serviceId] ?? `0x${serviceId.toString(16)}`}": ${code.detail}`
        : "The ECU refuses the request with a code that the protocol does not name."
    };
  }
  const isResponse = (first & 0x40) !== 0;
  const serviceId = isResponse ? first & 0x3f : first;
  const service = UDS_SERVICES[serviceId] ?? `the service 0x${serviceId.toString(16).toUpperCase().padStart(2, "0")}`;
  const reading: UdsReading = {
    kind: isResponse ? "positiveResponse" : "request",
    serviceId,
    service,
    bytes: bytesToHex(bytes),
    detail: isResponse ? `The ECU answers the service "${service}".` : `The client asks for the service "${service}".`
  };

  const subFunctions = UDS_SUBFUNCTIONS[serviceId];
  const subFunction = subFunctions ? bytes[1] : undefined;
  if (subFunctions && subFunction !== undefined) {
    const name = subFunctions[subFunction];
    reading.subFunction = subFunction;
    if (name) {
      reading.subFunctionName = name;
      reading.detail = isResponse
        ? `The ECU answers the service "${service}" for ${name}.`
        : `The client asks for the service "${service}" with ${name}.`;
    }
  }

  if (serviceId === 0x22 || serviceId === 0x2e || serviceId === 0x2f) {
    const did = bytes.length >= 3 ? (bytes[1] << 8) | bytes[2] : undefined;
    if (did !== undefined) {
      reading.did = did;
      const name = UDS_DIDS[did];
      if (name) {
        reading.didName = name;
        reading.detail = `${reading.detail} The identifier 0x${did.toString(16).toUpperCase().padStart(4, "0")} is ${name}.`;
      }
    }
  }

  if (serviceId === 0x27 && subFunction !== undefined) {
    reading.detail = `${reading.detail} The level of the security access is ${Math.ceil(subFunction / 2)}.`;
  }

  return reading;
}

// ---------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------

function readDbcText(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) throw new InspectionError("Choose a DBC file, or paste its text.");
  const looksLikeDbc = (text: string): boolean => /^\s*(?:VERSION|NS_|BO_)\b/mu.test(text);
  if (looksLikeDbc(trimmed)) return trimmed;
  const compact = trimmed.replace(/\s+/gu, "");
  const candidates: string[] = [];
  if (/^[0-9a-fA-F]+$/u.test(compact) && compact.length % 2 === 0) {
    candidates.push(new TextDecoder().decode(parseHexBytes(compact)));
  }
  try {
    const binary = atob(trimmed.replace(/-/gu, "+").replace(/_/gu, "/"));
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    candidates.push(new TextDecoder().decode(bytes));
  } catch {
    // The text is neither hexadecimal nor Base64; the check below reports it.
  }
  for (const candidate of candidates) if (looksLikeDbc(candidate)) return candidate;
  throw new InspectionError("The database is neither a DBC file nor its text.");
}

function j1939Signals(pgn: number): DbcSignal[] | null {
  const entries = J1939_SIGNALS[pgn];
  if (!entries?.length) return null;
  return entries.map((entry: J1939Signal) => ({
    name: entry.name,
    start: entry.start,
    length: entry.length,
    byteOrder: entry.byteOrder,
    signed: entry.signed,
    factor: entry.factor,
    offset: entry.offset,
    minimum: 0,
    maximum: 0,
    unit: entry.unit,
    isMultiplexer: false,
    spn: entry.spn
  }));
}

function inspectFrames(input: CanInput): InspectionResult {
  const raw = (input.frames ?? "").trim();
  if (!raw) throw new InspectionError("Paste the frames of the trace, one per line.");
  const frames = parseCanFrames(raw);
  if (!frames.length) throw new InspectionError("The trace holds no frame.");

  const findings: Finding[] = [];
  let database: DbcDatabase | null = null;
  const dbcRaw = (input.dbc ?? "").trim();
  if (dbcRaw) {
    database = parseDbc(readDbcText(dbcRaw));
    if (!database.messages.length) {
      findings.push(finding("warning", "The database holds no message", "The DBC file was read but no message was found in it."));
    }
  }

  const results: Array<Record<string, unknown>> = [];
  for (const [index, frame] of frames.entries()) {
    const entry: Record<string, unknown> = {
      index: index + 1,
      id: `0x${frame.id.toString(16).toUpperCase().padStart(8, "0")}`,
      extended: frame.extended,
      dlc: frame.data.length,
      data: bytesToHex(frame.data)
    };
    if (frame.remote) {
      entry.remote = true;
      results.push(entry);
      continue;
    }

    const identifier = decodeJ1939Identifier(frame.id);
    entry.j1939 = {
      priority: identifier.priority,
      pgn: `0x${identifier.pgn.toString(16).toUpperCase().padStart(5, "0")}`,
      pgnDecimal: identifier.pgn,
      sourceAddress: identifier.sourceAddress,
      destination: identifier.destination,
      ...(identifier.name ? { name: identifier.name } : {})
    };
    if (identifier.name) {
      findings.push(
        finding("info", `The frame belongs to ${identifier.name}`, `The group 0x${identifier.pgn.toString(16).toUpperCase()} is ${identifier.name}.`)
      );
    } else if (frame.extended) {
      findings.push(
        finding(
          "info",
          "The group of the frame is not named",
          `The identifier holds the group 0x${identifier.pgn.toString(16).toUpperCase().padStart(5, "0")}, which the built-in table of J1939 does not name.`
        )
      );
    }

    const isoTp = classifyIsoTp(frame.data);
    if (isoTp) entry.isoTp = isoTp;

    let message = database?.messages.find((item) => item.id === frame.id);
    let matchedByGroup = false;
    if (!message && database && frame.extended) {
      // The priority of a frame of J1939 changes with the load of the bus,
      // and the database holds only one priority, so a frame is also looked
      // for by its group and by its source.
      message = database.messages.find((item) => {
        const candidate = decodeJ1939Identifier(item.id);
        return candidate.pgn === identifier.pgn && candidate.sourceAddress === identifier.sourceAddress;
      });
      matchedByGroup = Boolean(message);
    }
    if (message) {
      const decoded = decodeMessage(message, frame.data);
      entry.message = message.name;
      entry.source = "dbc";
      entry.signals = decoded.signals;
      if (matchedByGroup) {
        const known = decodeJ1939Identifier(message.id);
        findings.push(
          finding(
            "info",
            "The frame was found by its group and not by its identifier",
            `The database holds the message "${message.name}" under the identifier 0x${message.id
              .toString(16)
              .toUpperCase()
              .padStart(8, "0")}, whose priority is ${known.priority}; the frame of the trace has the priority ${identifier.priority}.`,
            `frames[${index}].message`
          )
        );
      }
      for (const note of decoded.notes) {
        findings.push(finding("warning", "The length of the frame does not match the message", note, `frames[${index}].${message.name}`));
      }
    } else {
      const builtIn = j1939Signals(identifier.pgn);
      if (builtIn) {
        const decoded = decodeMessage(
          { id: frame.id, rawId: frame.id, extended: frame.extended, name: identifier.name ?? "", length: frame.data.length, transmitter: "", signals: builtIn },
          frame.data
        );
        entry.source = "j1939";
        entry.signals = decoded.signals;
      } else if (database) {
        entry.source = "none";
        findings.push(
          finding(
            "warning",
            "The database holds no message for this frame",
            `The identifier 0x${frame.id.toString(16).toUpperCase()} is not in the database; the bytes are shown as they arrived.`,
            `frames[${index}].id`
          )
        );
      }
    }
    results.push(entry);
  }

  return {
    summary: {
      mode: "Frames",
      frames: frames.length,
      ...(database ? { messages: database.messages.length, nodes: database.nodes.length } : {})
    },
    findings,
    data: { frames: results }
  };
}

function inspectDatabase(input: CanInput): InspectionResult {
  const raw = (input.dbc ?? "").trim();
  if (!raw) throw new InspectionError("Choose a DBC file, or paste its text.");
  const database = parseDbc(readDbcText(raw));
  if (!database.messages.length) throw new InspectionError("The database holds no message; is it a DBC file?");

  const findings: Finding[] = [];
  const ids = new Map<number, string>();
  for (const message of database.messages) {
    const known = ids.get(message.id);
    if (known) {
      findings.push(
        finding("warning", "Two messages share an identifier", `The messages "${known}" and "${message.name}" both use 0x${message.id.toString(16).toUpperCase()}.`, message.name)
      );
    } else {
      ids.set(message.id, message.name);
    }
  }

  const messages = database.messages.map((message) => ({
    id: `0x${message.id.toString(16).toUpperCase().padStart(8, "0")}`,
    name: message.name,
    length: message.length,
    extended: message.extended,
    transmitter: message.transmitter,
    ...(message.comment ? { comment: message.comment } : {}),
    signals: message.signals.map((signal) => ({
      name: signal.name,
      start: signal.start,
      length: signal.length,
      byteOrder: signal.byteOrder,
      signed: signal.signed,
      factor: signal.factor,
      offset: signal.offset,
      unit: signal.unit,
      ...(signal.spn !== undefined ? { spn: signal.spn } : {}),
      ...(signal.multiplexer !== undefined ? { multiplexer: signal.multiplexer } : {}),
      ...(signal.multiplexerSignal ? { multiplexerSignal: signal.multiplexerSignal } : {}),
      ...(signal.isMultiplexer ? { selector: true } : {}),
      ...(signal.values ? { values: signal.values } : {})
    }))
  }));

  return {
    summary: {
      mode: "Database",
      messages: database.messages.length,
      signals: database.messages.reduce((total, message) => total + message.signals.length, 0),
      nodes: database.nodes.length,
      ...(database.version ? { version: database.version } : {}),
      ...(database.protocols.length ? { protocols: database.protocols.join(", ") } : {})
    },
    findings,
    data: { messages }
  };
}

function inspectObd(input: CanInput): InspectionResult {
  const raw = (input.payload ?? "").trim();
  if (!raw) throw new InspectionError("Paste the messages of OBD-II, one per line.");
  const findings: Finding[] = [];
  const readings: ObdReading[] = [];
  const lines = raw.split(/\r?\n/u);
  for (const [index, line] of lines.entries()) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("//")) continue;
    let bytes: Uint8Array;
    try {
      bytes = parseHexBytes(trimmed, `Line ${index + 1}`);
    } catch (cause) {
      throw new InspectionError(cause instanceof Error ? cause.message : String(cause));
    }
    const reading = decodeObdMessage(bytes);
    readings.push(reading);
    if (reading.kind === "response" && reading.pid !== undefined && reading.unit && typeof reading.value === "number") {
      findings.push(finding("ok", reading.name ?? "The reading", `The car answers ${reading.value} ${reading.unit}.`));
    }
  }
  if (!readings.length) throw new InspectionError("The input holds no message.");
  return {
    summary: { mode: "OBD-II", messages: readings.length, requests: readings.filter((item) => item.kind === "request").length },
    findings,
    data: { readings }
  };
}

function inspectUds(input: CanInput): InspectionResult {
  const raw = (input.payload ?? "").trim();
  if (!raw) throw new InspectionError("Paste the requests and the answers of UDS, one per line.");
  const findings: Finding[] = [];
  const readings: UdsReading[] = [];
  const lines = raw.split(/\r?\n/u);
  for (const [index, line] of lines.entries()) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("//")) continue;
    const bytes = parseHexBytes(trimmed, `Line ${index + 1}`);
    const reading = decodeUdsMessage(bytes);
    readings.push(reading);
    if (reading.kind === "negativeResponse") {
      findings.push(finding("warning", reading.nrcName ?? "The ECU refuses the request", reading.detail, `messages[${index}].nrc`));
    }
  }
  if (!readings.length) throw new InspectionError("The input holds no message.");
  return {
    summary: {
      mode: "UDS",
      messages: readings.length,
      requests: readings.filter((item) => item.kind === "request").length,
      answers: readings.filter((item) => item.kind === "positiveResponse").length,
      refusals: readings.filter((item) => item.kind === "negativeResponse").length
    },
    findings,
    data: { readings }
  };
}

/** Reads the frames, the database, the readings of OBD-II, or the messages of UDS. */
export function inspectCan(input: CanInput): InspectionResult {
  const mode = input.mode ?? "frame";
  if (mode === "frame") return inspectFrames(input);
  if (mode === "dbc") return inspectDatabase(input);
  if (mode === "obd") return inspectObd(input);
  return inspectUds(input);
}
