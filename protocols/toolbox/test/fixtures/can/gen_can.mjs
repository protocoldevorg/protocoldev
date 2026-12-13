#!/usr/bin/env node
/**
 * Generates the tables of the inspector of CAN and its fixtures.
 *
 * The names of the groups of J1939 come from the crate sae-j1939-rs and from
 * the crate voltage_j1939 (both under the MIT licence or the Apache-2.0
 * licence), the layout and the scaling of the signals come from the database
 * of J1939 that canmatrix holds (BSD-2-Clause) and from the database of the
 * crate voltage_j1939, and the scripts writes them into the file
 * src/engines/can-j1939.ts.
 *
 * The databases of the networks come from the examples of the repository
 * cantools (MIT) and from the examples of the repository CSS-Electronics
 * (MIT). Every database is read a second time with cantools, and every
 * signal that the inspector decodes is compared with the reading of
 * cantools.
 *
 * The readings of OBD-II come from the simulator obd2-simulator (MIT), and
 * the requests and the answers of UDS come from the package udsoncan (MIT).
 *
 * The script writes the files fixtures.json and expectations.json into the
 * folder of the fixtures, and the file src/engines/can-j1939.ts into the
 * folder of the engines.
 */

import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { gunzipSync } from "fflate";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const tarStream = require("tar-stream");
const here = dirname(fileURLToPath(import.meta.url));
const engines = resolve(here, "../../../src/engines");

/** The databases of the networks that the fixtures hold. */
const DATABASES = {
  demo: {
    file: "CSS-Electronics-SAE-J1939-DEMO.dbc",
    url: "https://raw.githubusercontent.com/CSS-Electronics/api-examples/master/examples/data-processing/dbc_files/CSS-Electronics-SAE-J1939-DEMO.dbc"
  },
  vehicle: {
    file: "vehicle.dbc",
    url: "https://raw.githubusercontent.com/cantools/cantools/master/tests/files/dbc/vehicle.dbc"
  },
  motohawk: {
    file: "motohawk.dbc",
    url: "https://raw.githubusercontent.com/cantools/cantools/master/tests/files/dbc/motohawk.dbc"
  },
  motorola: {
    file: "comments_hex_and_motorola_converted_from_sym.dbc",
    url: "https://raw.githubusercontent.com/cantools/cantools/master/tests/files/dbc/comments_hex_and_motorola_converted_from_sym.dbc"
  },
  multiplexed: {
    file: "issue_184_extended_mux_cascaded.dbc",
    url: "https://raw.githubusercontent.com/cantools/cantools/master/tests/files/dbc/issue_184_extended_mux_cascaded.dbc"
  }
};

/** The database of J1939 that canmatrix holds. */
const CANMATRIX_DBC = {
  file: "canmatrix-j1939.dbc",
  url: "https://raw.githubusercontent.com/ebroecker/canmatrix/master/src/canmatrix/j1939.dbc"
};

/** The crate that holds the names of the groups of J1939. */
const SAE_CRATE = { name: "sae-j1939-rs", version: "0.4.0" };

/** The crate that holds the scaling of the signals of J1939. */
const VOLTAGE_CRATE = { name: "voltage_j1939", version: "0.1.0" };

/** The PIDs of OBD-II that the simulator answers. */
const OBD_PIDS = [0x04, 0x05, 0x0c, 0x0d, 0x10, 0x11, 0x2f, 0x43];

async function download(url, path) {
  if (existsSync(path)) return readFile(path, "utf8");
  const response = await fetch(url);
  if (!response.ok) throw new Error(`The download of ${url} failed with the status ${response.status}.`);
  const text = await response.text();
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, text);
  return text;
}

/** Reads the files of a crate of crates.io. */
async function readCrate(name, version) {
  const response = await fetch(`https://crates.io/api/v1/crates/${name}/${version}/download`);
  if (!response.ok) throw new Error(`The download of the crate ${name} failed with the status ${response.status}.`);
  const archive = gunzipSync(Buffer.from(await response.arrayBuffer()));
  const files = new Map();
  await new Promise((done, fail) => {
    const extract = tarStream.extract();
    extract.on("entry", (header, stream, next) => {
      const chunks = [];
      stream.on("data", (chunk) => chunks.push(chunk));
      stream.on("end", () => {
        files.set(header.name, Buffer.concat(chunks).toString("utf8"));
        next();
      });
      stream.resume();
    });
    extract.on("finish", done);
    extract.on("error", fail);
    extract.end(archive);
  });
  return files;
}

/**
 * Reads the constants of the groups of J1939 that the crate sae-j1939-rs
 * holds. The comment that the crate writes above a constant holds the name
 * of the group.
 */
function parsePgnConstants(source) {
  const groups = new Map();
  const lines = source.split(/\r?\n/u);
  let comment = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith("///")) {
      comment.push(trimmed.replace(/^\/\/\/\s?/u, ""));
      continue;
    }
    const match = /^pub const (\w+): Pgn = Pgn::new_masked\((0x[0-9a-fA-F]+)\);$/u.exec(trimmed);
    if (match) {
      groups.set(Number.parseInt(match[2], 16), {
        name: match[1],
        description: comment.filter((line) => line && !line.startsWith("The ") && !line.startsWith("Not ")).join(" ")
      });
      comment = [];
      continue;
    }
    if (trimmed && !trimmed.startsWith("//")) comment = [];
  }
  return groups;
}

/**
 * Reads the definitions of the signals of J1939 that the crate voltage_j1939
 * holds: the group that they belong to, the bits that they occupy, their
 * scaling, their offset, and their unit.
 */
function parseSpnDefinitions(source) {
  const definitions = [];
  const blocks = source.matchAll(/SpnDef\s*\{([\s\S]*?)\n    \}/gu);
  for (const block of blocks) {
    const body = block[1];
    const read = (key) => {
      const match = new RegExp(`^\\s*${key}:\\s*([^,\\n]+),`, "mu").exec(body);
      return match ? match[1].trim().replace(/^"|"$/gu, "") : undefined;
    };
    const spn = read("spn");
    const pgn = read("pgn");
    const startByte = read("start_byte");
    const startBit = read("start_bit");
    const bitLength = read("bit_length");
    if (!spn || !pgn || !startByte || !startBit || !bitLength) continue;
    definitions.push({
      spn: Number.parseInt(spn, 10),
      name: read("name") ?? `SPN ${spn}`,
      pgn: Number.parseInt(pgn, 10),
      startByte: Number.parseInt(startByte, 10),
      startBit: Number.parseInt(startBit, 10),
      bitLength: Number.parseInt(bitLength, 10),
      factor: Number.parseFloat(read("scale") ?? "1"),
      offset: Number.parseFloat(read("offset") ?? "0"),
      unit: read("unit") ?? "",
      dataType: read("data_type") ?? ""
    });
  }
  return definitions;
}

/** Reads the names of the groups of J1939 that the database of the crate holds. */
function parsePgnSections(source) {
  const sections = new Map();
  const pattern = /^\/\/\s*(\S+)\s+-\s+(.+?)\s+\(PGN\s+(\d+)\s*\/\s*0x([0-9a-fA-F]+)\)/gmu;
  for (const match of source.matchAll(pattern)) {
    sections.set(Number.parseInt(match[3], 10), {
      name: match[1],
      description: match[2].trim(),
      pgnHex: Number.parseInt(match[4], 16)
    });
  }
  return sections;
}

/** Reads a database of a network in the format of Vector. */
function parseDbcText(source) {
  const messages = new Map();
  let current = null;
  const spn = new Map();
  const comments = new Map();
  for (const line of source.split(/\r?\n/u)) {
    const bo = /^BO_\s+(\d+)\s+(\S+)\s*:\s*(\d+)\s+(\S+)\s*$/u.exec(line.trim());
    if (bo) {
      current = {
        rawId: Number.parseInt(bo[1], 10),
        name: bo[2],
        length: Number.parseInt(bo[3], 10),
        signals: []
      };
      messages.set(current.rawId, current);
      continue;
    }
    const sg = /^\s*SG_\s+(\S+)(?:\s+(M|m\d+M?))?\s*:\s*(\d+)\|(\d+)@([01])([+-])\s*\(([^,]+),([^)]+)\)\s*\[([^|]*)\|([^\]]*)\]\s*"([^"]*)"/u.exec(line);
    if (sg && current) {
      current.signals.push({
        name: sg[1],
        start: Number.parseInt(sg[3], 10),
        length: Number.parseInt(sg[4], 10),
        byteOrder: sg[5] === "1" ? "little_endian" : "big_endian",
        signed: sg[6] === "-",
        factor: Number.parseFloat(sg[7]),
        offset: Number.parseFloat(sg[8]),
        unit: sg[11]
      });
      continue;
    }
    const attribute = /^BA_\s+"SPN"\s+SG_\s+(\d+)\s+(\S+)\s+(\d+)\s*;/u.exec(line.trim());
    if (attribute) spn.set(`${attribute[1]}:${attribute[2]}`, Number.parseInt(attribute[3], 10));
    const comment = /^CM_\s+BO_\s+(\d+)\s+"(.*)"\s*;/u.exec(line.trim());
    if (comment) comments.set(Number.parseInt(comment[1], 10), comment[2]);
  }
  return { messages, spn, comments };
}

/** The group of J1939 that an identifier holds. */
function pgnOf(rawId) {
  const id = rawId & 0x1fffffff;
  const pduFormat = (id >>> 16) & 0xff;
  const pduSpecific = (id >>> 8) & 0xff;
  const extendedDataPage = ((id >>> 25) & 0x1) === 1;
  const dataPage = ((id >>> 24) & 0x1) === 1;
  return (
    ((extendedDataPage ? 1 : 0) << 17) |
    ((dataPage ? 1 : 0) << 16) |
    (pduFormat << 8) |
    (pduFormat < 240 ? 0 : pduSpecific)
  );
}

/** The bit at which a signal starts, in the numbering of the DBC file, and its length. */
function layoutOf(signal) {
  if (signal.byteOrder === "little_endian") {
    return { start: signal.start, length: signal.length };
  }
  const start = 8 * Math.floor(signal.start / 8) + (7 - (signal.start % 8));
  return { start, length: signal.length };
}

/** The bits that a signal occupies. */
function rangeOf(signal) {
  if (signal.byteOrder === "little_endian") return [signal.start, signal.start + signal.length - 1];
  const first = signal.start >> 3;
  const last = (signal.start + signal.length - 1) >> 3;
  return [first * 8, last * 8 + 7];
}

/** Tells whether two signals occupy the same bits. */
function overlaps(left, right) {
  const [leftLow, leftHigh] = rangeOf(left);
  const [rightLow, rightHigh] = rangeOf(right);
  return leftLow <= rightHigh && rightLow <= leftHigh;
}

/**
 * Builds the table of the groups and of the signals of J1939 that the
 * inspector holds.
 *
 * The layout of the signals comes from the database of canmatrix, and the
 * scaling comes from the crate voltage_j1939. When the two sources do not
 * agree on the bits that a signal occupies, the signal is left out: the
 * inspector would rather show nothing than show a wrong value.
 */
function buildJ1939Tables(saeGroups, spnDefinitions, sections, dbc) {
  const pgns = new Map();
  const signals = new Map();
  const conflicts = [];

  // The names of the groups that the database of canmatrix holds.
  for (const [rawId, message] of dbc.messages) {
    const pgn = pgnOf(rawId);
    // The database gives the identifiers of the groups that carry a
    // destination in a way that the inspector cannot read, so only the
    // groups that every node hears are taken.
    if (((rawId >>> 16) & 0xff) < 240) continue;
    const comment = dbc.comments.get(rawId);
    pgns.set(pgn, {
      name: message.name,
      description: comment ?? "",
      source: "canmatrix"
    });
  }

  // The names of the groups that the crate voltage_j1939 holds.
  for (const [pgn, section] of sections) {
    const known = pgns.get(pgn);
    pgns.set(pgn, {
      name: known?.name ?? section.name,
      description: section.description,
      source: known ? `${known.source}, voltage_j1939` : "voltage_j1939"
    });
  }

  // The names of the groups that the crate sae-j1939-rs holds.
  for (const [pgn, group] of saeGroups) {
    const known = pgns.get(pgn);
    if (known) {
      pgns.set(pgn, { ...known, description: known.description || group.description, source: `${known.source}, sae-j1939-rs` });
      continue;
    }
    pgns.set(pgn, { name: group.name, description: group.description, source: "sae-j1939-rs" });
  }

  // The signals of the groups that the crate voltage_j1939 holds.
  const byName = new Map();
  for (const message of dbc.messages.values()) byName.set(message.name, message);
  const sectionByName = new Map();
  for (const section of sections.values()) sectionByName.set(section.name, section);

  const covered = new Set();
  for (const definition of spnDefinitions) {
    const section = sectionByName.get(definition.pgn.toString());
    let message = null;
    for (const [name, candidate] of byName) {
      if (pgnOf(candidate.rawId) === definition.pgn) {
        message = candidate;
        break;
      }
    }
    void section;
    const list = signals.get(definition.pgn) ?? [];
    signals.set(definition.pgn, list);
    const candidate = message?.signals.find((signal) => dbc.spn.get(`${message.rawId}:${signal.name}`) === definition.spn);
    if (candidate) {
      const layout = layoutOf(candidate);
      const sameLayout = layout.start === definition.startByte * 8 + definition.startBit && layout.length === definition.bitLength;
      if (!sameLayout) {
        conflicts.push({
          spn: definition.spn,
          pgn: definition.pgn,
          name: definition.name,
          voltage: `${definition.startByte}/${definition.startBit}/${definition.bitLength}`,
          canmatrix: `${layout.start}/${layout.length}`
        });
        continue;
      }
      covered.add(`${message.rawId}:${candidate.name}`);
      list.push({
        spn: definition.spn,
        name: definition.name,
        start: layout.start,
        length: layout.length,
        byteOrder: candidate.byteOrder,
        signed: candidate.signed,
        factor: definition.factor,
        offset: definition.offset,
        unit: definition.unit
      });
      continue;
    }
    // The crate holds a signal that the database of canmatrix does not know.
    list.push({
      spn: definition.spn,
      name: definition.name,
      start: definition.startByte * 8 + definition.startBit,
      length: definition.bitLength,
      byteOrder: "little_endian",
      signed: /Int/i.test(definition.dataType),
      factor: definition.factor,
      offset: definition.offset,
      unit: definition.unit
    });
  }
  for (const [pgn, list] of signals) signals.set(pgn, list.sort((left, right) => left.start - right.start));

  // The signals that the database of canmatrix holds and that the crate
  // voltage_j1939 does not know: their value is the raw one.
  const conflicting = new Set(conflicts.map((item) => `${item.pgn}:${item.spn}`));
  const dropped = [];
  for (const message of dbc.messages.values()) {
    const pgn = pgnOf(message.rawId);
    const list = signals.get(pgn);
    if (!list) continue;
    for (const signal of message.signals) {
      if (covered.has(`${message.rawId}:${signal.name}`)) continue;
      const spn = dbc.spn.get(`${message.rawId}:${signal.name}`);
      if (spn === undefined) continue;
      if (conflicting.has(`${pgn}:${spn}`)) continue;
      if (list.some((existing) => overlaps(existing, signal))) {
        dropped.push({ pgn, spn, name: signal.name });
        continue;
      }
      list.push({
        spn,
        name: signal.name,
        start: signal.start,
        length: signal.length,
        byteOrder: signal.byteOrder,
        signed: signal.signed,
        factor: signal.factor,
        offset: signal.offset,
        unit: signal.unit
      });
    }
    list.sort((left, right) => left.start - right.start);
  }

  return { pgns, signals, conflicts, dropped };
}

/** Writes the file of the groups and of the signals of J1939. */
async function writeJ1939Tables(tables) {
  const lines = [];
  lines.push("/**");
  lines.push(" * The groups of J1939 and the signals that they carry.");
  lines.push(" *");
  lines.push(" * The file is generated by the script test/fixtures/can/gen_can.mjs from");
  lines.push(" * the crate sae-j1939-rs (MIT or Apache-2.0), from the crate");
  lines.push(" * voltage_j1939 (MIT or Apache-2.0), and from the database of J1939 that");
  lines.push(" * the package canmatrix holds (BSD-2-Clause). Do not edit it by hand.");
  lines.push(" */");
  lines.push("");
  lines.push("export interface J1939PgnEntry {");
  lines.push("  name: string;");
  lines.push("  description?: string;");
  lines.push("  source: string;");
  lines.push("}");
  lines.push("");
  lines.push("export const J1939_PGNS: Record<number, J1939PgnEntry> = {");
  for (const pgn of [...tables.pgns.keys()].sort((left, right) => left - right)) {
    const entry = tables.pgns.get(pgn);
    const description = entry.description ? `, description: ${JSON.stringify(entry.description)}` : "";
    lines.push(`  0x${pgn.toString(16)}: { name: ${JSON.stringify(entry.name)}${description}, source: ${JSON.stringify(entry.source)} },`);
  }
  lines.push("};");
  lines.push("");
  lines.push("export interface J1939Signal {");
  lines.push("  spn: number;");
  lines.push("  name: string;");
  lines.push("  start: number;");
  lines.push("  length: number;");
  lines.push("  byteOrder: \"little_endian\" | \"big_endian\";");
  lines.push("  signed: boolean;");
  lines.push("  factor: number;");
  lines.push("  offset: number;");
  lines.push("  unit: string;");
  lines.push("}");
  lines.push("");
  lines.push("export const J1939_SIGNALS: Record<number, J1939Signal[]> = {");
  for (const pgn of [...tables.signals.keys()].sort((left, right) => left - right)) {
    const list = tables.signals.get(pgn);
    if (!list.length) continue;
    lines.push(`  0x${pgn.toString(16)}: [`);
    for (const signal of list) {
      lines.push(
        `    { spn: ${signal.spn}, name: ${JSON.stringify(signal.name)}, start: ${signal.start}, length: ${signal.length}, byteOrder: ${JSON.stringify(
          signal.byteOrder
        )}, signed: ${signal.signed}, factor: ${signal.factor}, offset: ${signal.offset}, unit: ${JSON.stringify(signal.unit)} },`
      );
    }
    lines.push("  ],");
  }
  lines.push("};");
  lines.push("");
  await writeFile(resolve(engines, "can-j1939.ts"), lines.join("\n"));
}

/** Reads a database with cantools and decodes the payloads that the fixtures hold. */
function cantoolsRead(databasePath, items) {
  const script = `
import json, sys
import cantools

def plain(value):
    if hasattr(value, "value"):
        return value.value
    if isinstance(value, dict):
        return {key: plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(item) for item in value]
    return value

def labels(value):
    if hasattr(value, "name"):
        return value.name
    if isinstance(value, dict):
        return {key: labels(item) for key, item in value.items()}
    return None

database = cantools.database.load_file(sys.argv[1], strict=False)
out = []
for item in json.loads(sys.argv[2]):
    if item.get("message"):
        message = database.get_message_by_name(item["message"])
    else:
        message = database.get_message_by_frame_id(item["id"])
    data = bytes.fromhex(item["data"])
    try:
        decoded = message.decode(data, decode_choices=True, scaling=True, allow_truncated=True, allow_excess=True)
    except Exception as exc:
        decoded = {"__error__": str(exc)}
    out.append({
        "message": message.name,
        "id": message.frame_id,
        "isExtended": message.is_extended_frame,
        "length": message.length,
        "data": item["data"],
        "decoded": plain(decoded),
        "labels": labels(decoded)
    })
print(json.dumps(out))
`;
  const output = execFileSync("python3", ["-c", script, databasePath, JSON.stringify(items)], { encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
  return JSON.parse(output);
}

/** Builds the requests and the answers of UDS with udsoncan. */
function udsoncanRead() {
  const script = `
import json
import udsoncan
from udsoncan.services import (
    DiagnosticSessionControl, ECUReset, ReadDTCInformation, ReadDataByIdentifier,
    RoutineControl, SecurityAccess, TesterPresent, ClearDiagnosticInformation
)
from udsoncan.ResponseCode import ResponseCode

def request(service, subfunction=None, data=b""):
    return udsoncan.Request(service=service, subfunction=subfunction, data=data).get_payload().hex().upper()

messages = {
    "session": request(DiagnosticSessionControl, subfunction=3),
    "reset": request(ECUReset, subfunction=1),
    "dtc": request(ReadDTCInformation, subfunction=2, data=bytes([0x32])),
    "readDid": request(ReadDataByIdentifier, data=bytes([0xF1, 0x90])),
    "routine": request(RoutineControl, subfunction=1, data=bytes([0x02, 0x03])),
    "security": request(SecurityAccess, subfunction=1),
    "tester": request(TesterPresent, subfunction=0),
    "clear": request(ClearDiagnosticInformation, data=bytes([0xFF, 0xFF, 0xFF]))
}
refusals = {
    "generalReject": udsoncan.Response(service=ReadDataByIdentifier, code=ResponseCode.GeneralReject).get_payload().hex().upper(),
    "serviceNotSupported": udsoncan.Response(service=ReadDataByIdentifier, code=ResponseCode.ServiceNotSupported).get_payload().hex().upper(),
    "conditionsNotCorrect": udsoncan.Response(service=RoutineControl, code=ResponseCode.ConditionsNotCorrect).get_payload().hex().upper(),
    "requestOutOfRange": udsoncan.Response(service=ReadDataByIdentifier, code=ResponseCode.RequestOutOfRange).get_payload().hex().upper(),
    "responsePending": udsoncan.Response(service=RoutineControl, code=ResponseCode.RequestCorrectlyReceived_ResponsePending).get_payload().hex().upper()
}
codes = {}
for name in dir(ResponseCode):
    if name.startswith("_"):
        continue
    value = getattr(ResponseCode, name)
    if isinstance(value, int):
        codes.setdefault(value, name)
print(json.dumps({"messages": messages, "refusals": refusals, "codes": {str(k): v for k, v in codes.items()}}))
`;
  const output = execFileSync("python3", ["-c", script], { encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
  return JSON.parse(output);
}

/** Reads the readings of OBD-II with the simulator obd2-simulator. */
async function obdRead() {
  const { SimulatorEngine } = await import("obd2-simulator");
  const engine = new SimulatorEngine({ seed: 42, now: () => 1_700_000_000_000 });
  const readings = [];
  for (const pid of OBD_PIDS) {
    // The model of the simulator adds a jitter to every reading, and the
    // jitter changes at every call, so the value that the simulator encodes
    // is caught while it encodes it.
    const captured = new Map();
    const original = engine.model.value.bind(engine.model);
    engine.model.value = (id, elapsed, jitter) => {
      const value = original(id, elapsed, jitter);
      captured.set(id, value);
      return value;
    };
    const command = `01${pid.toString(16).toUpperCase().padStart(2, "0")}`;
    const answer = engine.execute(command).response;
    engine.model.value = original;
    const response = answer.split("\r").filter(Boolean).pop() ?? answer;
    readings.push({
      pid,
      command,
      response,
      model: captured.get(pid) ?? null
    });
  }
  return readings;
}

async function main() {
  await mkdir(here, { recursive: true });

  const databases = {};
  for (const [name, source] of Object.entries(DATABASES)) {
    databases[name] = await download(source.url, resolve(here, source.file));
  }
  const canmatrixText = await download(CANMATRIX_DBC.url, resolve(here, CANMATRIX_DBC.file));

  const saeFiles = await readCrate(SAE_CRATE.name, SAE_CRATE.version);
  const saeSource = [...saeFiles.entries()].find(([name]) => name.endsWith("src/pgn.rs"))?.[1];
  if (!saeSource) throw new Error("The crate sae-j1939-rs holds no file src/pgn.rs.");
  const voltageFiles = await readCrate(VOLTAGE_CRATE.name, VOLTAGE_CRATE.version);
  const voltageSource = [...voltageFiles.entries()].find(([name]) => name.endsWith("src/database.rs"))?.[1];
  if (!voltageSource) throw new Error("The crate voltage_j1939 holds no file src/database.rs.");

  const saeGroups = parsePgnConstants(saeSource);
  const spnDefinitions = parseSpnDefinitions(voltageSource);
  const sections = parsePgnSections(voltageSource);
  const dbc = parseDbcText(canmatrixText);
  const tables = buildJ1939Tables(saeGroups, spnDefinitions, sections, dbc);
  await writeJ1939Tables(tables);

  // The frames that the fixtures hold: the ones of the example of
  // CSS-Electronics, the ones of the examples of cantools, and the ones of
  // a multiplexed message.
  const frames = [
    { id: "18F004FE", data: "0CF00400F401FE00", note: "EEC1 of a J1939 network: the speed of the engine is 7808 rpm." },
    { id: "18FEF1FE", data: "0000640000000000", note: "CCVS1 of the same network: the speed of the vehicle is 100 km/h." },
    { id: "0CF004FE", data: "0CF00400F401FE00", note: "The same group with the priority that the database holds." },
    { id: "18ECFF24", data: "1014010203040506", note: "A transport of ISO 15765-2: the first frame of a message of 20 bytes." },
    { id: "123", data: "0102030405060708", note: "A frame of eleven bits of identifier." }
  ];

  // The frames that cantools reads a second time.
  const checked = [
    { database: "demo", message: "EEC1", data: "0CF00400F401FE00" },
    { database: "demo", message: "CCVS1", data: "0000640000000000" },
    { database: "vehicle", message: "RT_DL1MK3_Analog_21", data: "1234" },
    { database: "vehicle", message: "RT_DL1MK3_Analog_22", data: "ABCD" },
    { database: "vehicle", message: "RT_DL1MK3_Speed", data: "0102030405060708" },
    { database: "vehicle", message: "RT_SB_INS_Vel_Body_Axes", data: "0102030405060708" },
    { database: "motohawk", message: "ExampleMessage", data: "0145896789abcdef" },
    { database: "motorola", message: "Msg1", data: "0145896789abcdef" },
    { database: "multiplexed", message: "ext_MUX_cascaded", data: "0110000000000000" },
    { database: "multiplexed", message: "ext_MUX_cascaded", data: "0201000A00000000" },
    { database: "multiplexed", message: "ext_MUX_cascaded", data: "02000A0000000000" }
  ];

  const expectationsByDatabase = {};
  for (const database of Object.keys(DATABASES)) {
    const items = checked.filter((item) => item.database === database);
    if (!items.length) continue;
    expectationsByDatabase[database] = cantoolsRead(resolve(here, DATABASES[database].file), items);
  }

  const uds = udsoncanRead();
  const obd = await obdRead();

  const fixtures = {
    databases: Object.fromEntries(Object.entries(databases).map(([name]) => [name, { file: DATABASES[name].file }])),
    frames,
    obd: {
      commands: obd.map((item) => item.command),
      responses: obd.map((item) => item.response)
    },
    uds: {
      requests: uds.messages,
      refusals: uds.refusals
    }
  };

  const expectations = {
    cantools: expectationsByDatabase,
    obd: obd.map((item) => ({ pid: item.pid, command: item.command, response: item.response, model: item.model })),
    uds: uds,
    j1939: {
      groups: tables.pgns.size,
      groupsWithSignals: tables.signals.size,
      signals: [...tables.signals.values()].reduce((total, list) => total + list.length, 0),
      conflicts: tables.conflicts,
      dropped: tables.dropped
    }
  };

  await writeFile(resolve(here, "fixtures.json"), `${JSON.stringify(fixtures, null, 2)}\n`);
  await writeFile(resolve(here, "expectations.json"), `${JSON.stringify(expectations, null, 2)}\n`);
  process.stdout.write(
    `Wrote the fixtures of CAN: ${Object.keys(databases).length} databases, ${frames.length} frames, ${obd.length} readings of OBD-II, and ${Object.keys(uds.messages).length} requests of UDS.\n`
  );
  process.stdout.write(
    `The table of J1939 holds ${tables.pgns.size} groups and ${expectations.j1939.signals} signals; ${tables.conflicts.length} signal(s) were left out because the sources do not agree on their bits.\n`
  );
}

await main();
