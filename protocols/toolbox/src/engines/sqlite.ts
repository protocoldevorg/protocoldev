/**
 * Inspector of the files of SQLite and of the log of the write-ahead.
 *
 * A database of SQLite is a file of pages, and every page holds a small tree
 * whose cells carry the rows. The browsers of databases show the tables and
 * the queries; the tools of the system show the pages, the cells, and the
 * checksums of the log of the write-ahead. This inspector sits between the
 * two: it reads the header of the database, walks the pages of the trees, and
 * decodes the rows that they carry, and it reads the frames of the log with
 * their salts and their checksums.
 *
 * The reader follows the file format of SQLite, and it reads the numbers of
 * the format in the order of the specification: the header of a hundred
 * bytes, the header of a page of a tree, the cells, the records, and the log
 * of the write-ahead with its rolling checksum.
 */

import { parseBinaryInput } from "./bytes";
import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

export type SqliteMode = "database" | "wal";

export interface SqliteInput {
  mode: SqliteMode;
  /** The bytes of the file, in Base64 or in hexadecimal. */
  payload: string;
}

// ---------------------------------------------------------------------------
// The header of the database
// ---------------------------------------------------------------------------

export interface SqliteHeader {
  magic: string;
  pageSize: number;
  writeVersion: number;
  readVersion: number;
  reservedSpace: number;
  maxPayloadFraction: number;
  minPayloadFraction: number;
  leafPayloadFraction: number;
  changeCounter: number;
  pageCount: number;
  firstFreelistPage: number;
  freelistPages: number;
  schemaCookie: number;
  schemaFormat: number;
  cacheSize: number;
  largestRootPage: number;
  textEncoding: string;
  userVersion: number;
  incrementalVacuum: boolean;
  applicationId: number;
  versionValidFor: number;
  sqliteVersion: number;
}

// The number of the encoding of the header is the index of the list.
const ENCODINGS = ["", "UTF-8", "UTF-16le", "UTF-16be"];

/** Reads the header of a hundred bytes of a database of SQLite. */
export function parseSqliteHeader(bytes: Uint8Array): SqliteHeader {
  if (bytes.length < 100) {
    throw new InspectionError(`The file holds ${bytes.length} bytes: the header of a database of SQLite needs 100.`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = new TextDecoder().decode(bytes.slice(0, 16));
  if (!magic.startsWith("SQLite format 3")) {
    throw new InspectionError(`The file does not hold a database of SQLite: it starts with "${magic.replace(/\0.*$/u, "")}".`);
  }
  const rawPageSize = view.getUint16(16);
  const pageSize = rawPageSize === 1 ? 65536 : rawPageSize;
  const encoding = view.getUint32(56);
  return {
    magic: magic.replace(/\0+$/u, ""),
    pageSize,
    writeVersion: bytes[18],
    readVersion: bytes[19],
    reservedSpace: bytes[20],
    maxPayloadFraction: bytes[21],
    minPayloadFraction: bytes[22],
    leafPayloadFraction: bytes[23],
    changeCounter: view.getUint32(24),
    pageCount: view.getUint32(28),
    firstFreelistPage: view.getUint32(32),
    freelistPages: view.getUint32(36),
    schemaCookie: view.getUint32(40),
    schemaFormat: view.getUint32(44),
    cacheSize: view.getUint32(48),
    largestRootPage: view.getUint32(52),
    textEncoding: ENCODINGS[encoding] ?? `unknown (${encoding})`,
    userVersion: view.getUint32(60),
    incrementalVacuum: view.getUint32(64) !== 0,
    applicationId: view.getUint32(68),
    versionValidFor: view.getUint32(92),
    sqliteVersion: view.getUint32(96)
  };
}

// ---------------------------------------------------------------------------
// The numbers of the format
// ---------------------------------------------------------------------------

/** Reads a variable-length integer of SQLite. */
export function readVarint(bytes: Uint8Array, offset: number): { value: number; size: number; big: boolean } {
  let value = 0;
  for (let index = 0; index < 8; index += 1) {
    const byte = bytes[offset + index];
    if (byte === undefined) throw new InspectionError("The number ends before the end of the page.");
    value = value * 128 + (byte & 0x7f);
    if ((byte & 0x80) === 0) return { value, size: index + 1, big: false };
  }
  const byte = bytes[offset + 8];
  if (byte === undefined) throw new InspectionError("The number ends before the end of the page.");
  const rest = byte & 0x7f;
  return { value: value * 256 + rest, size: 9, big: true };
}

/** The types of the pages of a tree. */
export const PAGE_TYPES: Record<number, string> = {
  2: "index interior",
  5: "table interior",
  10: "index leaf",
  13: "table leaf"
};

// ---------------------------------------------------------------------------
// The records
// ---------------------------------------------------------------------------

/** The serial types of the values of a record. */
export const SERIAL_TYPES: Record<number, string> = {
  0: "NULL",
  1: "an integer of 8 bits",
  2: "an integer of 16 bits",
  3: "an integer of 24 bits",
  4: "an integer of 32 bits",
  5: "an integer of 48 bits",
  6: "an integer of 64 bits",
  7: "a float of 64 bits",
  8: "the integer 0",
  9: "the integer 1"
};

function readSigned(bytes: Uint8Array, offset: number, size: number): number {
  let value = 0;
  for (let index = 0; index < size; index += 1) value = value * 256 + bytes[offset + index];
  const sign = 1 << (size * 8 - 1);
  return value >= sign ? value - (1 << (size * 8)) : value;
}

/** The values of a record of a table. */
export interface SqliteRecord {
  serialTypes: number[];
  values: Array<string | number | null>;
}

/** Reads the record of a cell. */
export function parseRecord(payload: Uint8Array): SqliteRecord {
  const header = readVarint(payload, 0);
  const headerSize = header.value;
  const serialTypes: number[] = [];
  let offset = header.size;
  while (offset < headerSize) {
    const type = readVarint(payload, offset);
    serialTypes.push(type.value);
    offset += type.size;
  }
  const values: Array<string | number | null> = [];
  let position = headerSize;
  for (const type of serialTypes) {
    if (type === 0) {
      values.push(null);
    } else if (type >= 1 && type <= 6) {
      const size = [0, 1, 2, 3, 4, 6, 8][type];
      const value = readSigned(payload, position, size);
      // The integers of 48 and of 64 bits do not always fit in a double.
      values.push(size >= 6 ? String(value) : value);
      position += size;
    } else if (type === 7) {
      const view = new DataView(payload.buffer, payload.byteOffset + position, 8);
      values.push(view.getFloat64(0));
      position += 8;
    } else if (type === 8) {
      values.push(0);
    } else if (type === 9) {
      values.push(1);
    } else if (type >= 12 && type % 2 === 0) {
      const size = (type - 12) / 2;
      values.push(`a blob of ${size} bytes`);
      position += size;
    } else if (type >= 13 && type % 2 === 1) {
      const size = (type - 13) / 2;
      values.push(new TextDecoder().decode(payload.slice(position, position + size)));
      position += size;
    } else {
      throw new InspectionError(`The serial type ${type} is not one of the format of SQLite.`);
    }
  }
  return { serialTypes, values };
}

// ---------------------------------------------------------------------------
// The pages of a tree
// ---------------------------------------------------------------------------

export interface SqliteCell {
  index: number;
  offset: number;
  /** The kind of the cell. */
  kind: string;
  /** The number of the row, for the cells of a table. */
  rowid?: number;
  /** The page of the left child, for the cells of an interior page. */
  leftChild?: number;
  /** The size of the payload of the cell. */
  payloadSize?: number;
  /** The number of the bytes of the payload that the cell holds. */
  localPayload?: number;
  /** The page of the overflow, when the payload does not fit in the cell. */
  overflowPage?: number;
  /** The values of the record of the cell. */
  values?: Array<string | number | null>;
  /** The serial types of the record of the cell. */
  serialTypes?: number[];
}

export interface SqlitePage {
  number: number;
  type: string;
  firstFreeblock: number;
  cells: number;
  contentArea: number;
  fragments: number;
  rightMost?: number;
  cellPointers: number[];
  cellList: SqliteCell[];
}

/** The number of the bytes of the payload that a cell of a table holds. */
export function localPayloadSize(payloadSize: number, usableSize: number, index: boolean): number {
  const maxLocal = index ? Math.floor(((usableSize - 12) * 64) / 255) - 23 : usableSize - 35;
  const minLocal = Math.floor(((usableSize - 12) * 32) / 255) - 23;
  if (payloadSize <= maxLocal) return payloadSize;
  const surplus = minLocal + ((payloadSize - minLocal) % (usableSize - 4));
  if (surplus <= maxLocal) return surplus;
  return minLocal;
}

/** Reads the page of a tree of a database of SQLite. */
export function parseBtreePage(bytes: Uint8Array, pageNumber: number, pageSize: number, reservedSpace: number): SqlitePage {
  const offset = (pageNumber - 1) * pageSize;
  const headerOffset = pageNumber === 1 ? 100 : 0;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const type = bytes[offset + headerOffset];
  const name = PAGE_TYPES[type];
  if (!name) {
    throw new InspectionError(`The page ${pageNumber} holds the type ${type}: it is not a page of a tree.`);
  }
  const usableSize = pageSize - reservedSpace;
  const page: SqlitePage = {
    number: pageNumber,
    type: name,
    firstFreeblock: view.getUint16(offset + headerOffset + 1),
    cells: view.getUint16(offset + headerOffset + 3),
    contentArea: view.getUint16(offset + headerOffset + 5),
    fragments: bytes[offset + headerOffset + 7],
    cellPointers: [],
    cellList: []
  };
  if (type === 2 || type === 5) page.rightMost = view.getUint32(offset + headerOffset + 8);
  const pointerArray = offset + headerOffset + (type === 2 || type === 5 ? 12 : 8);
  for (let index = 0; index < page.cells; index += 1) {
    const pointer = view.getUint16(pointerArray + index * 2);
    page.cellPointers.push(pointer);
    if (pointer < headerOffset || pointer >= pageSize) {
      throw new InspectionError(`The cell ${index} of the page ${pageNumber} points outside the page.`);
    }
    const cell: SqliteCell = { index, offset: pointer, kind: name };
    let cursor = offset + pointer;
    if (type === 5) {
      cell.leftChild = view.getUint32(cursor);
      const rowid = readVarint(bytes, cursor + 4);
      cell.rowid = rowid.value;
      cell.kind = "the key of an interior cell of a table";
      page.cellList.push(cell);
      continue;
    }
    if (type === 2) {
      cell.leftChild = view.getUint32(cursor);
      cursor += 4;
    }
    const size = readVarint(bytes, cursor);
    cell.payloadSize = size.value;
    cursor += size.size;
    if (type === 13) {
      const rowid = readVarint(bytes, cursor);
      cell.rowid = rowid.value;
      cursor += rowid.size;
    }
    const local = localPayloadSize(size.value, usableSize, type === 2 || type === 10);
    cell.localPayload = local;
    if (local < size.value) {
      const overflow = view.getUint32(cursor + local);
      cell.overflowPage = overflow;
      cell.kind = type === 13 ? "a row whose payload overflows" : "an entry whose payload overflows";
    } else if (type === 13) {
      cell.kind = "a row";
    } else {
      cell.kind = type === 10 ? "an entry of an index" : "an entry of an interior index";
    }
    if (cell.localPayload && cell.localPayload > 0) {
      try {
        // The cursor already points inside the file.
        const record = parseRecord(bytes.slice(cursor, cursor + cell.localPayload));
        cell.values = record.values;
        cell.serialTypes = record.serialTypes;
      } catch {
        // A record that does not fit in the local payload cannot be read here.
      }
    }
    page.cellList.push(cell);
  }
  return page;
}

// ---------------------------------------------------------------------------
// The log of the write-ahead
// ---------------------------------------------------------------------------

export interface SqliteWalFrame {
  index: number;
  pageNumber: number;
  /** The number of the pages of the transaction, or zero when it is not a commit. */
  commit: number;
  salt1: number;
  salt2: number;
  checksum1: number;
  checksum2: number;
  /** The checksum that the engine computes over the frame. */
  computed1: number;
  computed2: number;
  /** The salts of the frame match the salts of the header of the log. */
  saltsMatch: boolean;
  /** The checksum of the frame is correct. */
  checksumValid: boolean;
}

export interface SqliteWal {
  magic: number;
  version: number;
  pageSize: number;
  checkpoint: number;
  salt1: number;
  salt2: number;
  checksum1: number;
  checksum2: number;
  computed1: number;
  computed2: number;
  checksumValid: boolean;
  bigEndian: boolean;
  frames: SqliteWalFrame[];
}

/** The rolling checksum of the log of the write-ahead. */
export function walChecksum(
  bytes: Uint8Array,
  start: number,
  length: number,
  s0: number,
  s1: number,
  bigEndian: boolean
): { s0: number; s1: number } {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let offset = start; offset < start + length; offset += 8) {
    const x = bigEndian ? view.getUint32(offset) : view.getUint32(offset, true);
    const y = bigEndian ? view.getUint32(offset + 4) : view.getUint32(offset + 4, true);
    s0 = (s0 + x + s1) >>> 0;
    s1 = (s1 + y + s0) >>> 0;
  }
  return { s0, s1 };
}

/** Reads the log of the write-ahead. */
export function parseSqliteWal(bytes: Uint8Array): SqliteWal {
  if (bytes.length < 32) {
    throw new InspectionError(`The log holds ${bytes.length} bytes: the header of the log needs 32.`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = view.getUint32(0);
  const bigEndian = magic === 0x377f0683;
  if (magic !== 0x377f0682 && magic !== 0x377f0683) {
    throw new InspectionError(`The log does not start with the magic of SQLite: it holds 0x${magic.toString(16).padStart(8, "0")}.`);
  }
  const pageSize = view.getUint32(8);
  const header = walChecksum(bytes, 0, 24, 0, 0, bigEndian);
  const wal: SqliteWal = {
    magic,
    version: view.getUint32(4),
    pageSize,
    checkpoint: view.getUint32(12),
    salt1: view.getUint32(16),
    salt2: view.getUint32(20),
    checksum1: view.getUint32(24),
    checksum2: view.getUint32(28),
    computed1: header.s0,
    computed2: header.s1,
    checksumValid: header.s0 === view.getUint32(24) && header.s1 === view.getUint32(28),
    bigEndian,
    frames: []
  };
  let offset = 32;
  let s0 = header.s0;
  let s1 = header.s1;
  let index = 0;
  while (offset + 24 + pageSize <= bytes.length) {
    const frame: SqliteWalFrame = {
      index,
      pageNumber: view.getUint32(offset),
      commit: view.getUint32(offset + 4),
      salt1: view.getUint32(offset + 8),
      salt2: view.getUint32(offset + 12),
      checksum1: view.getUint32(offset + 16),
      checksum2: view.getUint32(offset + 20),
      computed1: 0,
      computed2: 0,
      saltsMatch: false,
      checksumValid: false
    };
    // The checksum of a frame covers its first eight bytes and the page.
    const computed = walChecksum(bytes, offset, 8, s0, s1, bigEndian);
    const page = walChecksum(bytes, offset + 24, pageSize, computed.s0, computed.s1, bigEndian);
    frame.computed1 = page.s0;
    frame.computed2 = page.s1;
    frame.saltsMatch = frame.salt1 === wal.salt1 && frame.salt2 === wal.salt2;
    frame.checksumValid = page.s0 === frame.checksum1 && page.s1 === frame.checksum2;
    s0 = page.s0;
    s1 = page.s1;
    wal.frames.push(frame);
    offset += 24 + pageSize;
    index += 1;
  }
  return wal;
}

// ---------------------------------------------------------------------------
// The inspector
// ---------------------------------------------------------------------------

function readSchema(bytes: Uint8Array, header: SqliteHeader): Array<{ type: string; name: string; table: string; rootPage: number; sql?: string }> {
  const page = parseBtreePage(bytes, 1, header.pageSize, header.reservedSpace);
  const schema: Array<{ type: string; name: string; table: string; rootPage: number; sql?: string }> = [];
  for (const cell of page.cellList) {
    if (!cell.values || cell.values.length < 5) continue;
    schema.push({
      type: String(cell.values[0]),
      name: String(cell.values[1]),
      table: String(cell.values[2]),
      rootPage: Number(cell.values[3]),
      sql: cell.values[4] ? String(cell.values[4]) : undefined
    });
  }
  return schema;
}

function inspectDatabase(bytes: Uint8Array, findings: Finding[]): Record<string, unknown> {
  const header = parseSqliteHeader(bytes);
  findings.push(
    finding(
      "info",
      "The header of the database",
      `The page size is ${header.pageSize} bytes, the file holds ${header.pageCount} pages, and the text is in ${header.textEncoding}.`
    )
  );
  if (header.pageSize < 512 || (header.pageSize & (header.pageSize - 1)) !== 0) {
    findings.push(
      finding(
        "error",
        "The size of the pages is not a power of two",
        `The header holds ${header.pageSize}: SQLite uses a power of two between 512 and 65536.`
      )
    );
  }
  const pages = Math.floor(bytes.length / header.pageSize);
  if (pages !== header.pageCount) {
    findings.push(
      finding(
        "warning",
        "The number of the pages of the header does not match the file",
        `The header announces ${header.pageCount} pages, and the file holds ${pages} complete pages.`
      )
    );
  }
  if (header.writeVersion === 2 || header.readVersion === 2) {
    findings.push(
      finding(
        "info",
        "The database uses the log of the write-ahead",
        "The header holds the version 2: the transactions are written in a log before the pages."
      )
    );
  }
  if (header.reservedSpace) {
    findings.push(
      finding(
        "info",
        "The pages keep a reserved space",
        `The last ${header.reservedSpace} bytes of every page are reserved for the extensions.`
      )
    );
  }
  if (header.textEncoding !== "UTF-8") {
    findings.push(
      finding(
        "warning",
        "The text of the database is not in UTF-8",
        `The header holds the encoding ${header.textEncoding}.`
      )
    );
  }
  if (header.schemaFormat < 1 || header.schemaFormat > 4) {
    findings.push(
      finding(
        "warning",
        "The format of the schema is unknown",
        `The header holds the number ${header.schemaFormat}: SQLite uses the numbers 1 to 4.`
      )
    );
  }

  const schema = readSchema(bytes, header);
  const pagesInfo: SqlitePage[] = [];
  for (let number = 1; number <= Math.min(header.pageCount, pages); number += 1) {
    const offset = (number - 1) * header.pageSize;
    const type = bytes[offset + (number === 1 ? 100 : 0)];
    if (!PAGE_TYPES[type]) continue;
    try {
      pagesInfo.push(parseBtreePage(bytes, number, header.pageSize, header.reservedSpace));
    } catch (error) {
      findings.push(
        finding(
          "error",
          `The page ${number} cannot be read`,
          error instanceof Error ? error.message : String(error)
        )
      );
    }
  }
  const overflows = pagesInfo.filter((page) => page.cellList.some((cell) => cell.overflowPage));
  if (overflows.length) {
    const cells = overflows.reduce((total, page) => total + page.cellList.filter((cell) => cell.overflowPage).length, 0);
    findings.push(
      finding(
        "info",
        "Some rows overflow on the pages that follow",
        `${cells} cells carry a payload that continues on the pages of the overflow.`
      )
    );
  }
  const tables = schema.filter((item) => item.type === "table");
  const indexes = schema.filter((item) => item.type === "index");
  findings.push(
    finding(
      "info",
      "The schema of the database",
      `${tables.length} tables and ${indexes.length} indexes: ${schema
        .map((item) => `${item.name} (page ${item.rootPage})`)
        .join(", ")}.`
    )
  );
  return {
    header,
    schema,
    pages: pagesInfo.map((page) => ({
      number: page.number,
      type: page.type,
      cells: page.cells,
      contentArea: page.contentArea,
      firstFreeblock: page.firstFreeblock,
      fragments: page.fragments,
      rightMost: page.rightMost,
      cellList: page.cellList.map((cell) => ({
        index: cell.index,
        offset: cell.offset,
        kind: cell.kind,
        rowid: cell.rowid,
        leftChild: cell.leftChild,
        payloadSize: cell.payloadSize,
        localPayload: cell.localPayload,
        overflowPage: cell.overflowPage,
        serialTypes: cell.serialTypes,
        values: cell.values
      }))
    }))
  };
}

export function inspectSqlite(input: SqliteInput): InspectionResult {
  const mode: SqliteMode = input.mode ?? "database";
  const findings: Finding[] = [];
  const parsed = parseBinaryInput(input.payload ?? "");
  const bytes = parsed.bytes;

  if (mode === "wal") {
    const wal = parseSqliteWal(bytes);
    findings.push(
      finding(
        "info",
        "The header of the log of the write-ahead",
        `The log holds the version ${wal.version}, the size of the pages is ${wal.pageSize}, and the checkpoint is ${wal.checkpoint}.`
      )
    );
    if (!wal.checksumValid) {
      findings.push(
        finding(
          "error",
          "The checksum of the header of the log is not correct",
          `The log holds 0x${wal.checksum1.toString(16)} and 0x${wal.checksum2.toString(16)}, and the engine computes 0x${wal.computed1.toString(
            16
          )} and 0x${wal.computed2.toString(16)}.`
        )
      );
    }
    const invalid = wal.frames.filter((frame) => !frame.checksumValid);
    const foreign = wal.frames.filter((frame) => !frame.saltsMatch);
    if (foreign.length) {
      findings.push(
        finding(
          "warning",
          "Some frames carry other salts",
          `${foreign.length} frames of ${wal.frames.length} hold salts that are not the salts of the header: they belong to another log.`
        )
      );
    }
    if (invalid.length) {
      findings.push(
        finding(
          "error",
          "The checksum of some frames is not correct",
          `${invalid.length} frames of ${wal.frames.length} fail the rolling checksum of the log.`
        )
      );
    }
    // The commit holds the size of the database in pages after the commit:
    // the frames that carry zero are in the middle of a transaction.
    const commits = wal.frames.filter((frame) => frame.commit > 0);
    findings.push(
      finding(
        "info",
        "The frames of the log",
        `The log holds ${wal.frames.length} frames, and ${commits.length} of them close a transaction.`
      )
    );
    return {
      summary: {
        mode,
        pages: wal.frames.length,
        pageSize: wal.pageSize,
        transactions: commits.length,
        validFrames: wal.frames.length - invalid.length
      },
      findings,
      data: {
        wal: {
          magic: `0x${wal.magic.toString(16)}`,
          version: wal.version,
          pageSize: wal.pageSize,
          checkpoint: wal.checkpoint,
          salt1: wal.salt1,
          salt2: wal.salt2,
          checksum1: wal.checksum1,
          checksum2: wal.checksum2,
          checksumValid: wal.checksumValid,
          frames: wal.frames
        }
      }
    };
  }

  const data = inspectDatabase(bytes, findings);
  const header = data.header as SqliteHeader;
  return {
    summary: {
      mode,
      pageSize: header.pageSize,
      pages: header.pageCount,
      tables: (data.schema as unknown[]).filter((item) => (item as { type: string }).type === "table").length,
      indexes: (data.schema as unknown[]).filter((item) => (item as { type: string }).type === "index").length,
      encoding: header.textEncoding
    },
    findings,
    data
  };
}
