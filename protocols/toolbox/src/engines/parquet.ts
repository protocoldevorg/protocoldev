/**
 * Inspector for Apache Parquet files.
 *
 * The engine reads the footer of a Parquet file, decodes the Thrift compact
 * protocol of the `FileMetaData` structure, and presents the schema, the row
 * groups, the column chunks with their encodings and statistics, and the key
 * value metadata of the file.
 *
 * The file never leaves the browser: the input is the Base64 encoding of the
 * bytes that the user selected.
 */

import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

const MAX_INPUT = 64 * 1024 * 1024;
const MAGIC = "PAR1";

export interface ParquetInput {
  /** The Parquet file as Base64, or the raw footer as hexadecimal or Base64. */
  file: string;
}

type ThriftValue = boolean | number | string | bigint | Uint8Array | ThriftValue[] | { [key: string]: ThriftValue };

const TYPES: Record<number, string> = {
  0: "BOOLEAN",
  1: "INT32",
  2: "INT64",
  3: "INT96",
  4: "FLOAT",
  5: "DOUBLE",
  6: "BYTE_ARRAY",
  7: "FIXED_LEN_BYTE_ARRAY"
};

const REPETITIONS: Record<number, string> = { 0: "required", 1: "optional", 2: "repeated" };

const CONVERTED_TYPES: Record<number, string> = {
  0: "UTF8",
  1: "MAP",
  2: "MAP_KEY_VALUE",
  3: "LIST",
  4: "ENUM",
  5: "DECIMAL",
  6: "DATE",
  7: "TIME_MILLIS",
  8: "TIME_MICROS",
  9: "TIMESTAMP_MILLIS",
  10: "TIMESTAMP_MICROS",
  11: "UINT_8",
  12: "UINT_16",
  13: "UINT_32",
  14: "UINT_64",
  15: "INT_8",
  16: "INT_16",
  17: "INT_32",
  18: "INT_64",
  19: "JSON",
  20: "BSON",
  21: "INTERVAL"
};

const ENCODINGS: Record<number, string> = {
  0: "PLAIN",
  2: "PLAIN_DICTIONARY",
  3: "RLE",
  4: "BIT_PACKED",
  5: "DELTA_BINARY_PACKED",
  6: "DELTA_LENGTH_BYTE_ARRAY",
  7: "DELTA_BYTE_ARRAY",
  8: "RLE_DICTIONARY",
  9: "BYTE_STREAM_SPLIT"
};

const CODECS: Record<number, string> = {
  0: "UNCOMPRESSED",
  1: "SNAPPY",
  2: "GZIP",
  3: "LZO",
  4: "BROTLI",
  5: "LZ4",
  6: "ZSTD",
  7: "LZ4_RAW"
};

/** A reader for the Thrift compact protocol that the Parquet metadata uses. */
class ThriftReader {
  private offset = 0;

  constructor(private readonly bytes: Uint8Array) {}

  private byte(): number {
    if (this.offset >= this.bytes.length) throw new InspectionError("The metadata ends unexpectedly.");
    return this.bytes[this.offset++];
  }

  private varint(): bigint {
    let result = 0n;
    let shift = 0n;
    for (;;) {
      const byte = this.byte();
      result |= BigInt(byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) return result;
      shift += 7n;
      if (shift > 70n) throw new InspectionError("The metadata contains an oversized integer.");
    }
  }

  private zigzag(): number {
    const value = this.varint();
    const decoded = (value >> 1n) ^ -(value & 1n);
    return Number(decoded);
  }

  private zigzag64(): bigint {
    const value = this.varint();
    return (value >> 1n) ^ -(value & 1n);
  }

  private binary(): Uint8Array {
    const length = Number(this.varint());
    if (this.offset + length > this.bytes.length) throw new InspectionError("The metadata ends unexpectedly.");
    const value = this.bytes.slice(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }

  private double(): number {
    if (this.offset + 8 > this.bytes.length) throw new InspectionError("The metadata ends unexpectedly.");
    const view = new DataView(this.bytes.buffer, this.bytes.byteOffset + this.offset, 8);
    this.offset += 8;
    return view.getFloat64(0, true);
  }

  /** Reads a struct and returns its fields by their identifier. */
  struct(): Record<number, ThriftValue> {
    const fields: Record<number, ThriftValue> = {};
    let lastId = 0;
    for (;;) {
      const header = this.byte();
      if (header === 0) break;
      // The compact protocol puts the field ID delta in the high nibble and
      // the type of the field in the low nibble.
      const type = header & 0x0f;
      const delta = header >> 4;
      const fieldId = delta === 0 ? this.zigzag() : lastId + delta;
      lastId = fieldId;
      fields[fieldId] = this.value(type);
    }
    return fields;
  }

  private value(type: number): ThriftValue {
    switch (type) {
      case 1:
        return true;
      case 2:
        return false;
      case 3:
        return (this.byte() << 24) >> 24;
      case 4:
        return this.zigzag();
      case 5:
        return this.zigzag();
      case 6:
        return this.zigzag64();
      case 7:
        return this.double();
      case 8:
        return this.binary();
      case 9:
      case 10: {
        const header = this.byte();
        const size = header >> 4;
        const elementType = header & 0x0f;
        const count = size === 15 ? Number(this.varint()) : size;
        const items: ThriftValue[] = [];
        for (let index = 0; index < count; index += 1) items.push(this.value(elementType));
        return items;
      }
      case 11: {
        const count = Number(this.varint());
        if (count === 0) return {};
        const header = this.byte();
        const keyType = header >> 4;
        const valueType = header & 0x0f;
        const map: { [key: string]: ThriftValue } = {};
        for (let index = 0; index < count; index += 1) {
          const key = this.value(keyType);
          map[String(key)] = this.value(valueType);
        }
        return map;
      }
      case 12:
        return this.struct();
      default:
        throw new InspectionError(`The metadata uses the unknown Thrift type ${type}.`);
    }
  }
}

function decodeBase64(value: string): Uint8Array | undefined {
  const cleaned = value.replace(/\s+/gu, "");
  if (cleaned.length === 0 || !/^[A-Za-z0-9+/=]+$/u.test(cleaned) || cleaned.length % 4 !== 0) return undefined;
  try {
    const binary = atob(cleaned);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  } catch {
    return undefined;
  }
}

function decodeHex(value: string): Uint8Array | undefined {
  const cleaned = value.replace(/0x/giu, "").replace(/[\s:,_-]/gu, "");
  if (cleaned.length === 0 || !/^[0-9a-f]*$/iu.test(cleaned) || cleaned.length % 2 !== 0) return undefined;
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(cleaned.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function toNumber(value: ThriftValue | undefined): number | undefined {
  if (typeof value === "number") return value;
  if (typeof value === "bigint") return Number(value);
  return undefined;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
}

function toText(value: ThriftValue | undefined): string | undefined {
  if (value instanceof Uint8Array) return new TextDecoder().decode(value);
  if (typeof value === "string") return value;
  return undefined;
}

function toList(value: ThriftValue | undefined): ThriftValue[] {
  return Array.isArray(value) ? value : [];
}

function toStruct(value: ThriftValue | undefined): Record<number, ThriftValue> {
  if (value && typeof value === "object" && !Array.isArray(value) && !(value instanceof Uint8Array)) {
    return value as Record<number, ThriftValue>;
  }
  return {};
}

/** Decodes the binary statistics of a column with the type of the column. */
function decodeStatistic(value: Uint8Array | undefined, type: number): string | undefined {
  if (!value) return undefined;
  const view = new DataView(value.buffer, value.byteOffset, value.byteLength);
  switch (type) {
    case 0:
      return value.length > 0 ? (value[0] === 1 ? "true" : "false") : undefined;
    case 1:
      return value.length >= 4 ? String(view.getInt32(0, true)) : undefined;
    case 2:
      return value.length >= 8 ? String(view.getBigInt64(0, true)) : undefined;
    case 4:
      return value.length >= 4 ? String(view.getFloat32(0, true)) : undefined;
    case 5:
      return value.length >= 8 ? String(view.getFloat64(0, true)) : undefined;
    case 6:
    case 7: {
      // Byte arrays hold strings, but they can also hold raw bytes such as the
      // fixed length representation of a decimal.
      const text = new TextDecoder("utf-8", { fatal: false }).decode(value);
      const printable = /^[\u0020-\u007e]*$/u.test(text);
      return printable ? text : toHex(value);
    }
    default:
      return value.length > 0 ? toHex(value) : undefined;
  }
}

interface SchemaNode {
  name: string;
  type?: string;
  repetition?: string;
  convertedType?: string;
  numChildren?: number;
  children: SchemaNode[];
}

/** Builds the tree of the schema from the flat list of the schema elements. */
function buildSchema(elements: Array<Record<number, ThriftValue>>): SchemaNode[] {
  const nodes = elements.map((element) => ({
    name: toText(element[4]) ?? "",
    type: typeof element[1] === "number" ? TYPES[element[1] as number] : undefined,
    repetition: typeof element[3] === "number" ? REPETITIONS[element[3] as number] : undefined,
    convertedType: typeof element[6] === "number" ? CONVERTED_TYPES[element[6] as number] : undefined,
    numChildren: toNumber(element[5]),
    children: [] as SchemaNode[]
  }));
  const roots: SchemaNode[] = [];
  let index = 0;
  const walk = (parent: SchemaNode | undefined): void => {
    const node = nodes[index];
    if (!node) return;
    index += 1;
    if (parent) parent.children.push(node);
    else roots.push(node);
    const children = node.numChildren ?? 0;
    for (let child = 0; child < children; child += 1) walk(node);
  };
  walk(undefined);
  // Elements that the walk did not consume belong to a truncated schema.
  while (index < nodes.length) {
    const node = nodes[index];
    index += 1;
    roots.push(node);
    const children = node.numChildren ?? 0;
    for (let child = 0; child < children; child += 1) walk(node);
  }
  return roots;
}

function flattenSchema(nodes: SchemaNode[], path: string[] = []): Array<{ path: string[]; node: SchemaNode }> {
  const leaves: Array<{ path: string[]; node: SchemaNode }> = [];
  for (const node of nodes) {
    // The first element of the schema is the root of the tree; its name is
    // not part of the path of a column.
    const next = path.length === 0 && nodes.length === 1 ? path : [...path, node.name];
    if (node.children.length > 0) leaves.push(...flattenSchema(node.children, next));
    else leaves.push({ path: next, node });
  }
  return leaves;
}

export async function inspectParquetFile(input: ParquetInput): Promise<InspectionResult> {
  const raw = (input.file ?? "").trim();
  if (!raw) throw new InspectionError("Choose a Parquet file, or paste its footer as hexadecimal or Base64.");
  if (raw.length > MAX_INPUT) throw new InspectionError("The input is larger than the 64 MiB safety limit.");
  const bytes = decodeBase64(raw) ?? decodeHex(raw);
  if (!bytes || bytes.length === 0) {
    throw new InspectionError("The input is neither a Base64 nor a hexadecimal Parquet file.");
  }

  const findings: Finding[] = [];
  const head = String.fromCharCode(...bytes.slice(0, 4));
  const hasMagic = head === MAGIC;
  let footerBytes: Uint8Array;
  let footerOffset = 0;
  let fileSize = bytes.length;

  if (hasMagic) {
    if (bytes.length < 12) throw new InspectionError("The Parquet file is too short to hold a footer.");
    const tail = String.fromCharCode(...bytes.slice(bytes.length - 4));
    if (tail !== MAGIC) {
      throw new InspectionError("The file does not end with the PAR1 magic, so it is not a Parquet file.");
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset + bytes.length - 8, 4);
    const footerLength = view.getUint32(0, true);
    if (footerLength === 0 || footerLength + 8 > bytes.length) {
      throw new InspectionError(`The footer length ${footerLength} does not fit into the file.`);
    }
    footerBytes = bytes.slice(bytes.length - 8 - footerLength, bytes.length - 8);
    footerOffset = bytes.length - 8 - footerLength;
  } else {
    // A footer without the magic: the metadata itself.
    footerBytes = bytes;
  }

  let metadata: Record<number, ThriftValue>;
  try {
    metadata = new ThriftReader(footerBytes).struct();
  } catch (cause) {
    throw new InspectionError(
      `The footer could not be decoded: ${cause instanceof Error ? cause.message : "the metadata is malformed."}`
    );
  }

  const version = toNumber(metadata[1]);
  const schemaElements = toList(metadata[2]).map((element) => toStruct(element));
  const rowCount = toNumber(metadata[3]);
  const rowGroups = toList(metadata[4]).map((group) => toStruct(group));
  const keyValueMetadata = toList(metadata[5]).map((entry) => {
    const record = toStruct(entry);
    return { key: toText(record[1]) ?? "", value: toText(record[2]) ?? "" };
  });
  const createdBy = toText(metadata[6]);

  if (version !== undefined && version !== 1 && version !== 2) {
    findings.push(
      finding("warning", `The metadata has the unexpected version ${version}`, "Parquet files use the version 1 or 2.", "parquet")
    );
  }

  const schema = buildSchema(schemaElements);
  const leaves = flattenSchema(schema);

  const groups = rowGroups.map((group, index) => {
    const columns = toList(group[1]).map((chunk) => {
      const record = toStruct(chunk);
      const meta = toStruct(record[3]);
      const path = toList(meta[3]).map((part) => toText(part) ?? "");
      const type = toNumber(meta[1]) ?? -1;
      const statistics = toStruct(meta[12]);
      // The deprecated fields 1 and 2 hold the maximum and the minimum, the
      // fields 5 and 6 the maximum and the minimum value.
      const min = statistics[6] instanceof Uint8Array ? statistics[6] : statistics[2];
      const max = statistics[5] instanceof Uint8Array ? statistics[5] : statistics[1];
      return {
        path: path.join("."),
        type: TYPES[type] ?? `type ${type}`,
        codec: CODECS[toNumber(meta[4]) ?? 0] ?? "UNKNOWN",
        encodings: toList(meta[2]).map((encoding) => ENCODINGS[toNumber(encoding) ?? 0] ?? "UNKNOWN"),
        values: toNumber(meta[5]),
        compressedSize: toNumber(meta[7]),
        uncompressedSize: toNumber(meta[6]),
        dataPageOffset: toNumber(meta[9]),
        dictionaryPageOffset: toNumber(meta[11]),
        statistics: {
          min: decodeStatistic(min instanceof Uint8Array ? min : undefined, type),
          max: decodeStatistic(max instanceof Uint8Array ? max : undefined, type),
          nullCount: toNumber(statistics[3]),
          distinctCount: toNumber(statistics[4])
        }
      };
    });
    return {
      index,
      rows: toNumber(group[3]),
      totalByteSize: toNumber(group[2]),
      totalCompressedSize: toNumber(group[6]),
      fileOffset: toNumber(group[5]),
      columns
    };
  });

  const codecs = new Set<string>();
  const encodings = new Set<string>();
  for (const group of groups) {
    for (const column of group.columns) {
      codecs.add(column.codec);
      for (const encoding of column.encodings) encodings.add(encoding);
    }
  }

  const columnCount = groups[0]?.columns.length ?? leaves.length;
  if (hasMagic) {
    const dataEnd = footerOffset;
    if (dataEnd > 0) {
      // The data pages of the file are between the magic and the footer.
      findings.push(
        finding(
          "info",
          "The footer was located",
          `The metadata starts at the byte ${dataEnd} and is ${footerBytes.length} bytes long.`,
          "parquet"
        )
      );
    }
  }
  if (rowCount !== undefined && groups.length > 0) {
    const summed = groups.reduce((total, group) => total + (group.rows ?? 0), 0);
    if (summed !== rowCount) {
      findings.push(
        finding(
          "warning",
          "The row counts do not match",
          `The file reports ${rowCount} rows but the row groups hold ${summed}.`,
          "parquet"
        )
      );
    }
  }
  for (const group of groups) {
    const compressed = group.columns.reduce((total, column) => total + (column.compressedSize ?? 0), 0);
    const uncompressed = group.columns.reduce((total, column) => total + (column.uncompressedSize ?? 0), 0);
    // Small files carry more page headers than payload, so only a clear
    // difference is worth a warning.
    if (compressed - uncompressed > 1024) {
      findings.push(
        finding(
          "warning",
          `The row group ${group.index} is larger after the compression`,
          `The columns hold ${compressed} compressed and ${uncompressed} uncompressed bytes.`,
          "parquet"
        )
      );
    }
  }

  const summary = {
    file: hasMagic ? "Parquet file" : "Parquet footer",
    size: fileSize,
    footerSize: footerBytes.length,
    version,
    createdBy,
    rows: rowCount,
    rowGroups: groups.length,
    columns: columnCount,
    codecs: [...codecs],
    encodings: [...encodings]
  };

  return {
    summary,
    findings,
    data: {
      schema,
      leaves,
      rowGroups: groups,
      keyValueMetadata,
      footerOffset
    }
  };
}
