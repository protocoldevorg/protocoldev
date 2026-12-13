/**
 * Reader of the files of Avro.
 *
 * The manifests of Apache Iceberg are written in Avro: a file of objects
 * that begins with a header holding the schema of the records and the bytes
 * that mark the beginning of every block, and that continues with the
 * blocks of the records, each of them compressed on its own.
 *
 * The reader follows the specification of Avro (the encoding of the values,
 * the header of the object container, and the blocks) and reads the values
 * with their exact type: a `long` that does not fit in a number of
 * JavaScript stays a `bigint`, so that the identifiers of the snapshots of
 * Iceberg keep every digit.
 */

import { inflateSync } from "fflate";
import { InspectionError } from "./common";

export type AvroValue =
  | null
  | boolean
  | number
  | bigint
  | string
  | Uint8Array
  | AvroValue[]
  | { [key: string]: AvroValue };

export interface AvroField {
  name: string;
  type: AvroSchema;
  field_id?: number;
  doc?: string;
  default?: unknown;
}

export interface AvroSchemaObject {
  type: string | string[] | AvroSchema;
  name?: string;
  namespace?: string;
  fields?: AvroField[];
  items?: AvroSchema;
  values?: AvroSchema;
  symbols?: string[];
  size?: number;
  logicalType?: string;
  precision?: number;
  scale?: number;
  field_id?: number;
  element_id?: number;
  doc?: string;
  aliases?: string[];
}

export type AvroSchema = string | AvroSchemaObject | AvroSchema[];

export interface AvroFile {
  /** The metadata of the header of the file. */
  metadata: Record<string, string>;
  /** The schema of the records of the file. */
  schema: AvroSchema;
  /** The codec of the blocks of the file. */
  codec: string;
  /** The number of the records of the file. */
  count: number;
  /** The records of the file. */
  records: AvroValue[];
}

/** The codecs that the reader understands. */
const CODECS = new Set(["null", "deflate"]);

/**
 * Reads a file of Avro.
 *
 * @param bytes - The bytes of the file.
 * @returns The metadata of the header, the schema, and the records.
 */
export function readAvroFile(bytes: Uint8Array): AvroFile {
  if (bytes.length < 4 || bytes[0] !== 0x4f || bytes[1] !== 0x62 || bytes[2] !== 0x6a) {
    throw new InspectionError("The file does not begin with the magic bytes of Avro.");
  }
  let position = 4;

  // The header holds the metadata of the file as a map of strings, and the
  // map is written as blocks: a number of entries, the entries, and a
  // number of zero that closes the map.
  const metadata: Record<string, string> = {};
  for (;;) {
    const count = readLong(bytes, position);
    position = count.position;
    if (count.value === 0n) break;
    if (count.value < 0n) throw new InspectionError("The metadata of the file of Avro is malformed.");
    for (let index = 0; index < Number(count.value); index += 1) {
      const key = readBytes(bytes, position);
      position = key.position;
      const value = readBytes(bytes, position);
      position = value.position;
      metadata[decodeText(key.value)] = decodeText(value.value);
    }
  }

  // The marker of sixteen bytes marks the beginning of every block.
  position += 16;
  if (position > bytes.length) throw new InspectionError("The header of the file of Avro is truncated.");

  const rawSchema = metadata["avro.schema"];
  if (!rawSchema) throw new InspectionError("The file of Avro does not carry the schema of its records.");
  let schema: AvroSchema;
  try {
    schema = JSON.parse(rawSchema) as AvroSchema;
  } catch (cause) {
    throw new InspectionError(
      `The schema of the file of Avro is not valid JSON: ${cause instanceof Error ? cause.message : "parse error"}`
    );
  }

  const codec = metadata["avro.codec"] ?? "null";
  if (!CODECS.has(codec)) {
    throw new InspectionError(`The file of Avro uses the codec "${codec}", which the reader does not know.`);
  }

  const records: AvroValue[] = [];
  while (position < bytes.length) {
    const count = readLong(bytes, position);
    position = count.position;
    const size = readLong(bytes, position);
    position = size.position;
    if (size.value < 0n) throw new InspectionError("A block of the file of Avro is malformed.");
    const end = position + Number(size.value);
    if (end > bytes.length) throw new InspectionError("A block of the file of Avro is truncated.");
    const block = bytes.slice(position, end);
    position = end;
    const plain = codec === "deflate" ? inflateBlock(block) : block;
    let cursor = 0;
    for (let index = 0; index < Number(count.value); index += 1) {
      const value = readValue(schema, plain, cursor);
      cursor = value.position;
      records.push(value.value);
    }
    position += 16;
  }

  return { metadata, schema, codec, count: records.length, records };
}

/** Decompresses a block that the codec `deflate` compressed. */
function inflateBlock(block: Uint8Array): Uint8Array {
  try {
    return inflateSync(block);
  } catch (cause) {
    throw new InspectionError(
      `A block of the file of Avro could not be decompressed: ${cause instanceof Error ? cause.message : "error"}`
    );
  }
}

/** Reads a length, a zigzag number that the specification encodes in base 128. */
function readLong(bytes: Uint8Array, position: number): { value: bigint; position: number } {
  let value = 0n;
  let shift = 0n;
  let byte = 0;
  let cursor = position;
  do {
    if (cursor >= bytes.length) throw new InspectionError("The file of Avro ends in the middle of a number.");
    byte = bytes[cursor];
    cursor += 1;
    value |= BigInt(byte & 0x7f) << shift;
    shift += 7n;
  } while (byte & 0x80);
  return { value: (value >> 1n) ^ -(value & 1n), position: cursor };
}

/** Reads a number that is stored in two, four, or eight bytes. */
function readFixed(bytes: Uint8Array, position: number, size: number): { value: number; position: number } {
  if (position + size > bytes.length) throw new InspectionError("The file of Avro ends in the middle of a value.");
  const view = new DataView(bytes.buffer, bytes.byteOffset + position, size);
  const value =
    size === 4
      ? view.getFloat32(0, true)
      : size === 8
        ? view.getFloat64(0, true)
        : view.getInt32(0, true);
  return { value, position: position + size };
}

/** Reads a sequence of bytes that begins with its length. */
function readBytes(bytes: Uint8Array, position: number): { value: Uint8Array; position: number } {
  const length = readLong(bytes, position);
  const start = length.position;
  const end = start + Number(length.value);
  if (length.value < 0n || end > bytes.length) throw new InspectionError("The file of Avro ends in the middle of a value.");
  return { value: bytes.slice(start, end), position: end };
}

/** Decodes a text of UTF-8. */
function decodeText(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes);
}

/** Reads a value under a schema. */
export function readValue(
  schema: AvroSchema,
  bytes: Uint8Array,
  position: number
): { value: AvroValue; position: number } {
  // A union is written as the number of the branch and the value of the branch.
  if (Array.isArray(schema)) {
    const index = readLong(bytes, position);
    const branch = schema[Number(index.value)];
    if (branch === undefined) throw new InspectionError("The union of the file of Avro names a branch that does not exist.");
    return readValue(branch, bytes, index.position);
  }

  if (typeof schema === "string") {
    switch (schema) {
      case "null":
        return { value: null, position };
      case "boolean": {
        if (position >= bytes.length) throw new InspectionError("The file of Avro ends in the middle of a value.");
        return { value: bytes[position] !== 0, position: position + 1 };
      }
      case "int": {
        const value = readLong(bytes, position);
        return { value: Number(value.value), position: value.position };
      }
      case "long": {
        const value = readLong(bytes, position);
        const number = Number(value.value);
        return { value: Number.isSafeInteger(number) ? number : value.value, position: value.position };
      }
      case "float": {
        const value = readFixed(bytes, position, 4);
        return { value: value.value, position: value.position };
      }
      case "double": {
        const value = readFixed(bytes, position, 8);
        return { value: value.value, position: value.position };
      }
      case "bytes": {
        const value = readBytes(bytes, position);
        return { value: value.value, position: value.position };
      }
      case "string": {
        const value = readBytes(bytes, position);
        return { value: decodeText(value.value), position: value.position };
      }
      default:
        throw new InspectionError(`The type "${schema}" of the file of Avro is not known.`);
    }
  }

  const type = schema.type;
  if (Array.isArray(type)) {
    return readValue(type, bytes, position);
  }
  if (typeof type === "object") {
    return readValue(type, bytes, position);
  }

  switch (type) {
    case "record": {
      const record: Record<string, AvroValue> = {};
      let cursor = position;
      for (const field of schema.fields ?? []) {
        const value = readValue(field.type, bytes, cursor);
        cursor = value.position;
        record[field.name] = value.value;
      }
      return { value: record, position: cursor };
    }
    case "enum": {
      const index = readLong(bytes, position);
      const symbol = (schema.symbols ?? [])[Number(index.value)];
      return { value: symbol ?? `symbol ${index.value}`, position: index.position };
    }
    case "fixed": {
      const size = schema.size ?? 0;
      if (position + size > bytes.length) throw new InspectionError("The file of Avro ends in the middle of a value.");
      return { value: bytes.slice(position, position + size), position: position + size };
    }
    case "array": {
      const items: AvroValue[] = [];
      let cursor = position;
      for (;;) {
        const count = readLong(bytes, cursor);
        cursor = count.position;
        if (count.value === 0n) break;
        if (count.value < 0n) {
          // A negative number gives the size of the block in bytes, and the
          // number of the items follows it.
          const itemsCount = readLong(bytes, cursor);
          cursor = itemsCount.position;
          for (let index = 0; index < Number(itemsCount.value); index += 1) {
            const value = readValue(schema.items ?? "null", bytes, cursor);
            cursor = value.position;
            items.push(value.value);
          }
          continue;
        }
        for (let index = 0; index < Number(count.value); index += 1) {
          const value = readValue(schema.items ?? "null", bytes, cursor);
          cursor = value.position;
          items.push(value.value);
        }
      }
      return { value: items, position: cursor };
    }
    case "map": {
      const map: Record<string, AvroValue> = {};
      let cursor = position;
      for (;;) {
        const count = readLong(bytes, cursor);
        cursor = count.position;
        if (count.value === 0n) break;
        const entries = count.value < 0n ? readLong(bytes, cursor) : count;
        if (count.value < 0n) cursor = entries.position;
        for (let index = 0; index < Number(entries.value); index += 1) {
          const key = readBytes(bytes, cursor);
          cursor = key.position;
          const value = readValue(schema.values ?? "null", bytes, cursor);
          cursor = value.position;
          map[decodeText(key.value)] = value.value;
        }
      }
      return { value: map, position: cursor };
    }
    default:
      throw new InspectionError(`The type "${type}" of the file of Avro is not known.`);
  }
}

/** The name of a type, for the reader of the schema. */
export function avroTypeName(schema: AvroSchema): string {
  if (typeof schema === "string") return schema;
  if (Array.isArray(schema)) return schema.map((branch) => avroTypeName(branch)).join(" | ");
  if (typeof schema.type === "string") {
    if (schema.logicalType) return `${schema.type} (${schema.logicalType})`;
    if (schema.type === "record" || schema.type === "enum" || schema.type === "fixed") {
      return `${schema.type} ${schema.name ?? ""}`.trim();
    }
    return schema.type;
  }
  if (Array.isArray(schema.type)) return schema.type.map((branch) => avroTypeName(branch)).join(" | ");
  return avroTypeName(schema.type);
}
