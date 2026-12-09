import protobuf, { type Reader } from "protobufjs";
import { InspectionError, bytesToHex, errorMessage, finding, type Finding, type InspectionResult } from "./common";
import { parseBinaryInput } from "./bytes";

interface RawField {
  field: number;
  wireType: number;
  value: unknown;
  hex?: string;
  nested?: RawField[];
}

interface RawMessage {
  fields: RawField[];
}

const WIRE_NAMES: Record<number, string> = {
  0: "varint",
  1: "64-bit",
  2: "length-delimited",
  3: "start group",
  4: "end group",
  5: "32-bit"
};

function zigzag(value: number): number {
  return (value >>> 1) ^ -(value & 1);
}

function tryNested(bytes: Uint8Array): RawMessage | undefined {
  if (bytes.length < 2) return undefined;
  try {
    const reader = protobuf.Reader.create(bytes);
    const fields: RawField[] = [];
    while (reader.pos < reader.len) {
      const tag = reader.uint32();
      const field = tag >>> 3;
      const wireType = tag & 7;
      if (field === 0 || wireType > 5 || wireType === 3 || wireType === 4) return undefined;
      const decoded = decodeField(reader, field, wireType, 0);
      fields.push(decoded);
      if (reader.pos > reader.len) return undefined;
    }
    return fields.length ? { fields } : undefined;
  } catch {
    return undefined;
  }
}

function decodeField(reader: Reader, field: number, wireType: number, depth: number): RawField {
  switch (wireType) {
    case 0: {
      const value = reader.uint64();
      return { field, wireType, value: value.toString(), hex: `0x${BigInt(value.toString()).toString(16)}` };
    }
    case 1: {
      const value = reader.uint64();
      return { field, wireType, value: value.toString(), hex: bytesToHex(new Uint8Array(reader.buf.slice(reader.pos - 8, reader.pos))) };
    }
    case 2: {
      const value = reader.bytes();
      const bytes = new Uint8Array(value);
      const utf8 = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
      const printable = /^[\x20-\x7e\r\n\t]*$/.test(utf8);
      const nested = depth < 4 ? tryNested(bytes) : undefined;
      return {
        field,
        wireType,
        value: printable ? utf8 : bytesToHex(bytes),
        hex: bytesToHex(bytes),
        ...(nested ? { nested: nested.fields } : {})
      };
    }
    case 5: {
      const value = reader.float();
      return { field, wireType, value, hex: bytesToHex(new Uint8Array(reader.buf.slice(reader.pos - 4, reader.pos))) };
    }
    default:
      reader.skipType(wireType);
      return { field, wireType, value: `skipped ${WIRE_NAMES[wireType] ?? "unknown"}` };
  }
}

export function inspectRawProtobuf(raw: string): InspectionResult {
  const { bytes, encoding } = parseBinaryInput(raw);
  if (!bytes.length) throw new InspectionError("Enter a non-empty protobuf payload.");
  const reader = protobuf.Reader.create(bytes);
  const fields: RawField[] = [];
  const findings: Finding[] = [];
  try {
    while (reader.pos < reader.len) {
      const tag = reader.uint32();
      const field = tag >>> 3;
      const wireType = tag & 7;
      if (field === 0) throw new Error("field number 0 is invalid");
      if (wireType > 5 || wireType === 3 || wireType === 4) throw new Error(`unsupported wire type ${wireType}`);
      fields.push(decodeField(reader, field, wireType, 0));
    }
  } catch (cause) {
    findings.push(finding("error", "Protobuf wire data is malformed", errorMessage(cause)));
  }
  return {
    summary: {
      byteLength: bytes.length,
      encoding,
      fieldCount: fields.length,
      fieldNumbers: [...new Set(fields.map((field) => field.field))]
    },
    findings,
    data: { fields } satisfies RawMessage
  };
}

export function inspectProtobufWithSchema(raw: string, protoSource: string, messageType: string): InspectionResult {
  const { bytes, encoding } = parseBinaryInput(raw);
  if (!messageType.trim()) throw new InspectionError("Enter the protobuf message type name.");
  if (!protoSource.trim()) throw new InspectionError("Enter a .proto schema.");
  const findings: Finding[] = [];
  try {
    const parsed = protobuf.parse(protoSource, { keepCase: true });
    const root = parsed.root;
    const type = root.lookupType(messageType.trim());
    const message = type.decode(bytes);
    const value = type.toObject(message, {
      longs: String,
      enums: String,
      bytes: String,
      defaults: true,
      oneofs: true
    });
    if (bytes.length > 0) {
      const reader = protobuf.Reader.create(bytes);
      const raw = type.decode(reader);
      if (reader.pos !== bytes.length) findings.push(finding("warning", "Extra bytes remain", `${bytes.length - reader.pos} trailing byte(s) were not consumed by the selected message type.`));
      void raw;
    }
    return {
      summary: {
        byteLength: bytes.length,
        encoding,
        messageType: type.fullName.replace(/^\./, ""),
        schemaPackage: parsed.package,
        schemaFiles: Object.keys(parsed.root?.nested ?? {}),
        fields: Object.keys(type.fields)
      },
      findings,
      data: value
    };
  } catch (cause) {
    throw new InspectionError(`The protobuf schema could not be applied: ${errorMessage(cause)}`);
  }
}

export function explainWireType(wireType: number): string {
  return WIRE_NAMES[wireType] ?? `unknown (${wireType})`;
}
