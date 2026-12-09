import { decodeMulti } from "@msgpack/msgpack";
import { deserialize } from "bson";
import { decodeMultiple as decodeCbor } from "cbor-x";
import { InspectionError, bytesToHex, errorMessage, finding, type Finding, type InspectionResult } from "./common";
import { parseBinaryInput } from "./bytes";

export type BinaryJsonFormat = "auto" | "cbor" | "msgpack" | "bson";

interface Candidate {
  format: "cbor" | "msgpack" | "bson";
  confidence: number;
  value: unknown;
  error?: string;
}

function normalize(value: unknown): unknown {
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Uint8Array) return { $binary: bytesToHex(value), byteLength: value.byteLength };
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) return value.map(normalize);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([key, item]) => [key, normalize(item)]));
  }
  return value;
}

function candidate(format: Candidate["format"], bytes: Uint8Array, confidence: number): Candidate {
  try {
    if (format === "cbor") {
      const values: unknown[] = [];
      decodeCbor(bytes, (value) => values.push(value));
      if (values.length !== 1) return { format, confidence: 0, value: undefined, error: `decoded ${values.length} CBOR values` };
      return { format, confidence, value: values[0] };
    }
    if (format === "msgpack") {
      const values = Array.from(decodeMulti(bytes));
      if (values.length !== 1) return { format, confidence: 0, value: undefined, error: `decoded ${values.length} MessagePack values` };
      return { format, confidence, value: values[0] };
    }
    const value = deserialize(bytes);
    return { format, confidence, value };
  } catch (cause) {
    return { format, confidence: 0, value: undefined, error: errorMessage(cause) };
  }
}

export function inspectBinaryJson(raw: string, format: BinaryJsonFormat = "auto"): InspectionResult {
  const { bytes, encoding } = parseBinaryInput(raw);
  if (!bytes.length) throw new InspectionError("Enter a binary payload.");
  const findings: Finding[] = [];
  let candidates: Candidate[] = [];

  if (format === "auto") {
    const bsonLength = bytes.length >= 4 ? new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getInt32(0, false) : -1;
    const bsonShape = bytes.length >= 5 && bsonLength === bytes.length && bytes.at(-1) === 0;
    candidates = [
      candidate("bson", bytes, bsonShape ? 100 : 45),
      candidate("msgpack", bytes, 70),
      candidate("cbor", bytes, 60)
    ].sort((left, right) => right.confidence - left.confidence);
  } else {
    candidates = [candidate(format, bytes, 100)];
  }

  const selected = candidates[0];
  if (!selected || selected.confidence === 0) {
    for (const item of candidates) findings.push(finding("error", `${item.format.toUpperCase()} decode failed`, item.error ?? "Unknown decoder error."));
    throw new InspectionError(`The payload could not be decoded as ${format === "auto" ? "a supported binary JSON format" : format.toUpperCase()}.`);
  }
  if (format === "auto" && candidates[1]?.confidence === selected.confidence) {
    findings.push(finding("info", "Format detection is ambiguous", "More than one decoder accepted the payload with equal confidence. Select the expected format to remove ambiguity."));
  }

  return {
    summary: {
      encoding,
      byteLength: bytes.length,
      detectedFormat: selected.format,
      confidence: selected.confidence,
      alternatives: candidates.slice(1).map((item) => ({ format: item.format, confidence: item.confidence, decoded: item.confidence > 0 }))
    },
    findings,
    data: { format: selected.format, value: normalize(selected.value) }
  };
}
