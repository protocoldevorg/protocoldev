import { base64, base64url } from "@scure/base";
import { InspectionError } from "./common";

const MAX_BINARY_INPUT = 8 * 1024 * 1024;

export type BinaryEncoding = "hex" | "base64" | "base64url";
export type BinaryInputEncoding = BinaryEncoding | "auto";

export interface BinaryInput {
  bytes: Uint8Array;
  encoding: BinaryEncoding;
}

function decodeBase64(value: string, urlSafe: boolean): Uint8Array {
  const compact = value.replace(/\s+/g, "").replace(/=+$/g, "");
  const padding = "=".repeat((4 - (compact.length % 4)) % 4);
  const padded = compact + padding;
  return urlSafe ? base64url.decode(padded) : base64.decode(padded);
}

export function parseBinaryInput(raw: string, encoding: BinaryInputEncoding = "auto"): BinaryInput {
  const value = raw.trim();
  if (!value) throw new InspectionError("Enter a hex, Base64, or Base64url value.");
  if (value.length > MAX_BINARY_INPUT * 2) throw new InspectionError("Input is larger than the 8 MiB safety limit.");

  if (encoding === "auto") {
    const hexCandidate = value.replace(/[\s:_]/g, "");
    if (/^(?:[0-9a-f]{2})+$/i.test(hexCandidate)) {
      const parsed = parseBinaryInput(hexCandidate, "hex");
      return { bytes: parsed.bytes, encoding: parsed.encoding };
    }
    const base64Candidate = value.replace(/\s+/g, "");
    if (/^[A-Za-z0-9+/=_-]+$/.test(base64Candidate)) {
      const urlSafe = /[-_]/.test(base64Candidate);
      const parsed = parseBinaryInput(base64Candidate, urlSafe ? "base64url" : "base64");
      return { bytes: parsed.bytes, encoding: parsed.encoding };
    }
    throw new InspectionError("Input is not recognizable as hex or Base64.");
  }

  if (encoding === "hex") {
    const compact = value.replace(/[\s:_-]/g, "");
    if (!compact || compact.length % 2 || !/^[0-9a-f]+$/i.test(compact)) {
      throw new InspectionError("Hex input must contain a whole number of byte pairs.");
    }
    if (compact.length / 2 > MAX_BINARY_INPUT) throw new InspectionError("Input is larger than the 8 MiB safety limit.");
    const bytes = new Uint8Array(compact.length / 2);
    for (let index = 0; index < bytes.length; index += 1) bytes[index] = Number.parseInt(compact.slice(index * 2, index * 2 + 2), 16);
    return { bytes, encoding };
  }

  const compact = value.replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/=_-]+$/.test(compact)) throw new InspectionError("Base64 input contains unsupported characters.");
  try {
    const bytes = decodeBase64(compact, encoding === "base64url");
    if (bytes.byteLength > MAX_BINARY_INPUT) throw new InspectionError("Input is larger than the 8 MiB safety limit.");
    return { bytes, encoding };
  } catch (cause) {
    if (cause instanceof InspectionError) throw cause;
    throw new InspectionError("Base64 input could not be decoded.");
  }
}
