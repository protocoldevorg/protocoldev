const MAX_CBOR_ITEMS = 4096;
const MAX_CBOR_BYTES = 64 * 1024;

export function decodeCbor(input, offset = 0) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  const state = { bytes, offset, items: 0 };
  const value = readValue(state, 0);
  return { value, offset: state.offset };
}

function readValue(state, depth) {
  if (depth > 32) throw new Error("CBOR nesting exceeds the supported depth.");
  state.items += 1;
  if (state.items > MAX_CBOR_ITEMS) throw new Error("CBOR item count exceeds the supported limit.");
  const initial = readByte(state);
  const major = initial >> 5;
  const additional = initial & 31;

  if (major === 0) return readLength(state, additional);
  if (major === 1) return -1 - readLength(state, additional);
  if (major === 2) {
    const length = readLength(state, additional);
    if (length > MAX_CBOR_BYTES) throw new Error("CBOR byte string exceeds the supported limit.");
    return readBytes(state, length).slice();
  }
  if (major === 3) {
    const length = readLength(state, additional);
    if (length > MAX_CBOR_BYTES) throw new Error("CBOR text exceeds the supported limit.");
    return new TextDecoder("utf-8", { fatal: true }).decode(readBytes(state, length));
  }
  if (major === 4) {
    const length = readLength(state, additional);
    const result = [];
    for (let index = 0; index < length; index += 1) result.push(readValue(state, depth + 1));
    return result;
  }
  if (major === 5) {
    const length = readLength(state, additional);
    const result = new Map();
    for (let index = 0; index < length; index += 1) {
      const key = readValue(state, depth + 1);
      if (result.has(key)) throw new Error("CBOR map contains a duplicate key.");
      result.set(key, readValue(state, depth + 1));
    }
    return result;
  }
  if (major === 6) throw new Error("CBOR tags are not supported by this verifier.");
  if (major === 7) return readSimple(state, additional);
  throw new Error("Unsupported CBOR value.");
}

function readSimple(state, additional) {
  if (additional === 20) return false;
  if (additional === 21) return true;
  if (additional === 22) return null;
  if (additional === 23) return undefined;
  if (additional === 24) return readByte(state);
  if (additional === 25) {
    const bits = (readByte(state) << 8) | readByte(state);
    const sign = bits & 0x8000 ? -1 : 1;
    const exponent = (bits >> 10) & 0x1f;
    const fraction = bits & 0x03ff;
    if (exponent === 0) return sign * 2 ** -14 * (fraction / 1024);
    if (exponent === 31) return fraction ? Number.NaN : sign * Number.POSITIVE_INFINITY;
    return sign * 2 ** (exponent - 15) * (1 + fraction / 1024);
  }
  if (additional === 26) {
    const bytes = readBytes(state, 4);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    return view.getFloat32(0, false);
  }
  if (additional === 27) {
    const bytes = readBytes(state, 8);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    return view.getFloat64(0, false);
  }
  throw new Error("Indefinite-length or reserved CBOR items are not supported.");
}

function readLength(state, additional) {
  if (additional < 24) return additional;
  if (additional === 24) return readByte(state);
  if (additional === 25) return (readByte(state) << 8) | readByte(state);
  if (additional === 26) {
    const bytes = readBytes(state, 4);
    const value = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, false);
    return value;
  }
  if (additional === 27) {
    const bytes = readBytes(state, 8);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const value = (BigInt(view.getUint32(0, false)) << 32n) | BigInt(view.getUint32(4, false));
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("CBOR integer is larger than the supported range.");
    return Number(value);
  }
  throw new Error("Indefinite-length CBOR values are not supported.");
}

function readByte(state) {
  if (state.offset >= state.bytes.length) throw new Error("CBOR ended before the value was complete.");
  return state.bytes[state.offset++];
}

function readBytes(state, length) {
  const end = state.offset + length;
  if (!Number.isSafeInteger(length) || length < 0 || end > state.bytes.length) {
    throw new Error("CBOR byte range is invalid or incomplete.");
  }
  const result = state.bytes.subarray(state.offset, end);
  state.offset = end;
  return result;
}
