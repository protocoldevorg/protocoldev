import { decode } from "cbor-x";
import { InspectionError, bytesToHex, finding, type Finding, type InspectionResult } from "./common";
import { parseBinaryInput } from "./bytes";

const CTAP_COMMANDS: Record<number, string> = {
  0x01: "authenticatorMakeCredential",
  0x02: "authenticatorGetAssertion",
  0x04: "authenticatorGetInfo",
  0x06: "authenticatorClientPIN",
  0x08: "authenticatorReset",
  0x09: "authenticatorGetNextAssertion",
  0x0a: "authenticatorBioEnrollment",
  0x0b: "authenticatorCredentialManagement",
  0x0c: "authenticatorSelection",
  0x0d: "authenticatorLargeBlobs",
  0x0e: "authenticatorConfig",
  0x0f: "authenticatorBioConfig",
  0x10: "authenticatorCredentialManagementPreview",
  0x11: "authenticatorGetCredProps",
  0x12: "authenticatorGetMinPinLength",
  0x13: "authenticatorGetPrf",
  0x14: "authenticatorGetInfo? (reserved)"
};

const CTAP_ERRORS: Record<number, string> = {
  0x00: "CTAP2_OK",
  0x01: "CTAP1_ERR_INVALID_COMMAND",
  0x02: "CTAP1_ERR_INVALID_PARAMETER",
  0x03: "CTAP1_ERR_INVALID_LENGTH",
  0x04: "CTAP1_ERR_INVALID_SEQ",
  0x05: "CTAP1_ERR_TIMEOUT",
  0x06: "CTAP1_ERR_CHANNEL_BUSY",
  0x0a: "CTAP1_ERR_LOCK_REQUIRED",
  0x0b: "CTAP1_ERR_INVALID_CHANNEL",
  0x11: "CTAP2_ERR_CBOR_UNEXPECTED_TYPE",
  0x12: "CTAP2_ERR_INVALID_CBOR",
  0x14: "CTAP2_ERR_MISSING_PARAMETER",
  0x15: "CTAP2_ERR_LIMIT_EXCEEDED",
  0x16: "CTAP2_ERR_UNSUPPORTED_EXTENSION",
  0x19: "CTAP2_ERR_CREDENTIAL_EXCLUDED",
  0x21: "CTAP2_ERR_PROCESSING",
  0x22: "CTAP2_ERR_INVALID_CREDENTIAL",
  0x23: "CTAP2_ERR_USER_ACTION_PENDING",
  0x24: "CTAP2_ERR_OPERATION_PENDING",
  0x25: "CTAP2_ERR_NO_OPERATIONS",
  0x26: "CTAP2_ERR_UNSUPPORTED_ALGORITHM",
  0x27: "CTAP2_ERR_OPERATION_DENIED",
  0x28: "CTAP2_ERR_KEY_STORE_FULL",
  0x2b: "CTAP2_ERR_NO_OPERATION_PENDING",
  0x2c: "CTAP2_ERR_UNSUPPORTED_OPTION",
  0x2d: "CTAP2_ERR_INVALID_OPTION",
  0x2e: "CTAP2_ERR_KEEPALIVE_CANCEL",
  0x2f: "CTAP2_ERR_NO_CREDENTIALS",
  0x30: "CTAP2_ERR_USER_ACTION_TIMEOUT",
  0x31: "CTAP2_ERR_NOT_ALLOWED",
  0x32: "CTAP2_ERR_PIN_INVALID",
  0x33: "CTAP2_ERR_PIN_BLOCKED",
  0x34: "CTAP2_ERR_PIN_AUTH_INVALID",
  0x35: "CTAP2_ERR_PIN_AUTH_BLOCKED",
  0x36: "CTAP2_ERR_PIN_NOT_SET",
  0x37: "CTAP2_ERR_PUAT_REQUIRED (deprecated)",
  0x38: "CTAP2_ERR_PIN_POLICY_VIOLATION",
  0x39: "CTAP2_ERR_PIN_TOKEN_EXPIRED",
  0x3a: "CTAP2_ERR_REQUEST_TOO_LARGE",
  0x3b: "CTAP2_ERR_ACTION_TIMEOUT",
  0x3c: "CTAP2_ERR_UP_REQUIRED",
  0x3d: "CTAP2_ERR_UV_BLOCKED",
  0x3e: "CTAP2_ERR_INTEGRITY_FAILURE",
  0x3f: "CTAP2_ERR_INVALID_SUBCOMMAND",
  0x40: "CTAP2_ERR_UV_INVALID",
  0x41: "CTAP2_ERR_UNAUTHORIZED_PERMISSION",
  0x7f: "CTAP1_ERR_OTHER"
};

const MAKE_CREDENTIAL_KEYS: Record<number, string> = {
  0x01: "clientDataJSON",
  0x02: "rp",
  0x03: "user",
  0x04: "pubKeyCredParams",
  0x05: "excludeList",
  0x06: "extensions",
  0x07: "options",
  0x08: "pinUvAuthProtocol",
  0x09: "pinUvAuthParam",
  0x0a: "enterpriseAttestation",
  0x0b: "largeBlobKey",
  0x0d: "credProtect",
  0x0e: "hmacCreateSecret",
  0x11: "getCredProps",
  0x12: "minPinLength",
  0x13: "prf",
  0x14: "largeBlob"
};

const GET_ASSERTION_KEYS: Record<number, string> = {
  0x01: "rpId",
  0x02: "clientDataHash",
  0x03: "allowList",
  0x04: "extensions",
  0x05: "options",
  0x06: "pinUvAuthParam",
  0x07: "enterpriseAttestation"
};

const CLIENT_PIN_KEYS: Record<number, string> = {
  0x01: "pinUvAuthProtocol",
  0x02: "subCommand",
  0x03: "keyAgreement",
  0x04: "pinUvAuthParam",
  0x05: "newPinEnc",
  0x06: "pinHashEnc"
};

const COSE_ALGORITHMS: Record<number, string> = {
  [-7]: "ES256",
  [-8]: "EdDSA",
  [-35]: "ES384",
  [-36]: "ES512",
  [-37]: "PS256",
  [-38]: "PS384",
  [-39]: "PS512",
  [-257]: "RS256",
  [-258]: "RS384",
  [-259]: "RS512",
  [-65535]: "Ed25519",
  [-230]: "ML-DSA-44",
  [-231]: "ML-DSA-65",
  [-232]: "ML-DSA-87"
};

const COSE_KEY_TYPES: Record<number, string> = {
  1: "OKP",
  2: "EC2",
  3: "RSA",
  4: "Symmetric"
};

const COSE_CURVES: Record<number, string> = {
  1: "P-256",
  2: "P-384",
  3: "P-521",
  4: "X25519",
  5: "X448",
  6: "Ed25519",
  7: "Ed448",
  8: "secp256k1"
};

function normalize(value: unknown): unknown {
  if (value instanceof Uint8Array) {
    const text = new TextDecoder("utf-8", { fatal: false }).decode(value);
    return /^[\x20-\x7e]*$/.test(text) ? text : bytesToHex(value);
  }
  if (value instanceof Map) {
    const output: Record<string, unknown> = {};
    for (const [key, item] of value) {
      const normalizedKey = typeof key === "number" ? String(key) : String(key);
      output[normalizedKey] = normalize(item);
    }
    return output;
  }
  if (Array.isArray(value)) return value.map(normalize);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([key, item]) => [key, normalize(item)]));
  }
  return value;
}

function integerMapEntries(value: unknown): Array<[number, unknown]> {
  if (!(value instanceof Map)) return [];
  return Array.from(value.entries()).filter((entry): entry is [number, unknown] => typeof entry[0] === "number");
}

function describeCoseKey(value: unknown): Record<string, unknown> | undefined {
  if (!(value instanceof Map)) return undefined;
  const entries = Object.fromEntries(Array.from(value.entries()).map(([key, item]) => [String(key), item]));
  const keyType = typeof entries["1"] === "number" ? entries["1"] : undefined;
  const algorithm = typeof entries["3"] === "number" ? entries["3"] : undefined;
  if (keyType === undefined && algorithm === undefined) return undefined;
  const curve = typeof entries["-1"] === "number" ? entries["-1"] : undefined;
  const publicKey = keyType === 2
    ? { x: entries["-2"], y: entries["-3"] }
    : keyType === 1
      ? { x: entries["-2"] }
      : keyType === 3
        ? { modulus: entries["-1"], exponent: entries["-2"] }
        : undefined;
  return {
    keyType: keyType !== undefined ? COSE_KEY_TYPES[keyType] ?? `unknown (${keyType})` : undefined,
    keyTypeId: keyType,
    algorithm: algorithm !== undefined ? COSE_ALGORITHMS[algorithm] ?? `unknown (${algorithm})` : undefined,
    algorithmId: algorithm,
    curve: curve !== undefined ? COSE_CURVES[curve] ?? `unknown (${curve})` : undefined,
    curveId: curve,
    keyId: entries["-2"],
    keyOperations: entries["-4"],
    baseIv: entries["-5"],
    publicKey,
    privateKey: keyType === 3 ? entries["-3"] : undefined
  };
}

export function inspectCtap2(raw: string): InspectionResult {
  const { bytes, encoding } = parseBinaryInput(raw);
  if (!bytes.length) throw new InspectionError("Enter CTAP2 command bytes or a CBOR map.");
  const findings: Finding[] = [];
  let offset = 0;
  let command: number | undefined;
  const first = bytes[0];
  if (CTAP_COMMANDS[first] || CTAP_ERRORS[first]) {
    command = first;
    offset = 1;
  }
  if (offset === bytes.length) {
    if (command !== undefined && CTAP_ERRORS[command]) {
      return {
        summary: { encoding, byteLength: bytes.length, status: CTAP_ERRORS[command], statusCode: command },
        findings: [finding("warning", "CTAP error response", `The payload is the CTAP status byte ${CTAP_ERRORS[command]}.`)],
        data: { statusCode: command, status: CTAP_ERRORS[command] }
      };
    }
    throw new InspectionError("The input only contains a CTAP command byte; no CBOR payload follows.");
  }

  let decoded: unknown;
  try {
    decoded = decode(bytes.subarray(offset));
  } catch (cause) {
    throw new InspectionError(`The CBOR payload could not be decoded: ${cause instanceof Error ? cause.message : String(cause)}`);
  }

  let parameterNames: Record<string, string> = {};
  if (command === 0x01) parameterNames = MAKE_CREDENTIAL_KEYS;
  else if (command === 0x02) parameterNames = GET_ASSERTION_KEYS;
  else if (command === 0x06) parameterNames = CLIENT_PIN_KEYS;

  const integerEntries = integerMapEntries(decoded);
  const namedParameters = Object.fromEntries(integerEntries.map(([key, item]) => [parameterNames[key] ?? `0x${key.toString(16).padStart(2, "0")}`, normalize(item)]));
  const coseKeys: Array<Record<string, unknown>> = [];
  const visit = (item: unknown) => {
    if (item instanceof Map) {
      const described = describeCoseKey(item);
      if (described) coseKeys.push(described);
      for (const child of item.values()) visit(child);
    } else if (Array.isArray(item)) {
      for (const child of item) visit(child);
    }
  };
  visit(decoded);

  if (command !== undefined && !CTAP_COMMANDS[command]) findings.push(finding("warning", "Unknown CTAP command", `Command byte 0x${command.toString(16).padStart(2, "0")} is not in the current CTAP2 command registry.`));
  if (!command) findings.push(finding("info", "No CTAP command byte detected", "The payload was decoded as a standalone CBOR value."));
  if (integerEntries.some(([key]) => parameterNames[key] === undefined)) {
    findings.push(finding("info", "Some integer keys are not named", "The result keeps unknown CTAP integer keys in hexadecimal form."));
  }

  return {
    summary: {
      encoding,
      byteLength: bytes.length,
      commandByte: command === undefined ? undefined : `0x${command.toString(16).padStart(2, "0")}`,
      command: command === undefined ? undefined : CTAP_COMMANDS[command],
      parameterCount: integerEntries.length,
      coseKeyCount: coseKeys.length,
      payloadPrefix: bytesToHex(bytes.subarray(0, Math.min(12, bytes.length)))
    },
    findings,
    data: {
      parameters: namedParameters,
      normalized: normalize(decoded),
      coseKeys
    }
  };
}
